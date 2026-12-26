from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import uuid
from pathlib import Path
from unittest.mock import patch

from release_gate import envelope as receiver, request
from scripts import seal_oidc_authorization as sealer


def openssl(*arguments: str | Path, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["openssl", *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=30,
    )


class TokenRequestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audience = request.request_audience("release", "a" * 128)
        self.host = "fixture.actions.githubusercontent.com"
        environment = patch.dict(os.environ, {
            "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://{self.host}/oidc/token?api-version=2.0",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture-request-credential",
        })
        environment.start()
        self.addCleanup(environment.stop)

    def test_requests_token_from_the_validated_host_with_the_bound_audience(self) -> None:
        claims = {"iss": sealer.ISSUER, "aud": self.audience, "exp": int(time.time()) + 60}
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        token = f"header.{payload}.signature"
        with patch("http.client.HTTPSConnection") as connect:
            connection = connect.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps({"value": token}).encode()

            self.assertEqual(sealer._fetch_token(self.audience), token)

            connect.assert_called_once_with(self.host, port=443, timeout=15)
            connection.request.assert_called_once()
            method, target = connection.request.call_args.args
            self.assertEqual(method, "GET")
            url = urllib.parse.urlsplit(target)
            self.assertEqual((url.scheme, url.netloc, url.path), ("", "", "/oidc/token"))
            self.assertEqual(urllib.parse.parse_qs(url.query), {
                "api-version": ["2.0"], "audience": [self.audience],
            })
            self.assertEqual(connection.request.call_args.kwargs["headers"]["Authorization"],
                             "Bearer fixture-request-credential")
            response.read.assert_called_once_with(sealer.MAX_RESPONSE_BYTES + 1)
            connection.close.assert_called_once_with()

    def test_does_not_follow_redirects_or_read_their_response_bodies(self) -> None:
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status), patch("http.client.HTTPSConnection") as connect:
                connection = connect.return_value
                response = connection.getresponse.return_value.__enter__.return_value
                response.status = status
                response.getheader.return_value = "https://redirect.invalid/"

                with self.assertRaisesRegex(RuntimeError, f"HTTP {status}"):
                    sealer._fetch_token(self.audience)

                connect.assert_called_once_with(self.host, port=443, timeout=15)
                connection.request.assert_called_once()
                response.getheader.assert_not_called()
                response.read.assert_not_called()
                connection.close.assert_called_once_with()


class SealingTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.authority, self.issuer = self.create_authority("ML-DSA-87")
        environment = patch.dict(os.environ, {
            sealer.AUTHORITY_ENV: base64.b64encode(self.authority.read_bytes()).decode(),
        })
        environment.start()
        self.addCleanup(environment.stop)

    def create_authority(self, algorithm: str) -> tuple[Path, Path]:
        directory = Path(tempfile.mkdtemp(dir=self.directory))
        key = directory / "issuer.pem"
        authority = directory / "authority.pem"
        openssl("req", "-new", "-x509", "-newkey", algorithm, "-noenc",
                "-subj", "/CN=Disposable issuer", "-keyout", key, "-out", authority,
                "-days", "1", "-addext", "basicConstraints=critical,CA:true,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign",
                "-addext", "subjectKeyIdentifier=hash")
        return authority, key

    def recipient(
        self, algorithm: str, authority: Path | None = None, issuer: Path | None = None,
        reuse_key: Path | None = None, *, kind: str = "release", days: int = 1,
        usage: str = "keyEncipherment",
    ) -> tuple[Path, Path]:
        directory = Path(tempfile.mkdtemp(dir=self.directory))
        key = directory / "private.pem"
        public = directory / "public.pem"
        certificate = directory / "recipient.pem"
        extensions = directory / "extensions.cnf"
        extensions.write_text(
            "basicConstraints=critical,CA:false\n"
            f"keyUsage=critical,{usage}\n"
            "authorityKeyIdentifier=keyid:always\n",
            encoding="ascii",
        )
        if reuse_key is not None:
            key = reuse_key
        elif algorithm == "RSA":
            openssl("genpkey", "-algorithm", algorithm, "-pkeyopt", "rsa_keygen_bits:3072", "-out", key)
        else:
            openssl("genpkey", "-algorithm", algorithm, "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-out", public)
        openssl("x509", "-new", "-force_pubkey", public, "-subj", f"/CN=Mitosu {kind}",
                "-CA", authority or self.authority, "-CAkey", issuer or self.issuer,
                "-set_serial", str(uuid.uuid4().int), "-extfile", extensions,
                "-days", str(days), "-out", certificate)
        return certificate, key

    def bundle(self, kind: str, certificate: Path, *, request_id: str | None = None) -> tuple[Path, str]:
        if request_id is None:
            serial = openssl("x509", "-in", certificate, "-noout", "-serial").stdout.strip()
            request_id = str(uuid.UUID(int=int(serial.split(b"=")[1], 16)))
        bundle = self.directory / str(uuid.uuid4())
        output = self.directory / "output.txt"
        arguments = [
            "request", kind, "--version", "1.0.0",
            "--controller-request-id", request_id,
            "--controller-certificate-b64", base64.b64encode(certificate.read_bytes()).decode(),
            "--output", str(bundle),
        ]
        if kind == "release":
            arguments += ["--source-sha", "a" * 40, "--build-run-id", "11", "--trust-sha512", "d" * 128]
        else:
            arguments += ["--manifest-sha512", "b" * 128, "--bootstrap-sha512", "c" * 128,
                          "--qualification-sha512", "f" * 128,
                          "--previous-generation", "8", "--previous-bootstrap-sha512", "d" * 128,
                          "--e2e-run-id", "12", "--e2e-run-id", "13",
                          "--e2e-run-id", "14", "--e2e-run-id", "15"]
        context = {
            "GITHUB_REPOSITORY": request.GATE_REPOSITORY,
            "GITHUB_REPOSITORY_ID": request.GATE_REPOSITORY_ID,
            "GITHUB_REF": request.EXPECTED_REF,
            "GITHUB_EVENT_NAME": request.EXPECTED_EVENT,
            "GITHUB_WORKFLOW_REF": request.WORKFLOW_REFS[kind],
            "GITHUB_WORKFLOW_SHA": "a" * 40,
            "GITHUB_ACTOR_ID": "1", "GITHUB_RUN_ID": "10", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_OUTPUT": str(output),
        }
        with patch.dict(os.environ, context), patch.object(sys, "argv", arguments):
            request.main()
        fields = dict(line.split("=", 1) for line in output.read_text().splitlines())
        return bundle, fields["audience"]

    def seal(self, bundle: Path, audience: str) -> Path:
        output = bundle / "authorization.cms"
        arguments = ["seal", "--request", str(bundle / "request.json"), "--audience", audience,
                     "--certificate", str(bundle / "controller-certificate.pem"), "--output", str(output)]
        with patch.object(sys, "argv", arguments):
            sealer.main()
        return output

    def receive(self, ciphertext: bytes, bundle: Path, key: Path, **overrides):
        accepted = (bundle / "request.json").read_bytes()
        binding = json.loads(accepted)
        pending = {
            "accepted_request": accepted,
            "pending_request_id": binding["controller"]["request_id"],
            "pending_kind": binding["kind"],
            "recipient_certificate": (bundle / "controller-certificate.pem").read_bytes(),
            "recipient_key": key,
        }
        return receiver.unseal_for_pending_request(ciphertext, **(pending | overrides))

    def test_release_and_promotion_envelopes(self) -> None:
        token = "header.disposable-payload.signature"
        _, other_key = self.recipient("ML-KEM-1024")
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
                certificate, key = self.recipient("ML-KEM-1024", kind=kind)
                bundle, audience = self.bundle(kind, certificate)
                with patch.object(sealer, "_fetch_token", return_value=token) as mint:
                    ciphertext = self.seal(bundle, audience)
                    mint.assert_called_once_with(audience)
                self.assertNotIn(token.encode(), ciphertext.read_bytes())
                structure = openssl("cms", "-cmsout", "-print", "-inform", "DER", "-in", ciphertext).stdout
                for oid in (b"1.2.840.113549.1.9.16.1.23", b"1.2.840.113549.1.9.16.13.3",
                            b"2.16.840.1.101.3.4.4.3", b"1.2.840.113549.1.9.16.3.28",
                            b"2.16.840.1.101.3.4.1.45", b"2.16.840.1.101.3.4.1.46"):
                    self.assertEqual(structure.count(b"(" + oid + b")"), 1)
                args = ("cms", "-decrypt", "-binary", "-inform", "DER", "-in", ciphertext, "-recip", certificate)
                envelope = json.loads(openssl(*args, "-inkey", key).stdout)
                self.assertEqual(envelope, {
                    "oidc_token": token, "request_sha512": audience.rsplit(":", 1)[1],
                    "schema": "io.mitosu.sealed-release-authorization/v3",
                })
                received = self.receive(ciphertext.read_bytes(), bundle, key)
                self.assertEqual(received.token, token)
                self.assertEqual(received.expected_audience, audience)
                self.assertNotIn(token, repr(received))
                self.assertNotEqual(openssl(*args, "-inkey", other_key, check=False).returncode, 0)
                with self.assertRaisesRegex(receiver.EnvelopeError, "CMS authentication"):
                    self.receive(ciphertext.read_bytes(), bundle, other_key)
                damaged = bytearray(ciphertext.read_bytes())
                damaged[-1] ^= 1
                ciphertext.write_bytes(damaged)
                self.assertNotEqual(openssl(*args, "-inkey", key, check=False).returncode, 0)
                with self.assertRaisesRegex(receiver.EnvelopeError, "CMS authentication"):
                    self.receive(bytes(damaged), bundle, key)

    def test_receiver_rejects_profiles_before_decapsulation(self) -> None:
        certificate, key = self.recipient("ML-KEM-1024")
        extra, _ = self.recipient("ML-KEM-1024")
        smaller, _ = self.recipient("ML-KEM-768")
        bundle, _ = self.bundle("release", certificate)
        sample = self.directory / "public-input.txt"
        sample.write_bytes(b"public CMS fixture")
        command = ("cms", "-encrypt", "-binary", "-in", sample, "-outform", "DER", "-aes256-wrap")

        profiles = [
            ("single-recipient", openssl(*command, "-aes-256-gcm", "-recip", certificate,
                                         "-recip", extra, "-recip_kdf", "HKDF-SHA256").stdout),
            ("ML-KEM-1024", openssl(*command, "-aes-256-gcm", "-recip", smaller,
                                    "-recip_kdf", "HKDF-SHA256").stdout),
            ("AES-256-GCM", openssl(*command, "-aes-128-gcm", "-recip", certificate,
                                    "-recip_kdf", "HKDF-SHA256").stdout),
            ("HKDF-SHA256", openssl(*command, "-aes-256-gcm", "-recip", certificate,
                                    "-recip_kdf", "HKDF-SHA384").stdout),
            ("authenticated envelope type", openssl(*command, "-aes-256-cbc", "-recip", certificate,
                                                     "-recip_kdf", "HKDF-SHA256").stdout),
        ]
        valid = sealer._encrypt(sample.read_bytes(), certificate)
        profiles.extend((("CMS envelope", valid + b"\x00"), ("truncated CMS", valid[:-1])))
        for error, ciphertext in profiles:
            with self.subTest(error=error), patch.object(receiver.subprocess, "run") as decrypt:
                with self.assertRaisesRegex(receiver.EnvelopeError, error):
                    self.receive(ciphertext, bundle, key)
                decrypt.assert_not_called()

    def test_receiver_binds_pending_identity_certificate_and_operation(self) -> None:
        certificate, key = self.recipient("ML-KEM-1024")
        other_certificate, _ = self.recipient("ML-KEM-1024")
        release, audience = self.bundle("release", certificate)
        promotion, _ = self.bundle("promotion", certificate)
        token = "head.fixture.signature"
        with patch.object(sealer, "_fetch_token", return_value=token):
            ciphertext = self.seal(release, audience).read_bytes()

        for override in ({"pending_request_id": str(uuid.uuid4())},
                         {"pending_kind": "promotion"},
                         {"recipient_certificate": other_certificate.read_bytes()}):
            with self.subTest(fields=tuple(override)), patch.object(receiver.subprocess, "run") as decrypt:
                with self.assertRaisesRegex(receiver.EnvelopeError, "pending"):
                    self.receive(ciphertext, release, key, **override)
                decrypt.assert_not_called()
        with self.assertRaisesRegex(receiver.EnvelopeError, "sealed approval does not match"):
            self.receive(ciphertext, promotion, key)

    def test_receiver_requires_canonical_approval_and_compact_token(self) -> None:
        certificate, key = self.recipient("ML-KEM-1024")
        bundle, audience = self.bundle("release", certificate)
        approval = {
            "schema": receiver.ENVELOPE_SCHEMA,
            "request_sha512": audience.rsplit(":", 1)[1],
            "oidc_token": "head.fixture.signature",
        }
        previous_digest = hashlib.sha256((bundle / "request.json").read_bytes()).hexdigest()
        previous = {
            "schema": "io.mitosu.sealed-release-authorization/v2",
            "request_sha256": previous_digest,
            "oidc_token": approval["oidc_token"],
        }
        for error, data in (
            ("canonical sealed approval", json.dumps(approval).encode()),
            ("does not match", request.canonical_json(previous)),
            ("does not match", request.canonical_json(approval | {"request_sha512": previous_digest})),
            ("does not match", request.canonical_json(approval | {"unreviewed": True})),
            ("does not match", request.canonical_json(approval | {"schema": "previous"})),
            ("invalid compact JWT", request.canonical_json(approval | {"oidc_token": "invalid"})),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(receiver.EnvelopeError, error):
                self.receive(sealer._encrypt(data, certificate), bundle, key)

    def test_receiver_matches_certificate_even_when_the_private_key_is_reused(self) -> None:
        certificate, key = self.recipient("ML-KEM-1024")
        other, _ = self.recipient("ML-KEM-1024", reuse_key=key)
        bundle, audience = self.bundle("release", certificate)
        approval = request.canonical_json({
            "schema": receiver.ENVELOPE_SCHEMA,
            "request_sha512": audience.rsplit(":", 1)[1],
            "oidc_token": "head.fixture.signature",
        })
        ciphertext = sealer._encrypt(approval, other)
        with self.assertRaisesRegex(receiver.EnvelopeError, "recipient matching"):
            self.receive(ciphertext, bundle, key)

    def test_sender_checks_cms_profile_before_requesting_oidc(self) -> None:
        certificate, _ = self.recipient("ML-KEM-1024")
        bundle, audience = self.bundle("release", certificate)
        spawn = subprocess.run

        def use_other_cipher(arguments, **options):
            if arguments[:3] == ["openssl", "cms", "-encrypt"]:
                arguments = ["-aes-128-gcm" if value == "-aes-256-gcm" else value for value in arguments]
            return spawn(arguments, **options)

        with patch.object(subprocess, "run", side_effect=use_other_cipher), \
                patch.object(sealer, "_fetch_token") as mint:
            with self.assertRaisesRegex(receiver.EnvelopeError, "AES-256-GCM"):
                self.seal(bundle, audience)
            mint.assert_not_called()
        self.assertFalse((bundle / "authorization.cms").exists())

    def test_rejects_other_recipient_types_before_minting(self) -> None:
        for algorithm in ("RSA", "ML-KEM-768", "ML-DSA-87"):
            with self.subTest(algorithm=algorithm):
                certificate, _ = self.recipient(algorithm)
                bundle, audience = self.bundle("release", certificate)
                with patch.object(sealer, "_fetch_token") as mint:
                    with self.assertRaisesRegex(RuntimeError, "ML-KEM-1024"):
                        self.seal(bundle, audience)
                    mint.assert_not_called()
                self.assertFalse((bundle / "authorization.cms").exists())

    def test_seals_to_the_bound_recipient_after_token_mint(self) -> None:
        certificate, key = self.recipient("ML-KEM-1024")
        replacement, _ = self.recipient("ML-KEM-1024")
        bundle, audience = self.bundle("release", certificate)

        def mint(selected: str) -> str:
            self.assertEqual(selected, audience)
            (bundle / "controller-certificate.pem").write_bytes(replacement.read_bytes())
            return "disposable-token"

        with patch.object(sealer, "_fetch_token", side_effect=mint):
            ciphertext = self.seal(bundle, audience)
        result = openssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", ciphertext,
                         "-recip", certificate, "-inkey", key)
        self.assertEqual(json.loads(result.stdout)["oidc_token"], "disposable-token")

    def test_missing_cms_support_stops_before_minting(self) -> None:
        certificate, _ = self.recipient("ML-KEM-1024")
        bundle, audience = self.bundle("release", certificate)
        with patch.object(sealer, "_encrypt", side_effect=RuntimeError("CMS unavailable")) as encrypt:
            with patch.object(sealer, "_fetch_token") as mint:
                with self.assertRaisesRegex(RuntimeError, "CMS unavailable"):
                    self.seal(bundle, audience)
                mint.assert_not_called()
            self.assertEqual(encrypt.call_count, 1)
        self.assertFalse((bundle / "authorization.cms").exists())

    def test_missing_trust_digest_stops_before_minting(self):
        certificate, _ = self.recipient("ML-KEM-1024")
        bundle, _ = self.bundle("release", certificate)
        path = bundle / "request.json"
        original = json.loads(path.read_bytes())
        original["release"].pop("trust_sha512")
        path.write_bytes(request.canonical_json(original))
        with patch.object(sealer, "_fetch_token") as mint:
            with self.assertRaisesRegex(RuntimeError, "Invalid release facts"):
                self.seal(bundle, request.request_audience("release", request.request_digest(original)))
            mint.assert_not_called()

    def test_rejects_previous_request_bindings_before_minting(self) -> None:
        certificate, _ = self.recipient("ML-KEM-1024")
        bundle, _ = self.bundle("release", certificate)
        request_path = bundle / "request.json"
        current = json.loads(request_path.read_bytes())
        previous_audience = f"urn:mitosu:release-gate:v1:release:sha256:{hashlib.sha256(request_path.read_bytes()).hexdigest()}"
        previous = current | {"schema": "io.mitosu.release-authorization/v1"}
        old_pin = current | {"controller": {
            "request_id": current["controller"]["request_id"],
            "certificate_sha256": hashlib.sha256(certificate.read_bytes()).hexdigest(),
        }}
        with patch.object(sealer, "_fetch_token") as mint:
            with self.assertRaisesRegex(RuntimeError, "audience is not bound"):
                self.seal(bundle, previous_audience)
            for value, error in ((previous, "invalid release authorization request"), (old_pin, "certificate is not bound")):
                with self.subTest(error=error):
                    request_path.write_bytes(request.canonical_json(value))
                    with self.assertRaisesRegex(RuntimeError, error):
                        self.seal(bundle, request.request_audience("release", request.request_digest(value)))
            mint.assert_not_called()
        self.assertFalse((bundle / "authorization.cms").exists())

    def test_rejects_substituted_recipient_before_minting(self) -> None:
        certificate, _ = self.recipient("ML-KEM-1024")
        replacement, _ = self.recipient("ML-KEM-1024")
        bundle, audience = self.bundle("promotion", certificate)
        (bundle / "controller-certificate.pem").write_bytes(replacement.read_bytes())
        with patch.object(sealer, "_fetch_token") as mint:
            with self.assertRaisesRegex(RuntimeError, "not bound"):
                self.seal(bundle, audience)
            mint.assert_not_called()
        self.assertFalse((bundle / "authorization.cms").exists())

    def test_rejects_recipient_signed_by_unrelated_authority_before_minting(self) -> None:
        authority, issuer = self.create_authority("ML-DSA-87")
        certificate, _ = self.recipient("ML-KEM-1024", authority, issuer)
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
                bundle, audience = self.bundle(kind, certificate)
                with patch.object(sealer, "_fetch_token") as mint:
                    with self.assertRaisesRegex(RuntimeError, "pinned authority"):
                        self.seal(bundle, audience)
                    mint.assert_not_called()
                self.assertFalse((bundle / "authorization.cms").exists())

    def test_rejects_missing_classical_or_multiple_pins_before_minting(self) -> None:
        classical, issuer = self.create_authority("ED25519")
        certificate, _ = self.recipient("ML-KEM-1024", classical, issuer)
        for pem, error in (
            (b"", "authority certificate is required"),
            (classical.read_bytes(), "ML-DSA-87"),
            (self.authority.read_bytes() + classical.read_bytes(), "single PEM certificate"),
        ):
            with self.subTest(error=error):
                pin = base64.b64encode(pem).decode()
                bundle, audience = self.bundle("release", certificate)
                with patch.dict(os.environ, {sealer.AUTHORITY_ENV: pin}):
                    with patch.object(sealer, "_fetch_token") as mint:
                        with self.assertRaisesRegex(RuntimeError, error):
                            self.seal(bundle, audience)
                        mint.assert_not_called()
                self.assertFalse((bundle / "authorization.cms").exists())


if __name__ == "__main__":
    unittest.main()
