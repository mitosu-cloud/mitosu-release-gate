from __future__ import annotations

import base64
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

from release_gate import request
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
        self.audience = f"{sealer.AUDIENCE_PREFIX}release:sha256:{'a' * 64}"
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
        self, algorithm: str, authority: Path | None = None, issuer: Path | None = None
    ) -> tuple[Path, Path]:
        directory = Path(tempfile.mkdtemp(dir=self.directory))
        key = directory / "private.pem"
        public = directory / "public.pem"
        certificate = directory / "recipient.pem"
        extensions = directory / "extensions.cnf"
        extensions.write_text(
            "basicConstraints=critical,CA:false\n"
            "keyUsage=critical,keyEncipherment\n"
            "authorityKeyIdentifier=keyid:always\n",
            encoding="ascii",
        )
        if algorithm == "RSA":
            openssl("genpkey", "-algorithm", algorithm, "-pkeyopt", "rsa_keygen_bits:3072", "-out", key)
        else:
            openssl("genpkey", "-algorithm", algorithm, "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-out", public)
        openssl("x509", "-new", "-force_pubkey", public, "-subj", "/CN=Controller",
                "-CA", authority or self.authority, "-CAkey", issuer or self.issuer,
                "-set_serial", str(uuid.uuid4().int), "-extfile", extensions,
                "-days", "1", "-out", certificate)
        return certificate, key

    def bundle(self, kind: str, certificate: Path) -> tuple[Path, str]:
        bundle = self.directory / str(uuid.uuid4())
        output = self.directory / "output.txt"
        arguments = [
            "request", kind, "--version", "1.0.0",
            "--controller-request-id", str(uuid.uuid4()),
            "--controller-certificate-b64", base64.b64encode(certificate.read_bytes()).decode(),
            "--output", str(bundle),
        ]
        if kind == "release":
            arguments += ["--source-sha", "a" * 40, "--build-run-id", "11"]
        else:
            arguments += ["--manifest-sha256", "b" * 64, "--e2e-run-id", "12"]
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

    def test_release_and_promotion_envelopes(self) -> None:
        token = "header.disposable-payload.signature"
        certificate, key = self.recipient("ML-KEM-1024")
        _, other_key = self.recipient("ML-KEM-1024")
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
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
                    "oidc_token": token, "request_sha256": audience.rsplit(":", 1)[1],
                    "schema": "io.mitosu.sealed-release-authorization/v2",
                })
                self.assertNotEqual(openssl(*args, "-inkey", other_key, check=False).returncode, 0)
                damaged = bytearray(ciphertext.read_bytes())
                damaged[-1] ^= 1
                ciphertext.write_bytes(damaged)
                self.assertNotEqual(openssl(*args, "-inkey", key, check=False).returncode, 0)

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
