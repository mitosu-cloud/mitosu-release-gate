from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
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


class SealingTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.issuer = self.directory / "issuer.pem"
        self.authority = self.directory / "authority.pem"
        openssl("req", "-new", "-x509", "-newkey", "ML-DSA-87", "-noenc",
                "-subj", "/CN=Disposable issuer", "-keyout", self.issuer,
                "-out", self.authority, "-days", "1")

    def recipient(self, algorithm: str) -> tuple[Path, Path]:
        directory = Path(tempfile.mkdtemp(dir=self.directory))
        key = directory / "private.pem"
        public = directory / "public.pem"
        certificate = directory / "recipient.pem"
        if algorithm == "RSA":
            openssl("genpkey", "-algorithm", algorithm, "-pkeyopt", "rsa_keygen_bits:3072", "-out", key)
        else:
            openssl("genpkey", "-algorithm", algorithm, "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-out", public)
        openssl("x509", "-new", "-force_pubkey", public, "-subj", "/CN=Controller",
                "-CA", self.authority, "-CAkey", self.issuer, "-set_serial", str(uuid.uuid4().int),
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


if __name__ == "__main__":
    unittest.main()
