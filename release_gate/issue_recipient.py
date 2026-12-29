"""Prepare one private controller recipient and print only its public dispatch fields."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

from .recipient import encrypt, validate_authority, validate_certificate
from .request import WORKFLOW_REFS, canonical_json, decode_controller_certificate


@dataclass(frozen=True, slots=True)
class Recipient:
    request_id: str
    certificate: bytes
    private_key: Path

    def dispatch_inputs(self) -> dict[str, str]:
        return {
            "controller_request_id": self.request_id,
            "controller_certificate_b64": base64.b64encode(self.certificate).decode("ascii"),
        }


def _private_path(path: Path, *, directory: bool) -> None:
    metadata = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (not expected(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o077 or (not directory and metadata.st_nlink != 1)
            or path.resolve().is_relative_to(Path(__file__).resolve().parents[1])):
        raise RuntimeError("use private controller storage outside the checkout")


def _run(*args: str | Path, data: bytes = b"") -> bytes:
    result = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=20)
    if result.returncode:
        raise RuntimeError(f"OpenSSL {args[0]} failed during recipient preparation")
    return result.stdout


def issue_recipient(kind: str, *, store: Path, authority: Path, authority_key: Path) -> Recipient:
    """Create fresh, operation-bound state before dispatching the public workflow."""
    if kind not in WORKFLOW_REFS:
        raise ValueError("unsupported approval kind")
    _private_path(store, directory=True)
    _private_path(authority_key, directory=False)
    with authority.open("rb") as source:
        pin = decode_controller_certificate(base64.b64encode(source.read(16_385)).decode("ascii"))

    identifier = uuid.uuid4()
    directory = store / str(identifier)
    directory.mkdir(mode=0o700)
    try:
        key = directory / "recipient.key"
        certificate = directory / "recipient.pem"
        with tempfile.TemporaryDirectory(dir=directory) as work:
            issuer = Path(work) / "authority.pem"
            issuer.write_bytes(pin)
            validate_authority(issuer)
            public = Path(work) / "public.pem"
            extensions = Path(work) / "extensions.cnf"
            extensions.write_text(
                "basicConstraints=critical,CA:false\n"
                "keyUsage=critical,keyEncipherment\n"
                "authorityKeyIdentifier=keyid:always\n", encoding="ascii",
            )
            _run("genpkey", "-algorithm", "ML-KEM-1024", "-out", key)
            key.chmod(0o600)
            _run("pkey", "-in", key, "-pubout", "-out", public)
            _run("x509", "-new", "-force_pubkey", public, "-subj", f"/CN=Mitosu {kind}",
                 "-CA", issuer, "-CAkey", authority_key.resolve(), "-set_serial", str(identifier.int),
                 "-days", "1", "-extfile", extensions, "-out", certificate)
            validate_certificate(certificate, issuer, kind, str(identifier))
        challenge = secrets.token_bytes(32)
        opened = _run("cms", "-decrypt", "-binary", "-inform", "DER", "-recip", certificate,
                      "-inkey", key, data=encrypt(challenge, certificate))
        if opened != challenge:
            raise RuntimeError("recipient did not recover the CMS challenge")
        result = Recipient(str(identifier), certificate.read_bytes(), key)
        decode_controller_certificate(result.dispatch_inputs()["controller_certificate_b64"])
        return result
    except BaseException:
        shutil.rmtree(directory)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=sorted(WORKFLOW_REFS))
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--authority", required=True, type=Path)
    parser.add_argument("--authority-key", required=True, type=Path)
    args = parser.parse_args()
    try:
        recipient = issue_recipient(**vars(args))
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"could not prepare approval recipient ({error})\n")
    sys.stdout.buffer.write(canonical_json(recipient.dispatch_inputs()))


if __name__ == "__main__":
    main()
