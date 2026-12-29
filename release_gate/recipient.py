"""Shared certificate and CMS checks for a single approval."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import uuid

from .envelope import validate_cms_profile
from .request import WORKFLOW_REFS


def _require_certificate_key(certificate_path: Path, algorithm: str) -> None:
    public_key = subprocess.run(
        ["openssl", "x509", "-in", str(certificate_path), "-pubkey", "-noout"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
    )
    if public_key.returncode != 0:
        raise RuntimeError(f"certificate has no usable {algorithm} public key")
    details = subprocess.run(
        ["openssl", "pkey", "-pubin", "-pubcheck", "-text_pub", "-noout"],
        input=public_key.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
    )
    expected = f"{algorithm} Public-Key:".encode("ascii")
    if details.returncode != 0 or expected not in details.stdout.splitlines():
        raise RuntimeError(f"certificate must contain an {algorithm} public key")


def _profile(path: Path, *, authority: bool) -> tuple[str, int, timedelta]:
    result = subprocess.run(
        ["openssl", "x509", "-in", path, "-noout", "-nameopt", "RFC2253",
         "-subject", "-serial", "-dateopt", "iso_8601", "-dates",
         "-ext", "basicConstraints,keyUsage", "-checkend", "600"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
    )
    if result.returncode != 0:
        raise RuntimeError("certificate is invalid or expires too soon")
    try:
        fields = [line.strip() for line in result.stdout.decode("utf-8").splitlines()]
        info = dict(line.split("=", 1) for line in fields if "=" in line)
        serial = int(info["serial"], 16)
        start = datetime.strptime(info["notBefore"], "%Y-%m-%d %H:%M:%SZ")
        end = datetime.strptime(info["notAfter"], "%Y-%m-%d %H:%M:%SZ")
        constraints = fields[fields.index("X509v3 Basic Constraints: critical") + 1]
        usage = fields[fields.index("X509v3 Key Usage: critical") + 1]
        subject = info["subject"]
    except (IndexError, ValueError, KeyError):
        raise RuntimeError("incomplete certificate profile") from None
    if authority:
        if constraints != "CA:TRUE, pathlen:0" or usage not in ("Certificate Sign", "Certificate Sign, CRL Sign"):
            raise RuntimeError("invalid approval authority profile")
    elif constraints != "CA:FALSE" or usage != "Key Encipherment":
        raise RuntimeError("invalid approval recipient usage")
    return subject, serial, end - start


def validate_authority(path: Path) -> None:
    _require_certificate_key(path, "ML-DSA-87")
    _profile(path, authority=True)


def validate_certificate(certificate_path: Path, authority_path: Path, kind: str, request_id: str) -> None:
    """Check the issuer, signed operation identity, recipient usage and lifetime."""
    try:
        identifier = uuid.UUID(request_id)
    except (ValueError, AttributeError, TypeError):
        raise RuntimeError("invalid controller request ID") from None
    if identifier.version != 4 or str(identifier) != request_id or kind not in WORKFLOW_REFS:
        raise RuntimeError("invalid controller request identity")
    _require_certificate_key(certificate_path, "ML-KEM-1024")
    validate_authority(authority_path)
    verified = subprocess.run(
        [
            "openssl", "verify", "-trusted", str(authority_path),
            "-verify_depth", "0", "-x509_strict", "-check_ss_sig",
            str(certificate_path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
    )
    if verified.returncode != 0:
        raise RuntimeError("controller certificate failed verification against the pinned authority")

    subject, serial, lifetime = _profile(certificate_path, authority=False)
    if subject != f"CN=Mitosu {kind}" or serial != identifier.int:
        raise RuntimeError("recipient certificate differs from the requested operation")
    if lifetime > timedelta(days=1):
        raise RuntimeError("recipient certificate exceeds the one-day limit")


def encrypt(plaintext: bytes, recipient: Path) -> bytes:
    result = subprocess.run(
        [
            "openssl", "cms", "-encrypt", "-binary", "-aes-256-gcm",
            "-outform", "DER", "-aes256-wrap", "-recip", str(recipient),
            "-recip_kdf", "HKDF-SHA256",
        ],
        input=plaintext,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=15,
    )
    if result.returncode != 0 or not result.stdout:
        raise RuntimeError("OpenSSL CMS requires ML-KEM-1024 and -recip_kdf HKDF-SHA256")
    validate_cms_profile(result.stdout)
    return result.stdout
