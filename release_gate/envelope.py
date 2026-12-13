"""Validate the release gate CMS profile and open it for a pending operation."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from .request import SCHEMA as REQUEST_SCHEMA, canonical_json, request_audience


ENVELOPE_SCHEMA = "io.mitosu.sealed-release-authorization/v3"
MAX_REQUEST_BYTES = 64 * 1024
MAX_TOKEN_BYTES = 16_384
MAX_PLAINTEXT_BYTES = MAX_TOKEN_BYTES + 256
MAX_CMS_BYTES = 24 * 1024

_AUTH_ENVELOPED_DATA = bytes.fromhex("2a864886f70d0109100117")
_KEM_RECIPIENT_INFO = bytes.fromhex("2a864886f70d0109100d03")
_ML_KEM_1024 = bytes.fromhex("608648016503040403")
_HKDF_SHA256 = bytes.fromhex("2a864886f70d010910031c")
_AES256_WRAP = bytes.fromhex("60864801650304012d")
_DATA = bytes.fromhex("2a864886f70d010701")
_AES256_GCM = bytes.fromhex("60864801650304012e")
_COMPACT_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


class EnvelopeError(ValueError):
    """The approval envelope cannot be delivered to the OIDC verifier."""


@dataclass(frozen=True)
class UnverifiedOidc:
    token: str = field(repr=False)
    expected_audience: str


class _DerReader:
    """Read one level of definite-length DER with the expected tags."""

    def __init__(self, encoded: bytes):
        self.remaining = encoded

    def take(self, tag: int, name: str) -> bytes:
        data = self.remaining
        if len(data) < 2 or data[0] != tag:
            raise EnvelopeError(f"invalid CMS {name}")
        end = 2
        length = data[1]
        if length & 0x80:
            width = length & 0x7f
            end += width
            if not 1 <= width <= 2 or len(data) < end or data[2] == 0:
                raise EnvelopeError(f"invalid CMS {name} length")
            length = int.from_bytes(data[2:end], "big")
            if length < 128:
                raise EnvelopeError(f"invalid CMS {name} length")
        if length > len(data) - end:
            raise EnvelopeError(f"truncated CMS {name}")
        self.remaining = data[end + length:]
        return data[end:end + length]

    def child(self, tag: int, name: str) -> _DerReader:
        return _DerReader(self.take(tag, name))

    def expect(self, tag: int, value: bytes, name: str) -> None:
        if self.take(tag, name) != value:
            raise EnvelopeError(f"invalid CMS {name}")

    def size(self, tag: int, length: int, name: str) -> None:
        if len(self.take(tag, name)) != length:
            raise EnvelopeError(f"invalid CMS {name} size")

    def algorithm(self, oid: bytes, name: str) -> None:
        algorithm = self.child(0x30, name)
        algorithm.expect(0x06, oid, name)
        algorithm.finish(name)

    def finish(self, name: str) -> None:
        if self.remaining:
            raise EnvelopeError(f"unexpected data in CMS {name}")


def _check_recipient(recipients: _DerReader) -> None:
    other = recipients.child(0xa4, "other recipient info")
    recipients.finish("single-recipient set")
    other.expect(0x06, _KEM_RECIPIENT_INFO, "KEM recipient type")
    recipient = other.child(0x30, "KEM recipient info")
    other.finish("other recipient info")

    recipient.expect(0x02, b"\x00", "KEM recipient version")
    # OpenSSL parses the issuer name and matches it and the serial to the
    # independently selected certificate during decryption.
    identifier = recipient.child(0x30, "recipient issuer and serial")
    if not identifier.take(0x30, "recipient issuer"):
        raise EnvelopeError("invalid CMS recipient issuer")
    serial = identifier.take(0x02, "recipient serial")
    if (not 1 <= len(serial) <= 20 or serial[0] & 0x80
            or (serial[0] == 0 and (len(serial) == 1 or serial[1] < 128))):
        raise EnvelopeError("invalid CMS recipient serial")
    identifier.finish("recipient identifier")

    recipient.algorithm(_ML_KEM_1024, "ML-KEM-1024")
    recipient.size(0x04, 1568, "ML-KEM-1024 ciphertext")
    recipient.algorithm(_HKDF_SHA256, "HKDF-SHA256")
    recipient.expect(0x02, b"\x20", "key-encryption key length")
    recipient.algorithm(_AES256_WRAP, "AES-256 key wrap")
    recipient.size(0x04, 40, "wrapped content key")
    recipient.finish("KEM recipient info")


def validate_cms_profile(ciphertext: bytes) -> None:
    """Allow only the single-recipient DER profile emitted by the gate."""
    if not 1 <= len(ciphertext) <= MAX_CMS_BYTES:
        raise EnvelopeError("invalid CMS envelope size")
    root = _DerReader(ciphertext)
    content = root.child(0x30, "content info")
    root.finish("envelope")

    content.expect(0x06, _AUTH_ENVELOPED_DATA, "authenticated envelope type")
    wrapper = content.child(0xa0, "authenticated envelope wrapper")
    content.finish("content info")
    envelope = wrapper.child(0x30, "authenticated envelope")
    wrapper.finish("authenticated envelope wrapper")
    envelope.expect(0x02, b"\x00", "envelope version")
    recipients = envelope.child(0x31, "recipient set")

    encrypted = envelope.child(0x30, "encrypted content info")
    encrypted.expect(0x06, _DATA, "encrypted content type")
    cipher = encrypted.child(0x30, "AES-256-GCM")
    cipher.expect(0x06, _AES256_GCM, "AES-256-GCM")
    parameters = cipher.child(0x30, "GCM parameters")
    cipher.finish("AES-256-GCM")
    parameters.size(0x04, 12, "GCM nonce")
    parameters.expect(0x02, b"\x10", "GCM tag length")
    parameters.finish("GCM parameters")
    if not 1 <= len(encrypted.take(0x80, "encrypted approval")) <= MAX_PLAINTEXT_BYTES:
        raise EnvelopeError("invalid CMS encrypted approval size")
    encrypted.finish("encrypted content info")
    envelope.size(0x04, 16, "GCM authentication tag")
    envelope.finish("authenticated envelope")
    _check_recipient(recipients)


def _canonical_object(encoded: bytes, limit: int, name: str) -> dict:
    if not 1 <= len(encoded) <= limit:
        raise EnvelopeError(f"invalid {name} size")
    try:
        obj = json.loads(encoded)
        if isinstance(obj, dict) and canonical_json(obj) == encoded:
            return obj
    except (ValueError, RecursionError):
        pass
    raise EnvelopeError(f"invalid canonical {name}")


def unseal_for_pending_request(
    ciphertext: bytes,
    *,
    accepted_request: bytes,
    pending_request_id: str,
    pending_kind: str,
    recipient_certificate: bytes,
    recipient_key: Path,
    openssl: str = "openssl",
) -> UnverifiedOidc:
    """Open an envelope after the controller accepts the pending request facts.

    Use the certificate and key from private pending state. The caller must
    verify the returned JWT and enforce review and replay policy before use.
    """
    request = _canonical_object(accepted_request, MAX_REQUEST_BYTES, "request")
    controller = request.get("controller")
    if (request.get("schema") != REQUEST_SCHEMA or request.get("kind") != pending_kind
            or not isinstance(controller, dict) or controller.get("request_id") != pending_request_id):
        raise EnvelopeError("request does not match the pending operation")
    if (not 1 <= len(recipient_certificate) <= 16_384
            or hashlib.sha512(recipient_certificate).hexdigest() != controller.get("certificate_sha512")):
        raise EnvelopeError("certificate does not match the pending request")
    digest = hashlib.sha512(accepted_request).hexdigest()
    audience = request_audience(pending_kind, digest)

    validate_cms_profile(ciphertext)
    try:
        with tempfile.TemporaryDirectory() as directory:
            certificate = Path(directory) / "recipient.pem"
            certificate.write_bytes(recipient_certificate)
            result = subprocess.run(
                [openssl, "cms", "-decrypt", "-binary", "-inform", "DER",
                 "-recip", str(certificate), "-inkey", str(recipient_key)],
                input=ciphertext,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=15,
            )
    except (OSError, subprocess.TimeoutExpired):
        raise EnvelopeError("CMS decryption could not complete") from None
    if result.returncode != 0:
        raise EnvelopeError("CMS authentication or recipient matching failed")

    approved = _canonical_object(result.stdout, MAX_PLAINTEXT_BYTES, "sealed approval")
    if (set(approved) != {"schema", "request_sha512", "oidc_token"}
            or approved["schema"] != ENVELOPE_SCHEMA or approved["request_sha512"] != digest):
        raise EnvelopeError("sealed approval does not match the pending request")
    token = approved["oidc_token"]
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES or not _COMPACT_JWT.fullmatch(token):
        raise EnvelopeError("sealed approval contains an invalid compact JWT")
    return UnverifiedOidc(token=token, expected_audience=audience)
