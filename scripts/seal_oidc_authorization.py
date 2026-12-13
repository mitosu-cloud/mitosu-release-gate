#!/usr/bin/env python3
"""Mint a GitHub OIDC token and seal it to a one-time controller key."""

from __future__ import annotations

import argparse
import base64
from contextlib import closing
import hashlib
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from release_gate.envelope import ENVELOPE_SCHEMA, MAX_REQUEST_BYTES, validate_cms_profile
from release_gate.request import (
    AUDIENCE_PREFIX,
    SCHEMA as REQUEST_SCHEMA,
    WORKFLOW_REFS,
    canonical_json,
    request_audience,
)

ISSUER = "https://token.actions.githubusercontent.com"
MAX_RESPONSE_BYTES = 1024 * 1024
AUTHORITY_ENV = "MITOSU_RELEASE_RECIPIENT_CA_B64"


def _decode_payload_without_verification(token: str) -> dict[str, Any]:
    """Decode only for runner sanity; the private controller verifies signing."""

    parts = token.split(".")
    if len(parts) != 3:
        raise RuntimeError("OIDC endpoint returned a malformed JWT")
    encoded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        value = json.loads(base64.urlsafe_b64decode(encoded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("OIDC endpoint returned an invalid JWT payload") from error
    if not isinstance(value, dict):
        raise RuntimeError("OIDC JWT payload must be an object")
    return value


def _validate_request(
    request_path: Path, certificate_path: Path, audience: str
) -> tuple[bytes, str]:
    request_bytes = request_path.read_bytes()
    if not request_bytes or len(request_bytes) > MAX_REQUEST_BYTES:
        raise RuntimeError("canonical request has an invalid size")
    try:
        request = json.loads(request_bytes)
    except json.JSONDecodeError as error:
        raise RuntimeError("canonical request is invalid JSON") from error
    if not isinstance(request, dict) or canonical_json(request) != request_bytes:
        raise RuntimeError("request bytes are not canonical")

    kind = request.get("kind")
    controller = request.get("controller")
    if (request.get("schema") != REQUEST_SCHEMA or not isinstance(kind, str)
            or kind not in WORKFLOW_REFS or not isinstance(controller, dict)):
        raise RuntimeError("invalid release authorization request")

    digest = hashlib.sha512(request_bytes).hexdigest()
    if audience != request_audience(kind, digest):
        raise RuntimeError("OIDC audience is not bound to the request")

    certificate = certificate_path.read_bytes()
    if hashlib.sha512(certificate).hexdigest() != controller.get("certificate_sha512"):
        raise RuntimeError("controller certificate is not bound to the request")
    return certificate, digest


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


def _read_recipient_authority() -> bytes:
    encoded = os.environ.get(AUTHORITY_ENV, "")
    if not encoded or len(encoded) > 24_576:
        raise RuntimeError("a pinned recipient authority certificate is required")
    try:
        certificate = base64.b64decode(encoded, validate=True)
    except ValueError as error:
        raise RuntimeError("recipient authority must be strict base64") from error
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    pem = certificate.strip()
    if (
        len(certificate) > 16_384
        or not pem.startswith(begin)
        or not pem.endswith(end)
        or pem.count(begin) != 1
        or pem.count(end) != 1
    ):
        raise RuntimeError("recipient authority must be a single PEM certificate")
    return certificate


def _validate_certificate(certificate_path: Path, authority_path: Path) -> None:
    _require_certificate_key(certificate_path, "ML-KEM-1024")
    _require_certificate_key(authority_path, "ML-DSA-87")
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

    result = subprocess.run(
        [
            "openssl",
            "x509",
            "-in",
            str(certificate_path),
            "-noout",
            "-checkend",
            "600",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
    )
    if result.returncode != 0:
        raise RuntimeError("controller certificate is invalid or expires too soon")


def _fetch_token(audience: str) -> str:
    if not audience.startswith(f"{AUDIENCE_PREFIX}:") or len(audience) > 256:
        raise RuntimeError("refusing an audience outside the Mitosu gate namespace")
    request_url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not request_url or not bearer:
        raise RuntimeError("GitHub OIDC request context is unavailable")
    if len(bearer) > 16_384 or "\n" in bearer or "\r" in bearer:
        raise RuntimeError("GitHub OIDC request token is malformed")

    parsed = urllib.parse.urlsplit(request_url)
    hostname = parsed.hostname or ""
    if (
        parsed.scheme != "https"
        or not hostname.endswith(".actions.githubusercontent.com")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
    ):
        raise RuntimeError("GitHub OIDC request URL is outside the trusted endpoint")
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query.append(("audience", audience))
    target = urllib.parse.urlunsplit(
        ("", "", parsed.path or "/", urllib.parse.urlencode(query), "")
    )
    with closing(http.client.HTTPSConnection(hostname, port=443, timeout=15)) as connection:
        connection.request(
            "GET",
            target,
            headers={"Authorization": f"Bearer {bearer}", "Accept": "application/json"},
        )
        with connection.getresponse() as response:
            if response.status != 200:
                raise RuntimeError(f"GitHub OIDC endpoint returned HTTP {response.status}")
            payload = response.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise RuntimeError("GitHub OIDC response exceeded the size limit")
    try:
        token = json.loads(payload)["value"]
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("GitHub OIDC response did not contain a token") from error
    if not isinstance(token, str) or len(token) > 16_384:
        raise RuntimeError("GitHub OIDC response contained an invalid token")

    claims = _decode_payload_without_verification(token)
    if claims.get("iss") != ISSUER or claims.get("aud") != audience:
        raise RuntimeError("GitHub OIDC token did not match the requested identity")
    if int(claims.get("exp", 0)) <= int(time.time()):
        raise RuntimeError("GitHub OIDC token was already expired")
    return token


def _encrypt(plaintext: bytes, recipient: Path) -> bytes:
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
        raise RuntimeError("OpenSSL failed to encrypt with the required CMS recipient profile")
    validate_cms_profile(result.stdout)
    return result.stdout


def _seal(
    token: str,
    digest: str,
    certificate_path: Path,
    output_path: Path,
) -> None:
    plaintext = canonical_json(
        {
            "oidc_token": token,
            "request_sha512": digest,
            "schema": ENVELOPE_SCHEMA,
        }
    )
    ciphertext = _encrypt(plaintext, certificate_path)
    output_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(output_path.parent, 0o700)
    descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(ciphertext)
    except BaseException:
        output_path.unlink(missing_ok=True)
        raise


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audience", required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()

    certificate, digest = _validate_request(
        arguments.request, arguments.certificate, arguments.audience
    )
    # Validate and encrypt to the exact bytes authenticated by the request.
    with tempfile.TemporaryDirectory() as directory:
        recipient = Path(directory) / "recipient.pem"
        authority = Path(directory) / "authority.pem"
        recipient.write_bytes(certificate)
        authority.write_bytes(_read_recipient_authority())
        _validate_certificate(recipient, authority)
        # Some providers support ML-KEM keys without CMS KEMRecipientInfo.
        _encrypt(b"CMS recipient preflight", recipient)
        token = _fetch_token(arguments.audience)
        _seal(token, digest, recipient, arguments.output)


if __name__ == "__main__":
    main()
