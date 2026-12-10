"""Verify GitHub's signed identity from a decrypted release authorization."""

from __future__ import annotations

import base64
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid

from .envelope import MAX_REQUEST_BYTES, MAX_TOKEN_BYTES, UnverifiedOidc
from .request import SCHEMA, canonical_json, request_audience


ISSUER_HOST = "token.actions.githubusercontent.com"
JWKS_PATH = "/.well-known/jwks"
MAX_JWKS_BYTES = 64 * 1024
POLICY = Path(__file__).resolve().parents[1] / "policy" / "release-gate-v1.json"
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
SHA40 = re.compile(r"[0-9a-f]{40}")


class OidcError(ValueError):
    """Raised when signed release identity verification fails."""


@dataclass(frozen=True, slots=True)
class VerifiedOidc:
    """Verified identity and replay identifiers for private controller checks."""

    kind: str
    request_sha256: str
    request_id: str
    jti: str
    run_id: int
    run_attempt: int
    expires_at: int


def _unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise OidcError("Duplicate JSON field in release verification input")
        result[name] = value
    return result


def _json_object(encoded):
    try:
        result = json.loads(encoded, object_pairs_hook=_unique_fields)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise OidcError("Invalid JSON in release verification input") from None
    if not isinstance(result, dict):
        raise OidcError("Expected a JSON object in release verification input")
    return result


def _decode_base64url(encoded):
    if not isinstance(encoded, str) or not BASE64URL.fullmatch(encoded):
        raise OidcError("Invalid base64url in release verification input")
    try:
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except ValueError:
        raise OidcError("Invalid base64url in release verification input") from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != encoded:
        raise OidcError("Noncanonical base64url in release verification input")
    return decoded


def _fetch_jwks():
    try:
        with closing(http.client.HTTPSConnection(ISSUER_HOST, port=443, timeout=15)) as connection:
            connection.request("GET", JWKS_PATH, headers={"Accept": "application/json"})
            with connection.getresponse() as response:
                if response.status != 200:
                    raise OidcError(f"GitHub signing keys returned HTTP {response.status}")
                body = response.read(MAX_JWKS_BYTES + 1)
    except (OSError, http.client.HTTPException):
        raise OidcError("Could not retrieve GitHub signing keys") from None
    if not 1 <= len(body) <= MAX_JWKS_BYTES:
        raise OidcError("Invalid GitHub signing key response size")
    keys = _json_object(body).get("keys")
    if not isinstance(keys, list) or not all(isinstance(key, dict) for key in keys):
        raise OidcError("Invalid GitHub signing key set")
    return keys


def _check_signature(token, openssl):
    parts = token.split(".")
    if len(parts) != 3 or not 1 <= len(token) <= MAX_TOKEN_BYTES:
        raise OidcError("Invalid compact release JWT")
    encoded_header, encoded_claims, encoded_signature = parts
    header = _json_object(_decode_base64url(encoded_header))
    kid = header.get("kid")
    if (set(header) - {"alg", "typ", "kid", "x5t", "x5t#S256"}
            or header.get("alg") != "RS256" or header.get("typ", "JWT") != "JWT"
            or not isinstance(kid, str) or not 1 <= len(kid) <= 128):
        raise OidcError("Unexpected GitHub JWT header")
    claims = _decode_base64url(encoded_claims)
    signature = _decode_base64url(encoded_signature)

    matches = [key for key in _fetch_jwks() if key.get("kid") == kid]
    if len(matches) != 1:
        raise OidcError("GitHub JWT signing key is missing or ambiguous")
    key = matches[0]
    if (key.get("kty"), key.get("alg"), key.get("use")) != ("RSA", "RS256", "sig"):
        raise OidcError("Unexpected GitHub JWT signing key profile")
    modulus = int.from_bytes(_decode_base64url(key.get("n")), "big")
    exponent = int.from_bytes(_decode_base64url(key.get("e")), "big")
    if (not 2048 <= modulus.bit_length() <= 4096 or not modulus & 1
            or not 3 <= exponent < 2**32 or not exponent & 1
            or len(signature) != (modulus.bit_length() + 7) // 8):
        raise OidcError("Invalid GitHub RSA signing key or signature")

    try:
        with tempfile.TemporaryDirectory(prefix="mitosu-oidc-") as directory:
            scratch = Path(directory)
            specification, public_key = scratch / "rsa.conf", scratch / "rsa.der"
            signature_path = scratch / "signature"
            specification.write_text(
                f"asn1=SEQUENCE:rsa\n[rsa]\nn=INTEGER:0x{modulus:x}\ne=INTEGER:0x{exponent:x}\n",
                encoding="ascii",
            )
            signature_path.write_bytes(signature)
            subprocess.run(
                [openssl, "asn1parse", "-genconf", str(specification), "-out", str(public_key), "-noout"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=True, timeout=10,
            )
            subprocess.run(
                [openssl, "dgst", "-sha256", "-keyform", "DER", "-verify", str(public_key),
                 "-sigopt", "rsa_padding_mode:pkcs1", "-signature", str(signature_path)],
                input=f"{encoded_header}.{encoded_claims}".encode("ascii"),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10,
            )
    except (OSError, subprocess.SubprocessError):
        raise OidcError("GitHub JWT signature verification failed") from None
    return _json_object(claims)


def _timestamp(value):
    if not isinstance(value, str):
        raise OidcError("Invalid release request timestamp")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise OidcError("Invalid release request timestamp") from None
    if parsed.isoformat().replace("+00:00", "Z") != value:
        raise OidcError("Invalid release request timestamp")
    return int(parsed.timestamp())


def _fresh_until(request, claims, policy, now):
    issued = _timestamp(request.get("issued_at"))
    expires = _timestamp(request.get("expires_at"))
    skew = policy["maximum_clock_skew_seconds"]
    if (expires != issued + policy["maximum_request_age_seconds"] or not issued - skew <= now < expires):
        raise OidcError("Release request is outside its freshness window")
    issued_jwt, starts_jwt, expires_jwt = (claims.get(name) for name in ("iat", "nbf", "exp"))
    if any(type(value) is not int for value in (issued_jwt, starts_jwt, expires_jwt)):
        raise OidcError("GitHub JWT timestamps must be integers")
    if (not issued - skew <= issued_jwt <= now + skew or starts_jwt > now + skew
            or expires_jwt <= max(now, issued_jwt, starts_jwt)):
        raise OidcError("GitHub JWT is outside its freshness window")
    return min(expires, expires_jwt)


def verify_oidc(
    approval: UnverifiedOidc,
    accepted_request: bytes,
    *,
    pinned_workflow_sha: str,
    openssl: str = "openssl",
) -> VerifiedOidc:
    """Verify a decrypted token bound to the exact request selected by the controller.

    The caller still verifies live review and protection rules, private release
    facts and replay before acting on this identity.
    """
    if not 1 <= len(accepted_request) <= MAX_REQUEST_BYTES:
        raise OidcError("Invalid accepted request size")
    request = _json_object(accepted_request)
    policy = _json_object(POLICY.read_bytes())
    kind = request.get("kind")
    if (not isinstance(kind, str) or kind not in policy["authorizations"]
            or request.get("schema") != SCHEMA or canonical_json(request) != accepted_request):
        raise OidcError("Invalid canonical release authorization request")
    rule = policy["authorizations"][kind]
    digest = hashlib.sha256(accepted_request).hexdigest()
    audience = request_audience(kind, digest)
    if approval.expected_audience != audience or audience != rule["audience_prefix"] + digest:
        raise OidcError("GitHub JWT audience is not bound to the accepted request")

    controller, gate = request.get("controller"), request.get("gate")
    if not isinstance(controller, dict) or not isinstance(gate, dict):
        raise OidcError("Release request lacks its controller or run identity")
    request_id = controller.get("request_id")
    try:
        identifier = uuid.UUID(request_id) if isinstance(request_id, str) else None
    except ValueError:
        identifier = None
    if identifier is None or identifier.version != 4 or str(identifier) != request_id:
        raise OidcError("Invalid pending release request ID")

    for name in ("actor_id", "repository_id", "run_id", "run_attempt"):
        if type(gate.get(name)) is not int or gate[name] <= 0:
            raise OidcError(f"Invalid release run field {name}")
    if not isinstance(pinned_workflow_sha, str) or not SHA40.fullmatch(pinned_workflow_sha):
        raise OidcError("An independently pinned workflow revision is required")
    gate_identity = {
        "repository": policy["gate_repository"],
        "repository_id": int(policy["gate_repository_id"]),
        "ref": policy["ref"],
        "event_name": policy["event_name"],
        "workflow_ref": rule["workflow_ref"],
        "workflow_sha": pinned_workflow_sha,
    }
    if any(gate.get(name) != value for name, value in gate_identity.items()):
        raise OidcError("Release run does not match the pinned workflow policy")
    if str(gate["actor_id"]) not in policy["allowed_actor_ids"]:
        raise OidcError("The release actor is outside the approved policy")

    claims = _check_signature(approval.token, openssl)
    if any(name not in claims for name in policy["required_oidc_claims"]):
        raise OidcError("The signed GitHub JWT is missing a required claim")
    owner, repository = policy["gate_repository"].split("/", 1)
    subject = (f"repo:{owner}@{policy['gate_repository_owner_id']}/"
               f"{repository}@{policy['gate_repository_id']}:environment:{rule['environment']}")
    expected = {
        **gate_identity,
        "iss": policy["issuer"],
        "aud": approval.expected_audience,
        "sub": subject,
        "environment": rule["environment"],
        "repository_visibility": policy["gate_repository_visibility"],
        "repository_id": policy["gate_repository_id"],
        "repository_owner_id": policy["gate_repository_owner_id"],
        "runner_environment": policy["runner_environment"],
        "actor_id": str(gate["actor_id"]),
        "run_id": str(gate["run_id"]),
        "run_attempt": str(gate["run_attempt"]),
    }
    for name, value in expected.items():
        if claims.get(name) != value:
            raise OidcError(f"The signed GitHub JWT does not match {name}")
    jti = claims["jti"]
    if not isinstance(jti, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", jti):
        raise OidcError("Invalid GitHub JWT replay identifier")
    expires = _fresh_until(request, claims, policy, int(time.time()))
    return VerifiedOidc(kind, digest, request_id, jti, gate["run_id"], gate["run_attempt"], expires)
