import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

from release_gate import oidc, request
from release_gate.envelope import UnverifiedOidc


REVISION = "a" * 40
NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)


def encoded(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


class VerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.key = Path(temporary.name) / "fixture.key"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(cls.key)],
            check=True, capture_output=True,
        )
        modulus = subprocess.check_output(
            ["openssl", "rsa", "-in", str(cls.key), "-modulus", "-noout"], text=True,
        ).strip().removeprefix("Modulus=")
        cls.jwk = {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "fixture",
                   "n": encoded(bytes.fromhex(modulus)), "e": "AQAB"}
        cls.policy = json.loads(oidc.POLICY.read_bytes())

    def setUp(self):
        mocks = (patch.object(oidc, "_fetch_jwks", return_value=[self.jwk]),
                 patch.object(oidc.time, "time", return_value=NOW.timestamp() + 20))
        for mock in mocks:
            mock.start()
            self.addCleanup(mock.stop)

    def fixtures(self, kind):
        rule = self.policy["authorizations"][kind]
        context = {
            "GITHUB_REPOSITORY": request.GATE_REPOSITORY,
            "GITHUB_REPOSITORY_ID": request.GATE_REPOSITORY_ID,
            "GITHUB_REF": request.EXPECTED_REF,
            "GITHUB_EVENT_NAME": request.EXPECTED_EVENT,
            "GITHUB_WORKFLOW_REF": request.WORKFLOW_REFS[kind],
            "GITHUB_WORKFLOW_SHA": REVISION,
            "GITHUB_ACTOR_ID": self.policy["allowed_actor_ids"][0],
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
        }
        common = dict(version="1.0.0", controller_request_id=str(uuid.uuid4()),
                      controller_certificate=b"fixture", environment=context, now=NOW)
        if kind == "release":
            approved = request.build_release_request(
                **common, source_sha="b" * 40, build_run_id="789", trust_sha512="d" * 128,
            )
        else:
            approved = request.build_promotion_request(
                **common, manifest_sha512="c" * 128, bootstrap_sha512="d" * 128,
                qualification_sha512="f" * 128,
                previous_generation=0, previous_bootstrap_sha512=None, e2e_run_ids=["789", "790", "791", "792"],
            )
        accepted = request.canonical_json(approved)
        owner, repo = request.GATE_REPOSITORY.split("/")
        environment = rule["environment"]
        claims = {
            "iss": self.policy["issuer"],
            "aud": request.request_audience(kind, hashlib.sha512(accepted).hexdigest()),
            "sub": f"repo:{owner}@243647144/{repo}@1353141754:environment:{environment}",
            "exp": int(NOW.timestamp()) + 300,
            "iat": int(NOW.timestamp()),
            "nbf": int(NOW.timestamp()) - 5,
            "jti": str(uuid.uuid4()),
            "repository": request.GATE_REPOSITORY,
            "repository_owner_id": "243647144",
            "repository_id": "1353141754",
            "repository_visibility": "public",
            "actor_id": context["GITHUB_ACTOR_ID"],
            "event_name": request.EXPECTED_EVENT,
            "ref": request.EXPECTED_REF,
            "workflow_ref": rule["workflow_ref"],
            "workflow_sha": REVISION,
            "run_id": "123",
            "run_attempt": "2",
            "runner_environment": "self-hosted",
            "environment": environment,
        }
        return accepted, claims

    def sign(self, claims, *, header=None):
        if header is None:
            header = {"alg": "RS256", "kid": "fixture", "typ": "JWT"}
        signing_input = ".".join(encoded(json.dumps(value).encode()) for value in (header, claims))
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.key)],
            input=signing_input.encode("ascii"), check=True, capture_output=True,
        ).stdout
        return signing_input + "." + encoded(signature)

    def verify(self, accepted, claims, *, sign_header=None, audience=None):
        approval = UnverifiedOidc(self.sign(claims, header=sign_header), audience or claims["aud"])
        return oidc.verify_oidc(approval, accepted, pinned_workflow_sha=REVISION)

    def test_accepts_only_verified_identity_for_both_operations(self):
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
                accepted, claims = self.fixtures(kind)
                result = self.verify(accepted, claims)
                self.assertEqual((result.kind, result.jti, result.run_id, result.run_attempt),
                                 (kind, claims["jti"], 123, 2))
                self.assertEqual(result.request_id, json.loads(accepted)["controller"]["request_id"])
                self.assertEqual(result.request_sha512, hashlib.sha512(accepted).hexdigest())
                self.assertEqual(result.expires_at, claims["exp"])

    def test_rejects_a_valid_signature_with_unapproved_claims(self):
        accepted, claims = self.fixtures("release")
        for claim, value in (
            ("sub", f"repo:{request.GATE_REPOSITORY}:environment:{claims['environment']}"),
            ("repository_owner_id", "42"), ("repository_id", "42"), ("run_id", "124"),
            ("run_attempt", "1"), ("environment", self.policy["authorizations"]["promotion"]["environment"]),
            ("workflow_sha", "b" * 40), ("runner_environment", "github-hosted"), ("actor_id", "42"),
        ):
            with self.subTest(claim=claim), self.assertRaisesRegex(oidc.OidcError, claim):
                self.verify(accepted, claims | {claim: value})
        with self.assertRaisesRegex(oidc.OidcError, "does not match aud"):
            self.verify(accepted, claims | {"aud": "unexpected"}, audience=claims["aud"])

    def test_rejects_expired_and_future_tokens_and_expired_requests(self):
        accepted, claims = self.fixtures("promotion")
        for field, value in (("exp", claims["iat"] + 10), ("nbf", claims["iat"] + 90),
                             ("iat", claims["iat"] - 90), ("exp", str(claims["exp"]))):
            with self.subTest(field=field), self.assertRaisesRegex(oidc.OidcError, "timestamps|freshness"):
                self.verify(accepted, claims | {field: value})
        with patch.object(oidc.time, "time", return_value=NOW.timestamp() + 480):
            with self.assertRaisesRegex(oidc.OidcError, "request is outside"):
                self.verify(accepted, claims | {"exp": claims["iat"] + 600})

    def test_rejects_modified_signature_and_cross_request_envelope(self):
        accepted, claims = self.fixtures("release")
        protected, data, signature = self.sign(claims).split(".")
        damaged = ("A" if signature[0] != "A" else "B") + signature[1:]
        approval = UnverifiedOidc(f"{protected}.{data}.{damaged}", claims["aud"])
        with self.assertRaisesRegex(oidc.OidcError, "signature verification failed"):
            oidc.verify_oidc(approval, accepted, pinned_workflow_sha=REVISION)
        alternate, _ = self.fixtures("release")
        with self.assertRaisesRegex(oidc.OidcError, "not bound"):
            self.verify(alternate, claims)

    def test_rejects_previous_request_schema_and_audience(self):
        accepted, claims = self.fixtures("release")
        previous = json.loads(accepted) | {"schema": "io.mitosu.release-authorization/v1"}
        previous_audience = f"urn:mitosu:release-gate:v1:release:sha256:{hashlib.sha256(accepted).hexdigest()}"
        with self.assertRaisesRegex(oidc.OidcError, "Invalid canonical release authorization request"):
            self.verify(request.canonical_json(previous), claims)
        with self.assertRaisesRegex(oidc.OidcError, "audience is not bound"):
            self.verify(accepted, claims | {"aud": previous_audience})
        with self.assertRaisesRegex(oidc.OidcError, "does not match aud"):
            self.verify(accepted, claims | {"aud": previous_audience}, audience=claims["aud"])

    def test_rejects_token_selected_key_locations_and_duplicate_signing_keys(self):
        accepted, claims = self.fixtures("release")
        with patch.object(oidc, "_fetch_jwks") as fetch:
            with self.assertRaisesRegex(oidc.OidcError, "JWT header"):
                self.verify(accepted, claims, sign_header={
                    "alg": "RS256", "kid": "fixture", "jku": "https://foreign.invalid/keys",
                })
            fetch.assert_not_called()
        with patch.object(oidc, "_fetch_jwks", return_value=[self.jwk, self.jwk]):
            with self.assertRaisesRegex(oidc.OidcError, "missing or ambiguous"):
                self.verify(accepted, claims)

    def test_rejects_a_workflow_revision_outside_the_private_pin(self):
        accepted, claims = self.fixtures("release")
        approval = UnverifiedOidc(self.sign(claims), claims["aud"])
        with self.assertRaisesRegex(oidc.OidcError, "pinned workflow policy"):
            oidc.verify_oidc(approval, accepted, pinned_workflow_sha="d" * 40)


if __name__ == "__main__":
    unittest.main()
