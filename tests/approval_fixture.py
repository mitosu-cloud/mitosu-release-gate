"""Exercise both sides of an approval with disposable keys and offline GitHub responses."""

from contextlib import contextmanager
import hashlib
import json
import time
from unittest.mock import patch

from release_gate import controller, oidc, request, review
from release_gate.issue_recipient import issue_recipient
from scripts import seal_oidc_authorization as sealer
import test_oidc
import test_review
import test_sealing


@contextmanager
def approval(case, connection, kind, facts=None):
    keys = test_sealing.SealingTests()
    signer = test_oidc.VerificationTests()
    try:
        keys.setUp()
        signer.setUpClass()
        recipient = issue_recipient(kind, store=case.root, authority=keys.authority, authority_key=keys.issuer)
        options = {"request_id": recipient.request_id}
        if kind == "release" and facts is not None:
            options["trust_sha512"] = facts["trust_sha512"]
        identity, accepted, token, responses = test_review.ReviewTests().fixtures(kind, **options)
        public = json.loads(accepted)
        if facts is not None:
            case.assertEqual(public[kind]["version"], facts["version"])
            if kind == "release":
                case.assertEqual(public[kind], facts)
            public[kind] = facts
        public["controller"]["certificate_sha512"] = hashlib.sha512(recipient.certificate).hexdigest()
        accepted = request.canonical_json(public)
        operation = controller.PendingOperation(
            recipient.request_id, kind, identity.run_id, public["gate"]["workflow_sha"],
            recipient.certificate, request.canonical_json(public[kind]),
        )
        with connection:
            controller.initialize_controller(connection)
            controller.register_pending(connection, operation)

        digest = hashlib.sha512(accepted).hexdigest()
        _, claims = signer.fixtures(kind)
        now = int(time.time())
        claims.update({
            "aud": request.request_audience(kind, digest), "exp": now + 90, "iat": now, "nbf": now,
            "jti": identity.jti, "run_id": str(operation.gate_run_id), "run_attempt": "1",
        })
        bundle = keys.directory / "authorization"
        bundle.mkdir()
        (bundle / "controller-certificate.pem").write_bytes(recipient.certificate)
        (bundle / "request.json").write_bytes(accepted)
        with patch.object(sealer, "_fetch_token", return_value=signer.sign(claims)) as mint:
            ciphertext = keys.seal(bundle, claims["aud"]).read_bytes()
            mint.assert_called_once_with(claims["aud"])
        inputs = dict(
            request_id=recipient.request_id, request_bytes=accepted, ciphertext=ciphertext,
            recipient_certificate=recipient.certificate, recipient_key=recipient.private_key,
            gate_read_token=token,
        )
        with patch.object(oidc, "_fetch_jwks", return_value=[signer.jwk]), \
                patch.object(review, "_get", side_effect=lambda path, *_: responses[path]):
            yield operation, inputs
    finally:
        signer.doClassCleanups()
        keys.doCleanups()
