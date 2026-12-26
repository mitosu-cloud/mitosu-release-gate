from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from release_gate import issue_recipient as issuer
from release_gate import request
from scripts import check_workflows, seal_oidc_authorization as sealer
import test_sealing


class RecipientTests(unittest.TestCase):
    def setUp(self):
        keys = test_sealing.SealingTests()
        keys.setUp()
        self.addCleanup(keys.doCleanups)
        self.keys = keys
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.store = Path(private.name)

    def issue(self, kind="release", **kwargs):
        settings = dict(store=self.store, authority=self.keys.authority, authority_key=self.keys.issuer)
        return issuer.issue_recipient(kind, **(settings | kwargs))

    def test_only_public_fields_leave_the_private_controller(self):
        seen = set()
        for kind in ("release", "release", "promotion"):
            with self.subTest(kind=kind):
                called = subprocess.run(
                    [sys.executable, "-B", "-m", "release_gate.issue_recipient", kind,
                     "--store", self.store, "--authority", self.keys.authority, "--authority-key", self.keys.issuer],
                    check=True, capture_output=True, timeout=20,
                )
                self.assertEqual(called.stderr, b"")
                fields = json.loads(called.stdout)
                self.assertEqual(set(fields), {"controller_request_id", "controller_certificate_b64"})
                identifier = fields["controller_request_id"]
                self.assertEqual(uuid.UUID(identifier).version, 4)
                state = self.store / identifier
                self.assertEqual({file.name for file in state.iterdir()}, {"recipient.pem", "recipient.key"})
                self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((state / "recipient.key").stat().st_mode), 0o600)
                leaf = state / "recipient.pem"
                self.assertEqual(request.decode_controller_certificate(fields["controller_certificate_b64"]),
                                 leaf.read_bytes())
                public = test_sealing.openssl("x509", "-in", leaf, "-pubkey", "-noout").stdout
                self.assertNotIn(public, seen)
                seen.add(public)
                bundle, audience = self.keys.bundle(kind, leaf, request_id=identifier)
                with patch.object(sealer, "_fetch_token", return_value="head.fixture.signature"):
                    sealed = self.keys.seal(bundle, audience)
                received = self.keys.receive(sealed.read_bytes(), bundle, state / "recipient.key")
                self.assertEqual(received.expected_audience, audience)

    def test_approval_requires_the_signed_operation_and_uuid_before_minting(self):
        issued = self.issue()
        certificate = issued.private_key.with_name("recipient.pem")
        for kind, identifier in (("promotion", issued.request_id), ("release", str(uuid.uuid4()))):
            with self.subTest(kind=kind), patch.object(sealer, "_fetch_token") as mint:
                bundle, audience = self.keys.bundle(kind, certificate, request_id=identifier)
                with self.assertRaisesRegex(RuntimeError, "differs from the requested operation"):
                    self.keys.seal(bundle, audience)
                mint.assert_not_called()
                self.assertFalse((bundle / "authorization.cms").exists())

    def test_rejects_wrong_key_usage_and_long_lived_leaf(self):
        for params, message in (({"days": 2}, "one-day"), ({"usage": "digitalSignature"}, "usage")):
            with self.subTest(params=params), patch.object(sealer, "_fetch_token") as mint:
                leaf, _ = self.keys.recipient("ML-KEM-1024", **params)
                bundle, audience = self.keys.bundle("release", leaf)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.keys.seal(bundle, audience)
                mint.assert_not_called()

    def test_rejects_unrelated_signer_and_classical_authority(self):
        classical, key = self.keys.create_authority("ED25519")
        with self.assertRaisesRegex(RuntimeError, "ML-DSA-87"):
            self.issue(authority=classical, authority_key=key)
        with self.assertRaisesRegex(RuntimeError, "x509 failed"):
            self.issue(authority_key=self.keys.create_authority("ML-DSA-87")[1])
        self.assertFalse(list(self.store.iterdir()))

    def test_unsafe_storage_is_rejected_before_issuance(self):
        linked = self.keys.directory / "link"
        linked.symlink_to(self.store)
        linked_key = self.keys.directory / "issuer-link"
        linked_key.symlink_to(self.keys.issuer)
        with patch.object(issuer, "_run") as run:
            for options in ({"store": linked}, {"authority_key": linked_key}):
                with self.assertRaisesRegex(RuntimeError, "private controller storage"):
                    self.issue(**options)
            self.store.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, "private controller storage"):
                self.issue()
            self.store.chmod(0o700)
            self.keys.issuer.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "private controller storage"):
                self.issue()
            run.assert_not_called()
        self.assertFalse(list(self.store.iterdir()))

    def test_existing_request_state_survives_id_collision(self):
        first = self.issue()
        original = first.private_key.read_bytes()
        with patch.object(issuer.uuid, "uuid4", return_value=uuid.UUID(first.request_id)):
            with self.assertRaises(FileExistsError):
                self.issue()
        self.assertTrue(first.private_key.read_bytes() == original)

    def test_failed_cms_probe_removes_partial_state(self):
        with patch.object(issuer, "encrypt", side_effect=RuntimeError("unavailable")):
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                self.issue()
        self.assertFalse(list(self.store.iterdir()))
        original = issuer._run

        def wrong_recovery(*args, **kwargs):
            return b"wrong" if args[0] == "cms" else original(*args, **kwargs)

        with patch.object(issuer, "_run", side_effect=wrong_recovery):
            with self.assertRaisesRegex(RuntimeError, "CMS challenge"):
                self.issue()
        self.assertFalse(list(self.store.iterdir()))

    def test_policy_tracks_the_wire_envelope_and_recipient_profile(self):
        policy = json.loads((check_workflows.ROOT / "policy/release-gate-v2.json").read_bytes())
        check_workflows.check_encryption_policy(policy)
        for key, value in (("envelope_schema", "io.mitosu.sealed-release-authorization/v2"),
                           ("certificate_is_one_time", False), ("recipient", "ML-KEM-768"),
                           ("maximum_certificate_lifetime_seconds", 172800)):
            modified = policy["controller_encryption"] | {key: value}
            with self.subTest(key=key), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                check_workflows.check_encryption_policy(policy | {"controller_encryption": modified})
