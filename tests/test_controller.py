from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
from threading import Barrier
import unittest
from unittest.mock import Mock, patch

from release_gate import controller, ledger, request, review
from approval_fixture import approval
import test_review


class ControllerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def pending(self, kind="release", certificate=b"fixture"):
        identity, raw_request, token, responses = test_review.ReviewTests().fixtures(kind)
        public = json.loads(raw_request)
        public["controller"]["certificate_sha512"] = hashlib.sha512(certificate).hexdigest()
        request_bytes = request.canonical_json(public)
        identity = replace(identity, request_sha512=hashlib.sha512(request_bytes).hexdigest())
        facts = request.canonical_json(public[kind])
        operation = controller.PendingOperation(
            identity.request_id, kind, identity.run_id, public["gate"]["workflow_sha"], certificate, facts,
        )
        database = self.root / f"{kind}.sqlite"
        with closing(sqlite3.connect(database)) as connection, connection:
            controller.initialize_controller(connection)
            controller.register_pending(connection, operation)
        inputs = {
            "request_id": operation.request_id, "request_bytes": request_bytes, "ciphertext": b"sealed",
            "recipient_certificate": certificate, "recipient_key": self.root / "private.pem",
            "gate_read_token": token,
        }
        return database, operation, identity, inputs, responses

    def consume(self, database, inputs, verifier):
        with closing(sqlite3.connect(database, timeout=5)) as connection:
            return controller.authorize_pending(connection, verify_private_evidence=verifier, **inputs)

    def state(self, database):
        with closing(sqlite3.connect(database)) as connection:
            evidence = connection.execute("SELECT evidence_sha512 FROM pending_release_operations").fetchone()[0]
            receipts = connection.execute("SELECT count(*) FROM consumed_release_approvals").fetchone()[0]
            return evidence, receipts

    def mock_crypto(self, identity):
        for name, value in (
            ("unseal_for_pending_request", None),
            ("verify_oidc", identity),
            ("verify_live_review", review.ReviewedApproval(identity, 1, 2)),
        ):
            mock = patch.object(controller, name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_both_operations_commit_after_real_crypto_and_review_validation(self):
        for kind in ("release", "promotion"):
            database = self.root / f"{kind}.sqlite"
            with self.subTest(kind=kind), closing(sqlite3.connect(database)) as connection, \
                    approval(self, connection, kind) as (operation, inputs):
                verify = Mock(return_value=b"private evidence")
                committed = self.consume(database, inputs, verify)
                with self.assertRaisesRegex(controller.ControllerError, "already authorized"):
                    self.consume(database, inputs, verify)
                verify.assert_called_once_with(kind, operation.facts)
                self.assertEqual(committed.review.identity.request_id, operation.request_id)
                digest = hashlib.sha512(inputs["request_bytes"]).hexdigest()
                self.assertEqual(committed.review.identity.request_sha512, digest)
                self.assertEqual(self.state(database), (hashlib.sha512(b"private evidence").hexdigest(), 1))

    def test_initialization_rejects_previous_storage_without_changing_it(self):
        for table, old_column, error in (
            ("pending_release_operations", "certificate_sha256", controller.ControllerError),
            ("consumed_release_approvals", "request_sha256", ledger.ReplayError),
        ):
            with self.subTest(table=table), closing(sqlite3.connect(":memory:")) as connection:
                connection.execute(f"CREATE TABLE {table} ({old_column} TEXT NOT NULL)")
                connection.execute(f"INSERT INTO {table} VALUES ('previous digest')")
                with self.assertRaisesRegex(error, "fresh release authorization database"):
                    controller.initialize_controller(connection)
                self.assertEqual(connection.execute(f"SELECT * FROM {table}").fetchall(), [("previous digest",)])
                self.assertEqual(
                    connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall(),
                    [(table,)],
                )

    def test_rejects_mismatched_inputs_before_unsealing(self):
        database, _, _, inputs, _ = self.pending()
        raw = json.loads(inputs["request_bytes"])
        wrong_trust = raw | {"release": raw["release"] | {"trust_sha512": "c" * 128}}
        wrong_version = raw | {"release": raw["release"] | {"version": "2.0.0"}}
        second_attempt = raw | {"gate": raw["gate"] | {"run_attempt": 2}}
        wrong_run = raw | {"gate": raw["gate"] | {"run_id": 321}}
        with patch.object(controller, "unseal_for_pending_request") as unseal:
            for changed in (wrong_trust, wrong_version, second_attempt, wrong_run):
                with self.assertRaisesRegex(controller.ControllerError, "differs from the private dispatch"):
                    self.consume(database, inputs | {"request_bytes": request.canonical_json(changed)}, Mock())
            with self.assertRaisesRegex(controller.ControllerError, "differs from the registered certificate"):
                self.consume(database, inputs | {"recipient_certificate": b"other"}, Mock())
            unseal.assert_not_called()
        self.assertEqual(self.state(database), (None, 0))

    def test_unbound_private_release_cannot_be_registered_or_consumed(self):
        database, operation, _, inputs, _ = self.pending()
        old = json.loads(operation.facts)
        old.pop("trust_sha512")
        missing = request.canonical_json(old)
        with closing(sqlite3.connect(database)) as connection, connection:
            with self.assertRaisesRegex(controller.ControllerError, "Invalid private release"):
                controller.register_pending(connection, replace(operation, facts=missing))
            connection.execute("UPDATE pending_release_operations SET facts = ? WHERE request_id = ?",
                               (missing, operation.request_id))
        supplied = json.loads(inputs["request_bytes"]) | {"release": old}
        with patch.object(controller, "unseal_for_pending_request") as unseal:
            with self.assertRaisesRegex(controller.ControllerError, "Invalid private release"):
                self.consume(database, inputs | {"request_bytes": request.canonical_json(supplied)}, Mock())
            unseal.assert_not_called()
        self.assertEqual(self.state(database), (None, 0))

    def test_failed_private_evidence_leaves_the_operation_pending(self):
        database, operation, identity, inputs, _ = self.pending("promotion")
        self.mock_crypto(identity)
        verify = Mock(side_effect=ValueError("Private evidence changed"))
        with self.assertRaisesRegex(ValueError, "Private evidence changed"):
            self.consume(database, inputs, verify)
        verify.assert_called_once_with("promotion", operation.facts)
        with self.assertRaisesRegex(controller.ControllerError, "did not return"):
            self.consume(database, inputs, Mock(return_value=b""))
        self.assertEqual(self.state(database), (None, 0))

    def test_rejects_changed_or_missing_promotion_state_before_unsealing(self):
        database, operation, _, inputs, _ = self.pending("promotion")
        public = json.loads(inputs["request_bytes"])
        facts = public["promotion"]
        with patch.object(controller, "unseal_for_pending_request") as unseal:
            for change in ({"previous_generation": 1}, {"bootstrap_sha512": "f" * 128},
                           {"qualification_sha512": "9" * 128}):
                given = public | {"promotion": facts | change}
                with self.assertRaisesRegex(controller.ControllerError, "differs from the private dispatch"):
                    self.consume(database, inputs | {"request_bytes": request.canonical_json(given)}, Mock())
            previous = {key: facts[key] for key in ("version", "manifest_sha512", "e2e_run_ids")}
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("UPDATE pending_release_operations SET facts = ? WHERE request_id = ?",
                                   (request.canonical_json(previous), operation.request_id))
            given = public | {"promotion": previous}
            with self.assertRaisesRegex(controller.ControllerError, "Invalid private promotion"):
                self.consume(database, inputs | {"request_bytes": request.canonical_json(given)}, Mock())
            unseal.assert_not_called()
        self.assertEqual(self.state(database), (None, 0))

    def test_rechecks_the_live_review_after_private_evidence(self):
        database, operation, identity, inputs, _ = self.pending()
        self.mock_crypto(identity)
        accepted = review.ReviewedApproval(identity, 1, 2)
        evidence = Mock(return_value=b"accepted evidence")

        def read_review(*args, **kwargs):
            if evidence.called:
                self.assertEqual(self.state(database), (None, 0))
            return accepted

        activities = Mock()
        activities.verify_review = Mock(side_effect=read_review)
        activities.attach_mock(evidence, "verify_evidence")
        with patch.object(controller, "verify_live_review", activities.verify_review):
            self.consume(database, inputs, evidence)

        self.assertEqual([call[0] for call in activities.mock_calls],
                         ["verify_review", "verify_evidence", "verify_review"])
        evidence.assert_called_once_with(operation.kind, operation.facts)
        self.assertEqual(self.state(database)[1], 1)

    def test_refuses_an_approval_that_changes_during_evidence_verification(self):
        database, operation, identity, inputs, _ = self.pending("promotion")
        self.mock_crypto(identity)
        accepted = review.ReviewedApproval(identity, 1, 2)
        for later, error, message in (
            (review.ReviewError("The approval environment must disable administrator bypass"),
             review.ReviewError, "must disable administrator bypass"),
            (replace(accepted, reviewer_id=3), controller.ControllerError, "live review changed"),
        ):
            with self.subTest(later=later):
                verify = Mock(return_value=b"accepted evidence")
                with patch.object(controller, "verify_live_review", side_effect=[accepted, later]):
                    with self.assertRaisesRegex(error, message):
                        self.consume(database, inputs, verify)
                verify.assert_called_once_with(operation.kind, operation.facts)
                self.assertEqual(self.state(database), (None, 0))

    def test_rechecks_private_operation_inside_the_write_transaction(self):
        database, operation, identity, inputs, _ = self.pending()
        self.mock_crypto(identity)

        def verify(kind, facts):
            with closing(sqlite3.connect(database)) as other, other:
                other.execute("UPDATE pending_release_operations SET facts = ? WHERE request_id = ?",
                              (b"new private state", operation.request_id))
            return b"evidence for original state"

        with self.assertRaisesRegex(controller.ControllerError, "changed during verification"):
            self.consume(database, inputs, verify)
        self.assertEqual(self.state(database), (None, 0))

    def test_failed_state_update_rolls_back_the_replay_receipt(self):
        database, _, identity, inputs, _ = self.pending()
        self.mock_crypto(identity)
        with closing(sqlite3.connect(database)) as connection:
            connection.execute("""
                CREATE TRIGGER refuse_update BEFORE UPDATE ON pending_release_operations
                BEGIN SELECT RAISE(ABORT, 'fixture refusal'); END
            """)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture refusal"):
            self.consume(database, inputs, Mock(return_value=b"accepted evidence"))
        self.assertEqual(self.state(database), (None, 0))
        with closing(sqlite3.connect(database)) as connection:
            connection.execute("DROP TRIGGER refuse_update")
        self.consume(database, inputs, Mock(return_value=b"accepted evidence"))
        self.assertEqual(self.state(database)[1], 1)

    def test_concurrent_workers_commit_at_most_one_authorization(self):
        database, _, identity, inputs, _ = self.pending()
        self.mock_crypto(identity)
        barrier = Barrier(2)

        def verify(kind, facts):
            barrier.wait(timeout=5)
            return b"accepted evidence"

        def attempt():
            try:
                self.consume(database, inputs, verify)
                return True
            except controller.ControllerError:
                return False

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sorted(workers.map(lambda _: attempt(), range(2))), [False, True])
        self.assertEqual(self.state(database)[1], 1)


if __name__ == "__main__":
    unittest.main()
