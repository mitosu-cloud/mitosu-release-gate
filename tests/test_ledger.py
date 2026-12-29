from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
from threading import Barrier
import time
import unittest
import uuid

from release_gate.ledger import ReplayError, consume_oidc, initialize_ledger
from release_gate.oidc import VerifiedOidc
from release_gate.review import ReviewedApproval


class ReplayLedgerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "receipts.sqlite3"
        self.approval = VerifiedOidc(
            "release", "a" * 128, str(uuid.uuid4()), str(uuid.uuid4()), 123, 1, int(time.time()) + 90,
        )
        self.review = ReviewedApproval(self.approval, 1, 2)
        with closing(sqlite3.connect(self.database)) as connection:
            initialize_ledger(connection)

    def consume(self, approval):
        with closing(sqlite3.connect(self.database, timeout=10)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            consume_oidc(connection, replace(self.review, identity=approval))

    def test_each_replay_identifier_is_unique_across_reopened_connections(self):
        self.consume(self.approval)
        with closing(sqlite3.connect(self.database)) as connection:
            receipt = connection.execute("SELECT request_sha512, environment_id, reviewer_id FROM consumed_release_approvals")
            self.assertEqual(receipt.fetchone(), (self.approval.request_sha512, 1, 2))
        fresh_id, fresh_jti = str(uuid.uuid4()), str(uuid.uuid4())
        for attempt in (
            replace(self.approval, request_id=fresh_id, run_attempt=2),
            replace(self.approval, jti=fresh_jti, run_attempt=2),
            replace(self.approval, request_id=fresh_id, jti=fresh_jti, kind="promotion"),
        ):
            with self.subTest(attempt=attempt), self.assertRaisesRegex(ReplayError, "conflicts"):
                self.consume(attempt)
        self.consume(replace(self.approval, request_id=fresh_id, jti=fresh_jti, run_attempt=2))

    def test_rollback_releases_all_identifiers_and_retry_remains_atomic(self):
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("BEGIN IMMEDIATE")
            consume_oidc(connection, self.review)
            connection.rollback()
        self.consume(self.approval)
        with self.assertRaises(ReplayError):
            self.consume(self.approval)

    def test_expired_approval_or_missing_transaction_leaves_ledger_empty(self):
        with closing(sqlite3.connect(self.database)) as connection:
            with self.assertRaisesRegex(ReplayError, "active"):
                consume_oidc(connection, self.review)
            connection.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(ReplayError, "verified live review"):
                consume_oidc(connection, self.approval)
            with self.assertRaisesRegex(ReplayError, "expired"):
                consume_oidc(connection, replace(self.review, identity=replace(self.approval, expires_at=0)))
            self.assertEqual(connection.execute("SELECT count(*) FROM consumed_release_approvals").fetchone(), (0,))

    def test_concurrent_consumption_has_one_winner(self):
        start = Barrier(2)

        def attempt():
            start.wait(timeout=5)
            try:
                self.consume(self.approval)
            except ReplayError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sorted(workers.map(lambda _: attempt(), range(2))), [False, True])


if __name__ == "__main__":
    unittest.main()
