from contextlib import contextmanager
import json
import sqlite3
import unittest
from unittest.mock import patch

from release_gate import ledger, review
import test_review


class OperatorReviewTests(unittest.TestCase):
    def fixture(self, kind="release"):
        identity, accepted, token, responses = test_review.ReviewTests().fixtures(kind)
        for path, settings in responses.items():
            if path.endswith("/protection"):
                settings["required_pull_request_reviews"] = {}
            if "/environments/" in path and "protection_rules" in settings:
                settings["protection_rules"] = [{"type": "branch_policy"}]
            if path.endswith("/approvals"):
                settings.clear()
        return identity, accepted, token, responses

    @contextmanager
    def github(self, responses, mode="operator"):
        def policy(kind):
            value = json.loads(review.POLICY.read_bytes())
            value["review_mode"] = mode
            return value, value["authorizations"][kind]
        with patch.object(review, "_policy", side_effect=policy), patch.object(
            review, "_get", side_effect=lambda path, *_: responses[path]
        ):
            yield

    def test_both_operations_accept_the_pinned_operator_without_a_review(self):
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
                identity, accepted, token, responses = self.fixture(kind)
                with self.github(responses):
                    verified = review.verify_live_review(identity, accepted, read_token=token)
                self.assertIsNone(verified.reviewer_id)
                db = sqlite3.connect(":memory:")
                ledger.initialize_ledger(db)
                db.execute("BEGIN")
                ledger.consume_oidc(db, verified)
                self.assertEqual(db.execute(
                    "SELECT reviewer_id, request_sha512 FROM consumed_release_approvals"
                ).fetchone(), (None, identity.request_sha512))
                with self.assertRaises(ledger.ReplayError):
                    ledger.consume_oidc(db, verified)
                db.close()

    def test_mandatory_review_is_rejected_in_operator_mode(self):
        identity, accepted, token, responses = self.fixture()
        for settings in responses.values():
            if isinstance(settings, dict) and "protection_rules" in settings:
                settings["protection_rules"].append({"type": "required_reviewers"})
        with self.github(responses), self.assertRaisesRegex(review.ReviewError, "mandatory reviewers"):
            review.verify_live_review(identity, accepted, read_token=token)

    def test_independent_mode_still_requires_review(self):
        identity, accepted, token, responses = self.fixture()
        with self.github(responses, "independent"), self.assertRaisesRegex(review.ReviewError, "CODEOWNERS"):
            review.verify_live_review(identity, accepted, read_token=token)

    def test_rejected_review_still_stops_an_operator_dispatch(self):
        identity, accepted, token, responses = self.fixture()
        policy = json.loads(review.POLICY.read_bytes())
        for path, history in responses.items():
            if path.endswith("/approvals"):
                rule = policy["authorizations"]["release"]
                history.append({"state": "rejected", "environments": [
                    {"name": rule["environment"], "id": rule["environment_id"]}
                ]})
        with self.github(responses), self.assertRaisesRegex(review.ReviewError, "conflicting decision"):
            review.verify_live_review(identity, accepted, read_token=token)

    def test_another_dispatcher_or_failed_run_is_refused(self):
        for field, value in (("actor", {"id": -1}), ("conclusion", "failure")):
            with self.subTest(field=field):
                identity, accepted, token, responses = self.fixture()
                for path, run in responses.items():
                    if path.endswith("/runs/123"):
                        run[field] = value
                with self.github(responses), self.assertRaisesRegex(review.ReviewError, "completed first attempt"):
                    review.verify_live_review(identity, accepted, read_token=token)

    def test_invalid_policy_mode_is_refused(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as directory:
            policy = json.loads(review.POLICY.read_bytes())
            policy["review_mode"] = "skip"
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(policy))
            with patch.object(review, "POLICY", path), self.assertRaisesRegex(review.ReviewError, "Unknown release review mode"):
                review._policy("release")

    def test_operator_receipts_require_a_fresh_ledger(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE consumed_release_approvals (request_sha512 TEXT, reviewer_id INTEGER NOT NULL)")
        with self.assertRaisesRegex(ledger.ReplayError, "fresh release authorization database"):
            ledger.initialize_ledger(db)
        db.close()
