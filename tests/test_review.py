from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import io
import json
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import uuid

from release_gate import request, review
from release_gate.oidc import VerifiedOidc


FIXTURE_REVIEWER_ID = 123456789


@contextmanager
def github_review(fetch, *, reviewer_ids=(FIXTURE_REVIEWER_ID,)):
    def fixture_policy(kind):
        policy = json.loads(review.POLICY.read_bytes())
        policy["review_mode"] = "independent"
        policy["allowed_reviewer_ids"] = list(map(str, reviewer_ids))
        return policy, policy["authorizations"][kind]

    with patch.object(review, "_policy", side_effect=fixture_policy), \
            patch.object(review, "_get", side_effect=fetch):
        yield


class ReviewTests(unittest.TestCase):
    def fixtures(self, kind, *, request_id=None, trust_sha512="d" * 128):
        policy = json.loads(review.POLICY.read_bytes())
        rule = policy["authorizations"][kind]
        token = "fixture"
        request_id = request_id or str(uuid.uuid4())
        actor_id = int(policy["allowed_actor_ids"][0])
        reviewer_id = FIXTURE_REVIEWER_ID
        environment_id = rule["environment_id"]
        environment_name = rule["environment"]
        revision = "a" * 40
        version = "1.2.3"
        context = {
            "GITHUB_REPOSITORY": request.GATE_REPOSITORY,
            "GITHUB_REPOSITORY_ID": request.GATE_REPOSITORY_ID,
            "GITHUB_REF": request.EXPECTED_REF,
            "GITHUB_EVENT_NAME": request.EXPECTED_EVENT,
            "GITHUB_WORKFLOW_REF": rule["workflow_ref"],
            "GITHUB_WORKFLOW_SHA": revision,
            "GITHUB_ACTOR_ID": str(actor_id),
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
        }
        common = dict(version=version, controller_request_id=request_id, controller_certificate=b"fixture",
                      environment=context, now=datetime.now(timezone.utc))
        if kind == "release":
            approved = request.build_release_request(
                **common, source_sha="b" * 40, build_run_id="456", trust_sha512=trust_sha512,
            )
        else:
            approved = request.build_promotion_request(
                **common, manifest_sha512="c" * 128, bootstrap_sha512="d" * 128,
                qualification_sha512="f" * 128,
                previous_generation=0, previous_bootstrap_sha512=None, e2e_run_ids=["456", "457", "458", "459"],
            )
        accepted = request.canonical_json(approved)
        identity = VerifiedOidc(
            kind, hashlib.sha512(accepted).hexdigest(), request_id, "fixture", 123, 1, int(time.time()) + 60,
        )
        base = "/repos/" + policy["gate_repository"]
        branch = base + "/branches/main"
        environment = base + "/environments/" + environment_name
        run = base + "/actions/runs/123"
        repository = {"full_name": policy["gate_repository"], "id": int(policy["gate_repository_id"]),
                      "owner": {"id": int(policy["gate_repository_owner_id"])}, "visibility": "public"}
        environment_ref = {"name": environment_name, "id": environment_id}
        responses = {
            base: repository,
            branch: {"name": "main", "protected": True},
            branch + "/protection": {
                "enforce_admins": {"enabled": True},
                "allow_force_pushes": {"enabled": False},
                "allow_deletions": {"enabled": False},
                "required_status_checks": {"strict": True, "checks": [policy["required_status_check"]]},
                "required_pull_request_reviews": {"required_approving_review_count": 1, "dismiss_stale_reviews": True,
                                                  "require_code_owner_reviews": True},
            },
            environment: {
                **environment_ref,
                "can_admins_bypass": False,
                "protection_rules": [
                    {"type": "required_reviewers", "prevent_self_review": True,
                     "reviewers": [{"type": "User", "reviewer": {"id": reviewer_id}}]},
                    {"type": "branch_policy"},
                ],
                "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
            },
            environment + "/deployment-branch-policies": {
                "total_count": 1, "branch_policies": [{"type": "branch", "name": "main"}],
            },
            run: {
                "id": 123,
                "run_attempt": 1,
                "repository": repository,
                "head_repository": repository,
                "event": policy["event_name"],
                "path": rule["workflow_ref"].removeprefix(policy["gate_repository"] + "/").split("@")[0],
                "head_branch": "main",
                "head_sha": revision,
                "display_title": f"{rule['run_title']} {version} / {request_id}",
                "status": "completed",
                "conclusion": "success",
                "actor": {"id": actor_id},
                "triggering_actor": {"id": actor_id},
            },
            run + "/approvals": [
                {"state": "approved", "environments": [environment_ref],
                 "user": {"type": "User", "id": reviewer_id}},
            ],
        }
        return identity, accepted, token, responses

    def verify(self, identity, accepted, token, responses):
        with github_review(lambda path, *_: responses[path]):
            return review.verify_live_review(identity, accepted, read_token=token)

    def test_release_and_promotion_produce_reviewed_identity(self):
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
                identity, accepted, token, responses = self.fixtures(kind)
                result = self.verify(identity, accepted, token, responses)
                record = next(item[0] for path, item in responses.items() if path.endswith("/approvals"))
                self.assertEqual(result, review.ReviewedApproval(
                    identity, record["environments"][0]["id"], record["user"]["id"],
                ))

    def test_review_must_match_environment_and_reviewer(self):
        for field in ("missing", "state", "user", "id", "name", "conflict"):
            with self.subTest(field=field):
                identity, accepted, token, responses = self.fixtures("release")
                history = next(value for path, value in responses.items() if path.endswith("/approvals"))
                record = history[0]
                if field == "missing":
                    history.clear()
                elif field == "conflict":
                    history.append(record | {"state": "rejected"})
                elif field == "state":
                    record[field] = "pending"
                elif field == "user":
                    record[field] = {"type": "User", "id": -1}
                else:
                    record["environments"][0][field] = "other"
                with self.assertRaisesRegex(review.ReviewError, "review by a pinned reviewer|conflicting decision"):
                    self.verify(identity, accepted, token, responses)

    def test_rejects_self_approval_even_when_another_pinned_reviewer_is_available(self):
        for kind in ("release", "promotion"):
            with self.subTest(kind=kind):
                identity, accepted, token, responses = self.fixtures(kind)
                dispatcher = json.loads(accepted)["gate"]["actor_id"]
                history = next(record for path, record in responses.items() if path.endswith("/approvals"))
                history[0]["user"]["id"] = dispatcher
                environment = next(item for item in responses.values() if isinstance(item, dict)
                                   and "protection_rules" in item)
                environment["protection_rules"][0]["reviewers"].append(
                    {"type": "User", "reviewer": {"id": dispatcher}},
                )
                with github_review(lambda path, *_: responses[path],
                                   reviewer_ids=(FIXTURE_REVIEWER_ID, dispatcher)):
                    with self.assertRaisesRegex(review.ReviewError, "cannot approve their own run"):
                        review.verify_live_review(identity, accepted, read_token=token)

    def test_live_environment_must_prevent_self_review(self):
        for flag in (False, None, "true"):
            with self.subTest(flag=flag):
                identity, accepted, token, responses = self.fixtures("promotion")
                environment = next(item for item in responses.values() if isinstance(item, dict)
                                   and "protection_rules" in item)
                rule = environment["protection_rules"][0]
                if flag is None:
                    rule.pop("prevent_self_review")
                else:
                    rule["prevent_self_review"] = flag
                with self.assertRaisesRegex(review.ReviewError, "must prevent self-review"):
                    self.verify(identity, accepted, token, responses)

    def test_policy_must_allow_a_distinct_reviewer_for_every_dispatcher(self):
        _, accepted, token, responses = self.fixtures("release")
        dispatcher = json.loads(accepted)["gate"]["actor_id"]
        environment = next(item for item in responses.values() if isinstance(item, dict)
                           and "protection_rules" in item)
        environment["protection_rules"][0]["reviewers"][0]["reviewer"]["id"] = dispatcher
        with github_review(lambda path, *_: responses[path], reviewer_ids=(dispatcher,)):
            with self.assertRaisesRegex(review.ReviewError, "distinct pinned reviewer"):
                review.verify_protections("release", read_token=token)

    def test_requires_completed_first_attempt_and_exact_workflow(self):
        for field, value in (("head_sha", "b" * 40), ("path", ".github/workflows/another.yml"),
                             ("head_branch", "review"), ("display_title", "different request"),
                             ("status", "in_progress"), ("run_attempt", 2), ("head_repository", {}),
                             ("triggering_actor", {"id": -1})):
            with self.subTest(field=field):
                identity, accepted, token, responses = self.fixtures("promotion")
                run = next(item for path, item in responses.items() if path.endswith("/runs/123"))
                run[field] = value
                with self.assertRaisesRegex(review.ReviewError, "completed first attempt"):
                    self.verify(identity, accepted, token, responses)

    def test_rejects_changed_attempt_between_run_and_review(self):
        identity, accepted, token, responses = self.fixtures("release")

        def get(path, *_):
            if path.endswith("/approvals"):
                responses[path.removesuffix("/approvals")]["run_attempt"] = 2
            return responses[path]

        with github_review(get), self.assertRaisesRegex(review.ReviewError, "first attempt"):
            review.verify_live_review(identity, accepted, read_token=token)

    def test_requires_same_fresh_request_and_refuses_reruns_before_api_access(self):
        identity, accepted, token, _ = self.fixtures("release")
        with patch.object(review, "_get") as github:
            for candidate, body, error in (
                (identity, accepted + b" ", "exact OIDC-verified request"),
                (replace(identity, run_attempt=2), accepted, "fresh manual dispatch"),
                (replace(identity, expires_at=0), accepted, "expired before review verification"),
                (replace(identity, run_id=124), accepted, "does not match the release request"),
            ):
                with self.subTest(error=error), self.assertRaisesRegex(review.ReviewError, error):
                    review.verify_live_review(candidate, body, read_token=token)
            github.assert_not_called()

    def test_rejects_weakened_live_protections(self):
        for target, key, value, error in (
            ("required_pull_request_reviews", "required_approving_review_count", 0, "CODEOWNERS"),
            ("required_pull_request_reviews", "bypass_pull_request_allowances", {"users": [1]}, "without bypass"),
            ("required_status_checks", "checks", [{"context": "Validate source-free gate", "app_id": 2}], "pinned CI"),
            ("environment", "can_admins_bypass", True, "disable administrator bypass"),
            ("environment", "protection_rules", [], "pinned GitHub reviewers"),
            ("environment", "id", -1, "pinned name and ID"),
            ("branch_policies", "branch_policies", [{"name": "main", "type": "tag"}], "only from main"),
        ):
            with self.subTest(key=key):
                _, _, token, responses = self.fixtures("release")
                if target == "environment":
                    settings = next(item for path, item in responses.items() if "/environments/" in path
                                    and not path.endswith("/deployment-branch-policies"))
                elif target == "branch_policies":
                    settings = next(item for path, item in responses.items() if path.endswith("/deployment-branch-policies"))
                else:
                    settings = next(item[target] for path, item in responses.items() if path.endswith("/protection"))
                settings[key] = value
                with github_review(lambda path, *_: responses[path]):
                    with self.assertRaisesRegex(review.ReviewError, error):
                        review.verify_protections("release", read_token=token)

    def test_api_does_not_follow_redirects(self):
        with patch.object(review, "build_opener") as build:
            opener = build.return_value
            opener.open.side_effect = HTTPError("https://api.github.com/example", 302, "Found", {}, io.BytesIO(b""))
            with self.assertRaisesRegex(review.ReviewError, "HTTP 302"):
                review._get("/example", "fixture")
            request = opener.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://api.github.com/example")
            self.assertEqual(request.get_method(), "GET")
            opener.open.assert_called_once()
            redirect = build.call_args.args[1]
            self.assertIsNone(redirect.redirect_request(request, None, 302, "Found", {}, "https://example.test"))


if __name__ == "__main__":
    unittest.main()
