"""Require GitHub's recorded review and live protections before consumption."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from http.client import HTTPException
import json
import re
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .oidc import MAX_REQUEST_BYTES, POLICY, OidcError, VerifiedOidc, _json_object, _unique_fields


API_HOST = "api.github.com"
API_VERSION = "2026-03-10"
MAX_RESPONSE_BYTES = 256 * 1024


class ReviewError(ValueError):
    """The controller could not establish a required release review."""


@dataclass(frozen=True, slots=True)
class ReviewedApproval:
    """Verified workflow identity with an optional recorded GitHub review."""

    identity: VerifiedOidc
    environment_id: int
    reviewer_id: int | None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, status, message, headers, url):
        return None


def _get(path, token, expected_type=dict):
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,1024}", token):
        raise ReviewError("A GitHub REST read credential is required")
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": API_VERSION,
    }
    request = Request("https://" + API_HOST + path, headers=headers)
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            if response.status != 200:
                raise ReviewError(f"GitHub release review API returned HTTP {response.status}")
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as error:
        error.close()
        raise ReviewError(f"GitHub release review API returned HTTP {error.code}") from None
    except (OSError, HTTPException):
        raise ReviewError("Could not retrieve GitHub release review data") from None
    if not 1 <= len(body) <= MAX_RESPONSE_BYTES:
        raise ReviewError("Invalid GitHub release review response size")
    try:
        value = json.loads(body, object_pairs_hook=_unique_fields)
    except (UnicodeError, RecursionError, ValueError):
        raise ReviewError("Invalid GitHub release review JSON") from None
    if not isinstance(value, expected_type):
        raise ReviewError("Unexpected GitHub release review response")
    return value


def _object(value):
    return value if isinstance(value, dict) else {}


def _objects(value):
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    return []


def _id(value, expected):
    return type(value) is int and str(value) == str(expected)


def _policy(kind):
    policy = _json_object(POLICY.read_bytes())
    if not isinstance(kind, str) or kind not in policy["authorizations"]:
        raise ReviewError("Unknown release authorization kind")
    if policy.get("review_mode", "independent") not in ("independent", "operator"):
        raise ReviewError("Unknown release review mode")
    return policy, policy["authorizations"][kind]


def _repository_matches(repository, policy):
    repository = _object(repository)
    return (
        repository.get("full_name") == policy["gate_repository"]
        and _id(repository.get("id"), policy["gate_repository_id"])
        and _id(_object(repository.get("owner")).get("id"), policy["gate_repository_owner_id"])
    )


def _check_protections(policy, rule, token):
    base = "/repos/" + policy["gate_repository"]
    branch = policy["ref"].removeprefix("refs/heads/")
    branch_path = f"{base}/branches/{quote(branch, safe='')}"
    environment_path = f"{base}/environments/{quote(rule['environment'], safe='')}"

    repository = _get(base, token)
    if not _repository_matches(repository, policy) or repository.get("visibility") != policy["gate_repository_visibility"]:
        raise ReviewError("GitHub gate repository does not match the pinned identity")

    branch_status = _get(branch_path, token)
    protection = _get(f"{branch_path}/protection", token)
    issues = []
    if (branch_status.get("name") != branch or branch_status.get("protected") is not True
            or _object(protection.get("enforce_admins")).get("enabled") is not True
            or _object(protection.get("allow_force_pushes")).get("enabled") is not False
            or _object(protection.get("allow_deletions")).get("enabled") is not False):
        issues.append("main must protect administrators and prohibit force pushes and deletion")
    checks = _object(protection.get("required_status_checks"))
    required_check = policy["required_status_check"]
    if checks.get("strict") is not True or not any(
        check.get("context") == required_check["context"]
        and _id(check.get("app_id"), required_check["app_id"])
        for check in _objects(checks.get("checks"))
    ):
        issues.append("main must require the pinned CI check and an up-to-date branch")
    independent = policy.get("review_mode", "independent") == "independent"
    reviews = _object(protection.get("required_pull_request_reviews"))
    count = reviews.get("required_approving_review_count")
    if independent and (type(count) is not int or count < 1 or reviews.get("require_code_owner_reviews") is not True
            or reviews.get("dismiss_stale_reviews") is not True
            or any(_object(reviews.get("bypass_pull_request_allowances")).values())):
        issues.append("main must require current pull-request and CODEOWNERS approval without bypass")

    environment = _get(environment_path, token)
    branches = _get(f"{environment_path}/deployment-branch-policies", token)
    if environment.get("name") != rule["environment"] or not _id(environment.get("id"), rule["environment_id"]):
        issues.append("the approval environment must match its pinned name and ID")
    if environment.get("can_admins_bypass") is not False:
        issues.append("the approval environment must disable administrator bypass")
    rules = _objects(environment.get("protection_rules"))
    reviewer_rules = [entry for entry in rules if entry.get("type") == "required_reviewers"]
    reviewer_rule = reviewer_rules[0] if len(reviewer_rules) == 1 else {}
    if independent:
        if reviewer_rule.get("prevent_self_review") is not True:
            issues.append("the approval environment must prevent self-review")
        reviewers = _objects(reviewer_rule.get("reviewers"))
        allowed = policy["allowed_reviewer_ids"]
        if any(not set(allowed).difference({actor}) for actor in policy["allowed_actor_ids"]):
            issues.append("every permitted dispatcher must have a distinct pinned reviewer")
        reviewer_ids = [_object(entry.get("reviewer")).get("id") for entry in reviewers if entry.get("type") == "User"]
        if (len(reviewers) != len(allowed) or any(type(value) is not int for value in reviewer_ids)
                or sorted(map(str, reviewer_ids)) != sorted(allowed)):
            issues.append("the approval environment must require the pinned GitHub reviewers")
    elif reviewer_rules:
        issues.append("operator mode requires an environment without mandatory reviewers")
    scope = _object(environment.get("deployment_branch_policy"))
    policies = _objects(branches.get("branch_policies"))
    if (scope.get("protected_branches") is not False or scope.get("custom_branch_policies") is not True
            or branches.get("total_count") != 1 or len(policies) != 1
            or policies[0].get("type") != "branch" or policies[0].get("name") != branch):
        issues.append("the approval environment must allow deployments only from main")
    if issues:
        raise ReviewError("; ".join(issues))
    return base, branch


def verify_protections(kind: str, *, read_token: str) -> None:
    """Check the live gate repository, classic branch rule and approval environment."""
    policy, rule = _policy(kind)
    _check_protections(policy, rule, read_token)


def _check_run(run, approval, request, policy, rule, branch):
    gate = request["gate"]
    path = rule["workflow_ref"].removeprefix(policy["gate_repository"] + "/").split("@", 1)[0]
    title = f"{rule['run_title']} {request[approval.kind]['version']} / {approval.request_id}"
    expected = {
        "event": policy["event_name"],
        "head_branch": branch,
        "head_sha": gate["workflow_sha"],
        "display_title": title,
        "status": "completed",
        "conclusion": "success",
    }
    if (not _id(run.get("id"), approval.run_id) or not _id(run.get("run_attempt"), 1)
            or run.get("path") not in (path, f"{path}@{branch}", f"{path}@{policy['ref']}")
            or not _repository_matches(run.get("repository"), policy)
            or not _repository_matches(run.get("head_repository"), policy)
            or any(run.get(field) != value for field, value in expected.items())
            or any(not _id(_object(run.get(field)).get("id"), gate["actor_id"])
                   for field in ("actor", "triggering_actor"))):
        raise ReviewError("GitHub run does not match the completed first attempt of the approved workflow")


def _reviewer(history, policy, rule, dispatcher_id):
    independent = policy.get("review_mode", "independent") == "independent"
    if not independent and str(dispatcher_id) not in policy["allowed_actor_ids"]:
        raise ReviewError("The dispatcher is outside the pinned operator policy")
    approved = set()
    for review in _objects(history):
        if not any(
            env.get("name") == rule["environment"] and _id(env.get("id"), rule["environment_id"])
            for env in _objects(review.get("environments"))
        ):
            continue
        if review.get("state") != policy["required_review_state"]:
            raise ReviewError("GitHub records a conflicting decision for the approval environment")
        user = _object(review.get("user"))
        reviewer_id = user.get("id")
        if independent and user.get("type") == "User" and _id(reviewer_id, dispatcher_id):
            raise ReviewError("The workflow dispatcher cannot approve their own run")
        if user.get("type") == "User" and type(reviewer_id) is int and str(reviewer_id) in policy["allowed_reviewer_ids"]:
            approved.add(reviewer_id)
    if not independent and not approved:
        return None
    if len(approved) != 1:
        raise ReviewError("GitHub does not record one approved review by a pinned reviewer")
    return approved.pop()


def verify_live_review(
    approval: VerifiedOidc,
    accepted_request: bytes,
    *,
    read_token: str,
) -> ReviewedApproval:
    """Bind a recorded review to the exact, currently protected approval run."""
    if (not isinstance(approval, VerifiedOidc) or not 1 <= len(accepted_request) <= MAX_REQUEST_BYTES
            or hashlib.sha512(accepted_request).hexdigest() != approval.request_sha512):
        raise ReviewError("The review requires the exact OIDC-verified request")
    if type(approval.run_id) is not int or approval.run_id <= 0:
        raise ReviewError("Invalid approved GitHub run ID")
    if type(approval.run_attempt) is not int or approval.run_attempt != 1:
        raise ReviewError("Approval reruns require a fresh manual dispatch")
    if approval.expires_at <= int(time.time()):
        raise ReviewError("The approval expired before review verification")
    try:
        request = _json_object(accepted_request)
        policy, rule = _policy(approval.kind)
    except OidcError:
        raise ReviewError("Invalid release review input") from None
    operation = _object(request.get(approval.kind))
    gate = _object(request.get("gate"))
    if (request.get("kind") != approval.kind or not isinstance(operation.get("version"), str)
            or not _id(gate.get("run_id"), approval.run_id) or not _id(gate.get("run_attempt"), approval.run_attempt)
            or _object(request.get("controller")).get("request_id") != approval.request_id):
        raise ReviewError("The approved GitHub run does not match the release request")
    base, branch = _check_protections(policy, rule, read_token)
    run_path = f"{base}/actions/runs/{approval.run_id}"
    _check_run(_get(run_path, read_token), approval, request, policy, rule, branch)
    reviewer = _reviewer(
        _get(f"{run_path}/approvals", read_token, list), policy, rule, gate["actor_id"],
    )
    _check_run(_get(run_path, read_token), approval, request, policy, rule, branch)
    if approval.expires_at <= int(time.time()):
        raise ReviewError("The approval expired while verifying its review")
    return ReviewedApproval(approval, rule["environment_id"], reviewer)
