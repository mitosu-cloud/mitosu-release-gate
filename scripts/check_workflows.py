#!/usr/bin/env python3
"""Fail closed if a workflow weakens the public release-gate boundary."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from release_gate.envelope import ENVELOPE_SCHEMA
from release_gate.request import AUDIENCE_PREFIX


WORKFLOW_DIRECTORY = ROOT / ".github" / "workflows"
APPROVAL_WORKFLOWS = {
    "authorize-release.yml": "agent-release-approve",
    "authorize-promotion.yml": "agent-release-promote",
}
EXPECTED_WORKFLOWS = set(APPROVAL_WORKFLOWS) | {"ci.yml"}
PINNED_ACTION = re.compile(r"^[0-9a-f]{40}$")


def fail(message: str) -> None:
    print(f"release-gate invariant failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def action_references(text: str) -> list[str]:
    return re.findall(r"^\s*-?\s*uses:\s*([^#\s]+)", text, flags=re.MULTILINE)


def check_pinned_actions(name: str, text: str) -> None:
    for reference in action_references(text):
        if "@" not in reference:
            fail(f"{name} has an action without a ref: {reference}")
        action, revision = reference.rsplit("@", 1)
        if action.startswith("./"):
            continue
        if not PINNED_ACTION.fullmatch(revision):
            fail(f"{name} action is not pinned to a full commit: {reference}")


def check_approval_workflow(name: str, environment: str, text: str) -> None:
    forbidden = (
        "pull_request:",
        "pull_request_target:",
        "schedule:",
        "repository_dispatch:",
        "secrets.",
        "ubuntu-latest",
        "oidc.jwt",
    )
    for value in forbidden:
        if value in text:
            fail(f"{name} contains forbidden approval-runner text: {value}")
    required = (
        "workflow_dispatch:",
        "id-token: write",
        "contents: read",
        f"environment: {environment}",
        "group: release-approval",
        "mitosu-release-gate",
        "persist-credentials: false",
        "inputs.controller_request_id",
        "seal_oidc_authorization.py",
        "MITOSU_RELEASE_RECIPIENT_CA_B64: ${{ vars.MITOSU_RELEASE_RECIPIENT_CA_B64 }}",
        "authorization/authorization.cms",
        "retention-days: 1",
    )
    if name == "authorize-release.yml":
        required += (
            "MITOSU_TRUST_SHA512: ${{ inputs.trust_sha512 }}",
            '--trust-sha512 "$MITOSU_TRUST_SHA512"',
        )
    if name == "authorize-promotion.yml":
        required += (
            "MITOSU_QUALIFICATION_SHA512: ${{ inputs.qualification_sha512 }}",
            '--qualification-sha512 "$MITOSU_QUALIFICATION_SHA512"',
        )
    for value in required:
        if value not in text:
            fail(f"{name} is missing required boundary: {value}")


def check_ci_workflow(text: str) -> None:
    required = (
        "pull_request:",
        "contents: read",
        "group: public-gate-ci",
        "labels: [self-hosted, Linux, mitosu-public-gate-ci]",
    )
    for value in required:
        if value not in text:
            fail(f"ci.yml is missing: {value}")
    for value in ("id-token: write", "release-approval", "mitosu-release-gate", "secrets."):
        if value in text:
            fail(f"ci.yml reaches a privileged boundary: {value}")


def check_encryption_policy(policy: dict) -> None:
    expected = {
        "format": "CMS AuthEnvelopedData DER with AES-256-GCM",
        "envelope_schema": ENVELOPE_SCHEMA,
        "recipient": "ML-KEM-1024",
        "recipient_authority": "ML-DSA-87",
        "recipient_authority_variable": "MITOSU_RELEASE_RECIPIENT_CA_B64",
        "kdf": "HKDF-SHA256",
        "key_wrap": "AES-256-WRAP",
        "certificate_is_one_time": True,
        "certificate_serial": "controller_request_id",
        "certificate_subject": "CN=Mitosu {kind}",
        "maximum_certificate_lifetime_seconds": 86400,
        "private_key_must_not_leave_controller": True,
    }
    if policy.get("controller_encryption") != expected:
        fail("published approval policy differs from the implemented CMS profile")


def main() -> None:
    actual = {path.name for path in WORKFLOW_DIRECTORY.glob("*.yml")}
    if actual != EXPECTED_WORKFLOWS:
        fail(f"unexpected workflow set: {sorted(actual)}")

    for name in sorted(actual):
        text = (WORKFLOW_DIRECTORY / name).read_text(encoding="utf-8")
        check_pinned_actions(name, text)
        if name in APPROVAL_WORKFLOWS:
            check_approval_workflow(name, APPROVAL_WORKFLOWS[name], text)
        else:
            check_ci_workflow(text)

    policy = json.loads((ROOT / "policy" / "release-gate-v2.json").read_text(encoding="utf-8"))
    if not re.fullmatch(r"[1-9][0-9]*", policy.get("gate_repository_owner_id", "")):
        fail("policy requires the immutable GitHub repository owner ID")
    check_encryption_policy(policy)
    environment_ids = set()
    for name, environment in APPROVAL_WORKFLOWS.items():
        kind = name.removeprefix("authorize-").removesuffix(".yml")
        expected_ref = f'{policy["gate_repository"]}/.github/workflows/{name}@{policy["ref"]}'
        rule = policy["authorizations"][kind]
        if rule["workflow_ref"] != expected_ref or rule["environment"] != environment:
            fail(f"policy does not bind {name} to {environment}")
        if rule.get("audience_prefix") != f"{AUDIENCE_PREFIX}:{kind}:sha512:":
            fail(f"policy audience differs from the request for {kind}")
        environment_id = rule.get("environment_id")
        if type(environment_id) is not int or environment_id <= 0 or environment_id in environment_ids:
            fail(f"policy requires a distinct GitHub environment ID for {name}")
        environment_ids.add(environment_id)
        title = rule.get("run_title")
        expected_title = f"run-name: {title} " + "${{ inputs.version }} / ${{ inputs.controller_request_id }}"
        if not isinstance(title, str) or not title or expected_title not in (WORKFLOW_DIRECTORY / name).read_text().splitlines():
            fail(f"policy does not bind the dispatch title for {name}")

    print("release-gate workflow invariants passed")


if __name__ == "__main__":
    main()
