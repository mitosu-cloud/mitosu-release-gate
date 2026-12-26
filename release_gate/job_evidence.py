"""Verify first-attempt job assignments before trusting private workflow artifacts."""


class EvidenceError(ValueError):
    """A private workflow did not provide the evidence required for approval."""


JOBS_PATH = "/attempts/1/jobs?per_page=100"
BUILD_STEPS = {"Build", "Check public trust in the linked daemon", "Upload verified daemon"}
BUILD_JOBS = {
    "build (aarch64-unknown-linux-musl)": ({"self-hosted", "Linux", "X64"}, BUILD_STEPS),
    "build (x86_64-unknown-linux-musl)": (
        {"self-hosted", "Linux", "X64"},
        BUILD_STEPS | {"Verify the signed VM pack fixture", "Create SPDX dependency SBOM", "Upload SPDX dependency SBOM"},
    ),
    "build (aarch64-apple-darwin)": ({"self-hosted", "macOS", "ARM64"}, BUILD_STEPS),
    "build (x86_64-apple-darwin)": (
        {"self-hosted", "macOS", "X64"}, BUILD_STEPS | {"Verify Intel executable architectures"},
    ),
}
INSTALL_JOBS = {
    "qualify": ({"self-hosted", "Linux", "X64", "mitosu-clean-install-controller"},
                {"Verify clean installation, enrollment and reboot"}),
}


def _positive(value):
    return type(value) is int and value > 0


def check_jobs(records, run_id, source, policy):
    """Recheck the minimal records retained in a private approval snapshot."""
    if not isinstance(records, list) or len(records) != len(policy):
        raise EvidenceError("Expected the complete set of self-hosted jobs")
    remaining = set(policy)
    ids = set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {
            "id", "name", "runner_id", "run_id", "run_attempt", "head_sha", "labels", "steps",
        }:
            raise EvidenceError("Invalid self-hosted job record")
        name = record["name"]
        if (not isinstance(name, str) or name not in remaining
                or not _positive(record["id"]) or record["id"] in ids or not _positive(record["runner_id"])
                or not _positive(record["run_id"]) or record["run_id"] != run_id
                or not _positive(record["run_attempt"]) or record["run_attempt"] != 1
                or record["head_sha"] != source):
            raise EvidenceError("Unverified self-hosted job assignment for the approved run")
        labels, steps = policy[name]
        if record["labels"] != sorted(labels) or record["steps"] != sorted(steps):
            raise EvidenceError("Expected the approved self-hosted runner labels and verification steps")
        remaining.remove(name)
        ids.add(record["id"])
    return ids


def verified_jobs(response, run_id, source, policy):
    """Return assigned job IDs and successful required steps without retaining worker names."""
    if not isinstance(response, dict):
        raise EvidenceError("Missing private workflow job list")
    jobs = response.get("jobs")
    total = response.get("total_count")
    if not isinstance(jobs, list) or not _positive(total) or total != len(jobs) or total > len(policy) + 1:
        raise EvidenceError("Incomplete private workflow job list")
    records = []
    seen = set()
    for job in jobs:
        if (not isinstance(job, dict) or not _positive(job.get("id")) or job["id"] in seen
                or not _positive(job.get("run_id")) or job["run_id"] != run_id
                or not _positive(job.get("run_attempt")) or job["run_attempt"] != 1
                or job.get("head_sha") != source or job.get("status") != "completed"):
            raise EvidenceError("Unexpected private workflow job identity or status")
        seen.add(job["id"])
        name = job.get("name")
        labels, steps = job.get("labels"), job.get("steps")
        # A release dispatch skips the mutually exclusive runtime qualification workflow.
        if (policy is BUILD_JOBS and name == "linux-runtime" and job.get("conclusion") == "skipped"
                and labels == [] and steps == [] and all(job.get(field) is None for field in (
                    "runner_id", "runner_name", "runner_group_id", "runner_group_name"))):
            continue
        if (not isinstance(name, str) or name not in policy or job.get("conclusion") != "success"
                or not isinstance(labels, list) or not all(isinstance(label, str) for label in labels)
                or not isinstance(steps, list) or not all(isinstance(step, dict)
                                                          and isinstance(step.get("name"), str) for step in steps)):
            raise EvidenceError("Unexpected or unsuccessful self-hosted job")
        required = policy[name][1]
        checks = []
        for step in steps:
            if step["name"] in required:
                if step.get("status") != "completed" or step.get("conclusion") != "success":
                    raise EvidenceError("A required self-hosted verification step did not succeed")
                checks.append(step["name"])
        records.append({field: job.get(field) for field in (
            "id", "name", "runner_id", "run_id", "run_attempt", "head_sha",
        )} | {"labels": sorted(labels), "steps": sorted(checks)})
    check_jobs(records, run_id, source, policy)
    return sorted(records, key=lambda record: record["name"])
