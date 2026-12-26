"""GitHub job responses for manual release and installation dispatches."""


def job(number, run, sha, name, labels, steps):
    return {
        "id": number, "run_id": run, "head_sha": sha, "run_attempt": 1, "name": name,
        "status": "completed", "conclusion": "success", "runner_id": 42,
        "labels": ["self-hosted", *labels],
        "steps": [{"name": item, "status": "completed", "conclusion": "success"} for item in steps],
    }


def build_jobs(run, sha):
    steps = ["Build", "Check public trust in the linked daemon", "Upload verified daemon"]
    jobs = [
        job(1, run, sha, "build (x86_64-apple-darwin)", ["macOS", "X64"],
            [*steps, "Verify Intel executable architectures"]),
        job(2, run, sha, "build (aarch64-apple-darwin)", ["macOS", "ARM64"], steps),
        job(3, run, sha, "build (aarch64-unknown-linux-musl)", ["Linux", "X64"], steps),
        job(4, run, sha, "build (x86_64-unknown-linux-musl)", ["Linux", "X64"],
            [*steps, "Verify the signed VM pack fixture", "Create SPDX dependency SBOM", "Upload SPDX dependency SBOM"]),
        dict(job(5, run, sha, "linux-runtime", [], []), conclusion="skipped", runner_id=None, labels=[]),
    ]
    return {"total_count": len(jobs), "jobs": jobs}


def install_jobs(run, sha):
    return {"total_count": 1, "jobs": [
        job(run + 100, run, sha, "qualify", ["Linux", "X64", "mitosu-clean-install-controller"],
            ["Verify clean installation, enrollment and reboot"]),
    ]}
