"""Validate the release qualification catalog approved with stable promotion."""

import hashlib
import re

from .job_evidence import EvidenceError
from .oidc import OidcError, SHA40, _json_object
from .request import canonical_json


CATALOG = "suite-qualification.json"
CATALOG_SCHEMA = "io.mitosu.release-qualification/v1"
MAX_CATALOG_BYTES = 64 * 1024
MAX_REPORT_BYTES = 512 * 1024
SHA512 = re.compile(r"[0-9a-f]{128}")

# Clean installs use their dedicated GitHub workflow receipts.
PLATFORMS = {"physical-ipad", "macos-arm64", "macos-x86-64", "linux-arm64", "linux-x86-64"}
SUITES = {
    "basic-notes-sync": set(),
    "hybrid-noise": {"linux-arm64", "linux-x86-64"},
    "ipad-cloud-access": {"physical-ipad"},
    "ipad-secrets": {"physical-ipad"},
    "ipad-workspace-sync": {"physical-ipad"},
    "mac-cloud-access": set(),
    "mac-linux-notes-sync": set(),
    "mls-terminal-shared-pty": {"physical-ipad"},
    "notes-client-3way-sync": set(),
    "notes-client-bidirectional-adds": set(),
    "notes-new-client-fullsync": set(),
    "returning-folder-sync": set(),
    "room-storage-sync": set(),
    "startup-backup": {"macos-arm64", "macos-x86-64"},
    "tui-cross-host-sync": set(),
    "tui-notes-parity": {"macos-arm64", "linux-arm64", "linux-x86-64"},
}


def approved_reports(data, promotion):
    """Return the exact private report filenames and digests approved for this release."""
    if hashlib.sha512(data).hexdigest() != promotion["qualification_sha512"]:
        raise EvidenceError("Suite qualification catalog differs from the reviewed promotion")
    try:
        document = _json_object(data)
    except OidcError as error:
        raise EvidenceError("Invalid suite qualification catalog") from error
    release_fields = {"version", "manifest_sha512", "bootstrap_sha512"}
    if (set(document) != {"schema", "suites", *release_fields}
            or document["schema"] != CATALOG_SCHEMA or canonical_json(document) != data
            or any(document[key] != promotion[key] for key in release_fields)):
        raise EvidenceError("Suite qualification must identify the approved release")
    results = document["suites"]
    if not isinstance(results, dict) or results.keys() != SUITES.keys():
        raise EvidenceError("Expected exactly the sixteen signed suite qualification reports")
    reports = {}
    digests = set()
    for suite, required in SUITES.items():
        result = results[suite]
        if not isinstance(result, dict) or set(result) != {
            "source_sha", "report_sha512", "mode", "passed", "failed", "skipped", "platforms",
        }:
            raise EvidenceError(f"Invalid qualification record for {suite}")
        source = result["source_sha"]
        digest = result["report_sha512"]
        platforms = result["platforms"]
        if (not isinstance(source, str) or not SHA40.fullmatch(source) or source == "0" * 40
                or not isinstance(digest, str) or not SHA512.fullmatch(digest) or digest == "0" * 128
                or digest in digests or result["mode"] != "signed-release"
                or type(result["passed"]) is not int or result["passed"] <= 0
                or any(type(result[key]) is not int or result[key] != 0 for key in ("failed", "skipped"))
                or not isinstance(platforms, list) or not platforms
                or any(not isinstance(platform, str) or platform not in PLATFORMS for platform in platforms)
                or len(platforms) != len(set(platforms)) or not required.issubset(platforms)):
            raise EvidenceError(f"Incomplete signed qualification for {suite}")
        digests.add(digest)
        reports[f"qualification-{suite}.json"] = digest
    return reports
