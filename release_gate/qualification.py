"""Validate the release qualification catalog approved with stable promotion."""

import hashlib
import re

from .job_evidence import EvidenceError
from .oidc import OidcError, SHA40, _json_object
from .request import canonical_json


CATALOG = "suite-qualification.json"
CATALOG_SCHEMA = "io.mitosu.release-qualification/v1"
REPORT_SCHEMA = "io.mitosu.release-qualification-report/v1"
MAX_CATALOG_BYTES = 64 * 1024
MAX_REPORT_BYTES = 512 * 1024
SHA512 = re.compile(r"[0-9a-f]{128}")
RELEASE_FIELDS = ("version", "manifest_sha512", "bootstrap_sha512")
RESULT_FIELDS = ("source_sha", "mode", "passed", "failed", "skipped", "platforms")

# Clean installs use their dedicated GitHub workflow receipts.
IPAD = frozenset({"physical-ipad"})
MACOS = frozenset({"macos-arm64", "macos-x86-64"})
LINUX = frozenset({"linux-arm64", "linux-x86-64"})
PLATFORMS = IPAD | MACOS | LINUX

# Each group requires at least one observed platform.
SUITES = {
    "basic-notes-sync": (MACOS,),
    "hybrid-noise": ({"linux-arm64"}, {"linux-x86-64"}),
    "ipad-cloud-access": (IPAD,),
    "ipad-secrets": (IPAD,),
    "ipad-workspace-sync": (IPAD,),
    "mac-cloud-access": (MACOS,),
    "mac-linux-notes-sync": (MACOS, LINUX),
    "mls-terminal-shared-pty": (MACOS, LINUX, IPAD),
    "notes-client-3way-sync": (MACOS, LINUX),
    "notes-client-bidirectional-adds": (MACOS, LINUX),
    "notes-new-client-fullsync": (MACOS,),
    "returning-folder-sync": (MACOS, LINUX),
    "room-storage-sync": (MACOS, LINUX),
    "startup-backup": ({"macos-arm64"}, {"macos-x86-64"}),
    "tui-cross-host-sync": (MACOS, LINUX),
    "tui-notes-parity": ({"macos-arm64"}, {"linux-arm64"}, {"linux-x86-64"}),
}


def approved_reports(data, promotion):
    """Return the reviewed result and report digest for each required suite."""
    if hashlib.sha512(data).hexdigest() != promotion["qualification_sha512"]:
        raise EvidenceError("Suite qualification catalog differs from the reviewed promotion")
    try:
        document = _json_object(data)
    except OidcError as error:
        raise EvidenceError("Invalid suite qualification catalog") from error
    if (set(document) != {"schema", "suites", *RELEASE_FIELDS}
            or document["schema"] != CATALOG_SCHEMA or canonical_json(document) != data
            or any(document[key] != promotion[key] for key in RELEASE_FIELDS)):
        raise EvidenceError("Suite qualification must identify the approved release")
    results = document["suites"]
    if not isinstance(results, dict) or results.keys() != SUITES.keys():
        raise EvidenceError("Expected exactly the sixteen signed suite qualification reports")
    reports = {}
    digests = set()
    for suite, requirements in SUITES.items():
        result = results[suite]
        if not isinstance(result, dict) or set(result) != {"report_sha512", *RESULT_FIELDS}:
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
                or len(platforms) != len(set(platforms))
                or any(group.isdisjoint(platforms) for group in requirements)):
            raise EvidenceError(f"Incomplete signed qualification for {suite}")
        digests.add(digest)
        reports[suite] = result
    return reports


def verify_report(data, suite, result, promotion):
    """Match a signed-suite summary to the reviewed release and result."""
    if hashlib.sha512(data).hexdigest() != result["report_sha512"]:
        raise EvidenceError(f"Suite qualification report differs from the review: {suite}")
    try:
        document = _json_object(data)
    except OidcError as error:
        raise EvidenceError(f"Invalid qualification report JSON: {suite}") from error
    expected = {
        "schema": REPORT_SCHEMA,
        "suite": suite,
        **{field: promotion[field] for field in RELEASE_FIELDS},
        **{field: result[field] for field in RESULT_FIELDS},
    }
    for field, value in expected.items():
        observed = document.get(field)
        if type(observed) is not type(value) or observed != value:
            raise EvidenceError(f"Suite qualification report disagrees with the reviewed {field}: {suite}")
