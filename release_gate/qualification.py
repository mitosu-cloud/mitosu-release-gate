"""Validate the release qualification catalog approved with stable promotion."""

import hashlib
import re

from .job_evidence import EvidenceError
from .oidc import OidcError, SHA40, _json_object
from .request import canonical_json


CATALOG = "suite-qualification.json"
CATALOG_SCHEMA = "io.mitosu.release-qualification/v2"
TESTFLIGHT_RECEIPT = "testflight-release.json"
MAX_TESTFLIGHT_RECEIPT_BYTES = 8192
IPAD_BUNDLE = "io.mitosu.app.ipad"
REPORT_SCHEMA = "io.mitosu.release-qualification-report/v2"
MAX_CATALOG_BYTES = 64 * 1024
MAX_REPORT_BYTES = 512 * 1024
SHA512 = re.compile(r"[0-9a-f]{128}")
DELIVERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TESTFLIGHT_ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z-]{0,127}")
BUILD_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+){0,2}")
RELEASE_FIELDS = ("version", "manifest_sha512", "bootstrap_sha512")
RESULT_FIELDS = ("source_sha", "mode", "passed", "failed", "skipped", "platforms")

# Clean installs use their dedicated GitHub workflow receipts.
IPAD = frozenset({"physical-ipad"})
MACOS = frozenset({"macos-arm64", "macos-x86-64"})
LINUX = frozenset({"linux-arm64", "linux-x86-64"})
PLATFORMS = IPAD | MACOS | LINUX
CLOUD_ACCESS = {"mac-cloud-access", "ipad-cloud-access"}
CLOUD_TLS = {"protocol": "TLSv1_3", "group": "X25519MLKEM768",
             "signer": "ML_DSA_87", "cipher": "TLS13_AES_256_GCM_SHA384"}
LINUX_TERMINAL_TARGETS = {"linux-arm64": "aarch64-unknown-linux-gnu",
                          "linux-x86-64": "x86_64-unknown-linux-gnu"}
RUNNER_PLATFORMS = {"linux-arm64": "aarch64", "linux-x86-64": "x86_64"}
RUNNER_REPORT_SCHEMA = "io.mitosu.hybrid-noise-runner/v1"
RUNNER_TRANSPORT = "Noise_NKpsk0+hfs_25519+MLKEM1024_ChaChaPoly_BLAKE2s"
STARTUP_REPORT_SCHEMA = "io.mitosu.startup-backup-distribution/v1"
STARTUP_ARCHITECTURES = {"macos-arm64": "arm64", "macos-x86-64": "x86_64"}
STARTUP_WORKLOAD_BYTES = 4 * 1024 ** 3
STARTUP_XCTEST = {"result": "Passed", "totalTestCount": 3, "passedTests": 3, "failedTests": 0, "skippedTests": 0}
STARTUP_CHECKS = {
    "local_edit_during_backup", "completed_status", "status_dismissed",
    "integrity_failure", "sync_paused_notice", "retry_completed",
    "interrupted_during_backup", "fresh_launch_completed",
}
MAC_RELEASE_TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-build\.[0-9]+(?:\.[0-9]+){0,2}")
SHARED_TERMINAL_SCHEMA = "io.mitosu.shared-terminal-distribution/v1"
SHARED_TERMINAL_CHECKS = 28
SHARED_TERMINAL_CIPHERSUITE = "MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87"
SHARED_TERMINAL_LAUNCHES = {
    "daemon", "terminal", "reconnected_terminal", "mac_1", "ipad_1", "ipad_2", "ipad_3",
}

# Each group requires at least one observed platform.
SUITES = {
    "basic-notes-sync": (MACOS,),
    "hybrid-noise": ({"linux-arm64"}, {"linux-x86-64"}),
    "ipad-cloud-access": (IPAD, MACOS, LINUX),
    "ipad-secrets": (IPAD,),
    "ipad-workspace-sync": (IPAD,),
    "mac-cloud-access": (MACOS, LINUX),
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


def _sha512(value):
    return isinstance(value, str) and SHA512.fullmatch(value) is not None and value != "0" * 128


def approved_reports(data, promotion):
    """Return the approved suite records and TestFlight receipt digest."""
    if hashlib.sha512(data).hexdigest() != promotion["qualification_sha512"]:
        raise EvidenceError("Suite qualification catalog differs from the reviewed promotion")
    try:
        document = _json_object(data)
    except OidcError as error:
        raise EvidenceError("Invalid suite qualification catalog") from error
    if (set(document) != {"schema", "suites", "ipad_delivery_sha512", *RELEASE_FIELDS}
            or document["schema"] != CATALOG_SCHEMA or canonical_json(document) != data
            or any(document[key] != promotion[key] for key in RELEASE_FIELDS)):
        raise EvidenceError("Suite qualification must identify the approved release")
    delivery = document["ipad_delivery_sha512"]
    if not _sha512(delivery):
        raise EvidenceError("Expected the reviewed TestFlight delivery receipt digest")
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
                or not _sha512(digest)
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
    return reports, delivery


def verify_testflight_receipt(data, approved_sha512):
    """Identify the TestFlight build from the reviewed publication's receipt."""
    if hashlib.sha512(data).hexdigest() != approved_sha512:
        raise EvidenceError("TestFlight delivery receipt differs from the review")
    try:
        receipt = _json_object(data)
    except OidcError as error:
        raise EvidenceError("Invalid TestFlight delivery receipt JSON") from error
    info = receipt.get("build_info")
    app_id, build_id, group_id = (receipt.get(key) for key in ("app_id", "build_id", "group_id"))
    delivery_id = receipt.get("delivery_id")
    if (type(receipt.get("schema")) is not int or receipt["schema"] != 1
            or not isinstance(app_id, str) or not re.fullmatch(r"[0-9]{1,20}", app_id)
            or any(not isinstance(value, str) or not TESTFLIGHT_ID.fullmatch(value) for value in (build_id, group_id))
            or not isinstance(delivery_id, str) or not DELIVERY_ID.fullmatch(delivery_id)
            or not _sha512(receipt.get("release_proof_sha512"))
            or receipt.get("processing_state") != "VALID"
            or receipt.get("internal_build_state") not in ("READY_FOR_BETA_TESTING", "IN_BETA_TESTING")
            or receipt.get("group_assignment") != "verified"
            or receipt.get("url") != f"https://appstoreconnect.apple.com/apps/{app_id}/testflight/ios/{build_id}"
            or not isinstance(info, dict)
            or not isinstance(info.get("version"), str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", info["version"])
            or not isinstance(info.get("build_number"), str) or not BUILD_NUMBER.fullmatch(info["build_number"])):
        raise EvidenceError("Expected a processed TestFlight delivery to the reviewed internal group")
    return {
        "distribution": "testflight",
        "bundle_id": IPAD_BUNDLE,
        "build_id": build_id,
        "version": info["version"],
        "build_number": info["build_number"],
        "delivery_sha512": approved_sha512,
        "release_proof_sha512": receipt["release_proof_sha512"],
    }


def _check_cloud_access(result, suite, platforms, ipad):
    problem = f"Missing or inconsistent signed cloud access evidence: {suite}"
    if not isinstance(result, dict):
        raise EvidenceError(problem)
    physical = suite == "ipad-cloud-access"
    expected = {"wire_suite": "0x0022", "enrolled_signer": True, "rooms": 4, "app_rooms": 5,
                "same_nodes_after_restart": True}
    if any(type(result.get(key)) is not type(value) or result[key] != value for key, value in expected.items()):
        raise EvidenceError(problem)
    roles = {"mac", "mac_restart", "linux", "mac_app", "mac_app_relaunch", "linux_terminal"}
    if physical:
        roles.add("ipad_app")
        if result.get("ipad_release") != {key: value for key, value in ipad.items() if key != "distribution"}:
            raise EvidenceError(problem)
    try:
        mac = result["mac_release"]
        terminal = result["terminal_proof"]
        files = terminal["files"]
        linux = files["linux"]
        executable = linux["executable"]
        tls = result["managed_tls"]
        connections = tls["connections"]
        image = result["terminal_image_id"]
        nodes = result["distinct_nodes"]
        linux_targets = {LINUX_TERMINAL_TARGETS[item] for item in platforms if item in LINUX}
        if (mac["bundle_id"] != "io.mitosu.app" or not SHA40.fullmatch(mac["source_commit"])
                or not _sha512(mac["manifest_sha512"]) or not _sha512(mac["binary_sha512"])
                or terminal["mode"] != "signed-terminal" or set(files) != {"linux"}
                or linux_targets != {linux["target"]} or not _sha512(terminal["approval_sha512"])
                or not _sha512(linux["manifest_sha512"]) or not _sha512(linux["signature_sha512"])
                or not _sha512(executable["sha512"]) or type(executable["size"]) is not int
                or executable["size"] < 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
                or type(nodes) is not int or nodes < (15 if physical else 10)
                or tls["profile"] != CLOUD_TLS or not roles <= set(connections)):
            raise EvidenceError(problem)
        for role in roles:
            counts = connections[role]
            if set(counts) != {"coordinator", "relay"} or any(type(n) is not int or n < 1 for n in counts.values()):
                raise EvidenceError(problem)
    except (KeyError, AttributeError, TypeError) as error:
        raise EvidenceError(problem) from error


def _check_runner_reports(reports):
    problem = "Missing or inconsistent signed runner evidence: hybrid-noise"
    if not isinstance(reports, dict) or reports.keys() != RUNNER_PLATFORMS.keys():
        raise EvidenceError(problem)
    shared_inputs = set()
    sha256_digests = set()
    sha512_digests = set()
    for platform, architecture in RUNNER_PLATFORMS.items():
        report = reports[platform]
        if not isinstance(report, dict):
            raise EvidenceError(problem)
        index = report.get("image_index_digest")
        sha256 = report.get("executable_sha256")
        sha512 = report.get("executable_sha512")
        lock = report.get("lock_sha512")
        descriptor = report.get("descriptor_sha512")
        trips = report.get("encrypted_round_trips")
        if (report.get("schema") != RUNNER_REPORT_SCHEMA or report.get("platform") != f"linux/{architecture}"
                or report.get("architecture") != architecture or report.get("transport") != RUNNER_TRANSPORT
                or type(trips) is not int or trips < 260
                or report.get("rejected_mismatches") != ["psk", "identity", "channel"]
                or not isinstance(index, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", index)
                or index == "sha256:" + "0" * 64
                or not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256)
                or sha256 == "0" * 64 or not all(_sha512(digest) for digest in (sha512, lock, descriptor))):
            raise EvidenceError(problem)
        shared_inputs.add((index, lock, descriptor))
        sha256_digests.add(sha256)
        sha512_digests.add(sha512)
    if (len(shared_inputs) != 1 or len(sha256_digests) != len(RUNNER_PLATFORMS)
            or len(sha512_digests) != len(RUNNER_PLATFORMS)):
        raise EvidenceError(problem)


def _check_startup_backups(reports, result):
    problem = "Missing or inconsistent native startup backup evidence"
    if (not isinstance(reports, dict) or reports.keys() != STARTUP_ARCHITECTURES.keys()
            or set(result["platforms"]) != STARTUP_ARCHITECTURES.keys() or result["passed"] != 6):
        raise EvidenceError(problem)
    release_fields = ("tag", "source_commit", "build_commit", "manifest_sha512", "signer_der_sha512")
    artifact_fields = ("image", "provenance", "installed_binary")
    distributions = set()
    measurements = {field: set() for field in artifact_fields}
    for platform, architecture in STARTUP_ARCHITECTURES.items():
        report = reports[platform]
        expected = {
            "schema": STARTUP_REPORT_SCHEMA, "source_sha": result["source_sha"],
            "architecture": architecture, "credential_mode": "system", "workload_bytes": STARTUP_WORKLOAD_BYTES,
        }
        if (not isinstance(report, dict) or set(report) != {*expected, "xcresult", "checks", "distribution"}
                or any(type(report[key]) is not type(value) or report[key] != value for key, value in expected.items())):
            raise EvidenceError(problem)
        xcresult, checks, release = (report[key] for key in ("xcresult", "checks", "distribution"))
        if (not isinstance(xcresult, dict) or xcresult.keys() != STARTUP_XCTEST.keys()
                or any(type(xcresult[key]) is not type(value) or xcresult[key] != value
                       for key, value in STARTUP_XCTEST.items())
                or not isinstance(checks, dict) or checks.keys() != STARTUP_CHECKS
                or any(value is not True for value in checks.values())
                or not isinstance(release, dict) or set(release) != {*release_fields, *artifact_fields}
                or not isinstance(release["tag"], str) or not MAC_RELEASE_TAG.fullmatch(release["tag"])
                or any(not isinstance(release[key], str) or not SHA40.fullmatch(release[key])
                       or release[key] == "0" * 40 for key in ("source_commit", "build_commit"))
                or not all(_sha512(release[key]) for key in ("manifest_sha512", "signer_der_sha512"))):
            raise EvidenceError(problem)
        distributions.add(tuple(release[field] for field in release_fields))
        for field in artifact_fields:
            artifact = release[field]
            if (not isinstance(artifact, dict) or set(artifact) != {"sha512", "size"}
                    or not _sha512(artifact["sha512"]) or type(artifact["size"]) is not int
                    or not 0 < artifact["size"] < 10**19):
                raise EvidenceError(problem)
            measurements[field].add(artifact["sha512"])
    if len(distributions) != 1 or any(len(digests) != len(STARTUP_ARCHITECTURES) for digests in measurements.values()):
        raise EvidenceError(problem)


def _check_shared_terminal(report, result, ipad):
    problem = "Missing or inconsistent signed shared terminal evidence"
    expected = {
        "schema": SHARED_TERMINAL_SCHEMA, "source_sha": result["source_sha"],
        "checks": SHARED_TERMINAL_CHECKS, "fixture_closed": True,
    }
    if (not isinstance(report, dict)
            or set(report) != {*expected, "platforms", "mac_release", "terminal_proof", "ipad_release", "mls"}
            or any(type(report[key]) is not type(value) or report[key] != value for key, value in expected.items())
            or result["passed"] != SHARED_TERMINAL_CHECKS or not isinstance(ipad, dict)):
        raise EvidenceError(problem)
    mac_platforms = MACOS.intersection(result["platforms"])
    linux_platforms = LINUX.intersection(result["platforms"])
    if len(mac_platforms) != 1 or len(linux_platforms) != 1:
        raise EvidenceError(problem)
    mac_platform, = mac_platforms
    linux_platform, = linux_platforms
    try:
        if (not isinstance(report["platforms"], list) or len(report["platforms"]) != 3
                or set(report["platforms"]) != {mac_platform, linux_platform, "physical-ipad"}
                or set(result["platforms"]) != set(report["platforms"])
                or report["ipad_release"] != {key: value for key, value in ipad.items() if key != "distribution"}):
            raise EvidenceError(problem)
        mac = report["mac_release"]
        terminal = report["terminal_proof"]
        linux = terminal["files"]["linux"]
        distribution_digests = (mac["manifest_sha512"], mac["signer_der_sha512"],
                                terminal["approval_sha512"], terminal["public_key_sha512"],
                                linux["manifest_sha512"], linux["signature_sha512"])
        revisions = (mac["source_commit"], mac["build_commit"], terminal["source_commit"])
        terminal_tag = terminal["tag"]
        if (not isinstance(mac, dict)
                or mac.keys() != {"tag", "source_commit", "build_commit", "architecture", "manifest_sha512",
                                  "signer_der_sha512", "installed_binary"}
                or not MAC_RELEASE_TAG.fullmatch(mac["tag"])
                or mac["architecture"] != STARTUP_ARCHITECTURES[mac_platform]
                or terminal.keys() != {"mode", "tag", "source_commit", "approval_sha512", "public_key_sha512", "files"}
                or terminal["mode"] != "signed-terminal" or set(terminal["files"]) != {"linux"}
                or not re.fullmatch(r"v[0-9][0-9A-Za-z._+-]{0,126}", terminal_tag)
                or ".." in terminal_tag or terminal_tag.endswith(".")
                or linux.keys() != {"target", "manifest_sha512", "signature_sha512", "executable"}
                or linux["target"] != LINUX_TERMINAL_TARGETS[linux_platform]
                or not all(_sha512(digest) for digest in distribution_digests)
                or any(not SHA40.fullmatch(sha) or sha == "0" * 40 for sha in revisions)):
            raise EvidenceError(problem)
        for artifact in (mac["installed_binary"], linux["executable"]):
            if (artifact.keys() != {"size", "sha512"} or not _sha512(artifact["sha512"])
                    or type(artifact["size"]) is not int or artifact["size"] <= 0):
                raise EvidenceError(problem)
        mls = report["mls"]
        tls = mls["managed_tls"]
        connections = tls["connections"]
        if (mls.keys() != {"wire_suite", "ciphersuite", "enrolled_peers", "managed_tls"}
                or mls["wire_suite"] != "0x0022" or mls["ciphersuite"] != SHARED_TERMINAL_CIPHERSUITE
                or type(mls["enrolled_peers"]) is not int or mls["enrolled_peers"] != 4
                or tls.keys() != {"profile", "connections"} or tls["profile"] != CLOUD_TLS
                or connections.keys() != SHARED_TERMINAL_LAUNCHES):
            raise EvidenceError(problem)
        for role in SHARED_TERMINAL_LAUNCHES:
            counts = connections[role]
            if counts.keys() != {"coordinator", "relay"} or any(type(n) is not int or n < 1 for n in counts.values()):
                raise EvidenceError(problem)
    except (AttributeError, KeyError, TypeError) as error:
        raise EvidenceError(problem) from error


def verify_report(data, suite, result, promotion, ipad):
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
    if not IPAD.isdisjoint(result["platforms"]) and document.get("ipad_testflight") != ipad:
        raise EvidenceError(f"Physical iPad report does not identify the reviewed TestFlight build: {suite}")
    if suite in CLOUD_ACCESS:
        _check_cloud_access(document.get("cloud_access"), suite, result["platforms"], ipad)
    if suite == "hybrid-noise":
        _check_runner_reports(document.get("runner_reports"))
    if suite == "startup-backup":
        _check_startup_backups(document.get("startup_backup_runs"), result)
    if suite == "mls-terminal-shared-pty":
        _check_shared_terminal(document.get("shared_terminal"), result, ipad)
