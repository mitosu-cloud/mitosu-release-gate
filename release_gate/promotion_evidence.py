"""Bind stable promotion to the signed release and clean-machine test runs."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from .build_evidence import MAIN, EvidenceError, _archive_hashes, archive_record
from .job_evidence import INSTALL_JOBS, JOBS_PATH, check_jobs, verified_jobs
from .oidc import OidcError, SHA40, _json_object
from .qualification import (
    CATALOG, CATALOG_SCHEMA, MAX_CATALOG_BYTES, MAX_REPORT_BYTES, MAX_TESTFLIGHT_RECEIPT_BYTES,
    RESULT_FIELDS, SUITES, TESTFLIGHT_RECEIPT,
    approved_reports, verify_report, verify_testflight_receipt,
)
from .request import (
    APPLE_TARGETS, INSTALL_TARGETS, RequestError, _sha512, _version, canonical_json,
    stable_predecessor, validate_promotion_facts,
)
from .review import _get, _id, _object


SSH_PROFILE = {
    "kex": "mlkem768x25519-sha256",
    "host_key": "ssh-mldsa44-ed25519",
    "login_signature": "ssh-mldsa44-ed25519",
    "client_to_server": "aes256-gcm@openssh.com",
    "server_to_client": "aes256-gcm@openssh.com",
}
COORDINATOR_TLS = {
    "protocol": "TLSv1_3", "group": "X25519MLKEM768", "cipher": "TLS13_AES_256_GCM_SHA384",
    "signer": "ML_DSA_87",
}
RECEIPT_SCHEMA = "io.mitosu.clean-install-evidence/v7"
EVIDENCE_SCHEMA = "io.mitosu.private-promotion-evidence/v10"
REQUIRED_CHECKS = {"clean_install", "scope_identity", "initial_heartbeat", "heartbeat_after_reboot",
                   "post_quantum_ssh", "post_quantum_coordinator_tls"}
RECEIPT_PREFIX = "clean-install-"
MAX_RECEIPT_BYTES = 8192
MAX_REVIEW_BYTES = 64 * 1024
DER_KEY_BYTES = 2614
SIGNATURE_BYTES = 4627
RELEASE_FILES = {
    "manifest.tsv": 128 * 1024, "bootstrap": 256 * 1024,
    "bundle.ml-dsa-87.sig": SIGNATURE_BYTES, "bundle-public.der": DER_KEY_BYTES,
}

_ISSUANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS issued_stable_promotions (
    request_id TEXT PRIMARY KEY,
    previous_generation INTEGER NOT NULL,
    previous_bootstrap_sha512 TEXT,
    approval BLOB NOT NULL
) WITHOUT ROWID
"""


def _check_installations(records, run_ids):
    """Bind every reviewed dispatch to one clean install and require all release targets."""
    if not isinstance(records, list) or len(records) != len(run_ids):
        raise EvidenceError("Expected one clean-machine receipt per approved run")
    remaining = set(run_ids)
    targets = set()
    for record in records:
        if not isinstance(record, dict):
            raise EvidenceError("Invalid clean-machine receipt")
        run_id, target = record.get("run_id"), record.get("target")
        if type(run_id) is not int or run_id not in remaining:
            raise EvidenceError("Unexpected or repeated clean-machine run")
        if not isinstance(target, str) or target not in INSTALL_TARGETS:
            raise EvidenceError("Unexpected clean-machine target")
        remaining.remove(run_id)
        targets.add(target)
    missing = INSTALL_TARGETS - targets
    if missing:
        raise EvidenceError("Missing clean-machine targets: " + ", ".join(sorted(missing)))
    _check_heartbeat_channels(records)


def _signed_payloads(manifest):
    """Select one signed payload for each supported target, independently of the test workflow."""
    targets = {target.encode(): target for target in INSTALL_TARGETS}
    payloads = {}
    names = set()
    for line in manifest.splitlines():
        row = line.split(b"\t")
        if len(row) < 3 or row[0] != b"artifact" or row[2] != b"payload":
            continue
        target = targets.get(row[1])
        if target is None or target in payloads:
            raise EvidenceError("Unexpected or duplicate signed payload target")
        kind = b"pkg" if target in APPLE_TARGETS else b"binary"
        if (len(row) != 8 or row[3] != kind or row[4] in names
                or not re.fullmatch(rb"[0-9A-Za-z][0-9A-Za-z._+-]{0,254}", row[4])
                or not re.fullmatch(rb"[1-9][0-9]{0,18}", row[5])
                or not re.fullmatch(rb"[0-9a-f]{128}", row[6]) or row[6] == b"0" * 128):
            raise EvidenceError("Invalid signed payload record")
        names.add(row[4])
        payloads[target] = (int(row[5]), row[6].decode("ascii"))
    if payloads.keys() != INSTALL_TARGETS:
        raise EvidenceError("Missing signed payload for a clean-machine target")
    return payloads


def _check_payloads(records, manifest):
    payloads = _signed_payloads(manifest)
    seen = {}
    for record in records:
        target = record["target"]
        proof = record.get("installation")
        if not isinstance(proof, dict):
            raise EvidenceError("Missing clean-machine installation measurements")
        size, digest = proof.get("executable_size"), proof.get("executable_sha512")
        payload_size, payload_digest = payloads[target]
        if (type(proof.get("payload_size")) is not int or type(size) is not int or not 0 < size < 10**19
                or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{128}", digest)
                or digest == "0" * 128 or proof != {
                    "payload_size": payload_size, "payload_sha512": payload_digest,
                    "executable_size": size, "executable_sha512": digest,
                    "initial_sha512": digest, "after_reboot_sha512": digest,
                }):
            raise EvidenceError("The signed payload or installed executable measurements differ")
        if target in APPLE_TARGETS and digest == payload_digest:
            raise EvidenceError("The package digest cannot identify the installed executable")
        if target not in APPLE_TARGETS and (size, digest) != payloads[target]:
            raise EvidenceError("The Linux executable must be the signed payload")
        if seen.setdefault(target, (size, digest)) != (size, digest):
            raise EvidenceError("Different executables reported for the same signed payload")


def _check_controller_jobs(records, revision):
    seen = set()
    for record in records:
        ids = check_jobs(record.get("jobs"), record["run_id"], revision, INSTALL_JOBS)
        if seen & ids:
            raise EvidenceError("A controller job was reused across clean-machine runs")
        seen.update(ids)


def _check_heartbeat_channels(records):
    """Each enrolled machine must have a distinct full TLS session on each boot."""
    seen = set()
    if not isinstance(records, list) or not records:
        raise EvidenceError("Missing coordinator heartbeat receipts")
    for record in records:
        stages = record.get("coordinator_tls") if isinstance(record, dict) else None
        if not isinstance(stages, dict) or stages.keys() != {"initial_heartbeat", "heartbeat_after_reboot"}:
            raise EvidenceError("Missing coordinator heartbeat TLS observations")
        for tls in stages.values():
            if (not isinstance(tls, dict) or tls.keys() != {*COORDINATOR_TLS, "handshake", "channel_sha256"}
                    or any(tls[name] != value for name, value in COORDINATOR_TLS.items())
                    or tls["handshake"] not in ("Full", "FullWithHelloRetryRequest")
                    or not isinstance(tls["channel_sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", tls["channel_sha256"])
                    or tls["channel_sha256"] == "0" * 64 or tls["channel_sha256"] in seen):
                raise EvidenceError("Invalid or repeated coordinator heartbeat TLS channel")
            seen.add(tls["channel_sha256"])


def _read_file(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise EvidenceError("The evidence input is not a regular file")
        data = source.read(limit + 1)
    if not 1 <= len(data) <= limit:
        raise EvidenceError("The evidence input has an invalid length")
    return data



def _check_qualification(directory, promotion, snapshot=None):
    """Check the reviewed catalog and report bytes, optionally retaining a private copy."""
    try:
        catalog = _read_file(directory / CATALOG, MAX_CATALOG_BYTES)
        reports, delivery_sha512 = approved_reports(catalog, promotion)
        delivery = _read_file(directory / TESTFLIGHT_RECEIPT, MAX_TESTFLIGHT_RECEIPT_BYTES)
        ipad = verify_testflight_receipt(delivery, delivery_sha512)
        for suite, result in reports.items():
            filename = f"qualification-{suite}.json"
            report = _read_file(directory / filename, MAX_REPORT_BYTES)
            verify_report(report, suite, result, promotion, ipad)
            if snapshot is not None:
                staged = snapshot / filename
                with staged.open("xb") as output:
                    output.write(report)
                staged.chmod(0o400)
        if snapshot is not None:
            for filename, source in ((CATALOG, catalog), (TESTFLIGHT_RECEIPT, delivery)):
                staged = snapshot / filename
                with staged.open("xb") as output:
                    output.write(source)
                staged.chmod(0o400)
    except OSError as error:
        raise EvidenceError("Missing or unreadable signed-suite qualification evidence") from error


def build_qualification_catalog(directory, version, manifest_sha512, bootstrap_sha512):
    """Build an unsigned catalog from the original, sanitized suite reports."""
    release = {
        "version": _version(version),
        "manifest_sha512": _sha512(manifest_sha512, "manifest digest"),
        "bootstrap_sha512": _sha512(bootstrap_sha512, "bootstrap digest"),
    }
    delivery = _read_file(directory / TESTFLIGHT_RECEIPT, MAX_TESTFLIGHT_RECEIPT_BYTES)
    delivery_sha512 = hashlib.sha512(delivery).hexdigest()
    ipad = verify_testflight_receipt(delivery, delivery_sha512)
    records = {}
    files = {}
    for suite in SUITES:
        data = _read_file(directory / f"qualification-{suite}.json", MAX_REPORT_BYTES)
        try:
            document = _json_object(data)
        except OidcError as error:
            raise EvidenceError(f"Invalid qualification report JSON: {suite}") from error
        records[suite] = {field: document.get(field) for field in RESULT_FIELDS}
        records[suite]["report_sha512"] = hashlib.sha512(data).hexdigest()
        files[suite] = data
    catalog = canonical_json({
        "schema": CATALOG_SCHEMA, **release, "ipad_delivery_sha512": delivery_sha512, "suites": records,
    })
    if len(catalog) > MAX_CATALOG_BYTES:
        raise EvidenceError("Suite qualification catalog exceeds the evidence size limit")
    promotion = {**release, "qualification_sha512": hashlib.sha512(catalog).hexdigest()}
    approved, _ = approved_reports(catalog, promotion)
    for suite, record in approved.items():
        verify_report(files[suite], suite, record, promotion, ipad)
    return catalog, promotion["qualification_sha512"]


def main():
    parser = argparse.ArgumentParser(description="Build the signed-suite catalog for independent review.")
    parser.add_argument("directory", type=Path, help="private directory containing the sanitized reports")
    parser.add_argument("--version", required=True)
    parser.add_argument("--manifest-sha512", required=True)
    parser.add_argument("--bootstrap-sha512", required=True)
    args = parser.parse_args()
    try:
        catalog, digest = build_qualification_catalog(
            args.directory, args.version, args.manifest_sha512, args.bootstrap_sha512,
        )
        with tempfile.NamedTemporaryFile(dir=args.directory) as staged:
            staged.write(catalog)
            staged.flush()
            os.link(staged.name, args.directory / CATALOG)
    except (EvidenceError, RequestError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(digest)


@dataclass(frozen=True, slots=True)
class PublishedRelease:
    manifest: Path
    bootstrap: Path
    bundle_proof: Path
    approved_public_key: Path
    proof_verifier: Path

    def stage(self, snapshot, version, manifest_sha512, bootstrap_sha512):
        originals = (self.manifest, self.bootstrap, self.bundle_proof, self.approved_public_key)
        files = {}
        for (name, limit), original in zip(RELEASE_FILES.items(), originals, strict=True):
            data = _read_file(original, limit)
            (snapshot / name).write_bytes(data)
            (snapshot / name).chmod(0o400)
            files[name] = hashlib.sha512(data).hexdigest()
        rows = (snapshot / "manifest.tsv").read_bytes().splitlines()
        versions = [line for line in rows if line.startswith(b"version\t")]
        if (rows[:1] != [b"MITOSU_INSTALL_RELEASE_V2"]
                or files["manifest.tsv"] != manifest_sha512 or versions != [f"version\t{version}".encode()]):
            raise EvidenceError("The signed release manifest differs from the approved version or digest")
        if files["bootstrap"] != bootstrap_sha512:
            raise EvidenceError("The signed release bootstrap differs from the approved digest")
        result = subprocess.run(
            [sys.executable, "-B", self.proof_verifier, "--public-key", snapshot / "bundle-public.der",
             "--manifest", snapshot / "manifest.tsv", "--bootstrap", snapshot / "bootstrap",
             "--signature", snapshot / "bundle.ml-dsa-87.sig", "--print-bootstrap-sha512"],
            capture_output=True, timeout=20, check=False,
        )
        if result.returncode or result.stdout.splitlines() != [bootstrap_sha512.encode("ascii")]:
            raise EvidenceError("The ML-DSA-87 release proof did not verify")
        return files


@dataclass(frozen=True, slots=True)
class PromotionEvidenceVerifier:
    """Check exact receipts from the independently reviewed clean-machine workflow."""

    read_token: str = field(repr=False)
    repository: str
    repository_id: int
    workflow_id: int
    workflow_path: str
    workflow_sha: str
    release: PublishedRelease
    downloads: Path
    snapshot: Path

    def _verify_run(self, run_url, run_id):
        run = _get(run_url, self.read_token)
        if (not _id(run.get("id"), run_id) or not _id(run.get("workflow_id"), self.workflow_id)
                or not _id(run.get("run_attempt"), 1) or run.get("event") != "workflow_dispatch"
                or run.get("path") not in (self.workflow_path, f"{self.workflow_path}@{MAIN}")
                or run.get("status") != "completed" or run.get("conclusion") != "success"
                or run.get("head_branch") != MAIN or run.get("head_sha") != self.workflow_sha
                or any(not _id(_object(run.get(key)).get("id"), self.repository_id)
                       for key in ("repository", "head_repository"))):
            raise EvidenceError("A promotion run lacks a successful first dispatch of the pinned clean-machine workflow")
        return verified_jobs(_get(run_url + JOBS_PATH, self.read_token), run_id, self.workflow_sha, INSTALL_JOBS)

    def _catalog(self, url, run_id):
        result = _get(url, self.read_token)
        entries = result.get("artifacts")
        if not isinstance(entries, list) or len(entries) > 100 or not _id(result.get("total_count"), len(entries)):
            raise EvidenceError("GitHub returned an incomplete promotion artifact catalog")
        receipts = {}
        for entry in entries:
            entry = _object(entry)
            name = entry.get("name")
            if not isinstance(name, str) or not name.startswith(RECEIPT_PREFIX):
                continue
            target = name.removeprefix(RECEIPT_PREFIX)
            if target not in INSTALL_TARGETS or target in receipts:
                raise EvidenceError("Unexpected or duplicate clean-machine target")
            receipts[target] = archive_record(entry, self.repository_id, run_id, self.workflow_sha)
        if len(receipts) != 1:
            raise EvidenceError("Expected one clean-machine receipt per approved run")
        return receipts

    def _stage_receipt(self, record, expected):
        artifact_id, size, digest = record
        if size > MAX_REVIEW_BYTES:
            raise EvidenceError("The clean-machine archive exceeds the receipt size limit")
        filename = f"{artifact_id}.zip"
        target = self.snapshot / filename
        with target.open("xb") as output:
            sha256, sha512 = _archive_hashes(self.downloads / filename, size, output)
        if sha256 != digest:
            raise EvidenceError("The clean-machine archive differs from the GitHub artifact digest")
        target.chmod(0o400)
        with ZipFile(target) as archive:
            entries = archive.infolist()
            if (len(entries) != 1 or entries[0].filename != "receipt.json"
                    or not 1 <= entries[0].file_size <= MAX_RECEIPT_BYTES
                    or stat.S_IFMT(entries[0].external_attr >> 16) not in (0, stat.S_IFREG)):
                raise EvidenceError("Expected one regular clean-machine receipt")
            receipt = _json_object(archive.read(entries[0]))
        checks = _object(receipt.get("checks"))
        stages = {"clean", "install", "initial_heartbeat", "reboot", "heartbeat_after_reboot"}
        if expected["target"] in APPLE_TARGETS:
            stages.add("package")
        if (set(receipt) != {*expected, "checks", "ssh", "coordinator_tls", "installation"}
                or receipt["ssh"] != {stage: SSH_PROFILE for stage in stages}
                or any(receipt.get(key) != value for key, value in expected.items())
                or type(receipt["run_id"]) is not int or checks.keys() != REQUIRED_CHECKS
                or any(value is not True for value in checks.values())):
            raise EvidenceError("A clean-machine receipt does not prove the approved release and all required checks")
        return {"artifact_id": artifact_id, "sha256": sha256, "sha512": sha512, "target": expected["target"],
                "run_id": expected["run_id"], "coordinator_tls": receipt["coordinator_tls"],
                "installation": receipt["installation"]}

    def __call__(self, kind: str, facts: bytes) -> bytes:
        if kind != "promotion":
            raise EvidenceError("Clean-machine evidence authorizes stable promotion only")
        if (not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", self.repository)
                or self.repository.split("/")[-1] in (".", "..")
                or type(self.repository_id) is not int or self.repository_id <= 0
                or type(self.workflow_id) is not int or self.workflow_id <= 0
                or not re.fullmatch(r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml", self.workflow_path)
                or not SHA40.fullmatch(self.workflow_sha)):
            raise EvidenceError("Independently pinned private test repository and workflow are required")
        approved = _json_object(facts)
        if canonical_json(approved) != facts:
            raise EvidenceError("Invalid registered promotion facts")
        try:
            validate_promotion_facts(approved)
        except RequestError as error:
            raise EvidenceError(f"Invalid registered promotion facts: {error}") from error
        version, manifest_sha512 = approved["version"], approved["manifest_sha512"]
        bootstrap_sha512 = approved["bootstrap_sha512"]
        base = f"/repos/{self.repository}"
        repository = _get(base, self.read_token)
        if (repository.get("full_name") != self.repository or repository.get("private") is not True
                or not _id(repository.get("id"), self.repository_id)):
            raise EvidenceError("GitHub returned a different private test repository")

        self.snapshot.mkdir(mode=0o700)
        try:
            _check_qualification(self.downloads, approved, self.snapshot)
            release = self.release.stage(self.snapshot, version, manifest_sha512, bootstrap_sha512)
            receipt_records = []
            for run_id in approved["e2e_run_ids"]:
                url = f"{base}/actions/runs/{run_id}"
                jobs = self._verify_run(url, run_id)
                artifacts_url = f"{url}/artifacts?per_page=100"
                catalog = self._catalog(artifacts_url, run_id)
                for target, record in sorted(catalog.items()):
                    expected = {
                        "schema": RECEIPT_SCHEMA, "run_id": run_id, "target": target, "version": version,
                        "release_url": f"https://install.mitosu.io/releases/{version}",
                        "manifest_sha512": manifest_sha512, "bootstrap_sha512": bootstrap_sha512,
                        "bundle_key_sha512": release["bundle-public.der"],
                        "bundle_signature_sha512": release["bundle.ml-dsa-87.sig"],
                    }
                    receipt_records.append(self._stage_receipt(record, expected) | {"jobs": jobs})
                if self._verify_run(url, run_id) != jobs:
                    raise EvidenceError("The controller jobs changed during verification")
                if self._catalog(artifacts_url, run_id) != catalog:
                    raise EvidenceError("A clean-machine artifact catalog changed during verification")
            _check_installations(receipt_records, approved["e2e_run_ids"])
            _check_controller_jobs(receipt_records, self.workflow_sha)
            manifest = _read_file(self.snapshot / "manifest.tsv", RELEASE_FILES["manifest.tsv"])
            if hashlib.sha512(manifest).hexdigest() != manifest_sha512:
                raise EvidenceError("The signed manifest changed during clean-machine verification")
            _check_payloads(receipt_records, manifest)
            receipt = canonical_json({
                "schema": EVIDENCE_SCHEMA, "promotion": approved, "release_sha512": release,
                "ssh_profile": SSH_PROFILE,
                "repository": self.repository, "repository_id": self.repository_id, "workflow_id": self.workflow_id,
                "workflow_sha": self.workflow_sha, "receipts": receipt_records,
            })
            output = self.snapshot / "evidence.json"
            output.write_bytes(receipt)
            output.chmod(0o400)
            return receipt
        except BaseException:
            shutil.rmtree(self.snapshot)
            raise


def _committed_evidence(snapshot, committed_sha512):
    evidence = _read_file(snapshot / "evidence.json", MAX_REVIEW_BYTES)
    if hashlib.sha512(evidence).hexdigest() != committed_sha512:
        raise EvidenceError("The promotion evidence differs from the committed approval")
    receipt = _json_object(evidence)
    if receipt.get("schema") != EVIDENCE_SCHEMA or receipt.get("ssh_profile") != SSH_PROFILE:
        raise EvidenceError("The committed evidence is not a promotion receipt")
    approved = _object(receipt.get("promotion"))
    try:
        validate_promotion_facts(approved)
    except RequestError as error:
        raise EvidenceError(f"Invalid committed promotion facts: {error}") from error
    _check_qualification(snapshot, approved)
    _check_installations(receipt.get("receipts"), approved["e2e_run_ids"])
    revision = receipt.get("workflow_sha")
    if not isinstance(revision, str) or not SHA40.fullmatch(revision):
        raise EvidenceError("Expected the pinned clean-machine workflow revision")
    _check_controller_jobs(receipt["receipts"], revision)
    release = _object(receipt.get("release_sha512"))
    if (release.get("manifest.tsv") != approved["manifest_sha512"]
            or release.get("bootstrap") != approved["bootstrap_sha512"]):
        raise EvidenceError("The committed release digests differ from the reviewed promotion")
    for name, limit in RELEASE_FILES.items():
        data = _read_file(snapshot / name, limit)
        if hashlib.sha512(data).hexdigest() != release.get(name):
            raise EvidenceError("The staged release differs from the committed promotion")
        if name == "manifest.tsv":
            _check_payloads(receipt["receipts"], data)
    return receipt


def recheck_promotion(snapshot: Path, committed_sha512: str) -> tuple[str, Path, Path]:
    """Return the exact version, manifest and bootstrap covered by the approval."""
    receipt = _committed_evidence(snapshot, committed_sha512)
    return receipt["promotion"]["version"], snapshot / "manifest.tsv", snapshot / "bootstrap"


def issue_committed_promotion(
    connection: sqlite3.Connection,
    *,
    request_id: str,
    snapshot: Path,
    previous_generation: int,
    previous_bootstrap_sha512: str | None,
    signer: Path,
    public_key: Path,
    private_key: Path,
) -> bytes:
    """Issue the origin proof once for the approved release and predecessor."""
    if connection.in_transaction:
        raise EvidenceError("Promotion issuance requires an independent database transaction")
    try:
        predecessor = stable_predecessor(previous_generation, previous_bootstrap_sha512)
    except RequestError as error:
        raise EvidenceError(f"Invalid stable channel predecessor: {error}") from error
    connection.execute("BEGIN IMMEDIATE")
    try:
        pending = connection.execute("""
            SELECT operation.facts, operation.evidence_sha512
            FROM pending_release_operations AS operation
            JOIN consumed_release_approvals AS consumed ON consumed.request_id = operation.request_id
            WHERE operation.request_id = ? AND operation.kind = 'promotion' AND consumed.kind = operation.kind
                AND operation.evidence_sha512 IS NOT NULL
        """, (request_id,)).fetchone()
        if pending is None:
            raise EvidenceError("No committed approval exists for this promotion")
        facts, digest = pending
        receipt = _committed_evidence(snapshot, digest)
        approved = receipt["promotion"]
        if canonical_json(approved) != facts:
            raise EvidenceError("The committed evidence names a different promotion")
        if predecessor != (approved["previous_generation"], approved["previous_bootstrap_sha512"]):
            raise EvidenceError("The stable channel predecessor differs from the reviewed promotion")

        connection.execute(_ISSUANCE_SCHEMA)
        issued = connection.execute("""
            SELECT previous_generation, previous_bootstrap_sha512, approval
            FROM issued_stable_promotions WHERE request_id = ?
        """, (request_id,)).fetchone()
        if issued is not None:
            if tuple(issued[:2]) != predecessor:
                raise EvidenceError("This approval has already been issued for a different stable predecessor")
            result = issued[2]
        else:
            if hashlib.sha512(_read_file(public_key, DER_KEY_BYTES)).hexdigest() == receipt["release_sha512"]["bundle-public.der"]:
                raise EvidenceError("Promotion and release signing require different keys")
            command = [
                sys.executable, "-B", signer, "sign", "--version", approved["version"],
                "--manifest", snapshot / "manifest.tsv", "--bootstrap", snapshot / "bootstrap",
                "--bundle-public-key", snapshot / "bundle-public.der",
                "--bundle-signature", snapshot / "bundle.ml-dsa-87.sig",
                "--public-key", public_key, "--private-key", private_key,
                "--previous-generation", str(previous_generation),
            ]
            if previous_bootstrap_sha512 is not None:
                command.extend(("--previous-bootstrap-sha512", previous_bootstrap_sha512))
            signed = subprocess.run(command, check=False, capture_output=True, timeout=20)
            if signed.returncode or not 1 <= len(signed.stdout) <= MAX_RECEIPT_BYTES:
                raise EvidenceError("The stable promotion signer failed")
            result = signed.stdout
            approval = _json_object(result)
            if (set(approval) != {"previous_generation", "previous_bootstrap_sha512", "signature"}
                    or type(approval["previous_generation"]) is not int
                    or (approval["previous_generation"], approval["previous_bootstrap_sha512"]) != predecessor
                    or not isinstance(approval["signature"], str)
                    or len(base64.b64decode(approval["signature"], validate=True)) != SIGNATURE_BYTES):
                raise EvidenceError("The stable promotion signer returned invalid approval")
            _committed_evidence(snapshot, digest)
            connection.execute("""
                INSERT INTO issued_stable_promotions
                    (request_id, previous_generation, previous_bootstrap_sha512, approval)
                VALUES (?, ?, ?, ?)
            """, (request_id, *predecessor, result))
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    return result


if __name__ == "__main__":
    main()
