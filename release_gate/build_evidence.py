"""Verify and stage the private build named by an approved release."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from urllib.parse import quote
from zipfile import ZipFile

from .job_evidence import BUILD_JOBS, JOBS_PATH, EvidenceError, check_jobs, verified_jobs
from .oidc import SHA40, _json_object
from .request import APPLE_TARGETS, LINUX_TARGETS, SOURCE_REPOSITORY, RequestError, canonical_json, validate_release_facts
from .review import _get, _id, _object


WORKFLOW_PATH = ".github/workflows/build.yml"
MAIN = "main"
PACKAGE = SOURCE_REPOSITORY.split("/")[-1]
SBOM = f"{PACKAGE}-release-sbom"
MEMBERS = {
    **{f"{PACKAGE}-{target}": {PACKAGE} for target in (*LINUX_TARGETS, *APPLE_TARGETS)},
    **{f"mitosu-runner-vm-init-{target}": {"mitosu-runner-vm-init"} for target in LINUX_TARGETS},
    **{f"mitosu-libkrun-runtime-{target}": {"mitosu-libkrun-host"} for target in (
        "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
    )},
    SBOM: {f"{PACKAGE}.spdx.json"},
}
MAX_SBOM_BYTES = 8 * 1024 * 1024
MAX_RECEIPT_BYTES = 64 * 1024
ARTIFACT_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")

EVIDENCE_SCHEMA = "io.mitosu.private-build-evidence/v2"

# Independently pin the 0x0022 provider in the private approval controller.
OPENMLS_REVISION = "d8f4c85cd43e8ee62723e4ba1d28ec618dd90562"
OPENMLS_SOURCE = (
    f"Cargo source: git+https://github.com/openmls/openmls?rev={OPENMLS_REVISION}#{OPENMLS_REVISION}"
)
MLS_FEATURE = "draft-ietf-mls-pq-ciphersuites"
TONIC_VERSION = re.compile(r"0\.14\.[0-9]+")
CARGO_REGISTRY = "Cargo source: registry+https://github.com/rust-lang/crates.io-index"
REQUIRED_FEATURES = {
    PACKAGE: {"managed-release", "mls-enrolled", "require-pq-coordinator-tls", "require-pq-runtime-pack"},
    "mitosulib": {"mls-enrolled", "require-hybrid-coordinator", "require-hybrid-relay",
                  "require-pq-admission", "require-pq-service-tls"},
    "coordinator-client": {"require-hybrid-coordinator"},
    "coordinator-proto": set(),
    "tonic": {"tls-aws-lc"},
    "tonic-prost": set(),
    "tokio-rustls": set(),
    "fssync": {"mls-durable", "mls-hybrid-preview"},
    "hpke-rs": {"draft-ietf-hpke-pq", "libcrux"},
    "hpke-rs-rust-crypto": {"experimental"},
    "hpke-rs-libcrux": {"draft-ietf-hpke-pq"},
    "ml-kem": set(),
    "ml-dsa": set(),
    "fssync-stream-provisioning": set(),
    "libcrux-kem": set(),
    "libcrux-ml-kem": {"mlkem768", "mlkem1024"},
    "mitosu-noise-hfs": set(),
    "snow": {"hfs"},
    "coordinator-device-proof": set(),
    "fssync-relay-lib": set(),
    "fssync-service-identity": {"tls-verification"},
    "rustls": {"aws-lc-rs"},
    "rustls-webpki": {"aws-lc-rs"},
    "aws-lc-rs": {"aws-lc-sys"},
    "aws-lc-sys": set(),
    "openmls": set(),
    "openmls_basic_credential": {MLS_FEATURE},
    "openmls_rust_crypto": {MLS_FEATURE},
    "openmls_traits": {MLS_FEATURE},
    "openmls_memory_storage": set(),
    "openmls_serialization_helpers": set(),
}
PRODUCTION_LINKS = {
    PACKAGE: {"mitosulib", "coordinator-client", "fssync", "mitosu-noise-hfs", "rustls", "aws-lc-rs"},
    "mitosulib": {"fssync", "coordinator-client", "openmls_traits", "fssync-relay-lib", "aws-lc-rs"},
    "fssync": {"openmls", "openmls_basic_credential", "openmls_rust_crypto", "openmls_traits",
               "hpke-rs", "fssync-stream-provisioning", "fssync-service-identity", "fssync-relay-lib",
               "rustls", "rustls-webpki"},
    # The room and recovery providers use different HPKE backends.
    "openmls": {"openmls_serialization_helpers", "openmls_traits"},
    "openmls_basic_credential": {"openmls_traits", "ml-dsa"},
    "openmls_rust_crypto": {"openmls_memory_storage", "openmls_traits", "hpke-rs",
                            "hpke-rs-rust-crypto", "ml-dsa"},
    "hpke-rs-rust-crypto": {"ml-kem"},
    "fssync-stream-provisioning": {"hpke-rs"},
    "hpke-rs": {"hpke-rs-libcrux"},
    "hpke-rs-libcrux": {"libcrux-kem"},
    "libcrux-kem": {"libcrux-ml-kem"},
    "mitosu-noise-hfs": {"libcrux-ml-kem", "snow"},
    "coordinator-client": {"coordinator-device-proof", "coordinator-proto", "tonic", "rustls", "rustls-webpki"},
    "coordinator-proto": {"tonic", "tonic-prost"},
    "tonic": {"tokio-rustls"},
    "tonic-prost": {"tonic"},
    "tokio-rustls": {"rustls"},
    "coordinator-device-proof": {"aws-lc-rs"},
    "fssync-relay-lib": {"aws-lc-rs"},
    "fssync-service-identity": {"rustls", "aws-lc-rs"},
    "rustls": {"rustls-webpki", "aws-lc-rs"},
    "rustls-webpki": {"aws-lc-rs"},
    "aws-lc-rs": {"aws-lc-sys"},
}


def _managed_features(record):
    comment = record.get("comment")
    prefix = "Cargo features: "
    if not isinstance(comment, str) or not comment.startswith(prefix):
        raise EvidenceError("SBOM lacks Cargo feature evidence")
    try:
        features = json.loads(comment[len(prefix):])
    except (ValueError, RecursionError):
        raise EvidenceError("SBOM has malformed Cargo feature evidence") from None
    if (not isinstance(features, list) or not all(isinstance(f, str) and f for f in features)
            or features != sorted(set(features))):
        raise EvidenceError("SBOM has ambiguous Cargo feature evidence")
    return set(features)


def _verify_managed_profile(sbom, version):
    packages = sbom.get("packages")
    links = sbom.get("relationships")
    if (sbom.get("SPDXID") != "SPDXRef-DOCUMENT" or not isinstance(packages, list)
            or not isinstance(links, list)):
        raise EvidenceError("SBOM lacks the managed release graph")

    ids = set()
    required = {}
    for item in packages:
        if not isinstance(item, dict):
            raise EvidenceError("SBOM has an invalid package")
        name, key = item.get("name"), item.get("SPDXID")
        if (not isinstance(name, str) or not name or not isinstance(key, str)
                or not key.startswith("SPDXRef-Package-") or key in ids):
            raise EvidenceError("SBOM package identities are ambiguous")
        ids.add(key)
        if name.startswith("openmls") and item.get("sourceInfo") != OPENMLS_SOURCE:
            raise EvidenceError("SBOM uses a different OpenMLS revision")
        if name in ("tonic", "tonic-prost"):
            release = item.get("versionInfo")
            if (not isinstance(release, str) or not TONIC_VERSION.fullmatch(release)
                    or item.get("sourceInfo") != CARGO_REGISTRY):
                raise EvidenceError(f"SBOM requires the registry release of {name} 0.14")
        if name in REQUIRED_FEATURES:
            if name in required or not REQUIRED_FEATURES[name] <= _managed_features(item):
                raise EvidenceError(f"SBOM requires one managed configuration for {name}")
            required[name] = key
            if name == PACKAGE and item.get("versionInfo") != version:
                raise EvidenceError("SBOM root version differs from the approved release")

    if required.keys() != REQUIRED_FEATURES.keys() or sbom.get("documentDescribes") != [required[PACKAGE]]:
        raise EvidenceError("SBOM lacks the approved root or a required package")
    roots = []
    production = set()
    for link in links:
        if not isinstance(link, dict):
            raise EvidenceError("SBOM has an invalid dependency link")
        parent, child = link.get("spdxElementId"), link.get("relatedSpdxElement")
        kind = link.get("relationshipType")
        if kind == "DESCRIBES":
            roots.append((parent, child))
        elif (not isinstance(parent, str) or not isinstance(child, str) or parent not in ids
              or child not in ids or kind not in ("DEPENDS_ON", "DEV_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF")):
            raise EvidenceError("SBOM has an unknown dependency link")
        elif kind == "DEPENDS_ON":
            production.add((parent, child))
    if roots != [("SPDXRef-DOCUMENT", required[PACKAGE])]:
        raise EvidenceError("SBOM describes a different release root")
    for parent, children in PRODUCTION_LINKS.items():
        for child in children:
            if (required[parent], required[child]) not in production:
                raise EvidenceError(f"SBOM lacks the production dependency from {parent} to {child}")


def _release_facts(facts):
    approved = _json_object(facts)
    if canonical_json(approved) != facts:
        raise EvidenceError("Invalid registered release build facts")
    try:
        validate_release_facts(approved)
    except RequestError as error:
        raise EvidenceError(f"Invalid registered release build facts: {error}") from error
    return approved


def _archive_catalog(payload, repository_id, run_id, source):
    artifacts = payload.get("artifacts")
    if (not isinstance(artifacts, list) or len(artifacts) != len(MEMBERS)
            or not _id(payload.get("total_count"), len(MEMBERS))):
        raise EvidenceError("The build did not publish the complete distribution artifact set")
    catalog = {}
    ids = set()
    for entry in artifacts:
        entry = _object(entry)
        name = entry.get("name")
        artifact_id, size, digest = archive_record(entry, repository_id, run_id, source)
        if (not isinstance(name, str) or name not in MEMBERS or name in catalog
                or artifact_id in ids):
            raise EvidenceError("A release artifact lacks unique, current provenance for the approved build")
        ids.add(artifact_id)
        catalog[name] = artifact_id, size, digest
    return catalog


def archive_record(entry, repository_id, run_id, source):
    """Read one unexpired GitHub archive's identity, length and digest."""
    artifact_id, size, digest = entry.get("id"), entry.get("size_in_bytes"), entry.get("digest")
    run = _object(entry.get("workflow_run"))
    if (type(artifact_id) is not int or artifact_id <= 0 or type(size) is not int or size <= 0
            or entry.get("expired") is not False or not isinstance(digest, str)
            or not ARTIFACT_DIGEST.fullmatch(digest)
            or not _id(run.get("id"), run_id) or not _id(run.get("repository_id"), repository_id)
            or not _id(run.get("head_repository_id"), repository_id)
            or run.get("head_branch") != MAIN or run.get("head_sha") != source):
        raise EvidenceError("An artifact lacks current provenance for the approved run")
    return artifact_id, size, digest.removeprefix("sha256:")


def _archive_hashes(source, size, output=None):
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as incoming:
        info = os.fstat(incoming.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise EvidenceError("An artifact archive has the wrong file type or size")
        remaining = size
        while remaining:
            block = incoming.read(min(remaining, 1024 * 1024))
            if not block:
                raise EvidenceError("An artifact archive was truncated")
            if output is not None:
                output.write(block)
            sha256.update(block)
            sha512.update(block)
            remaining -= len(block)
        if incoming.read(1):
            raise EvidenceError("An artifact archive grew during verification")
    return sha256.hexdigest(), sha512.hexdigest()


def _verify_members(archive_path, name, version, source):
    with ZipFile(archive_path) as archive:
        entries = archive.infolist()
        if (len(entries) != len(MEMBERS[name]) or set(archive.namelist()) != MEMBERS[name]
                or any(entry.file_size <= 0 or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                       for entry in entries)):
            raise EvidenceError(f"{name} lacks the reviewed regular archive members")
        if name == SBOM:
            with archive.open(entries[0]) as stream:
                content = stream.read(MAX_SBOM_BYTES + 1)
            if len(content) > MAX_SBOM_BYTES:
                raise EvidenceError("The distribution SBOM is too large")
            sbom = _json_object(content)
            if (sbom.get("spdxVersion") != "SPDX-2.3" or sbom.get("name") != f"{PACKAGE}-{version}"
                    or sbom.get("documentNamespace") != f"https://spdx.mitosu.io/{PACKAGE}/{version}/{source}"):
                raise EvidenceError("The distribution SBOM does not match the approved version and source")
            _verify_managed_profile(sbom, version)


@dataclass(frozen=True, slots=True)
class BuildEvidenceVerifier:
    """Read private GitHub evidence and snapshot previously downloaded ZIPs."""

    read_token: str = field(repr=False)
    repository_id: int
    workflow_id: int
    downloads: Path
    snapshot: Path

    def _run(self, url, run_id, source):
        run = _get(url, self.read_token)
        if (not _id(run.get("id"), run_id) or not _id(run.get("workflow_id"), self.workflow_id)
                or not _id(run.get("run_attempt"), 1)
                or run.get("path") not in (WORKFLOW_PATH, f"{WORKFLOW_PATH}@{MAIN}")
                or run.get("head_sha") != source or run.get("head_branch") != MAIN
                or run.get("event") != "workflow_dispatch" or run.get("status") != "completed"
                or run.get("conclusion") != "success"
                or any(not _id(_object(run.get(key)).get("id"), self.repository_id)
                       for key in ("repository", "head_repository"))):
            raise EvidenceError("The approved source lacks a successful first dispatch of the pinned private build")
        return verified_jobs(_get(url + JOBS_PATH, self.read_token), run_id, source, BUILD_JOBS)

    def _tag_is_unused(self, base, version):
        full_ref = f"refs/tags/v{version}"
        refs = _get(f"{base}/git/matching-refs/tags/v{quote(version, safe='')}", self.read_token, list)
        if any(not isinstance(ref, dict) or not isinstance(ref.get("ref"), str) for ref in refs):
            raise EvidenceError("GitHub returned invalid tag metadata")
        if any(ref["ref"] == full_ref for ref in refs):
            raise EvidenceError("The release tag already exists")

    def __call__(self, kind: str, facts: bytes) -> bytes:
        if kind != "release":
            raise EvidenceError("Private build evidence authorizes release signing only")
        if (type(self.repository_id) is not int or self.repository_id <= 0
                or type(self.workflow_id) is not int or self.workflow_id <= 0):
            raise EvidenceError("Independently pinned private repository and workflow IDs are required")
        approved = _release_facts(facts)
        source = approved["source_sha"]
        version = approved["version"]
        run_id = approved["build_run_id"]
        base = f"/repos/{SOURCE_REPOSITORY}"
        repository = _get(base, self.read_token)
        if (repository.get("full_name") != SOURCE_REPOSITORY or repository.get("private") is not True
                or repository.get("default_branch") != MAIN or not _id(repository.get("id"), self.repository_id)):
            raise EvidenceError("GitHub returned a different private source repository")
        run_url = f"{base}/actions/runs/{run_id}"
        jobs = self._run(run_url, run_id, source)

        branch = _get(f"{base}/branches/{MAIN}", self.read_token)
        tip = _object(branch.get("commit")).get("sha")
        if branch.get("name") != MAIN or not isinstance(tip, str) or not SHA40.fullmatch(tip):
            raise EvidenceError("GitHub did not identify private main")
        if tip != source:
            comparison = _get(f"{base}/compare/{source}...{tip}?page=2&per_page=1", self.read_token)
            if comparison.get("status") != "ahead" or _object(comparison.get("merge_base_commit")).get("sha") != source:
                raise EvidenceError("The approved source is outside private main")
        cargo = _get(f"{base}/contents/Cargo.toml?ref={source}", self.read_token)
        if cargo.get("type") != "file" or cargo.get("encoding") != "base64" or not isinstance(cargo.get("content"), str):
            raise EvidenceError("GitHub did not return the approved Cargo manifest")
        toml = base64.b64decode("".join(cargo["content"].split()), validate=True).decode()
        package = re.search(r"(?ms)^\[package\][ \t]*\n(.*?)(?=^\[|\Z)", toml)
        versions = re.findall(r'^version\s*=\s*"([^"\n]+)"[ \t]*$', package[1] if package else "", re.MULTILINE)
        if versions != [version]:
            raise EvidenceError("The approved version differs from the source Cargo manifest")
        self._tag_is_unused(base, version)

        artifacts_url = f"{run_url}/artifacts?per_page=100"
        catalog = _archive_catalog(_get(artifacts_url, self.read_token), self.repository_id, run_id, source)
        self.snapshot.mkdir(mode=0o700)
        try:
            records = {}
            for name, (artifact_id, size, digest) in sorted(catalog.items()):
                filename = f"{artifact_id}.zip"
                archive = self.snapshot / filename
                with archive.open("xb") as output:
                    sha256, sha512 = _archive_hashes(self.downloads / filename, size, output)
                if sha256 != digest:
                    raise EvidenceError("An artifact archive differs from the GitHub digest")
                _verify_members(archive, name, version, source)
                archive.chmod(0o400)
                records[name] = {"artifact_id": artifact_id, "size": size, "sha256": digest, "sha512": sha512}
            if self._run(run_url, run_id, source) != jobs:
                raise EvidenceError("The build jobs changed while the release snapshot was verified")
            if _archive_catalog(_get(artifacts_url, self.read_token), self.repository_id, run_id, source) != catalog:
                raise EvidenceError("The artifact catalog changed while the release snapshot was verified")
            self._tag_is_unused(base, version)
            receipt = canonical_json({
                "schema": EVIDENCE_SCHEMA, "jobs": jobs, "release": approved, "repository_id": self.repository_id,
                "workflow_id": self.workflow_id, "run_attempt": 1, "artifacts": records,
            })
            receipt_file = self.snapshot / "evidence.json"
            with receipt_file.open("xb") as stream:
                stream.write(receipt)
            receipt_file.chmod(0o400)
            return receipt
        except BaseException:
            shutil.rmtree(self.snapshot)
            raise


def _committed_receipt(snapshot, committed_sha512):
    receipt_file = snapshot / "evidence.json"
    fd = os.open(receipt_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise EvidenceError("The committed receipt is not a regular file")
        receipt = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(receipt) > MAX_RECEIPT_BYTES or hashlib.sha512(receipt).hexdigest() != committed_sha512:
        raise EvidenceError("The evidence receipt differs from the committed approval")
    document = _json_object(receipt)
    artifacts = _object(document.get("artifacts"))
    if document.get("schema") != EVIDENCE_SCHEMA or artifacts.keys() != MEMBERS.keys():
        raise EvidenceError("The committed receipt is missing the release archives")
    approved = _release_facts(canonical_json(_object(document.get("release"))))
    if not _id(document.get("run_attempt"), 1):
        raise EvidenceError("Expected the original private build attempt")
    check_jobs(document.get("jobs"), approved["build_run_id"], approved["source_sha"], BUILD_JOBS)
    identifiers = set()
    for record in artifacts.values():
        record = _object(record)
        if (set(record) != {"artifact_id", "size", "sha256", "sha512"}
                or type(record["artifact_id"]) is not int or record["artifact_id"] <= 0
                or record["artifact_id"] in identifiers or type(record["size"]) is not int or record["size"] <= 0
                or not isinstance(record["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])
                or not isinstance(record["sha512"], str) or not re.fullmatch(r"[0-9a-f]{128}", record["sha512"])):
            raise EvidenceError("The committed receipt has invalid archive metadata")
        identifiers.add(record["artifact_id"])
    return document


def recheck_snapshot(snapshot: Path, committed_sha512: str) -> dict[str, Path]:
    """Resolve only the archived inputs covered by the committed approval."""
    document = _committed_receipt(snapshot, committed_sha512)
    paths = {}
    for name, record in document["artifacts"].items():
        path = snapshot / f"{record['artifact_id']}.zip"
        if _archive_hashes(path, record["size"]) != (record["sha256"], record["sha512"]):
            raise EvidenceError("A staged archive differs from the committed approval")
        paths[name] = path
    return paths


def stage_committed_release(connection, *, request_id: str, snapshot: Path, destination: Path) -> dict:
    """Extract signing inputs from private copies authenticated by a committed release approval."""
    if connection.in_transaction:
        raise EvidenceError("Release staging requires a committed database state")
    operation = connection.execute("""
        SELECT pending.facts, pending.evidence_sha512
        FROM pending_release_operations AS pending
        JOIN consumed_release_approvals AS consumed ON consumed.request_id = pending.request_id
        WHERE pending.request_id = ? AND pending.kind = 'release' AND consumed.kind = pending.kind
            AND consumed.run_id = pending.gate_run_id AND consumed.run_attempt = 1
            AND pending.evidence_sha512 IS NOT NULL
    """, (request_id,)).fetchone()
    if operation is None:
        raise EvidenceError("No committed approval exists for this release")
    facts, digest = operation
    document = _committed_receipt(snapshot, digest)
    release = _release_facts(facts)
    if canonical_json(_object(document.get("release"))) != facts:
        raise EvidenceError("The committed evidence names a different release")

    destination.mkdir(mode=0o700)
    try:
        with tempfile.TemporaryDirectory(dir=destination) as scratch:
            targets = {f"{PACKAGE}-{target}": target for target in (*LINUX_TARGETS, *APPLE_TARGETS)}
            for name, record in sorted(document["artifacts"].items()):
                filename = f"{record['artifact_id']}.zip"
                archive_copy = Path(scratch) / filename
                with archive_copy.open("xb") as output:
                    hashes = _archive_hashes(snapshot / filename, record["size"], output)
                if hashes != (record["sha256"], record["sha512"]):
                    raise EvidenceError("A staged archive differs from the committed approval")
                _verify_members(archive_copy, name, release["version"], release["source_sha"])
                if name in targets or name == SBOM:
                    folder = destination / ("sbom" if name == SBOM else targets[name])
                    member = f"{PACKAGE}.spdx.json" if name == SBOM else PACKAGE
                    folder.mkdir(mode=0o700)
                    path = folder / member
                    with ZipFile(archive_copy) as archive, archive.open(member) as source, path.open("xb") as output:
                        shutil.copyfileobj(source, output)
                    path.chmod(0o600 if name == SBOM else 0o700)
                archive_copy.unlink()
        return release
    except BaseException:
        shutil.rmtree(destination)
        raise
