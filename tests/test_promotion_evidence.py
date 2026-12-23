import base64
from contextlib import closing, nullcontext
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from release_gate import controller, promotion_evidence as evidence, qualification, request
from approval_fixture import approval
from job_fixture import install_jobs


class PromotionEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        fixture = Path(temporary.name)
        cls.private = fixture / "bundle.pem"
        cls.public = fixture / "bundle.der"
        cls.promotion_private = fixture / "promotion.pem"
        cls.promotion_public = fixture / "promotion.der"
        for private, public in ((cls.private, cls.public), (cls.promotion_private, cls.promotion_public)):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", private],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-outform", "DER", "-out", public],
                           check=True, capture_output=True)
        configured = os.environ.get("MITOSU_RELEASE_PROOF_VERIFIER")
        cls.bundle_verifier = Path(configured) if configured else fixture / "verify.py"
        if not configured:
            cls.bundle_verifier.write_text("""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser()
for name in ('manifest', 'bootstrap', 'signature', 'public-key'):
    parser.add_argument('--' + name, type=Path, required=True)
parser.add_argument('--print-bootstrap-sha512', action='store_true')
args = parser.parse_args()
bootstrap_sha512 = hashlib.sha512(args.bootstrap.read_bytes())
with tempfile.TemporaryDirectory() as scratch:
    message = Path(scratch) / 'message'
    message.write_bytes(b'mitosu-release-bundle-v2\\0' + hashlib.sha512(args.manifest.read_bytes()).digest()
                        + bootstrap_sha512.digest())
    subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
                    '-inkey', args.public_key, '-in', message, '-sigfile', args.signature],
                   check=True, stdout=subprocess.DEVNULL)
if args.print_bootstrap_sha512:
    print(bootstrap_sha512.hexdigest())
""")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.snapshot = self.root / "verified"
        self.manifest = self.root / "manifest.tsv"
        self.bootstrap = self.root / "bootstrap"
        self.proof = self.root / "proof"
        self.version = "1.2.3"
        rows = ["MITOSU_INSTALL_RELEASE_V2", f"version\t{self.version}"]
        installations = {}
        for platform in sorted(evidence.INSTALL_TARGETS):
            executable = f"program-{platform}".encode()
            mac = platform in evidence.APPLE_TARGETS
            payload = b"package-" + executable if mac else executable
            kind = "pkg" if mac else "binary"
            digest = hashlib.sha512(payload).hexdigest()
            binary = hashlib.sha512(executable).hexdigest()
            rows.append(f"artifact\t{platform}\tpayload\t{kind}\tapp-{platform}\t{len(payload)}\t{digest}\t-")
            installations[platform] = {
                "payload_size": len(payload), "payload_sha512": digest,
                "executable_size": len(executable), "executable_sha512": binary,
                "initial_sha512": binary, "after_reboot_sha512": binary,
            }
        self.manifest.write_bytes(("\n".join(rows) + "\n").encode())
        self.bootstrap.write_bytes(b"#!/bin/sh\nexit 0\n")
        bootstrap = hashlib.sha512(self.bootstrap.read_bytes())
        self.sign_bundle()
        self.facts = {
            "version": self.version, "e2e_run_ids": [456, 789, 810, 811],
            "manifest_sha512": hashlib.sha512(self.manifest.read_bytes()).hexdigest(),
            "bootstrap_sha512": bootstrap.hexdigest(),
            "previous_generation": 0, "previous_bootstrap_sha512": None,
        }
        self.write_qualification()
        self.bundle = evidence.PublishedRelease(self.manifest, self.bootstrap, self.proof, self.public,
                                               self.bundle_verifier)
        self.repository, self.repo_id = "fixture/clean-installs", 41
        self.workflow, self.workflow_id, self.revision = ".github/workflows/clean-install.yml", 42, "c" * 40
        self.verifier = evidence.PromotionEvidenceVerifier(
            "test-token", self.repository, self.repo_id, self.workflow_id, self.workflow, self.revision,
            self.bundle, self.downloads, self.snapshot,
        )
        self.base = f"/repos/{self.repository}"
        repository = {"id": self.repo_id, "full_name": self.repository, "private": True}
        self.responses = {self.base: repository}
        for index, (run_id, platform) in enumerate(zip(self.facts["e2e_run_ids"], (
            "aarch64-apple-darwin", "x86_64-unknown-linux-musl",
            "x86_64-apple-darwin", "aarch64-unknown-linux-musl",
        ), strict=True), 1):
            url = f"{self.base}/actions/runs/{run_id}"
            self.responses[f"{url}/attempts/1/jobs?per_page=100"] = install_jobs(run_id, self.revision)
            self.responses[url] = {
                "id": run_id, "workflow_id": self.workflow_id, "path": self.workflow, "run_attempt": 1,
                "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
                "head_branch": "main", "head_sha": self.revision, "repository": repository,
                "head_repository": repository,
            }
            entry = {"id": index, "name": f"clean-install-{platform}", "expired": False, "workflow_run": {
                "id": run_id, "head_repository_id": self.repo_id, "repository_id": self.repo_id,
                "head_branch": "main", "head_sha": self.revision,
            }}
            stages = ["clean", "install", "initial_heartbeat", "reboot", "heartbeat_after_reboot"]
            if platform in evidence.APPLE_TARGETS:
                stages.append("package")
            tls = {"protocol": "TLSv1_3", "group": "X25519MLKEM768", "cipher": "TLS13_AES_256_GCM_SHA384",
                   "signer": "ML_DSA_87", "handshake": "Full"}
            receipt = {"schema": evidence.RECEIPT_SCHEMA, "run_id": run_id, "target": platform,
                       "version": self.version, "release_url": f"https://install.mitosu.io/releases/{self.version}",
                       "manifest_sha512": self.facts["manifest_sha512"], "bootstrap_sha512": bootstrap.hexdigest(),
                       "bundle_key_sha512": hashlib.sha512(self.public.read_bytes()).hexdigest(),
                       "bundle_signature_sha512": hashlib.sha512(self.proof.read_bytes()).hexdigest(),
                       "installation": installations[platform],
                       "ssh": {stage: evidence.SSH_PROFILE for stage in stages},
                       "coordinator_tls": {
                           "initial_heartbeat": tls | {"channel_sha256": f"{index:064x}"},
                           "heartbeat_after_reboot": tls | {"channel_sha256": f"{index + 4:064x}",
                                                          "handshake": "FullWithHelloRetryRequest"},
                       },
                       "checks": {name: True for name in evidence.REQUIRED_CHECKS}}
            self.write_receipt(entry, receipt)
            self.responses[f"{url}/artifacts?per_page=100"] = {"total_count": 1, "artifacts": [entry]}

    def write_qualification(self, catalog=None):
        if catalog is None:
            results = {}
            release = {key: self.facts[key] for key in qualification.RELEASE_FIELDS}
            build = "4c7641e0-149f-401c-b751-a0fff5599717"
            delivery = request.canonical_json({
                "schema": 1,
                "delivery_id": "c40cbf6e-ee93-440d-ba32-4731d5968cb7",
                "release_proof_sha512": "d" * 128,
                "build_info": {"version": "0.1.0", "build_number": "20261222.2.1", "build_date": "2026-12-22T19:00:00Z"},
                "app_id": "1234567890",
                "group_id": "internal-group",
                "build_id": build,
                "processing_state": "VALID",
                "internal_build_state": "READY_FOR_BETA_TESTING",
                "group_assignment": "verified",
                "url": f"https://appstoreconnect.apple.com/apps/1234567890/testflight/ios/{build}",
            })
            (self.downloads / qualification.TESTFLIGHT_RECEIPT).write_bytes(delivery)
            delivery_sha512 = hashlib.sha512(delivery).hexdigest()
            ipad = {
                "distribution": "testflight", "bundle_id": "io.mitosu.app.ipad",
                "version": "0.1.0", "build_number": "20261222.2.1", "build_id": build,
                "delivery_sha512": delivery_sha512, "release_proof_sha512": "d" * 128,
            }
            counts = {"startup-backup": 6, "mls-terminal-shared-pty": 28}
            for suite, requirements in qualification.SUITES.items():
                result = {
                    "source_sha": "c" * 40,
                    "mode": "signed-release", "passed": counts.get(suite, 1),
                    "failed": 0, "skipped": 0,
                    "platforms": sorted({min(group) for group in requirements}),
                }
                document = {"schema": qualification.REPORT_SCHEMA, "suite": suite, **release, **result}
                if "physical-ipad" in result["platforms"]:
                    document["ipad_testflight"] = ipad
                if suite in qualification.CLOUD_ACCESS:
                    document["cloud_access"] = self.cloud_access(result["platforms"], ipad)
                if suite == "mls-terminal-shared-pty":
                    document["shared_terminal"] = self.shared_terminal(result, ipad)
                if suite == "startup-backup":
                    document["startup_backup_runs"] = {
                        platform: {
                            "schema": qualification.STARTUP_REPORT_SCHEMA, "source_sha": result["source_sha"],
                            "architecture": architecture, "credential_mode": "system",
                            "workload_bytes": qualification.STARTUP_WORKLOAD_BYTES,
                            "xcresult": qualification.STARTUP_XCTEST,
                            "checks": dict.fromkeys(qualification.STARTUP_CHECKS, True),
                            "distribution": {
                                "tag": "v1.2.3-build.4", "source_commit": "5" * 40, "build_commit": "6" * 40,
                                "manifest_sha512": "7" * 128, "signer_der_sha512": "8" * 128,
                                **{name: {"sha512": digit * 128, "size": 10}
                                   for name, digit in zip(("image", "provenance", "installed_binary"), digits)},
                            },
                        }
                        for (platform, architecture), digits in zip(qualification.STARTUP_ARCHITECTURES.items(),
                                                                     ("abc", "def"))
                    }
                if suite == "hybrid-noise":
                    document["runner_reports"] = {
                        platform: {
                            "schema": qualification.RUNNER_REPORT_SCHEMA, "platform": f"linux/{architecture}",
                            "architecture": architecture, "transport": qualification.RUNNER_TRANSPORT,
                            "encrypted_round_trips": 260, "rejected_mismatches": ["psk", "identity", "channel"],
                            "image_index_digest": "sha256:" + "5" * 64, "lock_sha512": "6" * 128,
                            "descriptor_sha512": "7" * 128, "executable_sha256": digit * 64,
                            "executable_sha512": digit * 128,
                        }
                        for (platform, architecture), digit in zip(qualification.RUNNER_PLATFORMS.items(), "89")
                    }
                data = request.canonical_json(document)
                (self.downloads / f"qualification-{suite}.json").write_bytes(data)
                results[suite] = {**result, "report_sha512": hashlib.sha512(data).hexdigest()}
            catalog = {"schema": qualification.CATALOG_SCHEMA, **release,
                       "ipad_delivery_sha512": delivery_sha512, "suites": results}
        data = request.canonical_json(catalog)
        (self.downloads / qualification.CATALOG).write_bytes(data)
        self.facts["qualification_sha512"] = hashlib.sha512(data).hexdigest()

    @staticmethod
    def shared_terminal(result, ipad):
        apple, = set(result["platforms"]) & qualification.MACOS
        linux, = set(result["platforms"]) & qualification.LINUX
        return {
            "schema": qualification.SHARED_TERMINAL_SCHEMA,
            "source_sha": result["source_sha"], "checks": 28, "fixture_closed": True,
            "platforms": list(result["platforms"]),
            "mac_release": {
                "tag": "v1.2.3-build.4", "source_commit": "d" * 40, "build_commit": "a" * 40,
                "architecture": qualification.STARTUP_ARCHITECTURES[apple],
                "manifest_sha512": "e" * 128, "signer_der_sha512": "9" * 128,
                "installed_binary": {"size": 1234, "sha512": "f" * 128},
            },
            "terminal_proof": {
                "mode": "signed-terminal", "tag": "v1.2.3", "source_commit": "5" * 40,
                "approval_sha512": "a" * 128, "public_key_sha512": "7" * 128,
                "files": {"linux": {
                    "target": qualification.LINUX_TERMINAL_TARGETS[linux],
                    "manifest_sha512": "b" * 128, "signature_sha512": "c" * 128,
                    "executable": {"size": 1234, "sha512": "d" * 128},
                }},
            },
            "ipad_release": {field: value for field, value in ipad.items() if field != "distribution"},
            "mls": {
                "wire_suite": "0x0022", "ciphersuite": qualification.SHARED_TERMINAL_CIPHERSUITE,
                "enrolled_peers": 4, "managed_tls": {
                    "profile": qualification.CLOUD_TLS,
                    "connections": {role: {"coordinator": 1, "relay": 1}
                                    for role in qualification.SHARED_TERMINAL_LAUNCHES},
                },
            },
        }

    @staticmethod
    def cloud_access(platforms, ipad):
        roles = {"mac", "mac_restart", "linux", "mac_app", "mac_app_relaunch", "linux_terminal"}
        physical = "physical-ipad" in platforms
        if physical:
            roles.add("ipad_app")
        linux_platform, = qualification.LINUX.intersection(platforms)
        report = {
            "wire_suite": "0x0022", "enrolled_signer": True, "rooms": 4, "app_rooms": 5,
            "same_nodes_after_restart": True, "distinct_nodes": 15 if physical else 10,
            "mac_release": {"bundle_id": "io.mitosu.app", "source_commit": "d" * 40,
                            "manifest_sha512": "e" * 128, "binary_sha512": "f" * 128},
            "terminal_proof": {"mode": "signed-terminal", "approval_sha512": "a" * 128, "files": {
                "linux": {"target": qualification.LINUX_TERMINAL_TARGETS[linux_platform],
                          "manifest_sha512": "b" * 128, "signature_sha512": "c" * 128,
                          "executable": {"size": 1234, "sha512": "d" * 128}},
            }},
            "terminal_image_id": "sha256:" + "e" * 64,
            "managed_tls": {"profile": qualification.CLOUD_TLS,
                            "connections": {role: {"coordinator": 1, "relay": 1} for role in roles}},
        }
        if physical:
            report["ipad_release"] = {key: value for key, value in ipad.items() if key != "distribution"}
        return report

    def sign_bundle(self):
        manifest_digest = hashlib.sha512(self.manifest.read_bytes()).digest()
        bootstrap_digest = hashlib.sha512(self.bootstrap.read_bytes()).digest()
        transcript = self.root / "transcript"
        transcript.write_bytes(b"mitosu-release-bundle-v2\0" + manifest_digest + bootstrap_digest)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.private,
                        "-in", transcript, "-out", self.proof], check=True, capture_output=True)

    def write_receipt(self, entry, receipt):
        path = self.downloads / f"{entry['id']}.zip"
        with ZipFile(path, "w") as archive:
            archive.writestr("receipt.json", request.canonical_json(receipt))
        entry["digest"] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        entry["size_in_bytes"] = path.stat().st_size

    def catalog(self, run_id):
        return self.responses[f"{self.base}/actions/runs/{run_id}/artifacts?per_page=100"]["artifacts"]

    def api(self, path, token):
        self.assertEqual(token, "test-token")
        return self.responses[path]

    def verify(self):
        with patch.object(evidence, "_get", side_effect=self.api):
            return self.verifier("promotion", request.canonical_json(self.facts))

    def test_promotion_refuses_missing_or_substituted_qualification_evidence(self):
        for filename in (qualification.CATALOG, qualification.TESTFLIGHT_RECEIPT, "qualification-ipad-secrets.json"):
            path = self.downloads / filename
            original = path.read_bytes()
            with self.subTest(filename=filename, change="missing"):
                path.unlink()
                with patch.object(evidence, "_get", side_effect=self.api), \
                        self.assertRaisesRegex(evidence.EvidenceError, "Missing or unreadable"):
                    self.verifier("promotion", request.canonical_json(self.facts))
                self.assertFalse(self.snapshot.exists())
            with self.subTest(filename=filename, change="substituted"):
                path.write_bytes(original + b"\n")
                with patch.object(evidence, "_get", side_effect=self.api), \
                        self.assertRaisesRegex(evidence.EvidenceError, "differs from the review"):
                    self.verifier("promotion", request.canonical_json(self.facts))
                self.assertFalse(self.snapshot.exists())
            path.write_bytes(original)

    def test_qualification_command_creates_exact_catalog_and_preserves_existing_review(self):
        catalog = self.downloads / qualification.CATALOG
        expected = catalog.read_bytes()
        catalog.unlink()
        command = [
            sys.executable, "-m", "release_gate.promotion_evidence", str(self.downloads),
            "--version", self.facts["version"],
            "--manifest-sha512", self.facts["manifest_sha512"],
            "--bootstrap-sha512", self.facts["bootstrap_sha512"],
        ]
        result = subprocess.run(command, check=True, capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), self.facts["qualification_sha512"])
        self.assertEqual(catalog.read_bytes(), expected)
        self.assertEqual(catalog.stat().st_mode & 0o777, 0o600)
        evidence._check_qualification(self.downloads, self.facts)
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(catalog.read_bytes(), expected)

    def test_qualification_builder_rejects_incomplete_or_mismatched_reports(self):
        path = self.downloads / "qualification-ipad-cloud-access.json"
        original = path.read_bytes()
        report = json.loads(original)
        release = [self.facts[key] for key in qualification.RELEASE_FIELDS]
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            evidence.build_qualification_catalog(self.downloads, *release)
        for change in (
            {"skipped": 1},
            {"manifest_sha512": "1" * 128},
            {"ipad_testflight": {}},
            {"cloud_access": {}},
        ):
            with self.subTest(change=list(change)):
                path.write_bytes(request.canonical_json(report | change))
                with self.assertRaises(evidence.EvidenceError):
                    evidence.build_qualification_catalog(self.downloads, *release)

    def test_reviewed_catalog_still_requires_every_signed_suite_and_platform(self):
        name = qualification.CATALOG
        original = (self.downloads / name).read_bytes()
        for invalid, expected in (
            (lambda doc: doc["suites"].pop("startup-backup"), "sixteen signed suite"),
            (lambda doc: doc.update(version="1.2.4"), "approved release"),
            (lambda doc: doc["suites"]["ipad-secrets"].update(platforms=["macos-arm64"]), "ipad-secrets"),
            (lambda doc: doc["suites"]["hybrid-noise"].update(platforms=["linux-arm64"]), "hybrid-noise"),
            (lambda doc: doc["suites"]["room-storage-sync"].update(mode="development"), "room-storage-sync"),
            (lambda doc: doc["suites"]["startup-backup"].update(skipped=1), "startup-backup"),
            (lambda doc: doc["suites"]["tui-notes-parity"].update(platforms=["macos-arm64", "linux-x86-64"]),
             "tui-notes-parity"),
            (lambda doc: doc["suites"]["startup-backup"].update(passed=True), "startup-backup"),
            (lambda doc: doc["suites"]["ipad-secrets"].update(
                report_sha512=doc["suites"]["ipad-cloud-access"]["report_sha512"]), "ipad-secrets"),
        ):
            with self.subTest(expected=expected):
                document = json.loads(original)
                invalid(document)
                self.write_qualification(document)
                with patch.object(evidence, "_get", side_effect=self.api), \
                        self.assertRaisesRegex(evidence.EvidenceError, expected):
                    self.verifier("promotion", request.canonical_json(self.facts))
                self.assertFalse(self.snapshot.exists())

    def test_reviewed_catalog_requires_the_platforms_in_each_client_topology(self):
        path = self.downloads / qualification.CATALOG
        original = path.read_bytes()
        for suite, platforms in (
            ("basic-notes-sync", ["linux-x86-64"]),
            ("mac-cloud-access", ["linux-x86-64"]),
            ("mac-cloud-access", ["macos-arm64"]),
            ("ipad-cloud-access", ["physical-ipad", "macos-arm64"]),
            ("ipad-cloud-access", ["physical-ipad", "linux-x86-64"]),
            ("mac-linux-notes-sync", ["macos-arm64"]),
            ("mac-linux-notes-sync", ["linux-arm64"]),
            ("mls-terminal-shared-pty", ["physical-ipad", "macos-arm64"]),
            ("mls-terminal-shared-pty", ["physical-ipad", "linux-x86-64"]),
            ("notes-client-3way-sync", ["macos-arm64"]),
            ("notes-client-bidirectional-adds", ["macos-arm64"]),
            ("notes-new-client-fullsync", ["linux-arm64"]),
            ("returning-folder-sync", ["macos-arm64"]),
            ("room-storage-sync", ["linux-x86-64"]),
            ("tui-cross-host-sync", ["macos-arm64"]),
        ):
            with self.subTest(suite=suite, platforms=platforms):
                document = json.loads(original)
                document["suites"][suite]["platforms"] = platforms
                self.write_qualification(document)
                with self.assertRaisesRegex(evidence.EvidenceError, f"qualification for {suite}"):
                    qualification.approved_reports(path.read_bytes(), self.facts)

    def test_cross_platform_suite_accepts_either_supported_architecture(self):
        path = self.downloads / qualification.CATALOG
        document = json.loads(path.read_bytes())
        suite = "mac-linux-notes-sync"
        for platforms in (["macos-x86-64", "linux-arm64"], ["macos-arm64", "linux-x86-64"]):
            with self.subTest(platforms=platforms):
                document["suites"][suite]["platforms"] = platforms
                self.write_qualification(document)
                reports, _ = qualification.approved_reports(path.read_bytes(), self.facts)
                self.assertEqual(reports[suite]["platforms"], platforms)

    def test_committed_promotion_rejects_changed_qualification_bytes(self):
        with patch.object(evidence, "_get", side_effect=self.api):
            receipt = self.verifier("promotion", request.canonical_json(self.facts))
        committed = hashlib.sha512(receipt).hexdigest()
        for filename in (qualification.CATALOG, qualification.TESTFLIGHT_RECEIPT, "qualification-ipad-secrets.json"):
            with self.subTest(filename=filename):
                path = self.snapshot / filename
                saved = path.read_bytes()
                path.chmod(0o600)
                path.write_bytes(saved + b"\n")
                with self.assertRaisesRegex(evidence.EvidenceError, "differs from the review"):
                    evidence.recheck_promotion(self.snapshot, committed)
                path.write_bytes(saved)

    def test_reviewed_report_must_match_the_release_and_catalog_result(self):
        suite = "ipad-secrets"
        path = self.downloads / f"qualification-{suite}.json"
        original = json.loads(path.read_bytes())
        for field, invalid in (
            ("schema", "unbound-result"),
            ("suite", "room-storage-sync"),
            ("version", "1.2.4"),
            ("manifest_sha512", "d" * 128),
            ("bootstrap_sha512", "e" * 128),
            ("source_sha", "b" * 40),
            ("mode", "development"),
            ("passed", True),
            ("failed", 1),
            ("skipped", 1),
            ("platforms", ["macos-arm64"]),
        ):
            with self.subTest(field=field):
                data = request.canonical_json({**original, field: invalid})
                path.write_bytes(data)
                catalog = json.loads((self.downloads / qualification.CATALOG).read_bytes())
                catalog["suites"][suite]["report_sha512"] = hashlib.sha512(data).hexdigest()
                self.write_qualification(catalog)
                with self.assertRaisesRegex(evidence.EvidenceError, f"reviewed {field}: {suite}"):
                    self.verify()
                self.assertFalse(self.snapshot.exists())

    def test_physical_ipad_reports_must_name_the_approved_testflight_install(self):
        original_catalog = (self.downloads / qualification.CATALOG).read_bytes()
        for suite in ("ipad-cloud-access", "ipad-secrets", "ipad-workspace-sync", "mls-terminal-shared-pty"):
            path = self.downloads / f"qualification-{suite}.json"
            original = path.read_bytes()
            for changes in (None, {"distribution": "development-fixture"}, {"bundle_id": "io.mitosu.fixture"},
                            {"build_number": "20261222.2.2"}, {"delivery_sha512": "b" * 128},
                            {"release_proof_sha512": "b" * 128}):
                with self.subTest(suite=suite, changes=changes):
                    report = json.loads(original)
                    if changes is None:
                        del report["ipad_testflight"]
                    else:
                        report["ipad_testflight"].update(changes)
                    data = request.canonical_json(report)
                    path.write_bytes(data)
                    catalog = json.loads(original_catalog)
                    catalog["suites"][suite]["report_sha512"] = hashlib.sha512(data).hexdigest()
                    self.write_qualification(catalog)
                    with self.assertRaisesRegex(evidence.EvidenceError, f"reviewed TestFlight build: {suite}"):
                        self.verify()
                    self.assertFalse(self.snapshot.exists())
            path.write_bytes(original)

    def test_hybrid_noise_report_requires_both_runner_results_for_one_image(self):
        suite = "hybrid-noise"
        original = (self.downloads / f"qualification-{suite}.json").read_bytes()
        catalog = json.loads((self.downloads / qualification.CATALOG).read_bytes())
        record = catalog["suites"][suite]
        qualification.verify_report(original, suite, record, self.facts, None)
        for overrides in (
            {"image_index_digest": "sha256:" + "a" * 64}, {"lock_sha512": "b" * 128},
            {"descriptor_sha512": "c" * 128}, {"executable_sha512": "8" * 128},
            {"platform": "linux/aarch64"}, {"encrypted_round_trips": 259},
            {"rejected_mismatches": ["psk", "identity"]}, {"transport": "development"},
        ):
            with self.subTest(overrides=list(overrides)):
                document = json.loads(original)
                document["runner_reports"]["linux-x86-64"].update(overrides)
                data = request.canonical_json(document)
                updated = {**record, "report_sha512": hashlib.sha512(data).hexdigest()}
                with self.assertRaisesRegex(evidence.EvidenceError, "signed runner evidence"):
                    qualification.verify_report(data, suite, updated, self.facts, None)
        document = json.loads(original)
        del document["runner_reports"]["linux-arm64"]
        data = request.canonical_json(document)
        updated = {**record, "report_sha512": hashlib.sha512(data).hexdigest()}
        with self.assertRaisesRegex(evidence.EvidenceError, "signed runner evidence"):
            qualification.verify_report(data, suite, updated, self.facts, None)

    def test_startup_backup_requires_both_native_proofs_and_all_cases(self):
        suite = "startup-backup"
        original = (self.downloads / f"qualification-{suite}.json").read_bytes()
        catalog = json.loads((self.downloads / qualification.CATALOG).read_bytes())
        record = catalog["suites"][suite]
        qualification.verify_report(original, suite, record, self.facts, None)

        for path, value in (
            (("startup_backup_runs",), None),
            (("startup_backup_runs", "macos-x86-64"), None),
            (("startup_backup_runs", "macos-x86-64", "architecture"), "arm64"),
            (("startup_backup_runs", "macos-x86-64", "source_sha"), "d" * 40),
            (("startup_backup_runs", "macos-x86-64", "credential_mode"), "development"),
            (("startup_backup_runs", "macos-x86-64", "xcresult", "passedTests"), 2),
            (("startup_backup_runs", "macos-x86-64", "xcresult", "failedTests"), False),
            (("startup_backup_runs", "macos-x86-64", "checks", "retry_completed"), False),
            (("startup_backup_runs", "macos-x86-64", "checks", "fresh_launch_completed"), False),
            (("startup_backup_runs", "macos-x86-64", "distribution", "manifest_sha512"), "9" * 128),
            (("startup_backup_runs", "macos-x86-64", "distribution", "signer_der_sha512"), "9" * 128),
            (("startup_backup_runs", "macos-x86-64", "distribution", "image", "sha512"), "a" * 128),
            (("startup_backup_runs", "macos-x86-64", "distribution", "installed_binary", "sha512"), "c" * 128),
            (("passed",), 5),
        ):
            with self.subTest(path=path):
                document = json.loads(original)
                parent = document
                for field in path[:-1]:
                    parent = parent[field]
                parent[path[-1]] = value
                data = request.canonical_json(document)
                updated = {**record, "passed": document["passed"], "report_sha512": hashlib.sha512(data).hexdigest()}
                with self.assertRaisesRegex(evidence.EvidenceError, "native startup backup evidence"):
                    qualification.verify_report(data, suite, updated, self.facts, None)

    def test_shared_terminal_requires_the_exact_signed_clients_and_all_launches(self):
        suite = "mls-terminal-shared-pty"
        original = (self.downloads / f"qualification-{suite}.json").read_bytes()
        document = json.loads(original)
        ipad = document["ipad_testflight"]
        reviewed = {**document, "report_sha512": hashlib.sha512(original).hexdigest()}
        qualification.verify_report(original, suite, reviewed, self.facts, ipad)
        path = ("shared_terminal",)
        for field, value in (
            (path, None),
            (path + ("source_sha",), "3" * 40),
            (path + ("fixture_closed",), False),
            (path + ("checks",), 27),
            (path + ("checks",), 28.0),
            (path + ("platforms",), ["macos-arm64", "linux-x86-64", "physical-ipad"]),
            (path + ("mac_release", "architecture"), "x86_64"),
            (path + ("mac_release", "installed_binary", "sha512"), "0" * 128),
            (path + ("terminal_proof", "mode"), "development"),
            (path + ("terminal_proof", "files", "linux", "target"), "x86_64-unknown-linux-gnu"),
            (path + ("ipad_release", "build_id"), "another-build"),
            (path + ("mls", "wire_suite"), "0x0907"),
            (path + ("mls", "enrolled_peers"), 3),
            (path + ("mls", "managed_tls", "connections", "reconnected_terminal"), None),
            (path + ("mls", "managed_tls", "connections", "ipad_3", "relay"), 0),
        ):
            with self.subTest(field=field, value=value):
                changed = json.loads(original)
                parent = changed
                for name in field[:-1]:
                    parent = parent[name]
                parent[field[-1]] = value
                contents = request.canonical_json(changed)
                new_review = {**reviewed, "report_sha512": hashlib.sha512(contents).hexdigest()}
                with self.assertRaisesRegex(evidence.EvidenceError, "signed shared terminal evidence"):
                    qualification.verify_report(contents, suite, new_review, self.facts, ipad)

    def test_cloud_access_report_requires_the_signed_clients_and_independent_transport(self):
        for suite in ("mac-cloud-access", "ipad-cloud-access"):
            original = json.loads((self.downloads / f"qualification-{suite}.json").read_bytes())
            ipad = original.get("ipad_testflight")
            cases = [
                lambda doc: doc.pop("cloud_access"),
                lambda doc: doc["cloud_access"].update(wire_suite="0x0907"),
                lambda doc: doc["cloud_access"]["mac_release"].update(binary_sha512="0" * 128),
                lambda doc: doc["cloud_access"]["terminal_proof"].update(mode="development"),
                lambda doc: doc["cloud_access"]["terminal_proof"]["files"]["linux"].update(
                    target="x86_64-unknown-linux-gnu"),
                lambda doc: doc["cloud_access"].update(terminal_image_id="mitosu-terminal:latest"),
                lambda doc: doc["cloud_access"]["managed_tls"]["connections"].pop("linux_terminal"),
                lambda doc: doc["cloud_access"]["managed_tls"]["connections"]["mac_app_relaunch"].update(relay=0),
            ]
            if ipad:
                cases.append(lambda doc: doc["cloud_access"]["ipad_release"].update(build_number="99"))
            for index, invalidate in enumerate(cases):
                with self.subTest(suite=suite, case=index):
                    document = json.loads(request.canonical_json(original))
                    invalidate(document)
                    raw = request.canonical_json(document)
                    reviewed = {**original, "report_sha512": hashlib.sha512(raw).hexdigest()}
                    with self.assertRaisesRegex(evidence.EvidenceError, f"signed cloud access evidence: {suite}"):
                        qualification.verify_report(raw, suite, reviewed, self.facts, ipad)

    def test_reviewed_digest_cannot_substitute_an_incomplete_testflight_delivery(self):
        path = self.downloads / qualification.TESTFLIGHT_RECEIPT
        original = path.read_bytes()
        catalog = json.loads((self.downloads / qualification.CATALOG).read_bytes())
        for changes in ({"schema": True}, {"processing_state": "PROCESSING"}, {"group_assignment": "pending"},
                        {"internal_build_state": "EXPIRED"}, {"release_proof_sha512": "0" * 128},
                        {"delivery_id": "missing"}, {"build_id": "different-build"}):
            with self.subTest(changes=changes):
                data = request.canonical_json(json.loads(original) | changes)
                path.write_bytes(data)
                catalog["ipad_delivery_sha512"] = hashlib.sha512(data).hexdigest()
                self.write_qualification(catalog)
                with self.assertRaisesRegex(evidence.EvidenceError, "processed TestFlight delivery"):
                    self.verify()
                self.assertFalse(self.snapshot.exists())

    def test_hosted_controller_cannot_approve_clean_install(self):
        response = self.responses[f"{self.base}/actions/runs/456/attempts/1/jobs?per_page=100"]
        job, = response["jobs"]
        for changes in ({"labels": ["ubuntu-latest"]}, {"labels": ["self-hosted", "Linux", "X64"]},
                        {"run_id": 789}, {"run_attempt": 2}, {"runner_id": 0}, {"steps": []}):
            with self.subTest(change=changes), patch.dict(job, changes), self.assertRaises(evidence.EvidenceError):
                self.verify()
            self.assertFalse(self.snapshot.exists())

    def test_controller_job_must_stay_fixed_through_download(self):
        path = f"{self.base}/actions/runs/456/attempts/1/jobs?per_page=100"
        reads = 0

        def get(url, token):
            nonlocal reads
            result = self.api(url, token)
            if url == path:
                reads += 1
                result["jobs"][0]["id"] += 1
            return result

        with patch.object(evidence, "_get", side_effect=get), self.assertRaisesRegex(
                evidence.EvidenceError, "jobs changed"):
            self.verifier("promotion", request.canonical_json(self.facts))
        self.assertEqual(reads, 2)
        self.assertFalse(self.snapshot.exists())

    def test_committed_promotion_rechecks_dispatch_jobs(self):
        document = json.loads(self.verify())
        first, second = document["receipts"][:2]
        saved = self.snapshot / "evidence.json"
        saved.chmod(0o600)
        for replacement in ([], second["jobs"], [first["jobs"][0] | {"runner_id": False}],
                            [first["jobs"][0] | {"id": second["jobs"][0]["id"]}]):
            with patch.dict(first, jobs=replacement):
                content = request.canonical_json(document)
                saved.write_bytes(content)
                with self.assertRaises(evidence.EvidenceError):
                    evidence.recheck_promotion(self.snapshot, hashlib.sha512(content).hexdigest())

    def test_binds_the_verified_bundle_and_all_four_targets(self):
        receipt = self.verify()
        result = json.loads(receipt)
        self.assertEqual(result["promotion"], self.facts)
        self.assertEqual(result["ssh_profile"], evidence.SSH_PROFILE)
        self.assertCountEqual([record["run_id"] for record in result["receipts"]], [456, 789, 810, 811])
        self.assertCountEqual([record["target"] for record in result["receipts"]], evidence.INSTALL_TARGETS)
        self.assertEqual((self.snapshot / "evidence.json").read_bytes(), receipt)
        digest = hashlib.sha512(receipt).hexdigest()
        version, manifest, bootstrap = evidence.recheck_promotion(self.snapshot, digest)
        self.assertEqual(version, self.version)
        self.assertEqual(manifest.read_bytes(), self.manifest.read_bytes())
        self.assertEqual(bootstrap.read_bytes(), self.bootstrap.read_bytes())
        bootstrap.chmod(0o600)
        bootstrap.write_bytes(b"changed")
        with self.assertRaisesRegex(evidence.EvidenceError, "differs from the committed promotion"):
            evidence.recheck_promotion(self.snapshot, digest)

    def test_committed_evidence_requires_the_current_schema(self):
        previous = json.loads(self.verify())
        previous["schema"] = "io.mitosu.private-promotion-evidence/v8"
        contents = request.canonical_json(previous)
        saved = self.snapshot / "evidence.json"
        saved.chmod(0o600)
        saved.write_bytes(contents)
        with self.assertRaisesRegex(evidence.EvidenceError, "is not a promotion receipt"):
            evidence.recheck_promotion(self.snapshot, hashlib.sha512(contents).hexdigest())

    def test_rejects_a_failed_or_substituted_run(self):
        url = f"{self.base}/actions/runs/789"
        for field, value in (("run_attempt", 2), ("workflow_id", 51), ("head_sha", "d" * 40),
                             ("conclusion", "failure"), ("event", "pull_request")):
            with self.subTest(field=field), patch.dict(self.responses[url], {field: value}):
                with self.assertRaisesRegex(evidence.EvidenceError, "successful first dispatch"):
                    self.verify()
        self.assertFalse(self.snapshot.exists())

    def test_refuses_an_incomplete_request_before_download(self):
        self.facts["e2e_run_ids"] = [456, 789]
        with patch.object(evidence, "_get") as fetch, self.assertRaisesRegex(
                evidence.EvidenceError, "four to sixteen"):
            self.verifier("promotion", request.canonical_json(self.facts))
        fetch.assert_not_called()
        self.assertFalse(self.snapshot.exists())

    def test_a_second_machine_of_the_same_architecture_cannot_fill_a_gap(self):
        for first, other in ((456, 810), (810, 456), (789, 811), (811, 789)):
            entry, = self.catalog(first)
            duplicate, = self.catalog(other)
            with ZipFile(self.downloads / f"{entry['id']}.zip") as archive:
                receipt = json.loads(archive.read("receipt.json"))
            replacement = duplicate["name"].removeprefix(evidence.RECEIPT_PREFIX)
            with self.subTest(target=receipt["target"]), patch.dict(entry, name=duplicate["name"]):
                self.write_receipt(entry, receipt | {"target": replacement})
                with self.assertRaisesRegex(evidence.EvidenceError, receipt["target"]):
                    self.verify()
                self.assertFalse(self.snapshot.exists())
            self.write_receipt(entry, receipt)

    def test_one_dispatch_cannot_supply_two_targets(self):
        entry, = self.catalog(456)
        second, = self.catalog(810)
        extra = second | {"workflow_run": entry["workflow_run"]}
        url = f"{self.base}/actions/runs/456/artifacts?per_page=100"
        with patch.dict(self.responses[url], artifacts=[entry, extra], total_count=2), self.assertRaisesRegex(
                evidence.EvidenceError, "one clean-machine receipt"):
            self.verify()
        self.assertFalse(self.snapshot.exists())

    def test_rechecks_target_coverage_and_dispatch_identity_before_issuance(self):
        committed = json.loads(self.verify())
        records = committed["receipts"]
        first, _, other, _ = records
        saved = self.snapshot / "evidence.json"
        saved.chmod(0o600)
        for changes in ({"run_id": other["run_id"]}, {"run_id": 999}, {"run_id": False},
                        {"target": other["target"]}, {"target": "unapproved"}, {"target": []}):
            contents = request.canonical_json(committed | {"receipts": [first | changes, *records[1:]]})
            saved.write_bytes(contents)
            with self.subTest(change=changes), self.assertRaisesRegex(evidence.EvidenceError, "clean-machine"):
                evidence.recheck_promotion(self.snapshot, hashlib.sha512(contents).hexdigest())

    def test_missing_record_cannot_be_hidden_by_reordered_receipts(self):
        records = json.loads(self.verify())["receipts"]
        runs = self.facts["e2e_run_ids"]
        evidence._check_installations(list(reversed(records)), runs)
        with self.assertRaisesRegex(evidence.EvidenceError, "one clean-machine receipt"):
            evidence._check_installations(records[1:], runs)

    def test_valid_signature_on_a_manifest_without_payloads_cannot_authorize_promotion(self):
        self.manifest.write_bytes(f"MITOSU_INSTALL_RELEASE_V2\nversion\t{self.version}\n".encode())
        self.facts["manifest_sha512"] = hashlib.sha512(self.manifest.read_bytes()).hexdigest()
        self.write_qualification()
        self.sign_bundle()
        for run_id in self.facts["e2e_run_ids"]:
            entry, = self.catalog(run_id)
            with ZipFile(self.downloads / f"{entry['id']}.zip") as archive:
                receipt = json.loads(archive.read("receipt.json"))
            receipt["manifest_sha512"] = self.facts["manifest_sha512"]
            receipt["bundle_signature_sha512"] = hashlib.sha512(self.proof.read_bytes()).hexdigest()
            self.write_receipt(entry, receipt)
        with self.assertRaisesRegex(evidence.EvidenceError, "Missing signed payload"):
            self.verify()
        self.assertFalse(self.snapshot.exists())

    def test_missing_or_invalid_signed_payloads_cannot_back_installations(self):
        lines = self.manifest.read_bytes().splitlines()
        header = lines[:2]
        row, other, *rest = lines[2:]
        cols = row.split(b"\t")
        def changed(index, value):
            fields = cols.copy()
            fields[index] = value
            return b"\t".join(fields)
        malformed = [changed(1, b"other"), changed(3, b"binary" if cols[3] == b"pkg" else b"pkg"),
                     changed(4, b"../file"), changed(4, other.split(b"\t")[4]), changed(5, b"0"),
                     changed(5, b"01"), changed(6, b"0" * 128), changed(6, b"a" * 64), row + b"\textra"]
        for rows in ([], [other, *rest], [row, row, other, *rest],
                     *([bad, other, *rest] for bad in malformed)):
            with self.subTest(rows=rows), self.assertRaisesRegex(evidence.EvidenceError, "signed payload"):
                evidence._signed_payloads(b"\n".join(header + rows))
        mixed = lines + [row.replace(b"\tpayload\t", b"\tinstaller\t")]
        self.assertEqual(evidence._signed_payloads(b"\n".join(mixed)).keys(), evidence.INSTALL_TARGETS)

    def test_staging_rejects_missing_or_changed_installation_measurements(self):
        for run_id in self.facts["e2e_run_ids"]:
            entry, = self.catalog(run_id)
            with ZipFile(self.downloads / f"{entry['id']}.zip") as archive:
                original = json.loads(archive.read("receipt.json"))
            proof = original["installation"]
            for name in proof:
                with self.subTest(run_id=run_id, name=name):
                    altered = proof | {name: True if name.endswith("size") else "e" * 128}
                    self.write_receipt(entry, original | {"installation": altered})
                    with self.assertRaisesRegex(evidence.EvidenceError, "measurements"):
                        self.verify()
                    self.assertFalse(self.snapshot.exists())
            self.write_receipt(entry, original)

    def test_rechecks_payload_and_both_heartbeat_measurements_before_issuance(self):
        document = json.loads(self.verify())
        saved = self.snapshot / "evidence.json"
        saved.chmod(0o600)
        for record in document["receipts"]:
            proof = record["installation"]
            replacement = proof["payload_sha512"] if record["target"] in evidence.APPLE_TARGETS else "d" * 128
            cases = [None, {}, proof | {"extra": 1}, proof | {"payload_size": float(proof["payload_size"])},
                     proof | {"executable_size": 0}, proof | {"initial_sha512": "1" * 128},
                     proof | {"after_reboot_sha512": "2" * 128}, proof | {"payload_sha512": "3" * 128},
                     proof | {"executable_sha512": replacement, "initial_sha512": replacement,
                              "after_reboot_sha512": replacement}]
            for value in cases:
                with self.subTest(target=record["target"], value=value), patch.dict(record, installation=value):
                    content = request.canonical_json(document)
                    saved.write_bytes(content)
                    with self.assertRaises(evidence.EvidenceError):
                        evidence.recheck_promotion(self.snapshot, hashlib.sha512(content).hexdigest())

    def test_repeated_mac_installs_must_agree_on_the_extracted_executable(self):
        records = json.loads(self.verify())["receipts"]
        other = records[0].copy()
        other["installation"] = records[0]["installation"].copy()
        other["installation"]["executable_size"] += 1
        with self.assertRaisesRegex(evidence.EvidenceError, "Different executables"):
            evidence._check_payloads([*records, other], self.manifest.read_bytes())

    def test_rejects_a_changed_manifest_or_bootstrap(self):
        original = self.manifest.read_bytes()
        self.manifest.write_bytes(original + b"changed")
        with self.assertRaisesRegex(evidence.EvidenceError, "manifest differs"):
            self.verify()
        self.manifest.write_bytes(original)
        self.bootstrap.write_bytes(b"another bootstrap")
        self.sign_bundle()
        with self.assertRaisesRegex(evidence.EvidenceError, "bootstrap differs from the approved digest"):
            self.verify()
        self.assertFalse(self.snapshot.exists())

    def test_rejects_an_invalid_bundle_signature(self):
        self.proof.write_bytes(b"?" * evidence.SIGNATURE_BYTES)
        with self.assertRaisesRegex(evidence.EvidenceError, "release proof did not verify"):
            self.verify()

    def test_refuses_to_commit_evidence_without_the_verified_bootstrap_digest(self):
        for stdout in (b"", b"0" * 128 + b"\n"):
            with self.subTest(stdout=stdout):
                response = subprocess.CompletedProcess([], 0, stdout, b"")
                with patch.object(evidence.subprocess, "run", return_value=response):
                    with self.assertRaisesRegex(evidence.EvidenceError, "release proof did not verify"):
                        self.verify()
                self.assertFalse(self.snapshot.exists())

    def test_rejects_missing_transport_or_reboot_evidence_and_the_wrong_release(self):
        entry, = self.catalog(789)
        path = self.downloads / f"{entry['id']}.zip"
        with ZipFile(path) as archive:
            initial = json.loads(archive.read("receipt.json"))
        for changed in (
            {"checks": initial["checks"] | {"heartbeat_after_reboot": False}},
            {"checks": initial["checks"] | {"post_quantum_ssh": False}},
            {"checks": {key: value for key, value in initial["checks"].items() if key != "post_quantum_ssh"}},
            {"schema": "io.mitosu.clean-install-evidence/v6"},
            {"checks": initial["checks"] | {"post_quantum_coordinator_tls": False}},
            {"checks": {k: v for k, v in initial["checks"].items() if k != "post_quantum_coordinator_tls"}},
            {"bundle_key_sha512": "e" * 128},
            {"bundle_signature_sha512": "f" * 128},
            {"bootstrap_sha512": "d" * 128},
            {"release_url": "https://fixture.invalid/releases/1.2.3"},
        ):
            with self.subTest(changed=changed):
                self.write_receipt(entry, initial | changed)
                with self.assertRaisesRegex(evidence.EvidenceError, "all required checks"):
                    self.verify()
                self.assertFalse(self.snapshot.exists())

    def test_verifies_every_transport_on_each_platform(self):
        for run_id in self.facts["e2e_run_ids"]:
            entry, = self.catalog(run_id)
            with ZipFile(self.downloads / f"{entry['id']}.zip") as archive:
                original = json.loads(archive.read("receipt.json"))
            transport = original["ssh"]
            cases = [{"ssh": {}}, {"ssh": transport | {"unexpected": evidence.SSH_PROFILE}}]
            for stage in transport:
                cases.append({"ssh": {k: v for k, v in transport.items() if k != stage}})
            for field in evidence.SSH_PROFILE:
                changed = evidence.SSH_PROFILE | {field: "classical"}
                cases.append({"ssh": transport | {"heartbeat_after_reboot": changed}})
            for case in cases:
                self.write_receipt(entry, original | case)
                with self.assertRaisesRegex(evidence.EvidenceError, "all required checks"):
                    self.verify()
                self.assertFalse(self.snapshot.exists())
            self.write_receipt(entry, original)

    def test_rejects_missing_weak_and_repeated_heartbeat_channels(self):
        for run_id in self.facts["e2e_run_ids"]:
            entry, = self.catalog(run_id)
            with ZipFile(self.downloads / f"{entry['id']}.zip") as archive:
                original = json.loads(archive.read("receipt.json"))
            stages = original["coordinator_tls"]
            cases = [None, {}, stages | {"unexpected": {}}]
            for stage, tls in stages.items():
                cases.append({k: v for k, v in stages.items() if k != stage})
                cases.extend(stages | {stage: tls | {key: "invalid"}} for key in tls)
                cases.extend(stages | {stage: change} for change in (
                    None, tls | {"handshake": "Resumed"}, tls | {"channel_sha256": False},
                    tls | {"channel_sha256": "0" * 64}, tls | {"extra": 1},
                ))
            cases.append(stages | {"heartbeat_after_reboot": stages["initial_heartbeat"]})
            for value in cases:
                self.write_receipt(entry, original | {"coordinator_tls": value})
                with self.subTest(run=run_id, value=value), self.assertRaisesRegex(
                        evidence.EvidenceError, "coordinator heartbeat"):
                    self.verify()
                self.assertFalse(self.snapshot.exists())
            self.write_receipt(entry, original)

    def test_rechecks_unique_tls_channels_across_targets_on_issuance(self):
        committed = json.loads(self.verify())
        first, second, *_ = committed["receipts"]
        second["coordinator_tls"]["initial_heartbeat"] = first["coordinator_tls"]["heartbeat_after_reboot"]
        with self.assertRaisesRegex(evidence.EvidenceError, "repeated"):
            evidence._check_heartbeat_channels(committed["receipts"])
        contents = request.canonical_json(committed)
        saved = self.snapshot / "evidence.json"
        saved.chmod(0o600)
        saved.write_bytes(contents)
        with self.assertRaisesRegex(evidence.EvidenceError, "repeated"):
            evidence.recheck_promotion(self.snapshot, hashlib.sha512(contents).hexdigest())

    def test_all_targets_must_identify_the_exact_release_proof(self):
        for run_id in self.facts["e2e_run_ids"]:
            entry, = self.catalog(run_id)
            with ZipFile(self.downloads / f"{entry['id']}.zip") as archive:
                original = json.loads(archive.read("receipt.json"))
            for field in ("bundle_key_sha512", "bundle_signature_sha512"):
                with self.subTest(run_id=run_id, field=field):
                    self.write_receipt(entry, {k: v for k, v in original.items() if k != field})
                    with self.assertRaisesRegex(evidence.EvidenceError, "all required checks"):
                        self.verify()
                    self.assertFalse(self.snapshot.exists())
            self.write_receipt(entry, original)

    def test_valid_reissued_proof_requires_new_clean_machine_receipts(self):
        original = self.proof.read_bytes()
        self.sign_bundle()
        self.assertNotEqual(original, self.proof.read_bytes())
        with self.assertRaisesRegex(evidence.EvidenceError, "all required checks"):
            self.verify()
        self.assertFalse(self.snapshot.exists())

    def test_another_valid_signer_cannot_reuse_the_same_clean_machine_receipts(self):
        self.private, self.public = self.promotion_private, self.promotion_public
        self.sign_bundle()
        self.verifier = replace(self.verifier, release=replace(self.bundle, approved_public_key=self.public))
        with self.assertRaisesRegex(evidence.EvidenceError, "all required checks"):
            self.verify()
        self.assertFalse(self.snapshot.exists())

    def authorize(self, connection):
        with approval(self, connection, "promotion", self.facts) as (_, inputs), \
                patch.object(evidence, "_get", side_effect=self.api):
            return controller.authorize_pending(connection, **inputs, verify_private_evidence=self.verifier)

    def test_controller_commits_after_successful_promotion_evidence(self):
        with closing(sqlite3.connect(self.root / "controller.sqlite")) as connection:
            committed = self.authorize(connection)
            self.assertEqual(evidence.recheck_promotion(self.snapshot, committed.evidence_sha512)[0], self.version)
            self.assertEqual(connection.execute("SELECT count(*) FROM consumed_release_approvals").fetchone(), (1,))

    def test_issues_one_origin_proof_for_one_predecessor(self):
        configured = os.environ.get("MITOSU_STABLE_PROMOTION_TOOL")
        signer = Path(configured) if configured else Path("fixture-signer")
        stable = self.root / "stable-bootstrap"
        stable.write_bytes(b"previous installer")
        predecessor_digest = hashlib.sha512(stable.read_bytes()).hexdigest()
        self.facts["previous_bootstrap_sha512"] = predecessor_digest
        placeholder = request.canonical_json({
            "previous_generation": 0, "previous_bootstrap_sha512": predecessor_digest,
            "signature": base64.b64encode(b"?" * evidence.SIGNATURE_BYTES).decode(),
        })
        stub = nullcontext() if configured else patch.object(
            evidence.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, placeholder, b""),
        )
        with closing(sqlite3.connect(self.root / "controller.sqlite")) as connection:
            committed = self.authorize(connection)
            inputs = {
                "request_id": committed.review.identity.request_id, "snapshot": self.snapshot,
                "previous_generation": 0, "previous_bootstrap_sha512": predecessor_digest,
                "signer": signer, "public_key": self.promotion_public, "private_key": self.promotion_private,
            }
            with stub as mock_sign:
                with self.assertRaisesRegex(evidence.EvidenceError, "No committed approval"):
                    evidence.issue_committed_promotion(connection, **(inputs | {"request_id": "unknown"}))
                with self.assertRaisesRegex(evidence.EvidenceError, "require different keys"):
                    evidence.issue_committed_promotion(connection, **(inputs | {"public_key": self.public}))
                for generation, digest in ((0, "a" * 128), (1, predecessor_digest)):
                    with self.subTest(generation=generation), self.assertRaisesRegex(
                        evidence.EvidenceError, "differs from the reviewed promotion",
                    ):
                        evidence.issue_committed_promotion(connection, **(inputs | {
                            "previous_generation": generation, "previous_bootstrap_sha512": digest,
                        }))
                if mock_sign:
                    mock_sign.assert_not_called()
                proof = evidence.issue_committed_promotion(connection, **inputs)
                self.assertEqual(evidence.issue_committed_promotion(connection, **inputs), proof)
                with self.assertRaisesRegex(evidence.EvidenceError, "differs from the reviewed promotion"):
                    evidence.issue_committed_promotion(connection, **(inputs | {
                        "previous_generation": 1, "previous_bootstrap_sha512": "a" * 128,
                    }))
                if mock_sign:
                    mock_sign.assert_called_once()
                    command = mock_sign.call_args.args[0]
                    self.assertEqual(command[command.index("--bundle-public-key") + 1],
                                     self.snapshot / "bundle-public.der")
                    self.assertEqual(command[command.index("--bundle-signature") + 1],
                                     self.snapshot / "bundle.ml-dsa-87.sig")
        if configured:
            approval = self.root / "approval.json"
            approval.write_bytes(proof)
            subprocess.run(
                [sys.executable, "-B", signer, "apply", "--stable-file", stable, "--version", self.version,
                 "--manifest", self.manifest, "--bootstrap", self.bootstrap, "--bundle-public-key", self.public,
                 "--bundle-signature", self.proof,
                 "--public-key", self.promotion_public, "--approval", approval],
                check=True, capture_output=True,
            )
            self.assertEqual(stable.read_bytes(), self.bootstrap.read_bytes())


if __name__ == "__main__":
    unittest.main()
