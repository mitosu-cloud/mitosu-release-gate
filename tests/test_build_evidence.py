import base64
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from release_gate import build_evidence, controller, request
from release_gate.review import ReviewedApproval
import test_review


class BuildEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.snapshot = self.root / "snapshot"
        self.repository_id, self.workflow_id, self.run_id = 12, 34, 456
        self.source, self.tip, self.version = "b" * 40, "c" * 40, "1.2.3"
        self.verify = build_evidence.BuildEvidenceVerifier(
            "fixture-token", self.repository_id, self.workflow_id, self.downloads, self.snapshot,
        )
        self.approved = {
            "source_repository": request.SOURCE_REPOSITORY, "source_sha": self.source,
            "version": self.version, "build_run_id": self.run_id,
        }
        self.base = f"/repos/{request.SOURCE_REPOSITORY}"
        self.run = f"{self.base}/actions/runs/{self.run_id}"
        self.artifacts = f"{self.run}/artifacts?per_page=100"
        self.tags = f"{self.base}/git/matching-refs/tags/v{self.version}"
        repository = {"id": self.repository_id, "full_name": request.SOURCE_REPOSITORY,
                      "private": True, "default_branch": "main"}
        manifest = f'[workspace]\n\n[package]\nname = "{build_evidence.PACKAGE}"\nversion = "{self.version}"\n'
        self.responses = {
            self.base: repository,
            self.run: {
                "id": self.run_id, "workflow_id": self.workflow_id,
                "path": ".github/workflows/build.yml", "run_attempt": 1,
                "status": "completed", "conclusion": "success", "event": "workflow_dispatch",
                "head_sha": self.source, "head_branch": "main", "repository": repository, "head_repository": repository,
            },
            f"{self.base}/branches/main": {"name": "main", "commit": {"sha": self.tip}},
            f"{self.base}/compare/{self.source}...{self.tip}?page=2&per_page=1": {
                "status": "ahead", "merge_base_commit": {"sha": self.source},
            },
            f"{self.base}/contents/Cargo.toml?ref={self.source}": {
                "type": "file", "encoding": "base64", "content": base64.b64encode(manifest.encode()).decode(),
            },
            self.tags: [{"ref": f"refs/tags/v{self.version}-preview"}],
        }
        archives = []
        for index, (name, members) in enumerate(build_evidence.MEMBERS.items(), 1):
            entry = {"id": index, "name": name, "expired": False, "workflow_run": {
                "id": self.run_id, "head_repository_id": self.repository_id, "repository_id": self.repository_id,
                "head_branch": "main", "head_sha": self.source,
            }}
            sbom = json.dumps({
                "spdxVersion": "SPDX-2.3", "name": f"{build_evidence.PACKAGE}-{self.version}",
                "documentNamespace": f"https://spdx.mitosu.io/{build_evidence.PACKAGE}/{self.version}/{self.source}",
            })
            self.write_zip(entry, {member: sbom if name == build_evidence.SBOM else name for member in members})
            archives.append(entry)
        self.responses[self.artifacts] = {"total_count": len(archives), "artifacts": archives}

    def write_zip(self, entry, files):
        path = self.downloads / f"{entry['id']}.zip"
        with ZipFile(path, "w") as archive:
            for name, contents in files.items():
                archive.writestr(name, contents)
        entry["digest"] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        entry["size_in_bytes"] = path.stat().st_size

    def api(self, path, token, expected_type=dict):
        self.assertEqual(token, "fixture-token")
        value = self.responses[path]
        self.assertIsInstance(value, expected_type)
        return value

    def evidence(self):
        with patch.object(build_evidence, "_get", side_effect=self.api):
            return self.verify("release", request.canonical_json(self.approved))

    def test_binds_the_complete_verified_snapshot_and_records_both_hashes(self):
        receipt = self.evidence()
        document = json.loads(receipt)
        self.assertEqual(document["release"], self.approved)
        self.assertEqual(set(document["artifacts"]), set(build_evidence.MEMBERS))
        self.assertEqual((self.snapshot / "evidence.json").read_bytes(), receipt)
        for info in document["artifacts"].values():
            filename = f"{info['artifact_id']}.zip"
            data = (self.snapshot / filename).read_bytes()
            self.assertEqual(data, (self.downloads / filename).read_bytes())
            self.assertEqual(info["sha512"], hashlib.sha512(data).hexdigest())
        with self.assertRaises(FileExistsError):
            self.evidence()
        self.assertEqual((self.snapshot / "evidence.json").read_bytes(), receipt)

    def test_rejects_a_different_run_attempt_repository_or_source(self):
        for key, value in (
            ("run_attempt", 2), ("head_repository", {"id": 2}), ("head_sha", self.tip),
            ("head_branch", "other"), ("workflow_id", 2), ("conclusion", "failure"), ("event", "push"),
        ):
            with self.subTest(key=key), patch.dict(self.responses[self.run], {key: value}):
                with self.assertRaisesRegex(build_evidence.EvidenceError, "successful first dispatch"):
                    self.evidence()
        self.assertFalse(self.snapshot.exists())

    def test_requires_main_ancestry_version_and_unused_tag(self):
        ancestry = f"{self.base}/compare/{self.source}...{self.tip}?page=2&per_page=1"
        with patch.dict(self.responses[ancestry], {"merge_base_commit": {"sha": self.tip}}):
            with self.assertRaisesRegex(build_evidence.EvidenceError, "outside private main"):
                self.evidence()
        manifest = f"{self.base}/contents/Cargo.toml?ref={self.source}"
        change = base64.b64encode(b'[package]\nversion = "9.0.0"\n').decode()
        with patch.dict(self.responses[manifest], {"content": change}):
            with self.assertRaisesRegex(build_evidence.EvidenceError, "differs from the source"):
                self.evidence()
        self.responses[self.tags].append({"ref": f"refs/tags/v{self.version}"})
        with self.assertRaisesRegex(build_evidence.EvidenceError, "tag already exists"):
            self.evidence()

    def test_requires_artifact_provenance_and_refuses_substituted_bytes(self):
        entry = self.responses[self.artifacts]["artifacts"][0]
        with patch.dict(entry["workflow_run"], {"head_sha": self.tip}):
            with self.assertRaisesRegex(build_evidence.EvidenceError, "current provenance"):
                self.evidence()
        with patch.dict(entry, {"expired": True}):
            with self.assertRaisesRegex(build_evidence.EvidenceError, "current provenance"):
                self.evidence()
        path = self.downloads / f"{entry['id']}.zip"
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        with self.assertRaisesRegex(build_evidence.EvidenceError, "GitHub digest"):
            self.evidence()
        self.assertFalse(self.snapshot.exists())

    def test_refuses_an_incomplete_platform_archive_and_unbound_sbom(self):
        entries = self.responses[self.artifacts]["artifacts"]
        payload = entries[0]
        original = (self.downloads / f"{payload['id']}.zip").read_bytes()
        with patch.dict(payload):
            self.write_zip(payload, {build_evidence.PACKAGE: "only one binary"})
            with self.assertRaisesRegex(build_evidence.EvidenceError, "reviewed regular archive members"):
                self.evidence()
        (self.downloads / f"{payload['id']}.zip").write_bytes(original)
        sbom = next(item for item in entries if item["name"] == build_evidence.SBOM)
        self.write_zip(sbom, {f"{build_evidence.PACKAGE}.spdx.json": '{"spdxVersion":"SPDX-2.3"}'})
        with self.assertRaisesRegex(build_evidence.EvidenceError, "SBOM does not match"):
            self.evidence()
        self.assertFalse(self.snapshot.exists())

    def test_rechecks_current_run_metadata_before_returning_evidence(self):
        original = self.responses[self.artifacts]
        changed = deepcopy(original)
        changed["artifacts"][0]["id"] = 200

        def get(path, token, expected_type=dict):
            if path == self.artifacts and self.snapshot.exists():
                return changed
            return self.api(path, token, expected_type)

        with patch.object(build_evidence, "_get", side_effect=get):
            with self.assertRaisesRegex(build_evidence.EvidenceError, "catalog changed"):
                self.verify("release", request.canonical_json(self.approved))
        self.assertFalse(self.snapshot.exists())

    def test_controller_commits_the_verified_build_and_refuses_promotion(self):
        identity, accepted, token, _ = test_review.ReviewTests().fixtures("release")
        public = json.loads(accepted)
        self.assertEqual(public["release"], self.approved)
        operation = controller.PendingOperation(
            identity.request_id, identity.kind, identity.run_id, public["gate"]["workflow_sha"],
            b"fixture", request.canonical_json(self.approved),
        )
        with closing(sqlite3.connect(self.root / "controller.sqlite")) as connection:
            with connection:
                controller.initialize_controller(connection)
                controller.register_pending(connection, operation)
            staged = self.root / "signing-inputs"
            with self.assertRaisesRegex(build_evidence.EvidenceError, "No committed approval"):
                build_evidence.stage_committed_release(
                    connection, request_id=operation.request_id, snapshot=self.snapshot, destination=staged,
                )
            self.assertFalse(staged.exists())
            with patch.object(controller, "unseal_for_pending_request"), \
                    patch.object(controller, "verify_oidc", return_value=replace(identity, jti="verified")), \
                    patch.object(controller, "verify_live_review", return_value=ReviewedApproval(identity, 1, 2)), \
                    patch.object(build_evidence, "_get", side_effect=self.api):
                committed = controller.authorize_pending(
                    connection, request_id=operation.request_id, request_bytes=accepted, ciphertext=b"sealed",
                    recipient_certificate=operation.certificate, recipient_key=self.root / "private.pem",
                    gate_read_token=token, verify_private_evidence=self.verify,
                )
            receipt = (self.snapshot / "evidence.json").read_bytes()
            self.assertEqual(committed.evidence_sha512, hashlib.sha512(receipt).hexdigest())
            paths = build_evidence.recheck_snapshot(self.snapshot, committed.evidence_sha512)
            self.assertEqual(paths.keys(), build_evidence.MEMBERS.keys())
            self.assertEqual(connection.execute("SELECT count(*) FROM consumed_release_approvals").fetchone(), (1,))
            facts = build_evidence.stage_committed_release(
                connection, request_id=operation.request_id, snapshot=self.snapshot, destination=staged,
            )
            self.assertEqual(facts, self.approved)
            for target in (*build_evidence.APPLE_TARGETS, *build_evidence.LINUX_TARGETS):
                payload = staged / target / build_evidence.PACKAGE
                self.assertEqual(payload.read_text(), f"{build_evidence.PACKAGE}-{target}")
                self.assertEqual(payload.stat().st_mode & 0o777, 0o700)
            sbom = json.loads((staged / "sbom" / f"{build_evidence.PACKAGE}.spdx.json").read_bytes())
            self.assertTrue(sbom["documentNamespace"].endswith(self.source))

            archive = paths[build_evidence.SBOM]
            data = archive.read_bytes()
            archive.chmod(0o600)
            archive.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            refused = self.root / "refused-inputs"
            with self.assertRaisesRegex(build_evidence.EvidenceError, "archive differs"):
                build_evidence.stage_committed_release(
                    connection, request_id=operation.request_id, snapshot=self.snapshot, destination=refused,
                )
            self.assertFalse(refused.exists())
        with self.assertRaisesRegex(build_evidence.EvidenceError, "release signing only"):
            self.verify("promotion", b"{}")

    def test_reopening_checks_the_committed_receipt_and_each_archive(self):
        receipt = self.evidence()
        digest = hashlib.sha512(receipt).hexdigest()
        with self.assertRaisesRegex(build_evidence.EvidenceError, "receipt differs"):
            build_evidence.recheck_snapshot(self.snapshot, "0" * 128)
        invalid = json.loads(receipt)
        invalid["artifacts"][build_evidence.SBOM]["artifact_id"] = "../outside"
        invalid_receipt = request.canonical_json(invalid)
        receipt_file = self.snapshot / "evidence.json"
        receipt_file.chmod(0o600)
        receipt_file.write_bytes(invalid_receipt)
        with self.assertRaisesRegex(build_evidence.EvidenceError, "invalid archive metadata"):
            build_evidence.recheck_snapshot(self.snapshot, hashlib.sha512(invalid_receipt).hexdigest())
        receipt_file.write_bytes(receipt)
        archive = next(iter(build_evidence.recheck_snapshot(self.snapshot, digest).values()))
        data = archive.read_bytes()
        archive.chmod(0o600)
        archive.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        with self.assertRaisesRegex(build_evidence.EvidenceError, "archive differs"):
            build_evidence.recheck_snapshot(self.snapshot, digest)


if __name__ == "__main__":
    unittest.main()
