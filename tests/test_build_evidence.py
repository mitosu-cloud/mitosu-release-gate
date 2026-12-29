import base64
from contextlib import closing
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from release_gate import build_evidence, controller, request
from approval_fixture import approval
from job_fixture import build_jobs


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
            "version": self.version, "build_run_id": self.run_id, "trust_sha512": "9" * 128,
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
        self.jobs = f"{self.run}/attempts/1/jobs?per_page=100"
        self.responses[self.jobs] = build_jobs(self.run_id, self.source)
        archives = []
        for index, (name, members) in enumerate(build_evidence.MEMBERS.items(), 1):
            entry = {"id": index, "name": name, "expired": False, "workflow_run": {
                "id": self.run_id, "head_repository_id": self.repository_id, "repository_id": self.repository_id,
                "head_branch": "main", "head_sha": self.source,
            }}
            sbom = json.dumps(self.inventory())
            self.write_zip(entry, {member: sbom if name == build_evidence.SBOM else name for member in members})
            archives.append(entry)
        self.responses[self.artifacts] = {"total_count": len(archives), "artifacts": archives}

    def inventory(self):
        root = build_evidence.PACKAGE
        revision = "d8f4c85cd43e8ee62723e4ba1d28ec618dd90562"
        mls = ["draft-ietf-mls-pq-ciphersuites"]
        features = {
            root: ["managed-release", "mls-enrolled", "require-pq-coordinator-tls", "require-pq-runtime-pack"],
            "mitosulib": ["mls-enrolled", "require-hybrid-coordinator", "require-hybrid-relay",
                          "require-pq-admission", "require-pq-service-tls"],
            "coordinator-client": ["require-hybrid-coordinator"], "coordinator-proto": [],
            "tonic": ["tls-aws-lc"], "tonic-prost": [], "tokio-rustls": [],
            "fssync": ["mls-durable", "mls-hybrid-preview"],
            "hpke-rs": ["draft-ietf-hpke-pq", "libcrux"],
            "hpke-rs-rust-crypto": ["experimental"], "ml-kem": [], "ml-dsa": [],
            "hpke-rs-libcrux": ["draft-ietf-hpke-pq"], "libcrux-kem": [],
            "libcrux-ml-kem": ["mlkem768", "mlkem1024"],
            "mitosu-noise-hfs": [], "snow": ["hfs"],
            "fssync-stream-provisioning": [], "fssync-relay-lib": [],
            "fssync-service-identity": ["tls-verification"], "coordinator-device-proof": [],
            "rustls": ["aws-lc-rs"], "rustls-webpki": ["aws-lc-rs"],
            "aws-lc-rs": ["aws-lc-sys"], "aws-lc-sys": [],
            "openmls": [], "openmls_traits": mls, "openmls_basic_credential": mls,
            "openmls_rust_crypto": mls, "openmls_memory_storage": [], "openmls_serialization_helpers": [],
        }
        ids = {name: f"SPDXRef-Package-{index}" for index, name in enumerate(features)}
        packages = []
        for name, selected in features.items():
            package = {"name": name, "SPDXID": ids[name], "versionInfo": self.version,
                       "comment": "Cargo features: " + json.dumps(sorted(selected))}
            if name.startswith("openmls"):
                package["sourceInfo"] = f"Cargo source: git+https://github.com/openmls/openmls?rev={revision}#{revision}"
            if name in ("tonic", "tonic-prost"):
                package.update(versionInfo="0.14.6",
                               sourceInfo="Cargo source: registry+https://github.com/rust-lang/crates.io-index")
            packages.append(package)
        links = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                  "relatedSpdxElement": ids[root]}]
        for name, children in build_evidence.PRODUCTION_LINKS.items():
            links.extend({"spdxElementId": ids[name], "relationshipType": "DEPENDS_ON",
                          "relatedSpdxElement": ids[child]} for child in sorted(children))
        return {
            "spdxVersion": "SPDX-2.3", "name": f"{root}-{self.version}",
            "documentNamespace": f"https://spdx.mitosu.io/{root}/{self.version}/{self.source}",
            "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": [ids[root]],
            "packages": packages, "relationships": links,
        }

    def reject_inventory(self, inventory):
        entry = next(item for item in self.responses[self.artifacts]["artifacts"]
                     if item["name"] == build_evidence.SBOM)
        self.write_zip(entry, {f"{build_evidence.PACKAGE}.spdx.json": json.dumps(inventory)})
        with self.assertRaisesRegex(build_evidence.EvidenceError, "SBOM"):
            self.evidence()
        self.assertFalse(self.snapshot.exists())

    def test_rejects_unmanaged_features_for_each_required_component(self):
        for index, package in enumerate(self.inventory()["packages"]):
            for feature in json.loads(package["comment"].removeprefix("Cargo features: ")):
                with self.subTest(package=package["name"], feature=feature):
                    inventory = self.inventory()
                    item = inventory["packages"][index]
                    selected = json.loads(item["comment"].removeprefix("Cargo features: "))
                    selected.remove(feature)
                    item["comment"] = "Cargo features: " + json.dumps(selected)
                    self.reject_inventory(inventory)

    def test_rejects_wrong_provider_even_with_correct_feature_names(self):
        for index, package in enumerate(self.inventory()["packages"]):
            if package["name"].startswith("openmls"):
                with self.subTest(package=package["name"]):
                    inventory = self.inventory()
                    inventory["packages"][index]["sourceInfo"] = package["sourceInfo"].split("#")[0] + "#" + "0" * 40
                    self.reject_inventory(inventory)

    def test_rejects_a_different_coordinator_transport_series_or_source(self):
        for name in ("tonic", "tonic-prost"):
            for field, value in (("versionInfo", "0.12.3"), ("versionInfo", "0.14"), ("sourceInfo", None)):
                with self.subTest(package=name, field=field, value=value):
                    inventory = self.inventory()
                    package = next(item for item in inventory["packages"] if item["name"] == name)
                    package[field] = value
                    self.reject_inventory(inventory)

    def test_rejects_two_coordinator_transports(self):
        inventory = self.inventory()
        package = next(item for item in inventory["packages"] if item["name"] == "tonic")
        inventory["packages"].append(dict(package, SPDXID="SPDXRef-Package-999", versionInfo="0.14.5"))
        self.reject_inventory(inventory)

    def test_rejects_feature_text_in_place_of_a_distinct_set(self):
        for value in (None, "managed-release", "Cargo features: [", "Cargo features: {}",
                      'Cargo features: ["x","x"]', "Cargo features: [[]]"):
            with self.subTest(comment=value):
                inventory = self.inventory()
                inventory["packages"][0]["comment"] = value
                self.reject_inventory(inventory)

    def test_rejects_an_unbound_root_and_duplicate_or_missing_packages(self):
        for mutate in (
            lambda d: d.pop("packages"),
            lambda d: d["packages"].pop(),
            lambda d: d["packages"][0].update(versionInfo="0.0.0"),
            lambda d: d["documentDescribes"].clear(),
            lambda d: d["packages"].append(dict(d["packages"][0], SPDXID="SPDXRef-Package-999")),
            lambda d: d["packages"][1].update(SPDXID=d["packages"][0]["SPDXID"]),
            lambda d: d["relationships"].pop(0),
            lambda d: d["relationships"].append(d["relationships"][0]),
        ):
            inventory = self.inventory()
            mutate(inventory)
            self.reject_inventory(inventory)

    def test_requires_the_production_providers_even_when_all_packages_are_present(self):
        for parent, child in (
            ("openmls_basic_credential", "ml-dsa"), ("openmls_rust_crypto", "ml-dsa"),
            ("openmls_rust_crypto", "hpke-rs-rust-crypto"), ("hpke-rs-rust-crypto", "ml-kem"),
            ("fssync", "fssync-stream-provisioning"), ("fssync-stream-provisioning", "hpke-rs"),
            ("hpke-rs", "hpke-rs-libcrux"), ("hpke-rs-libcrux", "libcrux-kem"),
            ("libcrux-kem", "libcrux-ml-kem"), (build_evidence.PACKAGE, "mitosu-noise-hfs"),
            ("mitosu-noise-hfs", "libcrux-ml-kem"), ("mitosu-noise-hfs", "snow"),
            ("coordinator-client", "coordinator-device-proof"), ("coordinator-device-proof", "aws-lc-rs"),
            ("coordinator-client", "coordinator-proto"), ("coordinator-client", "tonic"),
            ("coordinator-proto", "tonic"), ("coordinator-proto", "tonic-prost"),
            ("tonic-prost", "tonic"), ("tonic", "tokio-rustls"), ("tokio-rustls", "rustls"),
            ("fssync-relay-lib", "aws-lc-rs"), ("fssync-service-identity", "aws-lc-rs"),
            ("rustls", "aws-lc-rs"), ("rustls-webpki", "aws-lc-rs"), ("aws-lc-rs", "aws-lc-sys"),
        ):
            with self.subTest(parent=parent, child=child):
                inventory = self.inventory()
                ids = {p["name"]: p["SPDXID"] for p in inventory["packages"]}
                inventory["relationships"].remove({
                    "spdxElementId": ids[parent], "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": ids[child],
                })
                self.reject_inventory(inventory)

    def test_rejects_provider_used_only_for_tests_or_builds(self):
        for role in ("DEV_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF"):
            inventory = self.inventory()
            ids = {p["name"]: p["SPDXID"] for p in inventory["packages"]}
            link = next(r for r in inventory["relationships"] if r["spdxElementId"] == ids["fssync"]
                        and r["relatedSpdxElement"] == ids["openmls_rust_crypto"])
            link.update(spdxElementId=ids["openmls_rust_crypto"], relatedSpdxElement=ids["fssync"],
                        relationshipType=role)
            self.reject_inventory(inventory)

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

    def test_hosted_intel_job_cannot_authorize_the_build(self):
        self.responses[self.jobs]["jobs"][0]["labels"] = ["macos-26-intel"]
        with self.assertRaisesRegex(build_evidence.EvidenceError, "self-hosted"):
            self.evidence()
        self.assertFalse(self.snapshot.exists())

    def test_verified_daemon_upload_must_succeed(self):
        steps = self.responses[self.jobs]["jobs"][0]["steps"]
        upload = next(step for step in steps if step["name"] == "Upload verified daemon")
        for changes in ({"name": "Upload artifacts"}, {"conclusion": "failure"}):
            with self.subTest(changes=changes), patch.dict(upload, changes), self.assertRaises(
                    build_evidence.EvidenceError):
                self.evidence()
            self.assertFalse(self.snapshot.exists())

    def test_rejects_unverified_build_jobs_before_staging(self):
        response = self.responses[self.jobs]
        intel, arm, _, _, unused = response["jobs"]
        for changes in ({"labels": arm["labels"]}, {"labels": ["self-hosted"]}, {"runner_id": None},
                        {"runner_id": False}, {"run_attempt": True}, {"run_id": 555}, {"head_sha": self.tip},
                        {"status": "queued"}, {"conclusion": "skipped"}, {"id": arm["id"]},
                        {"name": arm["name"]}, {"name": "other"}, {"steps": []},
                        {"steps": [*intel["steps"], intel["steps"][1]]}):
            with self.subTest(change=changes), patch.dict(intel, changes), self.assertRaises(
                    build_evidence.EvidenceError):
                self.evidence()
            self.assertFalse(self.snapshot.exists())
        for changes in ({"runner_id": 3}, {"conclusion": "success"}, {"steps": intel["steps"]},
                        {"labels": ["self-hosted"]}, {"name": "unreviewed"}):
            with self.subTest(unused=changes), patch.dict(unused, changes), self.assertRaises(
                    build_evidence.EvidenceError):
                self.evidence()
        with patch.dict(response, total_count=6), self.assertRaises(build_evidence.EvidenceError):
            self.evidence()
        with patch.dict(response, jobs=response["jobs"][1:], total_count=4), self.assertRaises(
                build_evidence.EvidenceError):
            self.evidence()

    def test_omitted_runtime_and_different_api_order_are_equivalent(self):
        def get(path, token, expected_type=dict):
            value = self.api(path, token, expected_type)
            if path == self.jobs and self.snapshot.exists():
                return {"total_count": 4, "jobs": list(reversed(value["jobs"][:4]))}
            return value

        with patch.object(build_evidence, "_get", side_effect=get):
            result = json.loads(self.verify("release", request.canonical_json(self.approved)))
        self.assertEqual({item["name"] for item in result["jobs"]}, {
            f"build ({target})" for target in request.INSTALL_TARGETS
        })

    def test_failed_or_skipped_trust_checks_cannot_qualify(self):
        for row in self.responses[self.jobs]["jobs"]:
            for step in row["steps"]:
                with self.subTest(name=step["name"]), patch.dict(step, conclusion="skipped"), self.assertRaises(
                        build_evidence.EvidenceError):
                    self.evidence()
        self.assertFalse(self.snapshot.exists())

    def test_runner_change_during_staging_discards_build(self):
        def get(path, token, expected_type=dict):
            value = self.api(path, token, expected_type)
            if path == self.jobs and self.snapshot.exists():
                value["jobs"][1]["runner_id"] += 1
            return value

        with patch.object(build_evidence, "_get", side_effect=get), self.assertRaisesRegex(
                build_evidence.EvidenceError, "jobs changed"):
            self.verify("release", request.canonical_json(self.approved))
        self.assertFalse(self.snapshot.exists())

    def test_committed_build_requires_all_four_self_hosted_jobs(self):
        document = json.loads(self.evidence())
        self.assertEqual(len(document["jobs"]), 4)
        saved = self.snapshot / "evidence.json"
        saved.chmod(0o600)
        for field, value in (("schema", "io.mitosu.private-build-evidence/v1"), ("jobs", {}),
                             ("jobs", document["jobs"][:-1])):
            content = request.canonical_json(document | {field: value})
            saved.write_bytes(content)
            with self.assertRaises(build_evidence.EvidenceError):
                build_evidence.recheck_snapshot(self.snapshot, hashlib.sha512(content).hexdigest())

    def test_missing_or_malformed_trust_is_rejected_before_download(self):
        without = self.approved.copy()
        without.pop("trust_sha512")
        with patch.object(build_evidence, "_get") as download:
            for facts in (without, self.approved | {"trust_sha512": "a" * 64}):
                with self.assertRaisesRegex(build_evidence.EvidenceError, "release build facts"):
                    self.verify("release", request.canonical_json(facts))
            download.assert_not_called()
        self.assertFalse(self.snapshot.exists())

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

    def test_refuses_unexpected_platform_members_and_unbound_sbom(self):
        entries = self.responses[self.artifacts]["artifacts"]
        payload = entries[0]
        original = (self.downloads / f"{payload['id']}.zip").read_bytes()
        daemon = build_evidence.PACKAGE
        for members in ({f"{daemon}rcv": "recovery"}, {daemon: "daemon", f"{daemon}rcv": "recovery"}):
            with self.subTest(members=members), patch.dict(payload):
                self.write_zip(payload, members)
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
        with closing(sqlite3.connect(self.root / "controller.sqlite")) as connection, \
                approval(self, connection, "release", self.approved) as (operation, inputs):
            staged = self.root / "signing-inputs"
            with self.assertRaisesRegex(build_evidence.EvidenceError, "No committed approval"):
                build_evidence.stage_committed_release(
                    connection, request_id=operation.request_id, snapshot=self.snapshot, destination=staged,
                )
            self.assertFalse(staged.exists())
            with patch.object(build_evidence, "_get", side_effect=self.api):
                committed = controller.authorize_pending(connection, **inputs, verify_private_evidence=self.verify)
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
        previous = json.loads(receipt)
        previous["release"].pop("trust_sha512")
        stale = request.canonical_json(previous)
        receipt_file.write_bytes(stale)
        with self.assertRaisesRegex(build_evidence.EvidenceError, "release build facts"):
            build_evidence.recheck_snapshot(self.snapshot, hashlib.sha512(stale).hexdigest())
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
