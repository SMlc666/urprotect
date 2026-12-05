#!/usr/bin/env python3
"""Contract tests for the metadata-only public real-sample corpus."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "fixtures/real-samples/manifest.json"
CANDIDATES = ROOT / "fixtures/real-samples/candidates.json"
VALIDATOR = ROOT / "scripts/validate-real-samples.py"
RUNTIME_CLOSURES = ROOT / "fixtures/real-samples/runtime-closures.json"


class RealSampleManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.candidates = json.loads(CANDIDATES.read_text(encoding="utf-8"))

    def validate(self, manifest=None, candidates=None, *extra: str) -> subprocess.CompletedProcess[str]:
        manifest = self.manifest if manifest is None else manifest
        candidates = self.candidates if candidates is None else candidates
        with tempfile.TemporaryDirectory(dir=ROOT / "fixtures") as directory:
            directory_path = Path(directory)
            manifest_path = directory_path / "manifest.json"
            candidates_path = directory_path / "candidates.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            candidates_path.write_text(json.dumps(candidates), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(VALIDATOR), str(manifest_path), "--candidates", str(candidates_path), *extra],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

    def test_locked_registry_has_exactly_one_hundred_distinct_projects(self) -> None:
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        projects = self.manifest["corpus"]["projects"]
        target = self.manifest["corpus"]["targetProjectCount"]
        self.assertEqual(len(projects), target)
        self.assertEqual(self.manifest["corpus"]["requiredProjectCount"], target)
        self.assertEqual(self.manifest["corpus"]["expansion"]["currentApproved"], target)
        self.assertEqual(self.manifest["corpus"]["expansion"]["approvedTarget"], target)
        self.assertEqual(len({project["projectId"] for project in projects}), target)
        self.assertEqual(len({project["identityKey"] for project in projects}), target)
        apk_increment = self.manifest["corpus"]["expansion"]["increment"]["alpineV322Arm64ApkAdded"]
        self.assertEqual(sum(project["provenance"]["archiveFormat"] == "apk" for project in projects), apk_increment)
        increment_projects = [
            project for project in projects
            if project["provenance"].get("sourceIndexSha256") is not None
        ]
        self.assertEqual(len(increment_projects), 80)
        self.assertTrue(
            all(
                "boundedExtraction" in project["provenance"]
                and project["provenance"]["archiveSizeBytes"]
                == project["provenance"]["boundedExtraction"]["localArchiveBytes"]
                for project in projects
            )
        )
        self.assertTrue(
            all(
                project["acquisition"]["maxArchiveBytes"] == 64 * 1024 * 1024
                and project["acquisition"]["maxExtractedBytes"] == 2 * 1024 * 1024 * 1024
                for project in projects
            )
        )
        self.assertEqual(
            {project["target"]["runtime"] for project in projects},
            {"glibc", "musl", "bionic"},
        )
        self.assertEqual(
            {project["executionPolicy"]["static"]["expectedResult"] for project in projects},
            {"validated"},
        )

    def test_alpine_7zip_pr_pilot_uses_its_musl_closure_without_freezing_a_function(self) -> None:
        project = next(
            item for item in self.manifest["corpus"]["projects"]
            if item["projectId"] == "alpine-7zip"
        )
        overrides = project["executionPolicy"]["tierOverrides"]["pr"]
        protection = json.loads(
            (ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8")
        )["projects"]["alpine-7zip"]

        self.assertEqual("musl", project["target"]["runtime"])
        self.assertTrue(overrides["baseline"]["applicable"])
        self.assertEqual("accepted-and-runs", overrides["baseline"]["expectedResult"])
        self.assertTrue(overrides["outerWrapper"]["applicable"])
        self.assertEqual("accepted-and-runs", overrides["outerWrapper"]["expectedResult"])
        self.assertEqual("ineligible", protection["selectionStatus"])
        self.assertEqual([], protection["selectors"])
        self.assertEqual(
            "The locked member inventory contains only the defined, sized startup/termination functions _init and _fini; no application-function selector is frozen.",
            protection["reason"],
        )

    def test_candidate_ledger_is_broader_than_locked_selection(self) -> None:
        self.assertGreaterEqual(len(self.candidates["candidates"]), self.manifest["corpus"]["targetProjectCount"])
        self.assertTrue(all(len(candidate["provenance"]["archiveSha256"]) == 64 for candidate in self.candidates["candidates"]))
        selected = {
            candidate["projectId"]
            for candidate in self.candidates["candidates"]
            if candidate["disposition"] == "selected"
        }
        self.assertEqual(selected, {project["projectId"] for project in self.manifest["corpus"]["projects"]})
        self.assertTrue(any(candidate["disposition"] in {"rejected", "deferred"} for candidate in self.candidates["candidates"]))

    def test_evaluator_registry_digest_tracks_the_live_real_sample_manifest(self) -> None:
        corpus_path = ROOT / "fixtures/evaluator/compatibility-corpus.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        registration = next(
            item for item in corpus["retainedEvidenceRegistries"]
            if item["registryId"] == "public-real-sample-corpus"
        )
        self.assertEqual(registration["path"], "fixtures/real-samples/manifest.json")
        self.assertEqual(
            registration["sha256"],
            hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
        )

    def test_alpine_refresh_syncs_signed_index_without_runtime_promotion(self) -> None:
        index_sha256 = "1b76ed780dcf5c798c2fc8e47f796a6de7dde4e989f76d7b73d8f19f17dc8798"
        projects = self.manifest["corpus"]["projects"]
        alpine_projects = [
            project for project in projects
            if project["provenance"].get("sourceKind") == "alpine-v3.22-main-aarch64-apk"
        ]
        alpine_candidates = [
            candidate for candidate in self.candidates["candidates"]
            if candidate["provenance"].get("sourceKind") == "alpine-v3.22-main-aarch64-apk"
        ]
        self.assertEqual(len(alpine_projects), 20)
        self.assertEqual(len(alpine_candidates), 20)
        self.assertEqual(
            self.manifest["corpus"]["expansion"]["increment"]["alpineIndexSha256"],
            index_sha256,
        )
        self.assertTrue(
            all(project["provenance"]["sourceIndexSha256"] == index_sha256 for project in alpine_projects)
        )
        self.assertTrue(
            all(candidate["provenance"]["sourceIndexSha256"] == index_sha256 for candidate in alpine_candidates)
        )
        self.assertTrue(
            all(candidate["review"]["archiveIndexSha256"] == index_sha256 for candidate in alpine_candidates)
        )
        self.assertTrue(
            all(index_sha256 in project["provenance"]["licenseSource"] for project in alpine_projects)
        )
        self.assertTrue(
            all(index_sha256 in candidate["provenance"]["licenseSource"] for candidate in alpine_candidates)
        )
        self.assertEqual(self.candidates["registryReview"]["alpineIndexSha256"], index_sha256)

        expected_refreshes = {
            "alpine-apk-tools": {
                "version": "2.14.13-r0",
                "archivePath": "main/aarch64/apk-tools-2.14.13-r0.apk",
                "archiveSha256": "d10c8d46cec91a67fbfec3f28bf4b3a7edcc6b9b0c479df5bdaa560719a0bf3f",
                "archiveSizeBytes": 35821,
                "archiveUrl": "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/apk-tools-2.14.13-r0.apk",
                "packageChecksum": "Q1dp2WKtLJTIuB20VQs/nKknhZzV8=",
                "origin": "apk-tools",
                "license": "GPL-2.0-only",
                "artifactSha256": "7e6a2fcb49a5206018866dfe7e9f1b13eacda0c2c12f6d5920a8126a8c32a8ad",
                "artifactSizeBytes": 69264,
            },
            "alpine-libarchive": {
                "version": "3.8.11-r0",
                "archivePath": "main/aarch64/libarchive-tools-3.8.11-r0.apk",
                "archiveSha256": "30205685c656aedd914dd4fb2c4397c12b3cc7b6010a2a0142b064ca76adf270",
                "archiveSizeBytes": 694095,
                "archiveUrl": "https://dl-4.alpinelinux.org/alpine/v3.22/main/aarch64/libarchive-tools-3.8.11-r0.apk",
                "packageChecksum": "Q1OpqtjdteXJX/8vfh7QMo/7e6dA8=",
                "origin": "libarchive",
                "license": "BSD-2-Clause AND BSD-3-Clause AND Public-Domain",
                "artifactSha256": "39a96688e55b8269dd19214343a8abf76286314e6f4ff6cf741b2d60ed0f324b",
                "artifactSizeBytes": 657448,
            },
            "alpine-openssh": {
                "version": "10.0_p1-r11",
                "archivePath": "main/aarch64/openssh-client-default-10.0_p1-r11.apk",
                "archiveSha256": "8df7c09e340fefe4c0e46a9af5eb41be6f40fff7eb35906d8e0258b477f50063",
                "archiveSizeBytes": 368797,
                "archiveUrl": "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/openssh-client-default-10.0_p1-r11.apk",
                "packageChecksum": "Q12f+/El428o0Ljyd2IYird2DXrDM=",
                "origin": "openssh",
                "license": "SSH-OpenSSH",
                "artifactSha256": "fe830f67aa3c2a1ea559e1845e730a87ad89787a3dbf4bd00f6940d721906f0f",
                "artifactSizeBytes": 854744,
            },
            "alpine-zstd": {
                "version": "1.6.0-r1",
                "archivePath": "main/aarch64/zstd-1.6.0-r1.apk",
                "archiveSha256": "8240fab3a4187ba670637e1ce4500fef75732104fe55e8f8746f9d7e3273f481",
                "archiveSizeBytes": 127590,
                "archiveUrl": "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/zstd-1.6.0-r1.apk",
                "packageChecksum": "Q1oEPVc3whF2Ke1F8OtMjgyMC4JAw=",
                "origin": "zstd",
                "license": "BSD-3-Clause OR GPL-2.0-or-later",
                "artifactSha256": "87e84931170363fa15ccf9bdd29e0ac580ef7800f7ff433baeaba49dbb87beaf",
                "artifactSizeBytes": 201656,
            },
        }
        projects_by_id = {item["projectId"]: item for item in alpine_projects}
        candidates_by_id = {item["projectId"]: item for item in alpine_candidates}
        for project_id, expected in expected_refreshes.items():
            with self.subTest(project_id=project_id):
                project = projects_by_id[project_id]
                candidate = candidates_by_id[project_id]
                for field in (
                    "version",
                    "archivePath",
                    "archiveSha256",
                    "archiveSizeBytes",
                    "archiveUrl",
                    "packageChecksum",
                    "origin",
                    "license",
                    "sourceIndexSha256",
                ):
                    expected_value = index_sha256 if field == "sourceIndexSha256" else expected[field]
                    self.assertEqual(project["provenance"][field], expected_value)
                    self.assertEqual(candidate["provenance"][field], expected_value)
                self.assertEqual(
                    project["provenance"]["boundedExtraction"]["localArchiveBytes"],
                    expected["archiveSizeBytes"],
                )
                self.assertEqual(
                    candidate["provenance"]["boundedExtraction"]["localArchiveBytes"],
                    expected["archiveSizeBytes"],
                )
                for review in (
                    project["featureFingerprint"]["localReview"],
                    candidate["featureFingerprint"]["localReview"],
                ):
                    self.assertEqual(review["artifactSha256"], expected["artifactSha256"])
                    self.assertEqual(review["artifactSizeBytes"], expected["artifactSizeBytes"])
                    self.assertTrue(review["archiveSha256Verified"])
                    self.assertTrue(review["artifactExists"])
                    self.assertTrue(review["elfFactsVerified"])
                    self.assertEqual(review["managedStaticValidation"], "not-run")
                    self.assertFalse(review["rawInputsRetained"])
                self.assertEqual(project["expectedResults"]["static"], "validated")
                self.assertEqual(project["executionPolicy"]["static"]["expectedResult"], "validated")

    def test_pr_runtime_witness_policies_are_explicit_and_bionic_is_locked(self) -> None:
        projects = {project["projectId"]: project for project in self.manifest["corpus"]["projects"]}
        busybox = projects["busybox"]["executionPolicy"]
        coreutils = projects["gnu-coreutils"]["executionPolicy"]
        node = projects["nodejs"]["executionPolicy"]
        for policy in (busybox, coreutils):
            self.assertTrue(policy["baseline"]["applicable"])
            self.assertTrue(policy["outerWrapper"]["applicable"])
            self.assertEqual(policy["baseline"]["expectedResult"], "accepted-and-runs")
            self.assertEqual(policy["outerWrapper"]["expectedResult"], "accepted-and-runs")
        self.assertTrue(node["baseline"]["applicable"])
        self.assertTrue(node["outerWrapper"]["applicable"])
        self.assertEqual(node["baseline"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(node["outerWrapper"]["expectedResult"], "accepted-and-runs")
        self.assertEqual(node["outerWrapper"]["mode"], "outer-path-preserving")
        self.assertIn("five-archive", node["baseline"]["reason"])

    def test_dynamic_et_exec_samples_retain_explicit_runtime_boundary(self) -> None:
        projects = {project["projectId"]: project for project in self.manifest["corpus"]["projects"]}
        for project_id in ("caddy", "python"):
            project = projects[project_id]
            self.assertEqual(project["featureFingerprint"]["type"], "ET_EXEC")
            self.assertEqual(
                project["featureFingerprint"]["interpreter"],
                "/lib/ld-linux-aarch64.so.1",
            )
            self.assertEqual(project["executionPolicy"]["static"]["expectedResult"], "validated")
            self.assertTrue(project["executionPolicy"]["outerWrapper"]["applicable"])
            self.assertEqual(project["executionPolicy"]["outerWrapper"]["expectedResult"], "accepted-and-runs")
            self.assertEqual(project["executionPolicy"]["hostContext"]["expectedResult"], "not-applicable")

    def test_nightly_and_release_runtime_policies_cover_all_one_hundred_identities(self) -> None:
        projects = self.manifest["corpus"]["projects"]
        self.assertEqual(len(projects), 100)
        for project in projects:
            for layer in ("baseline", "outerWrapper"):
                declaration = project["executionPolicy"][layer]
                self.assertTrue(declaration["applicable"], f"{project['projectId']}/{layer}")
                self.assertEqual(declaration["expectedResult"], "accepted-and-runs")
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/validate-runtime-closures.py"),
                str(RUNTIME_CLOSURES),
                str(MANIFEST),
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("100 identities", result.stdout)
        self.assertTrue(
            all(
                project["executionPolicy"][layer]["expectedResult"] == "accepted-and-runs"
                for project in projects
                for layer in ("baseline", "outerWrapper")
            )
        )

    def test_pr_tier_override_is_explicit_and_does_not_weaken_nightly_policy(self) -> None:
        projects = {project["projectId"]: project for project in self.manifest["corpus"]["projects"]}
        for project_id in set(projects) - {"busybox", "gnu-coreutils", "nodejs", "alpine-7zip"}:
            override = projects[project_id]["executionPolicy"]["tierOverrides"]["pr"]
            self.assertFalse(override["baseline"]["applicable"])
            self.assertEqual(override["baseline"]["expectedResult"], "not-applicable")
            self.assertFalse(override["outerWrapper"]["applicable"])
            self.assertEqual(override["outerWrapper"]["expectedResult"], "not-applicable")
        self.assertNotIn("tierOverrides", projects["nodejs"]["executionPolicy"])

    def test_tier_override_execution_fields_use_strict_runtime_contracts(self) -> None:
        mutations = (
            ("expectedStatus", "0"),
            ("mode", {"name": "runtime-closure"}),
            ("command", "/bin/bash"),
        )
        for field, value in mutations:
            with self.subTest(field=field):
                data = copy.deepcopy(self.manifest)
                project = next(item for item in data["corpus"]["projects"] if item["projectId"] == "gnu-bash")
                project["executionPolicy"]["tierOverrides"]["pr"]["baseline"][field] = value
                result = self.validate(data)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(field, result.stderr or result.stdout)

    def test_canonical_dynamic_policy_cannot_predeclare_environment_unavailable(self) -> None:
        data = copy.deepcopy(self.manifest)
        project = next(item for item in data["corpus"]["projects"] if item["projectId"] == "gnu-bash")
        project["executionPolicy"]["baseline"]["expectedResult"] = "environment-unavailable"
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("environment-unavailable is observed evidence", result.stderr or result.stdout)

    def test_static_policy_cannot_claim_execution_success(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][0]["executionPolicy"]["static"]["expectedResult"] = "accepted-and-runs"
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("static", result.stderr or result.stdout)

    def test_duplicate_candidate_identity_is_rejected(self) -> None:
        candidates = copy.deepcopy(self.candidates)
        candidates["candidates"][20]["identityKey"] = candidates["candidates"][0]["identityKey"]
        result = self.validate(candidates=candidates)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("distinct upstream project", result.stderr or result.stdout)

    def test_malformed_archive_hash_is_rejected(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][0]["provenance"]["archiveSha256"] = "not-a-hash"
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("archiveSha256", result.stderr or result.stdout)

    def test_duplicate_project_identity_is_rejected(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][1]["identityKey"] = data["corpus"]["projects"][0]["identityKey"]
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("distinct upstream project", result.stderr or result.stdout)

    def test_variant_does_not_increase_project_count(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][0]["variants"] = [
            {
                "variantId": "musl-build-reference",
                "kind": "runtime-comparison",
                "runtime": "musl",
                "reason": "A comparison attribute for the same Bash identity; never another project.",
            }
        ]
        result = self.validate(data)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertEqual(len(data["corpus"]["projects"]), data["corpus"]["targetProjectCount"])

    def test_missing_provenance_is_rejected(self) -> None:
        data = copy.deepcopy(self.manifest)
        del data["corpus"]["projects"][0]["provenance"]
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("provenance", result.stderr or result.stdout)

    def test_unsupported_layer_result_is_rejected(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][0]["executionPolicy"]["static"]["expectedResult"] = "skipped"
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expectedResult", result.stderr or result.stdout)

    def test_not_applicable_layer_requires_reason(self) -> None:
        data = copy.deepcopy(self.manifest)
        del data["corpus"]["projects"][0]["executionPolicy"]["hostContext"]["reason"]
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hostContext.reason", result.stderr or result.stdout)

    def test_expected_result_projection_must_match_policy(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][0]["expectedResults"]["static"] = "expected-rejected"
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expectedResults.static", result.stderr or result.stdout)

    def test_candidate_and_selected_hashes_are_cross_checked(self) -> None:
        candidates = copy.deepcopy(self.candidates)
        candidates["candidates"][0]["provenance"]["archiveSha256"] = "0" * 64
        result = self.validate(candidates=candidates)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must match candidate ledger", result.stderr or result.stdout)

    def test_every_selected_provenance_field_is_cross_checked(self) -> None:
        candidates = copy.deepcopy(self.candidates)
        candidate = next(
            item for item in candidates["candidates"]
            if item["projectId"] == "ruby"
        )
        candidate["provenance"]["sourceKind"] = "other-public-source"
        result = self.validate(candidates=candidates)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must match candidate ledger", result.stderr or result.stdout)

    def test_pinned_alpine_index_digest_is_cross_checked(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["expansion"]["increment"]["alpineIndexSha256"] = "0" * 64
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pinned Alpine package index digest", result.stderr or result.stdout)

    def test_documented_runtime_mix_matches_selected_targets(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["expansion"]["runtimeMix"]["glibc"] += 1
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("selected project target runtime fields", result.stderr or result.stdout)

    def test_selected_acquisition_limits_match_shared_extractor_bounds(self) -> None:
        data = copy.deepcopy(self.manifest)
        data["corpus"]["projects"][0]["acquisition"]["maxArchiveBytes"] -= 1
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("match the extractor bound", result.stderr or result.stdout)

    def test_selected_bounded_extraction_facts_match_shared_limits(self) -> None:
        data = copy.deepcopy(self.manifest)
        apk = next(
            project for project in data["corpus"]["projects"]
            if project["provenance"]["archiveFormat"] == "apk"
        )
        apk["provenance"]["boundedExtraction"]["memberLimit"] += 1
        result = self.validate(data)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must match the extractor bound", result.stderr or result.stdout)

    def test_tier_selection_emits_complete_registry_without_network(self) -> None:
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        # The production command's validation output explicitly records that it
        # did not perform network access; acquisition belongs to the CI runner.
        self.assertIn("network=not-used", result.stdout)


if __name__ == "__main__":
    unittest.main()
