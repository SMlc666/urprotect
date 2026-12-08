"""Tests for self-counted sanitized real-sample row measurements."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
FINALIZER = ROOT / "scripts/finalize-real-sample-measurements.py"
SPEC = importlib.util.spec_from_file_location("real_sample_measurements", FINALIZER)
assert SPEC is not None and SPEC.loader is not None
MEASUREMENTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MEASUREMENTS)
CHECKER_PATH = ROOT / "scripts/check-real-sample-evidence.py"
CHECKER_SPEC = importlib.util.spec_from_file_location("real_sample_evidence_gate", CHECKER_PATH)
assert CHECKER_SPEC is not None and CHECKER_SPEC.loader is not None
GATE = importlib.util.module_from_spec(CHECKER_SPEC)
CHECKER_SPEC.loader.exec_module(GATE)


class RealSampleMeasurementTests(unittest.TestCase):
    def _write_terminal_report(self, sample_root: Path, *, candidate_status: str = "passed") -> None:
        (sample_root / "function-protection").mkdir(parents=True, exist_ok=True)
        (sample_root / "function-protection" / "report.json").write_text(json.dumps({
            "projectId": "gnu-bash",
            "tier": "pr",
            "sourceSha256": "a" * 64,
            "endToEnd": {
                "status": candidate_status,
                "stages": [
                    {"name": "original-input", "status": "passed"},
                    {"name": "candidate", "status": "failed" if candidate_status == "rejected" else "passed"},
                    {"name": "protected-image", "status": "not-run" if candidate_status == "rejected" else "passed"},
                ],
            },
        }) + "\n", encoding="utf-8")

    def _write_row_markers(self, sample_root: Path, *, elapsed_milliseconds: int = 0) -> None:
        end_ns = time.monotonic_ns()
        start_ns = end_ns - elapsed_milliseconds * 1_000_000
        (sample_root / "e2e-row-start-ns.txt").write_text(f"{start_ns}\n", encoding="utf-8")
        (sample_root / "e2e-row-end-ns.txt").write_text(f"{end_ns}\n", encoding="utf-8")

    def test_measurement_binds_tier_project_and_exact_sanitized_byte_total(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            (sample_root / "function-protection").mkdir(parents=True)
            protected_root.mkdir(parents=True)
            self._write_terminal_report(sample_root)
            self._write_row_markers(sample_root, elapsed_milliseconds=250)
            (sample_root / "hashes.txt").write_text("archiveSha256=locked\n", encoding="utf-8")
            (protected_root / "native-image.bin").write_bytes(b"transformed-native-image")
            time.sleep(0.05)  # Evidence finalization must not extend the measured row duration.

            measurement = MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            retained_bytes = MEASUREMENTS.regular_file_bytes((sample_root, protected_root))
            self.assertEqual("pr", measurement["tier"])
            self.assertEqual("gnu-bash", measurement["projectId"])
            self.assertGreaterEqual(measurement["elapsedMilliseconds"], 249)
            self.assertLessEqual(measurement["elapsedMilliseconds"], 260)
            self.assertEqual(retained_bytes, measurement["sanitizedEvidenceBytes"])
            self.assertFalse((sample_root / "e2e-row-start-ns.txt").exists())
            self.assertFalse((sample_root / "e2e-row-end-ns.txt").exists())

    def test_matrix_closes_aggregate_evidence_before_freezing_pilot_byte_totals(self) -> None:
        runner = (ROOT / "scripts/run-real-sample-matrix.sh").read_text(encoding="utf-8")
        report_render = runner.index('python3 "${repo_root}/scripts/render-real-sample-report.py"')
        measurement_finalize = runner.index("scripts/finalize-real-sample-measurements.py")
        evidence_gate = runner.index("scripts/check-real-sample-evidence.py")

        self.assertLess(report_render, measurement_finalize)
        self.assertLess(measurement_finalize, evidence_gate)

    def test_ratified_measurement_budgets_are_locked_to_the_plan(self) -> None:
        budgets_path = ROOT / "scripts/real_sample_measurement_budgets.py"
        specification = importlib.util.spec_from_file_location("real_sample_measurement_budgets", budgets_path)
        self.assertIsNotNone(specification)
        self.assertIsNotNone(specification.loader)
        budgets = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(budgets)

        self.assertEqual(600_000, budgets.RATIFIED_PER_ROW_RUNTIME_MS)
        self.assertEqual(16_777_216, budgets.RATIFIED_PER_ROW_SANITIZED_BYTES)
        self.assertEqual(536_870_912, budgets.RATIFIED_PER_TIER_UPLOAD_BYTES)

    def test_checker_rejects_a_row_over_the_ratified_runtime_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-runtime-budget-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            protected_root.mkdir(parents=True)
            self._write_terminal_report(sample_root)
            # The CI worker may have been up for less than this synthetic row
            # duration.  Use a valid positive monotonic interval and a matching
            # clock so this regression exercises the budget gate, not uptime.
            start_ns = 1_000_000_000_000
            end_ns = start_ns + 600_001 * 1_000_000
            (sample_root / "e2e-row-start-ns.txt").write_text(f"{start_ns}\n", encoding="utf-8")
            (sample_root / "e2e-row-end-ns.txt").write_text(f"{end_ns}\n", encoding="utf-8")
            with mock.patch.object(MEASUREMENTS.time, "monotonic_ns", return_value=end_ns + 1):
                measurement = MEASUREMENTS.finalize_measurement(
                    sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
                )

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )

        self.assertEqual(600_001, measurement["elapsedMilliseconds"])
        self.assertTrue(any("exceeds ratified 600000 ms row runtime budget" in error for error in errors), errors)

    def test_checker_rejects_a_row_one_nanosecond_over_the_ratified_runtime_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-runtime-budget-one-ns-over-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            protected_root.mkdir(parents=True)
            self._write_terminal_report(sample_root)
            self._write_row_markers(sample_root, elapsed_milliseconds=1)
            MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            measurement_path = sample_root / "e2e-measurement.json"
            measurement = json.loads(measurement_path.read_text(encoding="utf-8"))
            measurement["startMonotonicNanoseconds"] = 1_000_000_000_000
            measurement["endMonotonicNanoseconds"] = 1_600_000_000_001
            measurement["elapsedMilliseconds"] = 600_000
            roots = (sample_root, protected_root)
            for _ in range(20):
                measurement["sanitizedEvidenceBytes"] = MEASUREMENTS.regular_file_bytes(roots)
                measurement_path.write_text(json.dumps(measurement, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                if MEASUREMENTS.regular_file_bytes(roots) == measurement["sanitizedEvidenceBytes"]:
                    break
            else:
                self.fail("tampered measurement byte count did not converge")

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )

        self.assertEqual(600_000, measurement["elapsedMilliseconds"])
        self.assertTrue(
            any("600000000001 ns exceeds ratified 600000 ms row runtime budget" in error for error in errors),
            errors,
        )

    def test_glibc_tranche_measurement_rejects_environment_unavailable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-glibc-environment-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            sample_root.mkdir(parents=True)
            (sample_root / "function-protection").mkdir()
            stages = [
                {
                    "name": name,
                    "status": "environment-unavailable" if index == 0 else "not-run",
                }
                for index, name in enumerate(GATE.REAL_SAMPLE_E2E_STAGES)
            ]
            (sample_root / "function-protection" / "report.json").write_text(json.dumps({
                "projectId": "gnu-bash",
                "tier": "pr",
                "sourceSha256": "a" * 64,
                "endToEnd": {"status": "environment-unavailable", "stages": stages},
            }) + "\n", encoding="utf-8")
            self._write_row_markers(sample_root)
            MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )

        self.assertTrue(any("glibc tranche row must not be environment-unavailable" in error for error in errors), errors)

    def test_glibc_tranche_rejects_environment_unavailable_layers_and_closures(self) -> None:
        result = {"layers": {"baseline": {"actual": "environment-unavailable"}}}
        closure = {"status": "environment-unavailable"}

        errors = GATE.check_glibc_tranche_environment("caddy", "glibc", result, closure)
        bionic_errors = GATE.check_glibc_tranche_environment("nodejs", "bionic", result, closure)

        self.assertTrue(any("baseline layer must not be environment-unavailable" in error for error in errors), errors)
        self.assertTrue(any("runtime closure must not be environment-unavailable" in error for error in errors), errors)
        self.assertEqual([], bionic_errors)

    def test_musl_tranche_rejects_environment_unavailable_layers_and_closures(self) -> None:
        result = {"layers": {"outerWrapper": {"actual": "environment-unavailable"}}}
        closure = {"status": "environment-unavailable"}

        errors = GATE.check_musl_tranche_environment("alpine-dropbear", "musl", result, closure)

        self.assertTrue(any("outerWrapper layer must not be environment-unavailable" in error for error in errors), errors)
        self.assertTrue(any("runtime closure must not be environment-unavailable" in error for error in errors), errors)

    def test_musl_tranche_rejects_selected_rows_without_terminal_function_outcomes(self) -> None:
        identity = {
            "table": "dynsym",
            "index": 151,
            "name": "sha256_init",
            "address": "0x2169c",
            "size": 124,
        }
        errors = GATE.check_musl_tranche_function_report(
            "alpine-dropbear",
            {
                "selectionStatus": "selected",
                "selectors": ["dynsym:151"],
                "selectorReview": [{
                    "selector": "dynsym:151",
                    "identity": identity,
                    "reason": "Reviewed locked Dropbear symbol.",
                }],
            },
            {"status": "complete", "symbols": [identity]},
            {
                "selection": {
                    "status": "selected",
                    "resolutions": [{"selector": "dynsym:151", "matches": [identity]}],
                },
                "candidateRunStatus": "completed",
                "functions": [],
                "endToEnd": {"status": "rejected"},
            },
        )

        self.assertTrue(any("selected musl row has no terminal function outcome" in error for error in errors), errors)

    def test_musl_tranche_rejects_ineligible_inventory_without_complete_snapshot(self) -> None:
        errors = GATE.check_musl_tranche_function_report(
            "alpine-patchelf",
            {"selectionStatus": "ineligible", "selectors": []},
            {"status": "ineligible", "selectableFunctionCount": 0, "symbols": []},
            {
                "selection": {"status": "ineligible"},
                "candidateRunStatus": "not-started",
                "functions": [],
            },
        )

        self.assertTrue(any("ineligible musl inventory must be complete" in error for error in errors), errors)

    def test_glibc_tranche_rejects_blocked_selected_or_ineligible_inventories(self) -> None:
        selected_errors = GATE.check_glibc_tranche_function_report(
            "caddy",
            {"selectionStatus": "selected", "selectors": ["dynsym:140"]},
            {"status": "blocked"},
            {"selection": {"status": "blocked"}},
        )
        ineligible_errors = GATE.check_glibc_tranche_function_report(
            "curl",
            {"selectionStatus": "ineligible", "selectors": []},
            {"status": "blocked"},
            {"selection": {"status": "blocked"}},
        )

        self.assertTrue(any("selected glibc inventory must be complete" in error for error in selected_errors), selected_errors)
        self.assertTrue(any("ineligible glibc inventory must not be blocked" in error for error in ineligible_errors), ineligible_errors)

    def test_glibc_tranche_rejects_review_identity_fields_that_differ_from_inventory(self) -> None:
        measured_identity = {
            "table": "dynsym",
            "index": 140,
            "name": "main",
            "address": "0x4714f0",
            "size": 32,
        }
        changes = {"name": "other_function", "address": "0xdead", "size": 33}
        for field, value in changes.items():
            with self.subTest(field=field):
                reviewed_identity = {**measured_identity, field: value}
                errors = GATE.check_glibc_tranche_function_report(
                    "caddy",
                    {
                        "selectionStatus": "selected",
                        "selectors": ["dynsym:140"],
                        "selectorReview": [{
                            "selector": "dynsym:140",
                            "identity": reviewed_identity,
                            "reason": "Reviewed exact Caddy selector.",
                        }],
                    },
                    {"status": "complete", "symbols": [measured_identity]},
                    {
                        "selection": {
                            "status": "selected",
                            "resolutions": [{"selector": "dynsym:140", "matches": [measured_identity]}],
                        },
                        "candidateRunStatus": "completed",
                        "functions": [{"identity": measured_identity}],
                        "endToEnd": {"status": "rejected"},
                    },
                )

                self.assertTrue(
                    any("reviewed selector identity differs from measured inventory" in error for error in errors),
                    errors,
                )

    def test_checker_rejects_a_row_over_the_ratified_sanitized_byte_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-byte-budget-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            protected_root.mkdir(parents=True)
            self._write_terminal_report(sample_root)
            self._write_row_markers(sample_root)
            (sample_root / "evidence-a.bin").write_bytes(b"a" * (8 * 1024 * 1024))
            (sample_root / "evidence-b.bin").write_bytes(b"b" * (8 * 1024 * 1024 + 1))
            MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )

        self.assertTrue(any("exceeds ratified 16777216-byte row evidence budget" in error for error in errors), errors)

    def test_checker_rejects_uploaded_payload_over_the_ratified_tier_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-upload-budget-") as directory:
            artifact_root = Path(directory) / ".artifacts"
            oversized_payload = artifact_root / "real-samples" / "pr" / "gnu-bash" / "payload.bin"
            oversized_payload.parent.mkdir(parents=True)
            with oversized_payload.open("wb") as stream:
                stream.truncate(536_870_913)

            errors = GATE.check_uploaded_payload_budget(artifact_root)

        self.assertTrue(any("exceeds ratified 536870912-byte tier upload budget" in error for error in errors), errors)

    def test_child_evidence_checker_covers_selected_non_bash_glibc_rows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-glibc-child-") as directory:
            root = Path(directory)
            stages = [
                {"name": name, "status": "passed"}
                for name in GATE.REAL_SAMPLE_E2E_STAGES
            ]

            errors = GATE.check_real_sample_child_evidence(
                root / "caddy",
                root,
                project_id="caddy",
                tier="pr",
                runtime="glibc",
                source_sha256="c" * 64,
                end_to_end={"status": "passed", "stages": stages},
            )

        self.assertTrue(any("caddy: Protected Image root is missing for a passed row" in error for error in errors), errors)

    def test_candidate_rejection_can_be_measured_without_a_protected_image_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root, candidate_status="rejected")
            self._write_row_markers(sample_root)
            (sample_root / "function-protection" / "candidate-diagnostic.json").write_text("{}\n", encoding="utf-8")

            measurement = MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            retained_bytes = MEASUREMENTS.regular_file_bytes((sample_root,))
            self.assertEqual("gnu-bash", measurement["projectId"])
            self.assertEqual(retained_bytes, measurement["sanitizedEvidenceBytes"])
            self.assertFalse(protected_root.exists())

    def test_measured_ineligibility_is_counted_under_the_declared_musl_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-musl-measurement-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "alpine-7zip"
            protected_root = root / "protected-image" / "pr" / "musl" / "real-sample.alpine-7zip"
            function_root = sample_root / "function-protection"
            function_root.mkdir(parents=True)
            (function_root / "report.json").write_text(json.dumps({
                "schemaVersion": 1,
                "projectId": "alpine-7zip",
                "tier": "pr",
                "sourceSha256": "b" * 64,
                "selection": {
                    "status": "ineligible",
                    "requestedSelectors": [],
                    "requestedSelectorCount": 0,
                    "uniqueRequestedFunctionCount": 0,
                    "resolutions": [],
                    "firstFailure": {
                        "stage": "policy-ineligibility",
                        "diagnostic": {
                            "code": "MeasuredIneligibility",
                            "message": "No application-function selector is frozen.",
                        },
                    },
                },
                "functions": [],
                "counts": {field: 0 for field in (
                    "eligible", "attempted", "candidateGenerated", "rejected",
                    "validatedPassed", "validatedFailed", "skipped", "actuallyTransformed",
                )},
            }) + "\n", encoding="utf-8")
            (sample_root / "runtime-closure.json").write_text(json.dumps({
                "projectId": "alpine-7zip",
                "runtime": "musl",
                "loader": "/lib/ld-musl-aarch64.so.1",
                "status": "assembled",
            }) + "\n", encoding="utf-8")
            self._write_row_markers(sample_root)

            measurement = MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="alpine-7zip", runtime="musl"
            )

            self.assertEqual("musl", measurement["runtime"])
            self.assertEqual("ineligible", measurement["rowDisposition"])
            self.assertEqual(0, json.loads((function_root / "report.json").read_text())["counts"]["candidateGenerated"])
            self.assertEqual(
                MEASUREMENTS.regular_file_bytes((sample_root,)),
                measurement["sanitizedEvidenceBytes"],
            )
            self.assertEqual([], GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="alpine-7zip",
                expected_tier="pr",
                expected_runtime="musl",
                expected_source_sha256="b" * 64,
            ))

    def test_bionic_environment_failure_before_acquisition_still_has_a_measurement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-bionic-measurement-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "nodejs"
            protected_root = root / "protected-image" / "pr" / "bionic" / "real-sample.nodejs"
            sample_root.mkdir(parents=True)
            (sample_root / "source.txt").write_text("projectId=nodejs\ntier=pr\n", encoding="utf-8")
            (sample_root / "result.json").write_text(json.dumps({
                "schemaVersion": 2,
                "tier": "pr",
                "projectId": "nodejs",
                "artifactSha256": None,
                "sourceArtifactSha256": None,
                "firstFailureLayer": "acquisition",
                "layers": {
                    "baseline": {"actual": "environment-unavailable"},
                    "outerWrapper": {"actual": "environment-unavailable"},
                },
            }) + "\n", encoding="utf-8")
            (sample_root / "runtime-closure.json").write_text(json.dumps({
                "projectId": "nodejs",
                "runtime": "bionic",
                "loader": "/system/bin/linker64",
                "status": "environment-unavailable",
            }) + "\n", encoding="utf-8")
            self._write_row_markers(sample_root)

            measurement = MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="nodejs", runtime="bionic"
            )

            self.assertIsNone(measurement["sourceSha256"])
            self.assertEqual("environment-unavailable", measurement["rowDisposition"])
            self.assertEqual("bionic", measurement["runtime"])
            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="nodejs",
                expected_tier="pr",
                expected_runtime="bionic",
                expected_source_sha256=None,
            )
            self.assertTrue(
                any("bionic tranche row must not be environment-unavailable" in error for error in errors),
                errors,
            )

    def test_bionic_tranche_rejects_environment_unavailable_layers_and_closure(self) -> None:
        result = {
            "layers": {
                "baseline": {"actual": "environment-unavailable"},
                "outerWrapper": {"actual": "environment-unavailable"},
            },
        }
        closure = {"status": "environment-unavailable"}

        errors = GATE.check_bionic_tranche_environment("nodejs", "bionic", result, closure)

        self.assertIn(
            "nodejs: bionic tranche runtime closure must not be environment-unavailable",
            errors,
        )
        self.assertIn(
            "nodejs: bionic tranche baseline layer must not be environment-unavailable",
            errors,
        )
        self.assertIn(
            "nodejs: bionic tranche outerWrapper layer must not be environment-unavailable",
            errors,
        )

    def test_bionic_tranche_selected_row_requires_a_completed_terminal_outcome(self) -> None:
        identity = {
            "table": "dynsym",
            "index": 20826,
            "name": "main",
            "address": "0x240ef80",
            "size": 8,
        }
        policy_row = {
            "selectionStatus": "selected",
            "selectors": ["dynsym:20826"],
            "selectorReview": [{"selector": "dynsym:20826", "identity": identity}],
        }
        inventory = {"status": "complete", "symbols": [identity]}
        incomplete_report = {
            "selection": {"status": "selected"},
            "candidateRunStatus": "not-started",
            "functions": [],
            "endToEnd": None,
        }

        errors = GATE.check_bionic_tranche_function_report(
            "nodejs", policy_row, inventory, incomplete_report
        )

        self.assertIn("nodejs: selected bionic function outcomes must be completed", errors)
        self.assertIn("nodejs: selected bionic row has no terminal function outcome", errors)
        self.assertIn("nodejs: selected bionic row has no terminal end-to-end outcome", errors)

    def test_bionic_tranche_selector_review_must_match_inventory_identity(self) -> None:
        identity = {
            "table": "dynsym",
            "index": 20826,
            "name": "main",
            "address": "0x240ef80",
            "size": 8,
        }
        policy_row = {
            "selectors": ["dynsym:20826"],
            "selectorReview": [{"selector": "dynsym:20826", "identity": identity}],
        }
        inventory = {
            "status": "complete",
            "symbols": [{**identity, "name": "not_main"}],
        }

        errors = GATE._check_tranche_selector_review_identities("nodejs", policy_row, inventory)

        self.assertEqual(
            ["nodejs: selectorReview[0] reviewed selector identity differs from measured inventory"],
            errors,
        )

    def test_checker_rejects_measurement_for_a_different_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-wrong-runtime-measurement-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root)
            (sample_root / "runtime-closure.json").write_text(json.dumps({
                "projectId": "gnu-bash",
                "runtime": "glibc",
                "loader": "/lib/ld-linux-aarch64.so.1",
                "status": "assembled",
            }) + "\n", encoding="utf-8")
            protected_root.mkdir(parents=True)
            self._write_row_markers(sample_root)
            MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="musl",
                expected_source_sha256="a" * 64,
            )

            self.assertTrue(any("runtime" in error for error in errors), errors)

    def test_independent_checker_recomputes_measurement_bytes_and_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root)
            protected_root.mkdir(parents=True)
            (protected_root / "stage.txt").write_text("retained child evidence\n", encoding="utf-8")
            self._write_row_markers(sample_root)
            MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )

            self.assertEqual([], errors)
            measurement_path = sample_root / "e2e-measurement.json"
            measurement = json.loads(measurement_path.read_text(encoding="utf-8"))
            measurement["sanitizedEvidenceBytes"] += 1
            measurement_path.write_text(json.dumps(measurement) + "\n", encoding="utf-8")
            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )
            self.assertTrue(any("byte total" in error for error in errors), errors)

    def test_independent_checker_recomputes_elapsed_from_retained_monotonic_interval(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurement-elapsed-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root)
            protected_root.mkdir(parents=True)
            self._write_row_markers(sample_root, elapsed_milliseconds=250)
            MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
            )

            measurement_path = sample_root / "e2e-measurement.json"
            measurement = json.loads(measurement_path.read_text(encoding="utf-8"))
            measurement["elapsedMilliseconds"] = 0
            measurement["sanitizedEvidenceBytes"] = 0
            for _ in range(5):
                measurement_path.write_text(json.dumps(measurement) + "\n", encoding="utf-8")
                observed_bytes = MEASUREMENTS.regular_file_bytes((sample_root, protected_root))
                if measurement["sanitizedEvidenceBytes"] == observed_bytes:
                    break
                measurement["sanitizedEvidenceBytes"] = observed_bytes

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
                expected_runtime="glibc",
                expected_source_sha256="a" * 64,
            )

        self.assertTrue(any("elapsedMilliseconds does not match retained monotonic interval" in error for error in errors), errors)

    def test_independent_child_check_rejects_missing_protected_tree_for_passed_row(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-child-check-") as directory:
            artifacts_root = Path(directory) / ".artifacts"
            sample_root = artifacts_root / "real-samples" / "pr" / "gnu-bash"
            sample_root.mkdir(parents=True)
            end_to_end = {
                "status": "passed",
                "stages": [
                    {"name": "candidate", "status": "passed"},
                    {"name": "protected-image", "status": "passed"},
                ],
            }

            errors = GATE.check_real_sample_child_evidence(
                sample_root,
                artifacts_root,
                project_id="gnu-bash",
                tier="pr",
                runtime="glibc",
                source_sha256="a" * 64,
                end_to_end=end_to_end,
            )

            self.assertTrue(any("Protected Image root is missing" in error for error in errors), errors)

    def test_independent_child_check_allows_unrun_root_for_rejected_candidate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-child-check-") as directory:
            artifacts_root = Path(directory) / ".artifacts"
            sample_root = artifacts_root / "real-samples" / "pr" / "gnu-bash"
            sample_root.mkdir(parents=True)
            end_to_end = {
                "status": "rejected",
                "stages": [
                    {"name": "candidate", "status": "failed"},
                    {"name": "protected-image", "status": "not-run"},
                ],
            }

            errors = GATE.check_real_sample_child_evidence(
                sample_root,
                artifacts_root,
                project_id="gnu-bash",
                tier="pr",
                runtime="glibc",
                source_sha256="a" * 64,
                end_to_end=end_to_end,
            )

            self.assertEqual([], errors)

    def test_passed_row_rejects_failed_child_behavior_stage(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-child-forged-pass-") as directory:
            artifacts_root = Path(directory) / ".artifacts"
            sample_root = artifacts_root / "real-samples" / "pr" / "gnu-bash"
            child_root = artifacts_root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            sample_root.mkdir(parents=True)
            child_root.mkdir(parents=True)
            for name, status in (
                ("stage.json", "passed"),
                ("rehydration.json", "passed"),
                ("handoff.json", "passed"),
                ("target-loader.json", "passed"),
                ("behavioral-oracle.json", "failed"),
            ):
                (child_root / name).write_text(json.dumps({"status": status}) + "\n", encoding="utf-8")
            end_to_end = {
                "status": "passed",
                "stages": [
                    {"name": "original-input", "status": "passed"},
                    {"name": "candidate", "status": "passed"},
                    {"name": "protected-image", "status": "passed"},
                    {"name": "rehydrated-native-image", "status": "passed"},
                    {"name": "baseline-target-behavior", "status": "passed"},
                    {"name": "byte-dependent-source-checks", "status": "passed"},
                    {"name": "independent-retained-evidence-checks", "status": "passed"},
                ],
            }

            with mock.patch.object(
                GATE.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ):
                errors = GATE.check_real_sample_child_evidence(
                    sample_root,
                    artifacts_root,
                    project_id="gnu-bash",
                    tier="pr",
                    runtime="glibc",
                    source_sha256="a" * 64,
                    end_to_end=end_to_end,
                )

            self.assertTrue(
                any("behavioral-oracle" in error and "passed" in error for error in errors),
                errors,
            )

    def test_measurement_rejects_symlinks_in_counted_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            (sample_root / "function-protection").mkdir(parents=True)
            protected_root.mkdir(parents=True)
            self._write_terminal_report(sample_root)
            self._write_row_markers(sample_root)
            (protected_root / "unsafe-link").symlink_to(sample_root / "function-protection" / "report.json")

            with self.assertRaisesRegex(MEASUREMENTS.MeasurementError, "symlink"):
                MEASUREMENTS.finalize_measurement(
                    sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
                )

    def test_finalizer_does_not_follow_a_measurement_path_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root)
            protected_root.mkdir(parents=True)
            self._write_row_markers(sample_root)
            outside_sentinel = root / "outside-sentinel.json"
            outside_sentinel.write_text("leave-me-alone\n", encoding="utf-8")
            (sample_root / "e2e-measurement.json").symlink_to(outside_sentinel)

            with self.assertRaisesRegex(MEASUREMENTS.MeasurementError, "symlink"):
                MEASUREMENTS.finalize_measurement(
                    sample_root, protected_root, tier="pr", project_id="gnu-bash", runtime="glibc"
                )

            self.assertEqual("leave-me-alone\n", outside_sentinel.read_text(encoding="utf-8"))

    def test_cli_measures_incomplete_row_without_end_to_end_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-missing-e2e-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            (sample_root / "function-protection").mkdir(parents=True)
            protected_root.mkdir(parents=True)
            (sample_root / "function-protection" / "report.json").write_text(json.dumps({
                "projectId": "gnu-bash",
                "tier": "pr",
                "sourceSha256": "a" * 64,
            }) + "\n", encoding="utf-8")
            self._write_row_markers(sample_root)

            result = subprocess.run(
                [
                    sys.executable,
                    str(FINALIZER),
                    "--sample-root", str(sample_root),
                    "--protected-root", str(protected_root),
                    "--tier", "pr",
                    "--project-id", "gnu-bash",
                    "--runtime", "glibc",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(0, result.returncode, result.stderr)
            measurement = json.loads((sample_root / "e2e-measurement.json").read_text(encoding="utf-8"))
            self.assertEqual("incomplete", measurement["rowDisposition"])
            self.assertEqual("glibc", measurement["runtime"])


if __name__ == "__main__":
    unittest.main()
