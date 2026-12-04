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

    def test_measurement_binds_tier_project_and_exact_sanitized_byte_total(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            (sample_root / "function-protection").mkdir(parents=True)
            protected_root.mkdir(parents=True)
            self._write_terminal_report(sample_root)
            (sample_root / "e2e-row-start-ns.txt").write_text(
                f"{time.monotonic_ns() - 250_000_000}\n", encoding="utf-8"
            )
            (sample_root / "hashes.txt").write_text("archiveSha256=locked\n", encoding="utf-8")
            (protected_root / "native-image.bin").write_bytes(b"transformed-native-image")

            measurement = MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash"
            )

            retained_bytes = MEASUREMENTS.regular_file_bytes((sample_root, protected_root))
            self.assertEqual("pr", measurement["tier"])
            self.assertEqual("gnu-bash", measurement["projectId"])
            self.assertGreaterEqual(measurement["elapsedMilliseconds"], 250)
            self.assertEqual(retained_bytes, measurement["sanitizedEvidenceBytes"])
            self.assertFalse((sample_root / "e2e-row-start-ns.txt").exists())

    def test_candidate_rejection_can_be_measured_without_a_protected_image_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root, candidate_status="rejected")
            (sample_root / "e2e-row-start-ns.txt").write_text(f"{time.monotonic_ns()}\n", encoding="utf-8")
            (sample_root / "function-protection" / "candidate-diagnostic.json").write_text("{}\n", encoding="utf-8")

            measurement = MEASUREMENTS.finalize_measurement(
                sample_root, protected_root, tier="pr", project_id="gnu-bash"
            )

            retained_bytes = MEASUREMENTS.regular_file_bytes((sample_root,))
            self.assertEqual("gnu-bash", measurement["projectId"])
            self.assertEqual(retained_bytes, measurement["sanitizedEvidenceBytes"])
            self.assertFalse(protected_root.exists())

    def test_independent_checker_recomputes_measurement_bytes_and_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root)
            protected_root.mkdir(parents=True)
            (protected_root / "stage.txt").write_text("retained child evidence\n", encoding="utf-8")
            (sample_root / "e2e-row-start-ns.txt").write_text(f"{time.monotonic_ns()}\n", encoding="utf-8")
            MEASUREMENTS.finalize_measurement(sample_root, protected_root, tier="pr", project_id="gnu-bash")

            errors = GATE.check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id="gnu-bash",
                expected_tier="pr",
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
                expected_source_sha256="a" * 64,
            )
            self.assertTrue(any("byte total" in error for error in errors), errors)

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
            (sample_root / "e2e-row-start-ns.txt").write_text(f"{time.monotonic_ns()}\n", encoding="utf-8")
            (protected_root / "unsafe-link").symlink_to(sample_root / "function-protection" / "report.json")

            with self.assertRaisesRegex(MEASUREMENTS.MeasurementError, "symlink"):
                MEASUREMENTS.finalize_measurement(sample_root, protected_root, tier="pr", project_id="gnu-bash")

    def test_finalizer_does_not_follow_a_measurement_path_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-measurements-") as directory:
            root = Path(directory)
            sample_root = root / "real-samples" / "pr" / "gnu-bash"
            protected_root = root / "protected-image" / "pr" / "glibc" / "real-sample.gnu-bash"
            self._write_terminal_report(sample_root)
            protected_root.mkdir(parents=True)
            (sample_root / "e2e-row-start-ns.txt").write_text(f"{time.monotonic_ns()}\n", encoding="utf-8")
            outside_sentinel = root / "outside-sentinel.json"
            outside_sentinel.write_text("leave-me-alone\n", encoding="utf-8")
            (sample_root / "e2e-measurement.json").symlink_to(outside_sentinel)

            with self.assertRaisesRegex(MEASUREMENTS.MeasurementError, "symlink"):
                MEASUREMENTS.finalize_measurement(sample_root, protected_root, tier="pr", project_id="gnu-bash")

            self.assertEqual("leave-me-alone\n", outside_sentinel.read_text(encoding="utf-8"))

    def test_cli_reports_precise_error_when_row_has_no_terminal_e2e_record(self) -> None:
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
            (sample_root / "e2e-row-start-ns.txt").write_text(f"{time.monotonic_ns()}\n", encoding="utf-8")

            result = subprocess.run(
                [
                    sys.executable,
                    str(FINALIZER),
                    "--sample-root", str(sample_root),
                    "--protected-root", str(protected_root),
                    "--tier", "pr",
                    "--project-id", "gnu-bash",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(1, result.returncode)
            self.assertEqual(
                "real-sample measurement finalization failed: measurement requires a terminal end-to-end row report\n",
                result.stderr,
            )


if __name__ == "__main__":
    unittest.main()
