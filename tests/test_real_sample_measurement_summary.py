"""Contract tests for publishing real-sample pilot measurements."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SUMMARY_SCRIPT = ROOT / "scripts/render-real-sample-measurement-summary.py"
SPEC = importlib.util.spec_from_file_location("real_sample_measurement_summary", SUMMARY_SCRIPT)
assert SPEC is not None and SPEC.loader is not None
SUMMARY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUMMARY)


class RealSampleMeasurementSummaryTests(unittest.TestCase):
    @staticmethod
    def write_row(
        root: Path,
        project_id: str,
        runtime: str,
        disposition: str,
        elapsed_ms: int,
        evidence_bytes: int,
        *,
        baseline: str,
        outer: str,
    ) -> None:
        sample_root = root / "real-samples" / "pr" / project_id
        sample_root.mkdir(parents=True)
        measurement = {
            "schemaVersion": 2,
            "tier": "pr",
            "projectId": project_id,
            "runtime": runtime,
            "rowDisposition": disposition,
            "elapsedMilliseconds": elapsed_ms,
            "sanitizedEvidenceBytes": evidence_bytes,
        }
        (sample_root / "e2e-measurement.json").write_text(json.dumps(measurement), encoding="utf-8")
        (sample_root / "result.json").write_text(json.dumps({
            "tier": "pr",
            "projectId": project_id,
            "layers": {
                "baseline": {"actual": baseline},
                "outerWrapper": {"actual": outer},
            },
        }), encoding="utf-8")

    def test_reports_every_tracked_disposition_job_wall_time_and_uploaded_payload_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-summary-") as directory:
            root = Path(directory) / ".artifacts"
            self.write_row(
                root, "gnu-bash", "glibc", "passed", 12, 101,
                baseline="accepted-and-runs", outer="accepted-and-runs",
            )
            self.write_row(
                root, "alpine-7zip", "musl", "ineligible", 23, 202,
                baseline="environment-unavailable", outer="environment-unavailable",
            )
            self.write_row(
                root, "nodejs", "bionic", "rejected", 34, 303,
                baseline="accepted-and-runs", outer="accepted-and-runs",
            )
            (root / "real-samples" / "runner").mkdir(parents=True)
            (root / "real-samples" / "runner" / "environment.txt").write_bytes(b"runner")
            protected = root / "protected-image/pr/bionic/real-sample.nodejs"
            protected.mkdir(parents=True)
            (protected / "payload.txt").write_bytes(b"image")
            expected_payload_bytes = sum(
                path.stat().st_size
                for path in (root / "real-samples").rglob("*")
                if path.is_file()
            ) + sum(path.stat().st_size for path in (root / "protected-image").rglob("*") if path.is_file())

            markdown = SUMMARY.render_summary(
                root,
                "pr",
                job_start_monotonic_ns=1_000_000,
                now_monotonic_ns=44_000_000,
                upload_outcome="success",
            )

        self.assertIn("Real-sample tier: **pr**", markdown)
        self.assertIn("Real-sample job wall time: **43 ms**", markdown)
        self.assertIn(
            f"Sanitized evidence payload bytes selected for upload (uncompressed file contents): **{expected_payload_bytes}**",
            markdown,
        )
        self.assertIn("gnu-bash | glibc | passed | accepted-and-runs | accepted-and-runs | 12 | 101", markdown)
        self.assertIn("gnu-bash | glibc | passed | accepted-and-runs | accepted-and-runs | 12 | 101 | within-budget", markdown)
        self.assertIn(
            "alpine-7zip | musl | ineligible | environment-unavailable | environment-unavailable | 23 | 202",
            markdown,
        )
        self.assertIn("nodejs | bionic | rejected | accepted-and-runs | accepted-and-runs | 34 | 303", markdown)
        self.assertIn("caddy | glibc | missing | missing | missing | — | —", markdown)
        self.assertEqual(
            len(SUMMARY.tracked_rows()),
            sum(
                1 for line in markdown.splitlines()
                if line.startswith("| ") and not line.startswith(("| Project", "| ---"))
            ),
        )
        self.assertIn("Artifact upload step outcome: **success**", markdown)
        self.assertIn("Ratified row ceilings: **600000 ms** and **16777216 bytes**", markdown)
        self.assertIn("Ratified per-tier upload ceiling: **536870912 bytes**", markdown)

    def test_missing_measurement_row_is_reported_instead_of_omitted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-summary-missing-") as directory:
            markdown = SUMMARY.render_summary(
                Path(directory) / ".artifacts",
                "pr",
                job_start_monotonic_ns=None,
                now_monotonic_ns=5_000_000,
                upload_outcome="failure",
            )

        self.assertIn("gnu-bash | glibc | missing | missing | missing | — | —", markdown)
        self.assertIn("caddy | glibc | missing | missing | missing | — | —", markdown)
        self.assertIn("Ratified row ceilings: **600000 ms** and **16777216 bytes**", markdown)
        self.assertIn("job wall time: **unavailable**", markdown)
        self.assertIn(
            "Sanitized evidence payload bytes selected for upload (uncompressed file contents): **0**",
            markdown,
        )

    def test_summary_marks_row_and_tier_budget_overruns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-summary-over-budget-") as directory:
            root = Path(directory) / ".artifacts"
            self.write_row(
                root,
                "gnu-bash",
                "glibc",
                "passed",
                600_001,
                16_777_217,
                baseline="accepted-and-runs",
                outer="accepted-and-runs",
            )
            oversized_payload = root / "real-samples" / "pr" / "gnu-bash" / "oversized.bin"
            with oversized_payload.open("wb") as stream:
                stream.truncate(536_870_913)

            markdown = SUMMARY.render_summary(
                root,
                "pr",
                job_start_monotonic_ns=1,
                now_monotonic_ns=2,
                upload_outcome="skipped",
            )

        self.assertIn("gnu-bash | glibc | passed | accepted-and-runs | accepted-and-runs | 600001 | 16777217 | over-budget", markdown)
        self.assertIn("upload budget status: **over-budget**", markdown)

    def test_uploaded_payload_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-summary-symlink-") as directory:
            root = Path(directory) / ".artifacts"
            samples = root / "real-samples"
            samples.mkdir(parents=True)
            target = Path(directory) / "outside.txt"
            target.write_text("outside", encoding="utf-8")
            (samples / "linked.txt").symlink_to(target)

            with self.assertRaisesRegex(ValueError, "symlink"):
                SUMMARY.uploaded_payload_bytes(root)

    def test_uploaded_payload_matches_default_hidden_file_exclusion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-summary-hidden-") as directory:
            root = Path(directory) / ".artifacts"
            samples = root / "real-samples"
            samples.mkdir(parents=True)
            (samples / "visible.txt").write_bytes(b"visible")
            hidden_directory = samples / ".private"
            hidden_directory.mkdir()
            (hidden_directory / "hidden.txt").write_bytes(b"hidden")
            (samples / ".hidden.txt").write_bytes(b"hidden")

            self.assertEqual(len(b"visible"), SUMMARY.uploaded_payload_bytes(root))

    def test_workflow_publishes_measurements_after_upload_even_on_failure(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        matrix = workflow.index("  real-sample-matrix:")
        upload = workflow.index("id: upload-real-sample-evidence")
        summary = workflow.index("Publish real-sample tracked row costs and upload totals")
        budget_check = workflow.index("Check real-sample artifact upload budget")
        timer = workflow.index("Start real-sample job timer", matrix)
        checkout = workflow.index("- uses: actions/checkout@v4", timer)

        self.assertLess(timer, checkout)
        self.assertLess(matrix, budget_check)
        self.assertLess(budget_check, upload)
        self.assertLess(upload, summary)
        upload_block = workflow[upload : workflow.index("runtime-matrix-native-arm64:", upload)]
        self.assertIn("steps.check-real-sample-upload-budget.outcome == 'success'", upload_block)
        summary_block = workflow[summary : workflow.index("\n  runtime-matrix-native-arm64:", summary)]
        self.assertIn("if: always()", summary_block)
        self.assertIn("steps.upload-real-sample-evidence.outcome", summary_block)
        self.assertIn("scripts/render-real-sample-measurement-summary.py", summary_block)
        self.assertNotIn("include-hidden-files: true", workflow[upload : summary])


if __name__ == "__main__":
    unittest.main()
