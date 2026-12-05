from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
NORMALIZER = ROOT / "scripts/normalize-protected-image-stage.py"


class ProtectedImageStageNormalizerTests(unittest.TestCase):
    def test_runner_absolute_manifest_path_is_reduced_to_portable_relative_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="protected-image-stage-normalizer-") as directory:
            root = Path(directory)
            stage_path = root / "stage.json"
            role_path = root / "protected-image.json"
            artifact_path = root / "protected-image.bin"
            manifest_path = root / "SHA256SUMS"
            artifact_path.write_bytes(b"protected image")
            manifest_path.write_text("old checksum\n", encoding="utf-8")
            stage_path.write_text(json.dumps({
                "schemaVersion": 2,
                "artifactPath": str(artifact_path),
                "rolePath": str(role_path),
                "rawEvidenceManifestPath": str(manifest_path),
                "unitId": "real-sample.gnu-bash",
            }), encoding="utf-8")
            role_path.write_text(json.dumps({
                "rawArtifactPath": str(artifact_path),
                "rawArtifactRetained": True,
            }), encoding="utf-8")

            result = subprocess.run(
                [sys.executable, str(NORMALIZER), str(stage_path), str(role_path), str(manifest_path)],
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertEqual(0, result.returncode, result.stderr)
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            role = json.loads(role_path.read_text(encoding="utf-8"))
            self.assertEqual("protected-image.bin", stage["artifactPath"])
            self.assertEqual("protected-image.json", stage["rolePath"])
            self.assertEqual("SHA256SUMS", stage["rawEvidenceManifestPath"])
            self.assertEqual("protected-image.bin", role["rawArtifactPath"])
            self.assertEqual("real-sample.gnu-bash", stage["unitId"])

    def test_normalizer_rejects_a_retained_manifest_path_outside_the_requested_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="protected-image-stage-normalizer-") as directory:
            root = Path(directory)
            stage_path = root / "stage.json"
            manifest_path = root / "SHA256SUMS"
            foreign_manifest = root.parent / "foreign-SHA256SUMS"
            stage_path.write_text(json.dumps({
                "artifactPath": str(root / "protected-image.bin"),
                "rolePath": str(root / "protected-image.json"),
                "rawEvidenceManifestPath": str(foreign_manifest),
            }), encoding="utf-8")
            original = stage_path.read_bytes()

            result = subprocess.run(
                [sys.executable, str(NORMALIZER), str(stage_path), str(root / "protected-image.json"), str(manifest_path)],
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertIn("rawEvidenceManifestPath does not identify its unit output", result.stderr)
            self.assertEqual(original, stage_path.read_bytes())

    def test_normalizer_validates_role_binding_before_rewriting_stage(self) -> None:
        with tempfile.TemporaryDirectory(prefix="protected-image-stage-normalizer-") as directory:
            root = Path(directory)
            stage_path = root / "stage.json"
            role_path = root / "protected-image.json"
            manifest_path = root / "SHA256SUMS"
            stage_path.write_text(json.dumps({
                "artifactPath": str(root / "protected-image.bin"),
                "rolePath": str(role_path),
                "rawEvidenceManifestPath": str(manifest_path),
            }), encoding="utf-8")
            role_path.write_text(json.dumps({"rawArtifactPath": str(root.parent / "foreign.bin")}), encoding="utf-8")
            original_stage = stage_path.read_bytes()
            original_role = role_path.read_bytes()

            result = subprocess.run(
                [sys.executable, str(NORMALIZER), str(stage_path), str(role_path), str(manifest_path)],
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertIn("rawArtifactPath does not identify its unit output", result.stderr)
            self.assertEqual(original_stage, stage_path.read_bytes())
            self.assertEqual(original_role, role_path.read_bytes())


if __name__ == "__main__":
    unittest.main()
