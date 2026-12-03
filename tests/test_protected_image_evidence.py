from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import copy
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts/check-protected-image-evidence.py"
CHECKER_SPEC = importlib.util.spec_from_file_location("protected_image_evidence_checker_test", CHECKER)
if CHECKER_SPEC is None or CHECKER_SPEC.loader is None:
    raise RuntimeError("could not load protected-image evidence checker")
CHECKER_MODULE = importlib.util.module_from_spec(CHECKER_SPEC)
CHECKER_SPEC.loader.exec_module(CHECKER_MODULE)


def write_closed_manifest(root: Path) -> None:
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            entries.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}\n")
    (root / "SHA256SUMS").write_text("".join(entries), encoding="utf-8")


def resource_plan_record(failure_reason: str) -> dict:
    if failure_reason.startswith("Register permutation"):
        used = [9]
        reserved = [16, 18]
    else:
        used = [16, 18]
        reserved = [16, 18]
    return {
        "usedGeneralRegisters": used,
        "reservedGeneralRegisters": reserved,
        "availableScratchRegisters": [register for register in range(31) if register not in used and register not in reserved],
        "pressure": len(used),
        "sufficient": False,
        "failureReason": failure_reason,
    }


def run_checker(root: Path, expect_failure: bool = False) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(CHECKER), str(root), "--tier", "pr", "--runtime", "glibc", "--unit", root.name]
    if expect_failure:
        command.append("--expect-failure")
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True)


def write_tls_evidence(
    root: Path,
    stage: dict,
    *,
    result: str = "accepted-and-runs",
    runtime_identity: dict | None = None,
) -> None:
    source = root / "source-image.bin"
    source.write_bytes(b"tls source image")
    template = root / "pt-tls-template.bin"
    template.write_bytes(b"initialized tls")
    artifact = root / "protected-image.bin"
    if not artifact.exists():
        body = bytearray(b"UPPI" + b"\x01\x00\xB7\x00\x01\x00\x00\x00" + b"\x00" * 8)
        body[12:16] = (len(body) + 32).to_bytes(4, "little")
        artifact.write_bytes(bytes(body) + hashlib.sha256(body).digest())
    source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    artifact_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    if result == "accepted-and-runs":
        native_candidate = Path(shutil.which("true") or "/bin/true")
        native_bytes = native_candidate.read_bytes()
        if len(native_bytes) < 20 or native_bytes[:6] != b"\x7fELF\x02\x01" or int.from_bytes(native_bytes[18:20], "little") != 183:
            raise AssertionError("accepted TLS projection fixture requires a real AArch64 ELF byte input")
        (root / "native-image.bin").write_bytes(native_bytes)
        if runtime_identity is None:
            raise AssertionError("accepted TLS projection fixture requires measured native glibc identity")
        native_image_path = "native-image.bin"
        native_image_sha = hashlib.sha256(native_bytes).hexdigest()
    else:
        native_image_path = None
        native_image_sha = None
        runtime_identity = None
    stage.update({
        "sourceSha256": source_sha,
        "artifactSha256": artifact_sha,
        "artifactSize": artifact.stat().st_size,
        "publicationComplete": True,
    })
    stage["tlsEvidence"] = {
        "schemaVersion": 1,
        "model": "initial-exec",
        "profile": stage["profile"],
        "runtime": "glibc",
        "lifecycle": "current-thread" if result == "accepted-and-runs" else "not-run",
        "expectedEntryStatus": 43,
        "result": result,
        "sourcePath": "source-image.bin",
        "sourceSha256": source_sha,
        "transformedPath": "protected-image.bin",
        "transformedSha256": artifact_sha,
        "artifactPath": "protected-image.bin",
        "artifactSha256": artifact_sha,
        "nativeImagePath": native_image_path,
        "nativeImageSha256": native_image_sha,
        "runtimeIdentity": runtime_identity,
        "runtimeIdentitySha256": runtime_identity.get("identitySha256") if runtime_identity else None,
        "toolchainIdentity": "gcc-13.3;ld-2.42",
        "loaderIdentity": "ld-linux-aarch64.so.1",
        "ptTls": {
            "templatePath": "pt-tls-template.bin",
            "templateSha256": hashlib.sha256(template.read_bytes()).hexdigest(),
            "fileSize": 15,
            "memorySize": 32,
            "zeroFillSize": 17,
            "alignment": 16,
            "owningLoad": 1,
        },
        "perThread": "observed" if result == "accepted-and-runs" else "not-run",
        "zeroFill": "not-run",
        "teardown": "observed" if result == "accepted-and-runs" else "not-run",
        "firstFailureStage": None if result == "accepted-and-runs" else "environment" if result == "environment-unavailable" else "rehydration",
        "publicationResult": "published",
        "rollbackResult": "not-applicable",
    }


class ProtectedImageEvidenceTests(unittest.TestCase):
    def test_complete_stage_rejects_requested_count_underreported_against_selectors(self) -> None:
        stage = {
            "schemaVersion": 2,
            "status": "passed",
            "transformationStatus": "passed",
            "transformedFunctionCount": 1,
            "selectors": ["table=symtab, index=21", "table=symtab, index=23"],
            "passes": ["register-permutation"],
            "fallbackPolicy": "none",
            "coverage": {
                "status": "complete",
                "requestedFunctionCount": 1,
                "attemptedFunctionCount": 1,
                "transformedFunctionCount": 1,
                "skippedFunctionCount": 0,
                "failedFunctionCount": 0,
                "passes": [{
                    "pass": "register-permutation",
                    "requestedFunctionCount": 1,
                    "attemptedFunctionCount": 1,
                    "appliedFunctionCount": 1,
                }],
            },
            "functions": [{
                "name": "target",
                "table": "symtab",
                "tableIndex": 21,
                "address": 4096,
                "size": 8,
                "attemptedPasses": ["register-permutation"],
                "appliedPasses": ["register-permutation"],
                "disposition": "Transformed",
                "outcome": "ValidatedWithinScope",
                "diagnostics": [],
            }],
        }

        selector_aliases = copy.deepcopy(stage)
        selector_aliases["selectors"] = ["name=target", "table=symtab, index=21"]
        CHECKER_MODULE.check_stage_coverage(selector_aliases)

        with self.assertRaisesRegex(SystemExit, "selector identities"):
            CHECKER_MODULE.check_stage_coverage(stage)

    def make_tls_tree(self, root: Path, result: str) -> None:
        root.mkdir()
        producer_sha = hashlib.sha256(b"producer").hexdigest()
        stage = {
            "schemaVersion": 1,
            "stage": "protected-image-producer",
            "status": "passed",
            "unitId": root.name,
            "profile": "outer-execveat",
            "sourceSha256": None,
            "requestSha256": hashlib.sha256(b"request").hexdigest(),
            "producerId": "producer.fixture",
            "producerBuildSha256": producer_sha,
            "rehydratorConsumerId": "urprotect.rehydrator.v1",
            "artifactSha256": None,
            "artifactSize": None,
            "commandDigest": hashlib.sha256(b"command").hexdigest(),
            "environmentDigest": hashlib.sha256(b"environment").hexdigest(),
            "artifactPath": "protected-image.bin",
            "rolePath": "protected-image.json",
            "rawEvidenceManifestPath": "SHA256SUMS",
            "transformationStatus": "passed",
            "transformedFunctionCount": 1,
            "selectors": ["name=target"],
            "passes": ["control-flow-flattening"],
            "diagnostics": [],
            "artifactRole": "protected-image",
            "abiId": "urprotect.protected-image.v1",
            "abiVersion": 1,
            "publicationComplete": True,
        }
        runtime_identity = None
        if result == "accepted-and-runs":
            identity_probe = subprocess.run(
                [sys.executable, str(ROOT / "scripts/tls_runtime_identity.py")],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            if identity_probe.returncode != 0:
                self.skipTest("accepted TLS projection requires measured native AArch64 glibc")
            runtime_identity = json.loads(identity_probe.stdout)
        write_tls_evidence(root, stage, result=result, runtime_identity=runtime_identity)
        role = {
            "schemaVersion": 1,
            "artifactRole": "protected-image",
            "abiId": "urprotect.protected-image.v1",
            "abiVersion": 1,
            "unitId": root.name,
            "profile": stage["profile"],
            "sourceSha256": stage["sourceSha256"],
            "artifactSha256": stage["artifactSha256"],
            "artifactSize": stage["artifactSize"],
            "producerId": stage["producerId"],
            "producerBuildSha256": producer_sha,
            "rehydratorConsumerId": stage["rehydratorConsumerId"],
            "requestSha256": stage["requestSha256"],
            "rawArtifactPath": "protected-image.bin",
            "rawArtifactRetained": True,
        }
        (root / "protected-image.json").write_text(json.dumps(role, indent=2) + "\n", encoding="utf-8")
        (root / "stage.json").write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
        (root / "stdout.txt").write_text("structured output\n", encoding="utf-8")
        (root / "stderr.txt").write_text("", encoding="utf-8")
        write_closed_manifest(root)

    def test_tls_accepted_and_runs_projection_is_validated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-accepted-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "accepted-and-runs")
            result = run_checker(root)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_tls_environment_unavailable_has_no_lifecycle_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-environment-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "environment-unavailable")
            result = run_checker(root)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_tls_runtime_failure_retains_published_artifact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-runtime-failure-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "runtime-failure")
            stage = json.loads((root / "stage.json").read_text(encoding="utf-8"))
            self.assertIsNone(stage["tlsEvidence"]["nativeImagePath"])
            self.assertIsNone(stage["tlsEvidence"]["runtimeIdentity"])
            result = run_checker(root)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_tls_environment_unavailable_rejects_native_runtime_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-environment-native-negative-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "environment-unavailable")
            stage_path = root / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            native_path = root / "native-image.bin"
            native_path.write_bytes(b"not an observed native image")
            stage["tlsEvidence"]["nativeImagePath"] = native_path.name
            stage["tlsEvidence"]["nativeImageSha256"] = hashlib.sha256(native_path.read_bytes()).hexdigest()
            stage_path.write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("environment-unavailable", result.stderr.lower())

    def test_target_loader_failure_requires_measured_runtime_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-runtime-native-negative-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "runtime-failure")
            stage_path = root / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["tlsEvidence"]["firstFailureStage"] = "target-loader"
            stage_path.write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires measured runtime", result.stderr.lower())

    def test_tls_environment_unavailable_rejects_lifecycle_observation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-environment-negative-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "environment-unavailable")
            stage_path = root / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["tlsEvidence"]["perThread"] = "observed"
            stage_path.write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("lifecycle", result.stderr.lower())

    def test_tls_pt_tls_numeric_bound_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-bounds-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "accepted-and-runs")
            stage_path = root / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["tlsEvidence"]["ptTls"]["memorySize"] = 128 * 1024 * 1024 + 1
            stage_path.write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bounded integer", result.stderr.lower())

    def test_tls_nearest_negative_hash_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-tls-evidence-negative-") as directory:
            root = Path(directory) / "unit"
            self.make_tls_tree(root, "accepted-and-runs")
            stage_path = root / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["tlsEvidence"]["artifactSha256"] = "0" * 64
            stage_path.write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("hash", result.stderr.lower())

    def test_success_tree_is_closed_and_hash_bound(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-protected-image-evidence-") as directory:
            root = Path(directory) / "unit"
            root.mkdir()
            artifact_body = bytearray(b"UPPI" + b"\x01\x00\xB7\x00\x01\x00\x00\x00" + b"\x00" * 4 + b"\x00" * 4)
            artifact_body[12:16] = (len(artifact_body) + 32).to_bytes(4, "little")
            artifact = bytes(artifact_body) + hashlib.sha256(artifact_body).digest()
            artifact_path = root / "protected-image.bin"
            artifact_path.write_bytes(artifact)
            source_sha = hashlib.sha256(b"source").hexdigest()
            request_sha = hashlib.sha256(b"request").hexdigest()
            producer_sha = hashlib.sha256(b"producer").hexdigest()
            artifact_sha = hashlib.sha256(artifact).hexdigest()
            role = {
                "schemaVersion": 1,
                "artifactRole": "protected-image",
                "abiId": "urprotect.protected-image.v1",
                "abiVersion": 1,
                "unitId": root.name,
                "profile": "outer-execveat",
                "sourceSha256": source_sha,
                "artifactSha256": artifact_sha,
                "artifactSize": len(artifact),
                "producerId": "producer.fixture",
                "producerBuildSha256": producer_sha,
                "rehydratorConsumerId": "urprotect.rehydrator.v1",
                "requestSha256": request_sha,
                "selectors": ["name=target"],
                "passes": ["control-flow-flattening"],
                "rawArtifactPath": "protected-image.bin",
                "rawArtifactRetained": True,
                "architecture": "AArch64",
            }
            (root / "protected-image.json").write_text(json.dumps(role, indent=2) + "\n", encoding="utf-8")
            stage = {
                "schemaVersion": 1,
                "stage": "protected-image-producer",
                "status": "passed",
                "unitId": root.name,
                "profile": "outer-execveat",
                "sourceSha256": source_sha,
                "requestSha256": request_sha,
                "producerId": "producer.fixture",
                "producerBuildSha256": producer_sha,
                "rehydratorConsumerId": "urprotect.rehydrator.v1",
                "artifactSha256": artifact_sha,
                "artifactSize": len(artifact),
                "commandDigest": hashlib.sha256(b"command").hexdigest(),
                "environmentDigest": hashlib.sha256(b"environment").hexdigest(),
                "artifactPath": "protected-image.bin",
                "rolePath": "protected-image.json",
                "rawEvidenceManifestPath": "SHA256SUMS",
                "transformationStatus": "passed",
                "transformedFunctionCount": 1,
                "selectors": ["name=target"],
                "passes": ["control-flow-flattening"],
                "diagnostics": [],
                "artifactRole": "protected-image",
                "abiId": "urprotect.protected-image.v1",
                "abiVersion": 1,
                "publicationComplete": True,
            }
            (root / "stage.json").write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            (root / "stdout.txt").write_text("structured output\n", encoding="utf-8")
            (root / "stderr.txt").write_text("", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root)
            self.assertEqual(result.returncode, 0, result.stderr)

            role["selectors"] = ["name=target", "table=symtab, index=23"]
            stage["selectors"] = role["selectors"]
            stage.update({
                "schemaVersion": 2,
                "status": "passed",
                "transformationStatus": "partial",
                "transformedFunctionCount": 1,
                "fallbackPolicy": "skip-insufficient-register-resources",
                "coverage": {
                    "status": "partial",
                    "requestedFunctionCount": 2,
                    "attemptedFunctionCount": 2,
                    "transformedFunctionCount": 1,
                    "skippedFunctionCount": 1,
                    "failedFunctionCount": 0,
                    "passes": [{
                        "pass": "control-flow-flattening",
                        "requestedFunctionCount": 2,
                        "attemptedFunctionCount": 2,
                        "appliedFunctionCount": 1,
                    }],
                },
                "functions": [
                    {
                        "name": "target",
                        "table": "symtab",
                        "tableIndex": 21,
                        "address": 4096,
                        "size": 8,
                        "attemptedPasses": ["control-flow-flattening"],
                        "appliedPasses": ["control-flow-flattening"],
                        "disposition": "Transformed",
                        "outcome": "ValidatedWithinScope",
                        "diagnostics": [],
                    },
                    {
                        "name": "retained",
                        "table": "symtab",
                        "tableIndex": 23,
                        "address": 820,
                        "size": 8,
                        "attemptedPasses": ["control-flow-flattening"],
                        "appliedPasses": [],
                        "disposition": "RetainedOriginal",
                        "outcome": "PassUnsupported",
                        "resourcePlan": resource_plan_record(
                            "Reserved AArch64 register(s) are used by the selected function: x16, x18."
                        ),
                        "diagnostics": [{
                            "severity": "Error",
                            "code": "FunctionResourceUnavailable",
                            "message": "Reserved AArch64 register(s) are used by the selected function: x16, x18.",
                            "offset": 820,
                        }],
                    },
                ],
            })
            (root / "protected-image.json").write_text(json.dumps(role, indent=2) + "\n", encoding="utf-8")
            (root / "stage.json").write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            partial = run_checker(root)
            self.assertEqual(partial.returncode, 0, partial.stderr)

            duplicate_applied = copy.deepcopy(stage)
            duplicate_applied["functions"][0]["appliedPasses"] = [
                "control-flow-flattening",
                "control-flow-flattening",
            ]
            duplicate_applied["coverage"]["passes"][0]["appliedFunctionCount"] = 2
            (root / "stage.json").write_text(json.dumps(duplicate_applied, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            duplicate_result = run_checker(root, expect_failure=True)
            self.assertNotEqual(duplicate_result.returncode, 0)

            boolean_transformed_count = copy.deepcopy(stage)
            boolean_transformed_count["transformedFunctionCount"] = True
            (root / "stage.json").write_text(
                json.dumps(boolean_transformed_count, indent=2) + "\n",
                encoding="utf-8",
            )
            write_closed_manifest(root)
            boolean_count = run_checker(root)
            self.assertNotEqual(boolean_count.returncode, 0)

            skipped_without_opt_in = copy.deepcopy(stage)
            skipped_without_opt_in["fallbackPolicy"] = "none"
            (root / "stage.json").write_text(
                json.dumps(skipped_without_opt_in, indent=2) + "\n",
                encoding="utf-8",
            )
            write_closed_manifest(root)
            missing_policy = run_checker(root)
            self.assertNotEqual(missing_policy.returncode, 0)

            relabeled_invalid_range = copy.deepcopy(stage)
            relabeled_invalid_range["functions"][1]["outcome"] = "InvalidInput"
            relabeled_invalid_range["functions"][1].pop("resourcePlan")
            relabeled_invalid_range["functions"][1]["diagnostics"][0]["message"] = "Selected range is outside an executable PT_LOAD range."
            relabeled_invalid_range["functions"][1]["outcome"] = "PassUnsupported"
            (root / "stage.json").write_text(json.dumps(relabeled_invalid_range, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            invalid_range = run_checker(root)
            self.assertNotEqual(invalid_range.returncode, 0)

            duplicate_identity = copy.deepcopy(stage)
            duplicate_identity["functions"][1]["tableIndex"] = duplicate_identity["functions"][0]["tableIndex"]
            (root / "stage.json").write_text(json.dumps(duplicate_identity, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            duplicate_function = run_checker(root)
            self.assertNotEqual(duplicate_function.returncode, 0)

            missing_attempt = copy.deepcopy(stage)
            missing_attempt["functions"][1]["attemptedPasses"] = []
            missing_attempt["coverage"]["passes"][0]["attemptedFunctionCount"] = 1
            (root / "stage.json").write_text(json.dumps(missing_attempt, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            unattempted_skip = run_checker(root)
            self.assertNotEqual(unattempted_skip.returncode, 0)

            missing_record = copy.deepcopy(stage)
            missing_record["functions"] = missing_record["functions"][:1]
            missing_record["coverage"]["attemptedFunctionCount"] = 1
            missing_record["coverage"]["skippedFunctionCount"] = 0
            missing_record["coverage"]["passes"][0]["attemptedFunctionCount"] = 1
            (root / "stage.json").write_text(json.dumps(missing_record, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            incomplete_passed_stage = run_checker(root)
            self.assertNotEqual(incomplete_passed_stage.returncode, 0)

    def test_failed_tree_retains_diagnostics_without_partial_outputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-protected-image-failure-") as directory:
            root = Path(directory) / "unit"
            root.mkdir()
            producer_sha = hashlib.sha256(b"producer").hexdigest()
            stage = {
                "schemaVersion": 1,
                "stage": "protected-image-producer",
                "status": "failed",
                "unitId": root.name,
                "profile": "outer-execveat",
                "sourceSha256": None,
                "requestSha256": None,
                "producerId": "producer.fixture",
                "producerBuildSha256": producer_sha,
                "rehydratorConsumerId": "urprotect.rehydrator.v1",
                "artifactSha256": None,
                "artifactSize": None,
                "commandDigest": hashlib.sha256(b"command").hexdigest(),
                "environmentDigest": hashlib.sha256(b"environment").hexdigest(),
                "artifactPath": "protected-image.bin",
                "rolePath": "protected-image.json",
                "rawEvidenceManifestPath": "SHA256SUMS",
                "transformationStatus": "failed",
                "transformedFunctionCount": 0,
                "selectors": ["name=target"],
                "passes": ["control-flow-flattening"],
                "diagnostics": [{"severity": "Error", "code": "InputIoFailure", "message": "synthetic", "offset": None}],
                "publicationComplete": False,
            }
            (root / "stage.json").write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            (root / "stdout.txt").write_text("", encoding="utf-8")
            (root / "stderr.txt").write_text("failure\n", encoding="utf-8")
            write_closed_manifest(root)
            result = run_checker(root, expect_failure=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_failed_v2_stage_retains_all_skipped_coverage_and_rejects_tampering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-protected-image-skipped-") as directory:
            root = Path(directory) / "unit"
            root.mkdir()
            stage = {
                "schemaVersion": 2,
                "stage": "protected-image-producer",
                "status": "failed",
                "unitId": root.name,
                "profile": "outer-execveat",
                "sourceSha256": hashlib.sha256(b"source").hexdigest(),
                "requestSha256": hashlib.sha256(b"request").hexdigest(),
                "producerId": "producer.fixture",
                "producerBuildSha256": hashlib.sha256(b"producer").hexdigest(),
                "rehydratorConsumerId": "urprotect.rehydrator.v1",
                "artifactSha256": None,
                "artifactSize": None,
                "commandDigest": hashlib.sha256(b"command").hexdigest(),
                "environmentDigest": hashlib.sha256(b"environment").hexdigest(),
                "artifactPath": "protected-image.bin",
                "rolePath": "protected-image.json",
                "rawEvidenceManifestPath": "SHA256SUMS",
                "transformationStatus": "failed",
                "transformedFunctionCount": 0,
                "fallbackPolicy": "skip-insufficient-register-resources",
                "coverage": {
                    "status": "none",
                    "requestedFunctionCount": 1,
                    "attemptedFunctionCount": 1,
                    "transformedFunctionCount": 0,
                    "skippedFunctionCount": 1,
                    "failedFunctionCount": 0,
                    "passes": [{
                        "pass": "register-permutation",
                        "requestedFunctionCount": 1,
                        "attemptedFunctionCount": 1,
                        "appliedFunctionCount": 0,
                    }],
                },
                "functions": [{
                    "name": "urp_api_v1",
                    "table": "symtab",
                    "tableIndex": 23,
                    "address": 820,
                    "size": 8,
                    "attemptedPasses": ["register-permutation"],
                    "appliedPasses": [],
                    "disposition": "RetainedOriginal",
                    "outcome": "PassUnsupported",
                    "resourcePlan": resource_plan_record(
                        "Register permutation requires both x9 and x10 to carry function values."
                    ),
                    "diagnostics": [{
                        "severity": "Error",
                        "code": "FunctionResourceUnavailable",
                        "message": "Register permutation requires both x9 and x10 to carry function values.",
                        "offset": 820,
                    }],
                }],
                "selectors": ["table=symtab, index=23"],
                "passes": ["register-permutation"],
                "diagnostics": [{
                    "severity": "Error",
                    "code": "ProtectionPassFailed",
                    "message": "No selected function could be transformed; no protection artifact was produced.",
                    "offset": None,
                }],
                "publicationComplete": False,
            }
            (root / "stage.json").write_text(json.dumps(stage, indent=2) + "\n", encoding="utf-8")
            (root / "stdout.txt").write_text("", encoding="utf-8")
            (root / "stderr.txt").write_text("partial request produced no artifact\n", encoding="utf-8")
            write_closed_manifest(root)

            result = run_checker(root, expect_failure=True)
            self.assertEqual(result.returncode, 0, result.stderr)

            inconsistent_applied = copy.deepcopy(stage)
            inconsistent_applied["functions"][0]["appliedPasses"] = ["register-permutation"]
            inconsistent_applied["coverage"]["passes"][0]["appliedFunctionCount"] = 1
            (root / "stage.json").write_text(json.dumps(inconsistent_applied, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            applied_to_retained = run_checker(root, expect_failure=True)
            self.assertNotEqual(applied_to_retained.returncode, 0)

            tampered_counts = copy.deepcopy(stage)
            tampered_counts["coverage"]["skippedFunctionCount"] = 0
            (root / "stage.json").write_text(json.dumps(tampered_counts, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            counts = run_checker(root, expect_failure=True)
            self.assertNotEqual(counts.returncode, 0)

            invalid_pass_lists = copy.deepcopy(stage)
            invalid_pass_lists["functions"][0]["attemptedPasses"] = ["register-permutation", "register-permutation"]
            invalid_pass_lists["coverage"]["passes"][0]["attemptedFunctionCount"] = 2
            (root / "stage.json").write_text(json.dumps(invalid_pass_lists, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            duplicate = run_checker(root, expect_failure=True)
            self.assertNotEqual(duplicate.returncode, 0)

            invalid_integer = copy.deepcopy(stage)
            invalid_integer["coverage"]["attemptedFunctionCount"] = True
            (root / "stage.json").write_text(json.dumps(invalid_integer, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            boolean = run_checker(root, expect_failure=True)
            self.assertNotEqual(boolean.returncode, 0)

            no_attempt = copy.deepcopy(stage)
            no_attempt["functions"][0]["attemptedPasses"] = []
            no_attempt["coverage"]["passes"][0]["attemptedFunctionCount"] = 0
            (root / "stage.json").write_text(json.dumps(no_attempt, indent=2) + "\n", encoding="utf-8")
            write_closed_manifest(root)
            unattempted_skip = run_checker(root, expect_failure=True)
            self.assertNotEqual(unattempted_skip.returncode, 0)

    def test_checker_rejects_an_unlisted_retained_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="urprotect-protected-image-open-") as directory:
            root = Path(directory) / "unit"
            root.mkdir()
            stage = {
                "schemaVersion": 1,
                "stage": "protected-image-producer",
                "status": "failed",
                "unitId": root.name,
                "profile": "outer-execveat",
                "producerId": "producer.fixture",
                "producerBuildSha256": hashlib.sha256(b"producer").hexdigest(),
                "rehydratorConsumerId": "urprotect.rehydrator.v1",
                "commandDigest": hashlib.sha256(b"command").hexdigest(),
                "environmentDigest": hashlib.sha256(b"environment").hexdigest(),
                "artifactPath": "protected-image.bin",
                "rolePath": "protected-image.json",
                "rawEvidenceManifestPath": "SHA256SUMS",
                "transformationStatus": "failed",
                "selectors": ["name=target"],
                "passes": ["control-flow-flattening"],
                "diagnostics": [{"severity": "Error", "code": "Failure", "message": "synthetic", "offset": None}],
                "publicationComplete": False,
            }
            (root / "stage.json").write_text(json.dumps(stage), encoding="utf-8")
            (root / "stdout.txt").write_text("", encoding="utf-8")
            (root / "stderr.txt").write_text("failure", encoding="utf-8")
            (root / "unlisted.txt").write_text("must be retained in the manifest", encoding="utf-8")
            write_closed_manifest(root)
            lines = (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            (root / "SHA256SUMS").write_text("\n".join(line for line in lines if "unlisted.txt" not in line) + "\n", encoding="utf-8")
            result = run_checker(root, expect_failure=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("closed", result.stderr + result.stdout)


if __name__ == "__main__":
    unittest.main()
