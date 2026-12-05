from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "fixtures/tls-runtime-matrix.json"
MATRIX_RUNNER = ROOT / "scripts/run-tls-runtime-matrix.py"
MATRIX_CHECKER = ROOT / "scripts/check-tls-runtime-matrix-evidence.py"
PREREQ_RUNNER = ROOT / "scripts/run-tls-prerequisite-probes.py"
PREREQ_CHECKER = ROOT / "scripts/check-tls-prerequisite-evidence.py"
ROUND17_OUTER_ROW = ROOT / "tests/fixtures/tls-runtime-round17-outer-row.json"


def load_matrix_producer():
    with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
        spec = importlib.util.spec_from_file_location("tls_runtime_matrix_producer_test", MATRIX_RUNNER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


def load_matrix_checker():
    with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
        spec = importlib.util.spec_from_file_location("tls_runtime_matrix_checker_test", MATRIX_CHECKER)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    return module


def build_closed_outer_evidence_rows(checker, root: Path, row_ids: tuple[str, ...]):
    """Create closed synthetic outer rows with cross-row-equal consumed inputs."""
    artifact_names = checker.OUTER_ACCEPTED_ARTIFACT_NAMES | {
        "native-preflight.json",
        "managed-semantic-gate.txt",
    }
    rows = {}
    evidence_paths = {}
    for row_id in row_ids:
        row_root = root / row_id
        row_root.mkdir()
        for name in artifact_names:
            if name.endswith(".stdout"):
                content = b"TLS:43\n"
            elif name == "pt-tls-template.bin":
                content = b"shared PT_TLS template\n"
            elif name == "native-preflight.json":
                content = b'{"same":"native preflight"}\n'
            elif name == "managed-semantic-gate.txt":
                content = b"Passed!\n"
            else:
                content = f"{row_id}:{name}\n".encode()
            (row_root / name).write_bytes(content)
        nested_manifest = row_root / "children/protected/real-sample.protected/SHA256SUMS"
        nested_manifest.parent.mkdir(parents=True)
        nested_manifest.write_text("nested manifest\n")
        manifest_entries = []
        for path in sorted(path for path in row_root.rglob("*") if path.is_file()):
            if path == row_root / "SHA256SUMS":
                continue
            manifest_entries.append(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(row_root).as_posix()}"
            )
        (row_root / "SHA256SUMS").write_text("\n".join(manifest_entries) + "\n")
        rows[row_id] = {
            "rowId": row_id,
            "ptTls": {"templatePath": f"{row_id}/pt-tls-template.bin"},
        }
        evidence_paths[row_id] = [
            root / row_id / name for name in artifact_names
        ] + [root / row_id / "SHA256SUMS", nested_manifest]
    return rows, evidence_paths


class TlsRuntimeMatrixContractTests(unittest.TestCase):
    def test_producer_and_checker_enumerate_exact_registry_products(self) -> None:
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        producer = load_matrix_producer()
        checker = load_matrix_checker()

        products = producer.enumerate_registry_products(registry)
        expected = {
            row_id: (model, profile, runtime, lifecycle)
            for row_id, model, profile, runtime, lifecycle in products
        }
        self.assertEqual(len(products), 60)
        self.assertEqual(len(expected), 60)
        self.assertEqual(checker.expected_rows(registry), expected)
        for row_id, model, profile, runtime, lifecycle in products:
            self.assertEqual(row_id, f"{model}.{profile}.{runtime}.{lifecycle}")
        malformed = copy.deepcopy(registry)
        malformed["lifecycles"].append("unregistered-worker")
        with self.assertRaisesRegex(SystemExit, "lifecycles"):
            producer.enumerate_registry_products(malformed)
        with self.assertRaisesRegex(SystemExit, "lifecycles"):
            checker.expected_rows(malformed)

    def test_outer_probe_classification_separates_denial_from_availability(self) -> None:
        producer = load_matrix_producer()
        row_id = "local-exec.outer-execveat.glibc.current-thread"
        denied_stderr = b"bwrap: Creating new namespace failed: Operation not permitted\n"
        empty_stdout = b""

        def probe(status: str, failure: str | None, exit_status: int, stderr: bytes) -> dict[str, object]:
            return {
                "schemaVersion": 1,
                "kind": "tls-outer-execveat-environment-probe",
                "rowId": row_id,
                "model": "local-exec",
                "profile": "outer-execveat",
                "runtime": "glibc",
                "lifecycle": "current-thread",
                "stage": "outer-process-isolation-preflight",
                "status": status,
                "failureCode": failure,
                "commandId": "bubblewrap.namespace-probe.v1",
                "command": [
                    "sudo", "-n", "/usr/bin/bwrap", "--new-session", "--unshare-net", "--unshare-pid",
                    "--unshare-ipc", "--unshare-uts", "--ro-bind", "/", "/", "--", "/bin/true",
                ],
                "exitStatus": exit_status,
                "stdoutPath": f"{row_id}/outer-isolation-probe.stdout",
                "stderrPath": f"{row_id}/outer-isolation-probe.stderr",
                "stdoutSha256": hashlib.sha256(empty_stdout).hexdigest(),
                "stderrSha256": hashlib.sha256(stderr).hexdigest(),
                "diagnostic": stderr.decode("utf-8"),
            }

        classify = producer.classify_outer_probe_result
        denied = probe("environment-unavailable", "namespace-creation-denied", 1, denied_stderr)
        self.assertEqual(
            classify(denied, empty_stdout, denied_stderr, row_id=row_id, model="local-exec"),
            "environment-unavailable",
        )

        available = probe("passed", None, 0, b"")
        self.assertEqual(classify(available, empty_stdout, b"", row_id=row_id, model="local-exec"), "available")

        missing = probe("failed", "bubblewrap-missing", 127, b"bubblewrap is missing\n")
        self.assertEqual(
            classify(missing, empty_stdout, b"bubblewrap is missing\n", row_id=row_id, model="local-exec"),
            "runtime-failure",
        )

        loopback_denied = b"bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n"
        unexpected = probe("failed", "unexpected-probe-failure", 1, loopback_denied)
        self.assertEqual(
            classify(unexpected, empty_stdout, loopback_denied, row_id=row_id, model="local-exec"),
            "runtime-failure",
        )
        inconsistent = dict(available)
        inconsistent["stderrSha256"] = "0" * 64
        with self.assertRaisesRegex(producer.OuterProbeRecordError, "retained streams"):
            classify(inconsistent, empty_stdout, b"", row_id=row_id, model="local-exec")
        wrong_tuple = dict(available)
        wrong_tuple["rowId"] = "initial-exec.outer-execveat.glibc.current-thread"
        try:
            classify(wrong_tuple, empty_stdout, b"", row_id=row_id, model="local-exec")
        except TypeError as error:
            self.fail(f"outer probe classifier must bind its exact tuple: {error}")
        except producer.OuterProbeRecordError as error:
            self.assertIn("tuple", str(error))
        else:
            self.fail("outer probe classifier accepted a probe record for another row")

    def test_outer_child_failure_uses_the_retained_passing_probe(self) -> None:
        producer = load_matrix_producer()
        row_id = "local-exec.outer-execveat.glibc.current-thread"
        configuration = producer.OUTER_EXECVEAT_CURRENT_THREAD_MODELS["local-exec"]
        source_fixture_id = Path(configuration["fixture"]).resolve().relative_to(ROOT).as_posix()
        runtime_identity = {"identitySha256": "a" * 64}
        facts = {"template": b"tls", "fileSize": 3, "memorySize": 3, "zeroFillSize": 0, "alignment": 1, "owningLoad": 1}
        invocations: list[list[str]] = []

        def fake_base_row(
            artifact_root: Path,
            row: str,
            model: str,
            source_fixture: Path,
            source_fixture_id: str,
            profile: str,
            runtime: str,
            lifecycle: str,
            result: str,
            reason: str,
            row_facts: dict[str, object],
            managed_gate_path: Path,
            identity: dict[str, object],
            **kwargs: object,
        ) -> dict[str, object]:
            row_root = artifact_root / row
            row_root.mkdir(parents=True, exist_ok=True)
            source_path = row_root / "source-image.bin"
            source_path.write_bytes(b"synthetic outer fixture")
            (row_root / "pt-tls-template.bin").write_bytes(bytes(row_facts["template"]))
            (row_root / "native-preflight.json").write_text("{}\n")
            managed_gate_path.write_text("managed gate passed\n")
            (row_root / "managed-semantic-gate.txt").write_bytes(managed_gate_path.read_bytes())
            source_sha = hashlib.sha256(source_path.read_bytes()).hexdigest()
            return {
                "rowId": row,
                "model": model,
                "profile": profile,
                "runtime": runtime,
                "lifecycle": lifecycle,
                "result": result,
                "reason": reason,
                "sourceFixture": source_fixture_id,
                "sourceSha256": source_sha,
                "runtimeIdentitySha256": identity["identitySha256"],
                "expectedEntryStatus": kwargs.get("expected_entry_status"),
                "protectedSha256": None,
                "nativeSha256": None,
                "perThread": "not-run",
                "zeroFill": "not-run",
                "publicationResult": "not-published",
                "rollbackResult": "not-applicable",
                "evidencePaths": [
                    f"{row}/source-image.bin",
                    f"{row}/pt-tls-template.bin",
                    f"{row}/native-preflight.json",
                    f"{row}/managed-semantic-gate.txt",
                ],
            }

        def outer_runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            invocations.append(command)
            row_root = Path(kwargs["env"]["TLS_EVIDENCE_ARTIFACT_ROOT"]) / row_id
            row_root.mkdir(parents=True, exist_ok=True)
            source_path = row_root / "source-image.bin"
            path_provider_path = row_root / "path-provider.so"
            source_sha = hashlib.sha256(source_path.read_bytes()).hexdigest()
            path_provider_path.write_bytes(b"synthetic outer path provider")
            path_provider_sha = hashlib.sha256(path_provider_path.read_bytes()).hexdigest()
            (row_root / "outer-profile-invocation.json").write_text(json.dumps({
                "schemaVersion": 1,
                "kind": "tls-outer-execveat-profile-invocation",
                "rowId": row_id,
                "model": "local-exec",
                "profile": "outer-execveat",
                "runtime": "glibc",
                "lifecycle": "current-thread",
                "sourcePath": f"{row_id}/source-image.bin",
                "sourceFixture": source_fixture_id,
                "sourceSha256": source_sha,
                "functionSymbol": "urp_entry",
                "functionSelector": "dynsym:11",
                "expectedEntryStatus": 43,
                "producerId": configuration["producer_id"],
                "pathProviderFixture": producer.OUTER_PATH_FIXTURE,
                "pathProviderPath": f"{row_id}/path-provider.so",
                "pathProviderSha256": path_provider_sha,
            }))
            stdout = b""
            stderr = b""
            (row_root / "outer-isolation-probe.stdout").write_bytes(stdout)
            (row_root / "outer-isolation-probe.stderr").write_bytes(stderr)
            (row_root / "outer-isolation-probe.json").write_text(json.dumps({
                "schemaVersion": 1,
                "kind": "tls-outer-execveat-environment-probe",
                "rowId": row_id,
                "model": "local-exec",
                "profile": "outer-execveat",
                "runtime": "glibc",
                "lifecycle": "current-thread",
                "stage": "outer-process-isolation-preflight",
                "status": "passed",
                "failureCode": None,
                "commandId": "bubblewrap.namespace-probe.v1",
                "command": [
                    "sudo", "-n", "/usr/bin/bwrap", "--new-session", "--unshare-net", "--unshare-pid",
                    "--unshare-ipc", "--unshare-uts", "--ro-bind", "/", "/", "--", "/bin/true",
                ],
                "exitStatus": 0,
                "stdoutPath": f"{row_id}/outer-isolation-probe.stdout",
                "stderrPath": f"{row_id}/outer-isolation-probe.stderr",
                "stdoutSha256": hashlib.sha256(stdout).hexdigest(),
                "stderrSha256": hashlib.sha256(stderr).hexdigest(),
                "diagnostic": "",
            }))
            return subprocess.CompletedProcess(command, 1, "", "outer TLS protected-image child failed with status 4\n")

        with tempfile.TemporaryDirectory() as temporary:
            with (
                mock.patch.object(producer, "base_row", side_effect=fake_base_row),
                mock.patch.object(producer, "tls_facts", return_value=facts),
                mock.patch.object(producer, "find_symbol_selector", return_value=("dynsym", 11)),
                mock.patch.object(producer.subprocess, "run", side_effect=outer_runner),
            ):
                with self.assertRaisesRegex(producer.OuterLauncherFailure, "after its isolation probe passed") as failure:
                    producer.run_outer_evidence(
                        artifact_root=Path(temporary),
                        managed_gate_path=Path(temporary) / "managed-gate.txt",
                        tier="pr",
                        model="local-exec",
                        row_id=row_id,
                        source_fixture_id=source_fixture_id,
                        runtime_identity=runtime_identity,
                        configuration=configuration,
                    )
                terminal = producer.record_unexpected_outer_row_failure(
                    artifact_root=Path(temporary),
                    managed_gate_path=Path(temporary) / "managed-gate.txt",
                    model="local-exec",
                    row_id=row_id,
                    source_fixture_id=source_fixture_id,
                    runtime_identity=runtime_identity,
                    configuration=configuration,
                    error=failure.exception,
                )
            failure_record = json.loads((Path(temporary) / row_id / "row-failure.json").read_text())
            self.assertEqual(terminal["firstFailureStage"], "outer-execveat-launcher")
            self.assertEqual(failure_record["exitStatus"], 1)
            self.assertEqual(
                failure_record["probeRecord"],
                {
                    "path": f"{row_id}/outer-isolation-probe.json",
                    "sha256": hashlib.sha256((Path(temporary) / row_id / "outer-isolation-probe.json").read_bytes()).hexdigest(),
                },
            )
            checker = load_matrix_checker()
            with mock.patch.object(
                checker.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    ["readelf"],
                    0,
                    "  11: 0000000000000000 0 FUNC GLOBAL DEFAULT 1 urp_entry\n",
                    "",
                ),
            ):
                checker.check_outer_runtime_failure(
                    Path(temporary),
                    terminal,
                    {Path(path).name: Path(temporary) / path for path in terminal["evidencePaths"]},
                    runtime_identity,
                )
            failure_record["exitStatus"] = None
            (Path(temporary) / row_id / "row-failure.json").write_text(json.dumps(failure_record))
            producer.finalize_outer_row(Path(temporary) / row_id, row_id)
            with mock.patch.object(
                checker.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    ["readelf"],
                    0,
                    "  11: 0000000000000000 0 FUNC GLOBAL DEFAULT 1 urp_entry\n",
                    "",
                ),
            ):
                with self.assertRaisesRegex(
                    SystemExit,
                    f"{row_id}: outer launcher failure lost its nonzero status",
                ):
                    checker.check_outer_runtime_failure(
                        Path(temporary),
                        terminal,
                        {Path(path).name: Path(temporary) / path for path in terminal["evidencePaths"]},
                        runtime_identity,
                    )
        self.assertEqual(getattr(failure.exception, "exit_status", None), 1)
        self.assertEqual(len(invocations), 1)

    def test_outer_probe_record_mismatch_emits_all_rows_before_checker_verdict(self) -> None:
        producer = load_matrix_producer()
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        row_ids = [product[0] for product in producer.enumerate_registry_products(registry)]
        failed_id = "local-exec.outer-execveat.glibc.current-thread"
        artifact_parent = ROOT / ".artifacts/tls-runtime"
        artifact_parent.mkdir(parents=True, exist_ok=True)
        checker_observations: list[dict[str, object]] = []

        def simple_row(row_id: str, model: str, profile: str, runtime: str, lifecycle: str, result: str) -> dict[str, object]:
            return {
                "rowId": row_id,
                "model": model,
                "profile": profile,
                "runtime": runtime,
                "lifecycle": lifecycle,
                "result": result,
                "sourceSha256": "d" * 64,
                "evidencePaths": [],
            }

        def fake_base_row(
            root: Path,
            row_id: str,
            model: str,
            source_fixture: Path,
            source_fixture_id: str,
            profile: str,
            runtime: str,
            lifecycle: str,
            result: str,
            reason: str,
            facts: dict[str, object],
            managed_gate_path: Path,
            runtime_identity: dict[str, object],
            **kwargs: object,
        ) -> dict[str, object]:
            row_root = root / row_id
            row_root.mkdir(parents=True, exist_ok=True)
            source_path = row_root / "source-image.bin"
            if not source_path.exists():
                source_path.write_bytes(b"synthetic source fixture")
            (row_root / "pt-tls-template.bin").write_bytes(bytes(facts["template"]))
            (row_root / "native-preflight.json").write_text(json.dumps({
                "processStatus": 0,
                "rowId": row_id,
                "sourceFixture": source_fixture_id,
                "sourceSha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
            }))
            (row_root / "managed-semantic-gate.txt").write_bytes(managed_gate_path.read_bytes())
            row = simple_row(row_id, model, profile, runtime, lifecycle, result)
            row.update({
                "reason": reason,
                "sourceFixture": source_fixture_id,
                "sourceSha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
                "runtimeIdentitySha256": identity["identitySha256"],
                "expectedEntryStatus": kwargs.get("expected_entry_status"),
                "protectedSha256": None,
                "nativeSha256": None,
                "perThread": "not-run",
                "zeroFill": "not-run",
                "publicationResult": "not-published",
                "rollbackResult": "not-applicable",
                "evidencePaths": [
                    f"{row_id}/source-image.bin",
                    f"{row_id}/pt-tls-template.bin",
                    f"{row_id}/native-preflight.json",
                    f"{row_id}/managed-semantic-gate.txt",
                ],
            })
            return row

        def outer_row(**kwargs: object) -> dict[str, object]:
            if kwargs["row_id"] == failed_id:
                row_root = Path(kwargs["artifact_root"]) / failed_id
                row_root.mkdir(parents=True, exist_ok=True)
                source = b"synthetic source fixture"
                provider = b"synthetic path provider"
                (row_root / "source-image.bin").write_bytes(source)
                (row_root / "path-provider.so").write_bytes(provider)
                source_sha = hashlib.sha256(source).hexdigest()
                provider_sha = hashlib.sha256(provider).hexdigest()
                (row_root / "outer-profile-invocation.json").write_text(json.dumps({
                    "schemaVersion": 1,
                    "kind": "tls-outer-execveat-profile-invocation",
                    "rowId": failed_id,
                    "model": "local-exec",
                    "profile": "outer-execveat",
                    "runtime": "glibc",
                    "lifecycle": "current-thread",
                    "sourcePath": f"{failed_id}/source-image.bin",
                    "sourceFixture": kwargs["source_fixture_id"],
                    "sourceSha256": source_sha,
                    "functionSymbol": "urp_entry",
                    "functionSelector": "dynsym:11",
                    "expectedEntryStatus": 43,
                    "producerId": "gcc-aarch64-tls-outer-local-exec-fixture",
                    "pathProviderFixture": producer.OUTER_PATH_FIXTURE,
                    "pathProviderPath": f"{failed_id}/path-provider.so",
                    "pathProviderSha256": provider_sha,
                }))
                probe_stdout = b""
                probe_stderr = b""
                (row_root / "outer-isolation-probe.stdout").write_bytes(probe_stdout)
                (row_root / "outer-isolation-probe.stderr").write_bytes(probe_stderr)
                probe_record = {
                    "schemaVersion": 1,
                    "kind": "tls-outer-execveat-environment-probe",
                    "rowId": failed_id,
                    "model": "local-exec",
                    "profile": "outer-execveat",
                    "runtime": "glibc",
                    "lifecycle": "current-thread",
                    "stage": "outer-process-isolation-preflight",
                    "status": "passed",
                    "failureCode": None,
                    "commandId": "bubblewrap.namespace-probe.v1",
                    "command": [
                        "sudo", "-n", "/usr/bin/bwrap", "--new-session", "--unshare-net", "--unshare-pid",
                        "--unshare-ipc", "--unshare-uts", "--ro-bind", "/", "/", "--", "/bin/true",
                    ],
                    "exitStatus": 0,
                    "stdoutPath": f"{failed_id}/outer-isolation-probe.stdout",
                    "stderrPath": f"{failed_id}/outer-isolation-probe.stderr",
                    "stdoutSha256": hashlib.sha256(probe_stdout).hexdigest(),
                    "stderrSha256": "0" * 64,
                    "diagnostic": probe_stderr.decode(),
                }
                (row_root / "outer-isolation-probe.json").write_text(json.dumps(probe_record))
                (row_root / "outer-runner.stdout").write_bytes(b"")
                (row_root / "outer-runner.stderr").write_text(
                    "outer TLS probe record differs from its retained output\n",
                    encoding="utf-8",
                )
                producer.classify_outer_probe_result(
                    probe_record,
                    probe_stdout,
                    probe_stderr,
                    row_id=failed_id,
                    model="local-exec",
                )
                raise AssertionError("a mismatched probe record must fail classification")
            return simple_row(
                kwargs["row_id"], kwargs["model"], "outer-execveat", "glibc", "current-thread", "accepted-and-runs",
            )

        real_path_is_file = Path.is_file
        required_files = {
            producer.PROBE.resolve(),
            *(Path(configuration["fixture"]).resolve() for configuration in producer.ROW_FIXTURES.values()),
        }

        def synthetic_is_file(path: Path) -> bool:
            return path.resolve() in required_files or real_path_is_file(path)

        identity = {
            "architecture": "aarch64",
            "identitySha256": "a" * 64,
            "libcPath": "/lib/aarch64-linux-gnu/libc.so.6",
            "libcSha256": "b" * 64,
            "loaderPath": "/lib/ld-linux-aarch64.so.1",
            "loaderSha256": "c" * 64,
            "version": "glibc 2.39",
        }

        def fake_subprocess_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if command[0] == "make":
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[0] == "dotnet":
                return subprocess.CompletedProcess(command, 0, "Passed!\n", "")
            if any(Path(value).name == "check-tls-runtime-matrix-evidence.py" for value in command):
                artifact_root = Path(command[2])
                matrix_path = artifact_root / "matrix.json"
                matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
                checker_observations.append({"exists": matrix_path.is_file(), "rowIds": [row["rowId"] for row in matrix["rows"]]})
                return subprocess.CompletedProcess(command, 1, "", "checker rejected the runtime-failure row\n")
            raise AssertionError(f"unexpected subprocess in matrix test: {command}")

        with tempfile.TemporaryDirectory(dir=artifact_parent) as temporary:
            artifact_root = Path(temporary) / "pr"
            argv = ["run-tls-runtime-matrix.py", "--tier", "pr", "--artifact-root", str(artifact_root)]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(Path, "is_file", autospec=True, side_effect=synthetic_is_file),
                mock.patch.object(producer.platform, "machine", return_value="aarch64"),
                mock.patch.object(producer, "identify_native_glibc", return_value=identity),
                mock.patch.object(producer, "tls_facts", return_value={"template": b"tls", "fileSize": 3, "memorySize": 3, "zeroFillSize": 0, "alignment": 1, "owningLoad": 1}),
                mock.patch.object(producer, "base_row", side_effect=fake_base_row),
                mock.patch.object(producer, "run_promoted_evidence", side_effect=lambda **kwargs: simple_row(kwargs["row_id"], kwargs["model"], "host-context-entry", "glibc", "current-thread", "accepted-and-runs")),
                mock.patch.object(producer, "run_host_context_local_exec_evidence", side_effect=lambda **kwargs: simple_row(kwargs["row_id"], "local-exec", "host-context-entry", "glibc", "current-thread", "accepted-and-runs")),
                mock.patch.object(producer, "run_outer_evidence", side_effect=outer_row),
                mock.patch.object(producer.subprocess, "run", side_effect=fake_subprocess_run),
            ):
                with self.assertRaises(SystemExit) as verdict:
                    producer.main()

            self.assertEqual(verdict.exception.code, 1)
            self.assertEqual(len(checker_observations), 1)
            self.assertTrue(checker_observations[0]["exists"])
            self.assertEqual(checker_observations[0]["rowIds"], row_ids)
            matrix = json.loads((artifact_root / "matrix.json").read_text(encoding="utf-8"))
            failed_row = next(row for row in matrix["rows"] if row["rowId"] == failed_id)
            self.assertEqual(failed_row["result"], "runtime-failure")
            failure_path = artifact_root / failed_id / "row-failure.json"
            self.assertEqual(json.loads(failure_path.read_text(encoding="utf-8"))["rowId"], failed_id)
            checker = load_matrix_checker()
            with mock.patch.object(
                checker.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    ["readelf"],
                    0,
                    "  11: 0000000000000000 0 FUNC GLOBAL DEFAULT 1 urp_entry\n",
                    "",
                ),
            ):
                with self.assertRaisesRegex(
                    SystemExit,
                    f"{failed_id}: outer process isolation probe status/streams are not hash-bound",
                ):
                    checker.check_outer_runtime_failure(
                        artifact_root,
                        failed_row,
                        {Path(path).name: artifact_root / path for path in failed_row["evidencePaths"]},
                        identity,
                    )
            self.assertEqual(failed_row["firstFailureStage"], "outer-process-isolation-probe-record")
            self.assertTrue(any(path.endswith("/outer-isolation-probe.stderr") for path in failed_row["evidencePaths"]))
            with self.assertRaisesRegex(SystemExit, failed_id):
                checker.require_outer_row_dispositions(set(checker.OUTER_CURRENT_THREAD_ROWS) - {failed_id}, set())

    def test_accepted_row_record_inconsistencies_emit_complete_matrix(self) -> None:
        producer = load_matrix_producer()
        checker = load_matrix_checker()
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        row_ids = [product[0] for product in producer.enumerate_registry_products(registry)]
        cases = (
            ("local-exec.host-context-entry.glibc.current-thread", "local-exec"),
            ("initial-exec.host-context-entry.glibc.current-thread", "initial-exec"),
        )
        artifact_parent = ROOT / ".artifacts/tls-runtime"
        artifact_parent.mkdir(parents=True, exist_ok=True)
        identity = {
            "architecture": "aarch64",
            "identitySha256": "a" * 64,
            "libcPath": "/lib/aarch64-linux-gnu/libc.so.6",
            "libcSha256": "b" * 64,
            "loaderPath": "/lib/ld-linux-aarch64.so.1",
            "loaderSha256": "c" * 64,
            "version": "glibc 2.39",
        }

        for failed_id, failed_model in cases:
            with self.subTest(row=failed_id), tempfile.TemporaryDirectory(dir=artifact_parent) as temporary:
                artifact_root = Path(temporary) / "pr"
                checker_observations: list[list[str]] = []

                def fake_base_row(
                    root: Path,
                    row_id: str,
                    model: str,
                    source_fixture: Path,
                    source_fixture_id: str,
                    profile: str,
                    runtime: str,
                    lifecycle: str,
                    result: str,
                    reason: str,
                    facts: dict[str, object],
                    managed_gate_path: Path,
                    runtime_identity: dict[str, object],
                    **kwargs: object,
                ) -> dict[str, object]:
                    row_root = root / row_id
                    row_root.mkdir(parents=True, exist_ok=True)
                    source = b"fixture:" + row_id.encode()
                    (row_root / "source-image.bin").write_bytes(source)
                    (row_root / "pt-tls-template.bin").write_bytes(bytes(facts["template"]))
                    (row_root / "native-preflight.json").write_text(json.dumps({
                        "processStatus": 0,
                        "status": 0,
                        "rowId": row_id,
                        "sourceFixture": source_fixture_id,
                        "sourceSha256": hashlib.sha256(source).hexdigest(),
                    }) + "\n")
                    (row_root / "managed-semantic-gate.txt").write_text("Passed!\n")
                    return {
                        "schemaVersion": 1,
                        "rowId": row_id,
                        "model": model,
                        "profile": profile,
                        "runtime": runtime,
                        "lifecycle": lifecycle,
                        "result": result,
                        "reason": reason,
                        "loaderStatus": kwargs.get("loader_status"),
                        "sourceFixture": source_fixture_id,
                        "sourceSha256": hashlib.sha256(source).hexdigest(),
                        "runtimeIdentitySha256": runtime_identity["identitySha256"],
                        "expectedEntryStatus": kwargs.get("expected_entry_status"),
                        "protectedSha256": None,
                        "nativeSha256": None,
                        "ptTls": {
                            "templatePath": f"{row_id}/pt-tls-template.bin",
                            "templateSha256": hashlib.sha256(bytes(facts["template"])).hexdigest(),
                            "fileSize": facts["fileSize"],
                            "memorySize": facts["memorySize"],
                            "zeroFillSize": facts["zeroFillSize"],
                            "alignment": facts["alignment"],
                            "owningLoad": facts["owningLoad"],
                        },
                        "perThread": kwargs.get("per_thread", "not-run"),
                        "zeroFill": kwargs.get("zero_fill", "not-run"),
                        "firstFailureStage": kwargs.get("first_failure"),
                        "publicationResult": kwargs.get("publication", "not-published"),
                        "rollbackResult": kwargs.get("rollback", "not-applicable"),
                        "evidencePaths": [
                            f"{row_id}/source-image.bin",
                            f"{row_id}/pt-tls-template.bin",
                            f"{row_id}/native-preflight.json",
                            f"{row_id}/managed-semantic-gate.txt",
                        ],
                    }

                def accepted_result(**kwargs: object) -> dict[str, object]:
                    if kwargs["row_id"] == failed_id:
                        raise RuntimeError("accepted row record tuple mismatch")
                    return {
                        "rowId": kwargs["row_id"],
                        "model": kwargs.get("model", str(kwargs["row_id"]).split(".")[0]),
                        "profile": "host-context-entry",
                        "runtime": "glibc",
                        "lifecycle": "current-thread",
                        "result": "accepted-and-runs",
                    }

                def fake_subprocess_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                    if command[0] == "make":
                        return subprocess.CompletedProcess(command, 0, "", "")
                    if command[0] == "dotnet":
                        return subprocess.CompletedProcess(command, 0, "Passed!\n", "")
                    if any(Path(value).name == "check-tls-runtime-matrix-evidence.py" for value in command):
                        matrix_path = Path(command[2]) / "matrix.json"
                        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
                        checker_observations.append([row["rowId"] for row in matrix["rows"]])
                        return subprocess.CompletedProcess(command, 1, "", "expected synthetic checker rejection\n")
                    raise AssertionError(f"unexpected subprocess in matrix test: {command}")

                real_is_file = Path.is_file
                required_files = {
                    producer.PROBE.resolve(),
                    *(Path(configuration["fixture"]).resolve() for configuration in producer.ROW_FIXTURES.values()),
                }

                def synthetic_is_file(path: Path) -> bool:
                    return path.resolve() in required_files or real_is_file(path)

                argv = ["run-tls-runtime-matrix.py", "--tier", "pr", "--artifact-root", str(artifact_root)]
                with (
                    mock.patch.object(sys, "argv", argv),
                    mock.patch.object(Path, "is_file", autospec=True, side_effect=synthetic_is_file),
                    mock.patch.object(producer.platform, "machine", return_value="aarch64"),
                    mock.patch.object(producer, "identify_native_glibc", return_value=identity),
                    mock.patch.object(producer, "tls_facts", return_value={
                        "template": b"tls", "fileSize": 3, "memorySize": 3, "zeroFillSize": 0,
                        "alignment": 1, "owningLoad": 1,
                    }),
                    mock.patch.object(producer, "base_row", side_effect=fake_base_row),
                    mock.patch.object(producer, "run_promoted_evidence", side_effect=accepted_result),
                    mock.patch.object(producer, "run_host_context_local_exec_evidence", side_effect=accepted_result),
                    mock.patch.object(producer, "run_outer_evidence", side_effect=lambda **kwargs: {
                        "rowId": kwargs["row_id"], "model": kwargs["model"], "profile": "outer-execveat",
                        "runtime": "glibc", "lifecycle": "current-thread", "result": "accepted-and-runs",
                    }),
                    mock.patch.object(producer.subprocess, "run", side_effect=fake_subprocess_run),
                ):
                    with self.assertRaises(SystemExit) as verdict:
                        producer.main()

                self.assertEqual(verdict.exception.code, 1)
                self.assertEqual(checker_observations, [row_ids])
                matrix = json.loads((artifact_root / "matrix.json").read_text(encoding="utf-8"))
                self.assertEqual(len(matrix["rows"]), 60)
                row = next(item for item in matrix["rows"] if item["rowId"] == failed_id)
                self.assertEqual((row["model"], row["profile"], row["runtime"], row["lifecycle"]),
                                 (failed_model, "host-context-entry", "glibc", "current-thread"))
                self.assertEqual(row["result"], "runtime-failure")
                self.assertEqual(row["firstFailureStage"], "accepted-row-execution")
                failure = json.loads((artifact_root / failed_id / "row-failure.json").read_text(encoding="utf-8"))
                self.assertEqual(failure["rowId"], failed_id)
                self.assertEqual(failure["model"], failed_model)
                checker.check_accepted_row_runtime_failure(
                    artifact_root,
                    row,
                    {Path(path).name: artifact_root / path for path in row["evidencePaths"]},
                    identity,
                )
                failure["profile"] = "outer-execveat"
                (artifact_root / failed_id / "row-failure.json").write_text(json.dumps(failure))
                with self.assertRaisesRegex(SystemExit, "terminal record is not tuple/status bound"):
                    checker.check_accepted_row_runtime_failure(
                        artifact_root,
                        row,
                        {Path(path).name: artifact_root / path for path in row["evidencePaths"]},
                        identity,
                    )

    def test_outer_accepted_evidence_cannot_be_borrowed_from_another_row(self) -> None:
        checker = load_matrix_checker()
        row_ids = (
            "local-exec.outer-execveat.glibc.current-thread",
            "initial-exec.outer-execveat.glibc.current-thread",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rows, evidence_paths = build_closed_outer_evidence_rows(checker, root, row_ids)

            genuine = checker.check_outer_accepted_evidence_paths(
                root, rows[row_ids[0]], evidence_paths[row_ids[0]],
            )
            self.assertEqual(genuine["outer-target.stdout"].read_bytes(), b"TLS:43\n")
            self.assertEqual(genuine["outer-target.stdout"].parent, root / row_ids[0])

            borrowed = list(evidence_paths[row_ids[0]])
            borrowed_index = next(i for i, path in enumerate(borrowed) if path.name == "outer-target.stdout")
            borrowed[borrowed_index] = root / row_ids[1] / "outer-target.stdout"
            self.assertEqual(
                borrowed[borrowed_index].read_bytes(),
                evidence_paths[row_ids[0]][borrowed_index].read_bytes(),
            )
            with self.assertRaisesRegex(SystemExit, "outer-target.stdout is not bound to its row-local path"):
                checker.check_outer_accepted_evidence_paths(root, rows[row_ids[0]], borrowed)
            duplicate = list(evidence_paths[row_ids[0]]) + [root / row_ids[1] / "outer-target.stdout"]
            with self.assertRaisesRegex(
                SystemExit,
                "consumed outer artifact outer-target.stdout has 2 copies",
            ):
                checker.check_outer_accepted_evidence_paths(root, rows[row_ids[0]], duplicate)


    def test_outer_pt_tls_template_path_must_be_row_local(self) -> None:
        checker = load_matrix_checker()
        row_ids = (
            "local-exec.outer-execveat.glibc.current-thread",
            "initial-exec.outer-execveat.glibc.current-thread",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rows, evidence_paths = build_closed_outer_evidence_rows(checker, root, row_ids)
            first_template = root / rows[row_ids[0]]["ptTls"]["templatePath"]
            second_template = root / row_ids[1] / "pt-tls-template.bin"
            self.assertEqual(first_template.read_bytes(), second_template.read_bytes())
            self.assertEqual(hashlib.sha256(first_template.read_bytes()).digest(), hashlib.sha256(second_template.read_bytes()).digest())
            genuine = checker.check_outer_accepted_evidence_paths(root, rows[row_ids[0]], evidence_paths[row_ids[0]])
            self.assertEqual(genuine["pt-tls-template.bin"], first_template)

            forged = copy.deepcopy(rows[row_ids[0]])
            forged["ptTls"]["templatePath"] = f"{row_ids[1]}/pt-tls-template.bin"
            with self.assertRaisesRegex(SystemExit, "ptTls.templatePath is not bound to its row-local path"):
                checker.check_outer_accepted_evidence_paths(root, forged, evidence_paths[row_ids[0]])

    def test_outer_generic_inputs_must_be_row_local(self) -> None:
        checker = load_matrix_checker()
        row_ids = (
            "local-exec.outer-execveat.glibc.current-thread",
            "initial-exec.outer-execveat.glibc.current-thread",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rows, evidence_paths = build_closed_outer_evidence_rows(checker, root, row_ids)
            for name in ("native-preflight.json", "managed-semantic-gate.txt"):
                with self.subTest(generic_input=name):
                    row_paths = evidence_paths[row_ids[0]]
                    index = next(i for i, path in enumerate(row_paths) if path.name == name)
                    other_path = root / row_ids[1] / name
                    self.assertEqual(other_path.read_bytes(), row_paths[index].read_bytes())
                    borrowed = list(row_paths)
                    borrowed[index] = other_path
                    expected_error = f"{name} is not bound to its row-local path"
                    with self.assertRaisesRegex(SystemExit, expected_error):
                        checker.check_outer_accepted_evidence_paths(root, rows[row_ids[0]], borrowed)

    def test_protection_tls_ci_installs_bubblewrap_before_the_outer_matrix(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        install = "Install bubblewrap for outer TLS preflight"
        matrix = "Run independent transformed TLS runtime matrix"
        self.assertIn("sudo apt-get install -y --no-install-recommends bubblewrap musl-tools", workflow)
        self.assertIn("bwrap --version", workflow)
        self.assertIn("command -v musl-gcc", workflow)
        self.assertIn("musl_gcc=", workflow)
        self.assertIn("sudo -n true", workflow)
        self.assertIn("isolation_root_credentials=sudo-n-available", workflow)
        self.assertNotIn("bwrap-userns-restrict", workflow)
        self.assertNotIn("apparmor_parser -r", workflow)
        self.assertLess(workflow.index(install), workflow.index(matrix))
        self.assertLess(workflow.index("command -v musl-gcc"), workflow.index(matrix))

    def test_outer_memfd_stages_require_root_mode_and_the_deprivileging_dropper(self) -> None:
        outer_runner = (ROOT / "scripts/run-tls-outer-execveat-e2e.sh").read_text(encoding="utf-8")
        rehydration_runner = (ROOT / "scripts/run-rehydration-e2e.sh").read_text(encoding="utf-8")
        checker = MATRIX_CHECKER.read_text(encoding="utf-8")
        self.assertEqual(outer_runner.count("--require-mode root"), 1)
        self.assertIn('--dropper "$outer_isolation_dropper"', outer_runner)
        self.assertIn('--require-mode root', rehydration_runner)
        self.assertIn("--require-isolation-mode root", outer_runner)
        self.assertIn('mode_selection.get("mode") != "root"', checker)
        self.assertIn('mode_selection.get("criterion") != "root-capability-probe-passed"', checker)

    def test_outer_checker_rejects_completed_rootless_memfd_stage(self) -> None:
        checker = load_matrix_checker()
        row_id = "local-exec.outer-execveat.glibc.current-thread"
        rootless = {
            "requestedMode": "auto",
            "mode": "rootless",
            "criterion": "root-capability-probe-denied",
            "callerEuid": 1001,
            "credentialPath": "sudo-setpriv",
            "rootProbe": {
                "status": 125,
                "stdoutHex": "",
                "stderrHex": b"dropper: setgid: Operation not permitted\n".hex(),
                "stdoutTruncated": False,
                "stderrTruncated": False,
            },
        }
        record = {
            "schemaVersion": 2,
            "producer": "run-isolated-real-sample.py",
            "attempted": True,
            "helperStatus": None,
            "targetStatus": 0,
            "readinessSeen": True,
            "outcome": "target-exit",
            "modeSelection": rootless,
            "processStatus": 0,
        }
        with self.assertRaisesRegex(SystemExit, "did not record the required root isolation mode"):
            checker.check_outer_isolation_result(row_id, "outer-baseline-isolation.json", record)

    def test_local_exec_host_context_current_thread_uses_its_own_fixture_and_selector(self) -> None:
        producer = load_matrix_producer()
        checker = load_matrix_checker()
        row_id = "local-exec.host-context-entry.glibc.current-thread"
        configuration = producer.HOST_CONTEXT_CURRENT_THREAD_MODELS["local-exec"]

        self.assertEqual(configuration["fixture"], producer.TLSLE_FIXTURE)
        self.assertEqual(configuration["selector"], ("dynsym", "urp_entry"))
        self.assertNotIn(row_id, producer.REQUIRED_ACCEPTED_ROWS)
        self.assertIn(row_id, checker.ACCEPTED_ROWS)
        self.assertNotIn(row_id, producer.REQUIRED_PROMOTED_ROWS)
        self.assertNotIn(row_id, checker.PROMOTED_ROWS)

        wrapper = (ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh").read_text(encoding="utf-8")
        self.assertIn(
            "local-exec) selector_table=dynsym; selector_name=urp_entry; expected_producer=gcc-aarch64-tlsle-fixture ;;",
            wrapper,
        )

    def test_local_exec_host_context_row_is_executed_instead_of_left_as_fallback(self) -> None:
        producer = load_matrix_producer()
        checker = load_matrix_checker()
        row_id = "local-exec.host-context-entry.glibc.current-thread"

        self.assertIn(row_id, producer.REQUIRED_HOST_CONTEXT_ATTEMPT_ROWS)
        self.assertNotIn(row_id, producer.REQUIRED_PROMOTED_ROWS)
        self.assertIn(row_id, checker.HOST_CONTEXT_RUNTIME_FAILURE_ROWS)
        self.assertIn("run_host_context_local_exec_evidence(", MATRIX_RUNNER.read_text(encoding="utf-8"))
        host_context_runner = (ROOT / "scripts/run-host-context-rehydration-e2e.sh").read_text(encoding="utf-8")
        self.assertIn('[[ -s "$handoff_path" ]]', host_context_runner)
        self.assertNotIn('[[ "$handoff_status" -eq "$expected_entry_status" && -s "$handoff_path" ]]', host_context_runner)
        tls_runner = (ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh").read_text(encoding="utf-8")
        self.assertIn('runner_capture="$(mktemp -d', tls_runner)
        self.assertIn('>"$runner_capture/stdout"', tls_runner)

    def test_host_context_behavior_oracle_requires_the_expected_entry_value(self) -> None:
        runner = (ROOT / "scripts/run-host-context-rehydration-e2e.sh").read_text(encoding="utf-8")
        self.assertIn("and source_entry_status == expected_entry_status", runner)
        self.assertIn("and target_entry_status == expected_entry_status", runner)

    @unittest.skipUnless(platform.machine() in {"aarch64", "arm64"}, "HostContext local-exec fixture requires native AArch64")
    def test_host_context_local_exec_fixture_reads_the_main_initial_tls_template(self) -> None:
        native_root = ROOT / "native/urprotect-runtime"
        fixture = native_root / "build/host-context-tlsle-fixture.so"
        handoff = native_root / "build/host-context-image-handoff"
        build = subprocess.run(
            ["make", "-C", str(native_root), "CC=cc", "tlsle-fixture", "host-context-image-handoff"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)

        with tempfile.TemporaryDirectory() as temporary:
            record_path = Path(temporary) / "host-context-local-exec.json"
            completed = subprocess.run(
                [str(handoff), str(fixture), "urp_entry", str(record_path)],
                cwd=ROOT,
                text=True,
                capture_output=True,
            )
            record = json.loads(record_path.read_text(encoding="utf-8"))
            self.assertEqual(record["entryStatus"], 43, completed.stdout + completed.stderr)
            self.assertEqual(record["processStatus"], 43)
            self.assertEqual(record["loaderId"], "host-context.sealed-memfd.dlopen")

        program_headers = subprocess.run(
            ["readelf", "-lW", str(handoff)], check=True, capture_output=True, text=True
        ).stdout
        symbols = subprocess.run(
            ["readelf", "-sW", str(handoff)], check=True, capture_output=True, text=True
        ).stdout
        self.assertRegex(program_headers, r"(?m)^\s*TLS\s")
        self.assertRegex(symbols, r"(?m)^\s*\d+:\s+[0-9a-fA-F]+\s+4\s+TLS\s+GLOBAL\s+DEFAULT\s+\d+\s+urp_tlsle_host_anchor$")

    def test_host_context_runtime_failure_requires_successful_protected_image_checker(self) -> None:
        checker = load_matrix_checker()
        row_id = "local-exec.host-context-entry.glibc.current-thread"
        results = {
            "schemaVersion": 1,
            "runnerStatus": 1,
            "protectedImageCheckerStatus": 0,
            "rehydrationCheckerStatus": 1,
            "protectedImageCheckerStdout": "PASS protected-image evidence\n",
            "protectedImageCheckerStderr": "",
            "rehydrationCheckerStdout": "",
            "rehydrationCheckerStderr": "HostContext baseline and transformed entry statuses do not match the explicit expected status\n",
        }

        checker.check_host_context_independent_checker_results(row_id, results)
        results["protectedImageCheckerStatus"] = 1
        with self.assertRaisesRegex(SystemExit, "Protected Image checker did not pass"):
            checker.check_host_context_independent_checker_results(row_id, results)

    def test_local_exec_host_context_wrong_selector_fails_before_publication(self) -> None:
        wrapper = ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh"
        fixture = ROOT / "native/urprotect-runtime/build/host-context-tlsle-fixture.so"
        if not fixture.is_file():
            self.skipTest("local-exec TLS fixture has not been built in this test environment")

        with tempfile.TemporaryDirectory(prefix="tls-local-exec-selector-negative-") as temporary:
            artifact_root = Path(temporary) / "out"
            environment = os.environ.copy()
            environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(artifact_root)
            result = subprocess.run(
                [
                    "bash", str(wrapper),
                    "--tier", "release",
                    "--unit", "local-exec.host-context-entry.glibc.current-thread",
                    "--model", "local-exec",
                    "--profile", "host-context-entry",
                    "--runtime", "glibc",
                    "--lifecycle", "current-thread",
                    "--source", str(fixture),
                    "--function-id", "symtab:0",
                    "--entry-status", "43",
                    "--producer-id", "gcc-aarch64-tlsle-fixture",
                ],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("function selector does not belong", result.stderr)
            self.assertFalse(artifact_root.exists())

    def test_outer_current_thread_models_have_distinct_executables_and_outer_launcher(self) -> None:
        producer = load_matrix_producer()
        checker_source = MATRIX_CHECKER.read_text(encoding="utf-8")
        producer_source = MATRIX_RUNNER.read_text(encoding="utf-8")
        runner_path = ROOT / "scripts/run-tls-outer-execveat-e2e.sh"
        row_ids = {
            f"{model}.outer-execveat.glibc.current-thread"
            for model in producer.REGISTRY_DIMENSIONS["models"]
        }

        self.assertEqual(set(producer.REQUIRED_OUTER_CURRENT_THREAD_ROWS), row_ids)
        self.assertEqual(
            {
                model: configuration["fixture"].relative_to(ROOT).as_posix()
                for model, configuration in producer.OUTER_EXECVEAT_CURRENT_THREAD_MODELS.items()
            },
            json.loads(REGISTRY.read_text(encoding="utf-8"))["outerSourceFixtures"],
        )
        self.assertEqual(
            producer.OUTER_PATH_FIXTURE,
            json.loads(REGISTRY.read_text(encoding="utf-8"))["outerPathFixture"],
        )
        fixtures = {
            configuration["fixture"]
            for configuration in producer.OUTER_EXECVEAT_CURRENT_THREAD_MODELS.values()
        }
        self.assertEqual(len(fixtures), 5)
        self.assertTrue(all("outer-" in path.name for path in fixtures))
        self.assertTrue(all(
            configuration["selector"] == ("dynsym", "urp_entry")
            for configuration in producer.OUTER_EXECVEAT_CURRENT_THREAD_MODELS.values()
        ))
        runner = runner_path.read_text(encoding="utf-8")
        self.assertIn("--profile outer-execveat", runner)
        self.assertIn("--mode auto --require-mode root --rootfs / --dropper", runner)
        self.assertIn("--path-preserving", runner)
        self.assertIn("native/urprotect-launcher", runner)
        self.assertIn("outer-path-preserving", runner)
        self.assertIn("outer-process-isolation-preflight", runner)
        self.assertIn("namespace-creation-denied", runner)
        self.assertIn('environment["URPROTECT_PREBUILT_CLI"] = "1"', producer_source)
        self.assertIn("classify_outer_probe_result(", producer_source)
        self.assertIn('if probe_disposition == "environment-unavailable":', producer_source)
        self.assertIn("after its isolation probe passed", producer_source)
        self.assertIn('"probeRecord": probe_binding', producer_source)
        self.assertIn('"outer-behavioral-oracle.json"', producer_source)
        self.assertIn("children/nearest-negative/real-sample.", producer_source)
        self.assertIn("check_outer_behavioral_oracle", checker_source)
        self.assertIn("outer-profile-invocation.json", runner)
        self.assertIn("check_outer_profile_invocation", checker_source)
        self.assertIn("validate_isolation_result(record)", checker_source)
        self.assertIn('mode_selection.get("requestedMode") != "auto"', checker_source)
        self.assertIn('baseline_result.get("modeSelection") != target_result.get("modeSelection")', checker_source)

    def test_outer_baseline_and_launcher_run_from_read_only_staged_runtime(self) -> None:
        runner = (ROOT / "scripts/run-tls-outer-execveat-e2e.sh").read_text(encoding="utf-8")
        for marker in (
            "outer_runtime_container='/tmp/urp-outer-runtime'",
            'cp -- "$row_root/source-image.bin" "$outer_runtime_root/source-image"',
            'cp -- "$row_root/path-provider.so" "$outer_runtime_root/libtls-outer-path-provider.so"',
            'cp -- "$wrapper" "$outer_runtime_root/outer-wrapper.bin"',
            '--read-bind "$outer_runtime_root" "$outer_runtime_container"',
            '--library-path-dir "$outer_runtime_container"',
            'command_path="$outer_runtime_container/source-image"',
            'command_path="$outer_runtime_container/outer-wrapper.bin"',
            '--argv0 "$original_command_path"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, runner)
        self.assertEqual(runner.count('--read-bind "$outer_runtime_root" "$outer_runtime_container"'), 1)
        self.assertEqual(runner.count('--library-path-dir "$outer_runtime_container"'), 1)

    def test_outer_diagnostic_policy_continues_only_after_validated_handoff_failure(self) -> None:
        policy = ROOT / "scripts/tls_outer_diagnostic_continuation.py"
        runner = (ROOT / "scripts/run-tls-outer-execveat-e2e.sh").read_text(encoding="utf-8")
        self.assertIn("tls_outer_diagnostic_continuation.py", runner)
        self.assertIn("rehydration_checker_args+=(--expect-failure)", runner)
        self.assertIn('"rehydrationRunnerExitStatus":rehydration_runner_status', runner)
        self.assertIn("keeps the row runtime-failure", runner)
        with tempfile.TemporaryDirectory() as temporary:
            child_root = Path(temporary)
            native_image = child_root / "native-image.bin"
            protected_image = child_root / "protected-image.bin"
            native_image.write_bytes(b"materialized native image")
            protected_image.write_bytes(b"validated protected image")
            native_sha = hashlib.sha256(native_image.read_bytes()).hexdigest()
            protected_sha = hashlib.sha256(protected_image.read_bytes()).hexdigest()
            pre_handoff_sha = "a" * 64
            handoff = {
                "schemaVersion": 3,
                "stage": "native-handoff",
                "status": "failed",
                "firstFailureStage": "native-handoff",
                "diagnostic": "ExecveatFailed",
                "nativeImageSha256": native_sha,
                "rehydrationRecordSha256": pre_handoff_sha,
                "execveatInvoked": True,
                "execveatStatus": "failed",
                "execveatErrno": 13,
                "execveatFallbackInvoked": True,
                "execveatFallbackStatus": "failed",
                "execveatFallbackErrno": 13,
                "execveatFallbackPath": "/proc/self/fd/5",
            }
            handoff_path = child_root / "handoff.json"
            handoff_path.write_text(json.dumps(handoff, sort_keys=True) + "\n", encoding="utf-8")
            (child_root / "rehydration.json").write_text(json.dumps({
                "status": "passed",
                "materializationStatus": "passed",
                "handoffStatus": "failed",
                "nativeImageSha256": native_sha,
                "protectedImageSha256": protected_sha,
                "handoffRecordSha256": hashlib.sha256(handoff_path.read_bytes()).hexdigest(),
                "preHandoffRecordSha256": pre_handoff_sha,
            }, sort_keys=True) + "\n", encoding="utf-8")

            def invoke(child_status: int) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(policy), "--child-status", str(child_status), "--rehydration-root", str(child_root)],
                    capture_output=True,
                    text=True,
                )

            permitted = invoke(1)
            self.assertEqual(permitted.returncode, 0, permitted.stderr)
            self.assertEqual(permitted.stdout.strip(), "diagnostic-only")
            self.assertNotEqual(invoke(0).returncode, 0)

            handoff["firstFailureStage"] = "target-loader"
            handoff_path.write_text(json.dumps(handoff, sort_keys=True) + "\n", encoding="utf-8")
            rehydration = json.loads((child_root / "rehydration.json").read_text(encoding="utf-8"))
            rehydration["handoffRecordSha256"] = hashlib.sha256(handoff_path.read_bytes()).hexdigest()
            (child_root / "rehydration.json").write_text(json.dumps(rehydration, sort_keys=True) + "\n", encoding="utf-8")
            self.assertNotEqual(invoke(1).returncode, 0)

            handoff["firstFailureStage"] = "native-handoff"
            handoff_path.write_text(json.dumps(handoff, sort_keys=True) + "\n", encoding="utf-8")
            rehydration["handoffRecordSha256"] = hashlib.sha256(handoff_path.read_bytes()).hexdigest()
            rehydration["nativeImageSha256"] = "b" * 64
            (child_root / "rehydration.json").write_text(json.dumps(rehydration, sort_keys=True) + "\n", encoding="utf-8")
            self.assertNotEqual(invoke(1).returncode, 0)

    def test_path_preserving_launcher_requests_exec_memfd_with_legacy_fallback(self) -> None:
        launcher = (ROOT / "native/urprotect-launcher/launcher_main.c").read_text(encoding="utf-8")
        makefile = (ROOT / "native/urprotect-launcher/Makefile").read_text(encoding="utf-8")
        shell_test = (ROOT / "native/urprotect-launcher/test_launcher.sh").read_text(encoding="utf-8")

        self.assertIn("URP_MEMFD_EXEC", launcher)
        self.assertIn("errno != EINVAL", launcher)
        self.assertIn("return syscall(SYS_memfd_create, name, URP_MEMFD_CLOEXEC);", launcher)
        self.assertIn("SYS_memfd_create", launcher)
        self.assertIn("SYS_execveat", launcher)
        self.assertIn("int primary_errno = 0;", launcher)
        self.assertIn("urp_report_errno(", launcher)
        self.assertIn('"execveat failed for the recovered payload"', launcher)
        self.assertIn("execveat_empty_path_with_proc_fd_fallback", launcher)
        self.assertIn("URP_TEST_FORCE_EMPTY_PATH_EACCES", launcher)
        self.assertIn("urprotect-launcher-fallback-test", makefile)
        self.assertIn("fallback_launcher", shell_test)
        self.assertIn("grep -q 'URP_MEMFD_EXEC'", shell_test)
        self.assertIn("grep -q 'errno != EINVAL'", shell_test)

    def test_outer_tlsdesc_build_preserves_lazy_resolver_tags(self) -> None:
        makefile = (ROOT / "native/urprotect-runtime/Makefile").read_text(encoding="utf-8")
        target = makefile.split("$(BUILD_DIR)/tls-outer-tlsdesc-fixture:", 1)[1].split(
            "$(TLS_OUTER_DESC_ENTRY_OBJECT):", 1
        )[0]
        self.assertIn("-z,lazy", target)
        self.assertNotIn("--spare-dynamic-tags", target)
        self.assertNotIn("patch_tlsdesc_dynamic_tags.py", target)

    @unittest.skipUnless(platform.machine() in {"aarch64", "arm64"}, "outer TLS fixture execution requires native AArch64")
    def test_outer_tls_executables_report_the_model_value_and_zero_process_status(self) -> None:
        completed = subprocess.run(
            ["make", "-B", "-C", str(ROOT / "native/urprotect-runtime"), "CC=cc", "tls-outer-fixtures"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

        producer = load_matrix_producer()
        relocations = {
            "local-exec": "R_AARCH64_TLSLE_",
            "initial-exec": "R_AARCH64_TLSIE_",
            "local-dynamic": "R_AARCH64_TLSLD_",
            "general-dynamic": "R_AARCH64_TLSGD_",
            "tlsdesc": "R_AARCH64_TLSDESC",
        }
        for model in ("local-exec", "initial-exec", "local-dynamic", "general-dynamic", "tlsdesc"):
            with self.subTest(model=model):
                executable = ROOT / "native/urprotect-runtime/build" / f"tls-outer-{model}-fixture"
                result = subprocess.run([str(executable)], capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                self.assertEqual(result.stdout, b"TLS:43\n")
                self.assertEqual(result.stderr, b"")
                self.assertRegex(
                    producer.find_symbol_selector(executable, "dynsym", "urp_entry"),
                    r"^dynsym:[1-9][0-9]*$",
                )
                relocation_result = subprocess.run(
                    ["readelf", "-rW", str(executable)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn(relocations[model], relocation_result.stdout)
                if model == "tlsdesc":
                    dynamic_result = subprocess.run(
                        ["readelf", "-dW", str(executable)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertRegex(dynamic_result.stdout, r"\(TLSDESC_PLT\).*0x[0-9a-fA-F]+")
                    self.assertRegex(dynamic_result.stdout, r"\(TLSDESC_GOT\).*0x[0-9a-fA-F]+")
                    self.assertNotRegex(dynamic_result.stdout, r"\(FLAGS\).*BIND_NOW|\(FLAGS_1\).*NOW")
                relocation_sections: dict[str, str] = {}
                current_section: str | None = None
                section_lines: list[str] = []
                for line in relocation_result.stdout.splitlines():
                    if line.startswith("Relocation section '"):
                        if current_section is not None:
                            relocation_sections[current_section] = "\n".join(section_lines)
                        current_section = line.split("'", 2)[1]
                        section_lines = []
                    elif current_section is not None:
                        section_lines.append(line)
                if current_section is not None:
                    relocation_sections[current_section] = "\n".join(section_lines)

                # Static instruction carriers are not loader ownership. Keep
                # the model-specific loader binding in each executable, just
                # as the promoted HostContext shared-object fixture does.
                dynamic_relocations = "\n".join(
                    body
                    for name, body in relocation_sections.items()
                    if name in {".rela.dyn", ".rela.plt"}
                )
                text_relocations = "\n".join(
                    body for name, body in relocation_sections.items() if name.startswith(".rela.text")
                )
                if model == "initial-exec":
                    self.assertRegex(
                        dynamic_relocations,
                        r"R_AARCH64_TLS_TPREL64\s+\S+\s+tls_outer_value\s+\+ 0",
                    )
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21.*tls_outer_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC.*tls_outer_value")
                    self.assertEqual(
                        sum("R_AARCH64_TLS_TPREL64" in line for line in dynamic_relocations.splitlines()),
                        1,
                    )
                elif model == "local-dynamic":
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSLD_ADR_PAGE21.*tls_ld_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSLD_ADD_LO12_NC.*tls_ld_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_CALL26\s+\S+\s+__tls_get_addr")
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSLD_ADD_DTPREL_HI12.*tls_ld_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSLD_ADD_DTPREL_LO12.*tls_ld_value")
                    self.assertNotRegex(text_relocations, r"R_AARCH64_NONE\s+")
                    self.assertRegex(dynamic_relocations, r"R_AARCH64_TLS_DTPMOD64\s+")
                    self.assertEqual(
                        sum("R_AARCH64_TLS_DTPMOD64" in line for line in dynamic_relocations.splitlines()),
                        1,
                    )
                elif model == "general-dynamic":
                    self.assertRegex(dynamic_relocations, r"R_AARCH64_TLS_DTPMOD64.*tls_outer_value")
                    self.assertRegex(dynamic_relocations, r"R_AARCH64_TLS_DTPREL64.*tls_outer_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSGD_ADR_PAGE21.*tls_outer_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_TLSGD_ADD_LO12_NC.*tls_outer_value")
                    self.assertRegex(text_relocations, r"R_AARCH64_CALL26\s+\S+\s+__tls_get_addr")
                    self.assertNotIn("R_AARCH64_TLS_TPREL64", dynamic_relocations)
                    self.assertEqual(
                        sum("R_AARCH64_TLS_DTPMOD64" in line for line in dynamic_relocations.splitlines()),
                        1,
                    )
                    self.assertEqual(
                        sum("R_AARCH64_TLS_DTPREL64" in line for line in dynamic_relocations.splitlines()),
                        1,
                    )
                elif model == "tlsdesc":
                    self.assertRegex(
                        dynamic_relocations,
                        r"R_AARCH64_TLSDESC\s+\S+\s+tls_desc_value\s+\+ 0",
                    )
                    self.assertNotIn("R_AARCH64_TLS_TPREL64", dynamic_relocations)
                    self.assertIn("R_AARCH64_TLSDESC_ADR_PAGE21", text_relocations)
                    self.assertIn("R_AARCH64_TLSDESC_LD64_LO12", text_relocations)
                    self.assertIn("R_AARCH64_TLSDESC_ADD_LO12", text_relocations)
                    self.assertIn("R_AARCH64_TLSDESC_CALL", text_relocations)
                    self.assertEqual(
                        sum("R_AARCH64_TLSDESC " in line for line in dynamic_relocations.splitlines()),
                        1,
                    )
                dynamic = subprocess.run(
                    ["readelf", "-dW", str(executable)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn("libtls-outer-path-provider.so", dynamic.stdout)
                self.assertIn("RUNPATH", dynamic.stdout)
                if model != "local-exec":
                    elf_header = subprocess.run(
                        ["readelf", "-hW", str(executable)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertRegex(elf_header.stdout, r"Type:\s+DYN ")
                    program_headers = subprocess.run(
                        ["readelf", "-lW", str(executable)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn("PHDR", program_headers.stdout)
                    self.assertIn("INTERP", program_headers.stdout)
                    self.assertIn("GNU_STACK", program_headers.stdout)
                    self.assertIn("/lib/ld-linux-aarch64.so.1", program_headers.stdout)
                    self.assertLess(
                        program_headers.stdout.index("PHDR"),
                        program_headers.stdout.index("INTERP"),
                    )
                if model in {"initial-exec", "general-dynamic"}:
                    symbols = subprocess.run(
                        ["readelf", "--dyn-syms", "-W", str(executable)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertRegex(
                        symbols.stdout,
                        r"TLS\s+GLOBAL\s+DEFAULT\s+\d+\s+tls_outer_value",
                    )
                if model == "tlsdesc":
                    self.assertIn("TLSDESC_PLT", dynamic.stdout)
                    self.assertIn("TLSDESC_GOT", dynamic.stdout)
                    symbols = subprocess.run(
                        ["readelf", "--dyn-syms", "-W", str(executable)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertRegex(
                        symbols.stdout,
                        r"TLS\s+GLOBAL\s+DEFAULT\s+\d+\s+tls_desc_value",
                    )

    def test_outer_oracle_rejects_host_context_handoff_as_its_result(self) -> None:
        checker = load_matrix_checker()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "handoff.json").write_text(json.dumps({
                "schemaVersion": 1,
                "stage": "host-context-handoff",
                "status": "passed",
            }), encoding="utf-8")
            row = {
                "rowId": "initial-exec.outer-execveat.glibc.current-thread",
                "sourceSha256": "1" * 64,
                "nativeSha256": "2" * 64,
                "expectedEntryStatus": 43,
                "behaviorComparisonSha256": "3" * 64,
                "behavioralOracleSha256": "4" * 64,
            }
            with self.assertRaisesRegex(SystemExit, "HostContext handoff"):
                checker.check_outer_behavioral_oracle(root, row, {
                    "handoff.json": root / "handoff.json",
                })

    def test_round17_outer_row_builds_evidence_name_index_before_oracle(self) -> None:
        """Replay the exact accepted outer row record that crashed CI run 47493957284."""
        checker = load_matrix_checker()
        row = json.loads(ROUND17_OUTER_ROW.read_text(encoding="utf-8"))
        row_id = row["rowId"]
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        expected = checker.expected_rows(registry)[row_id]
        checker.expected_rows_cache = {row_id: expected}
        runtime_identity = {
            "version": row["runtimeVersion"],
            "identitySha256": row["runtimeIdentitySha256"],
            "libcPath": row["libcPath"],
            "libcSha256": row["libcSha256"],
            "loaderPath": row["loaderPath"],
            "loaderSha256": row["loaderSha256"],
        }

        with tempfile.TemporaryDirectory(prefix="tls-round17-outer-row-") as temporary:
            root = Path(temporary)
            for relative in row["evidencePaths"]:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"")
            native_path = root / f"{row_id}/native-preflight.json"
            native_path.write_text(json.dumps({
                "processStatus": 0,
                "rowId": row_id,
                "sourceFixture": row["sourceFixture"],
                "sourceSha256": row["sourceSha256"],
            }), encoding="utf-8")
            (root / f"{row_id}/managed-semantic-gate.txt").write_text("Passed!\n", encoding="utf-8")
            received: dict[str, Path] = {}

            with (
                mock.patch.object(checker, "check_profile_inapplicability"),
                mock.patch.object(checker, "check_outer_native_preflight"),
                mock.patch.object(checker, "check_pt_tls"),
                mock.patch.object(checker, "check_closed_manifest"),
                mock.patch.object(
                    checker,
                    "check_outer_behavioral_oracle",
                    side_effect=lambda _root, _row, by_name: received.update(by_name),
                ),
                mock.patch.object(checker, "digest", return_value=row["sourceSha256"]),
            ):
                checker.check_row(root, row, expected, runtime_identity, registry)
                other_row_id = "initial-exec.outer-execveat.glibc.current-thread"
                other_template = root / other_row_id / "pt-tls-template.bin"
                other_template.parent.mkdir(parents=True, exist_ok=True)
                other_template.write_bytes((root / f"{row_id}/pt-tls-template.bin").read_bytes())
                forged_row = copy.deepcopy(row)
                forged_row["ptTls"]["templatePath"] = f"{other_row_id}/pt-tls-template.bin"
                with self.assertRaisesRegex(SystemExit, "ptTls.templatePath is not bound to its row-local path"):
                    checker.check_row(root, forged_row, expected, runtime_identity, registry)

            for name in ("outer-behavior-comparison.json", "outer-behavioral-oracle.json", "outer-target-isolation.json"):
                self.assertEqual(root / f"{row_id}/{name}", received[name])
            for name in ("pt-tls-template.bin", "native-preflight.json", "managed-semantic-gate.txt"):
                self.assertEqual(root / f"{row_id}/{name}", received[name])

    def test_outer_environment_unavailability_is_exact_and_remains_open(self) -> None:
        checker = load_matrix_checker()
        row_id = "local-exec.outer-execveat.glibc.current-thread"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            row_root = root / row_id
            row_root.mkdir(parents=True)
            source = row_root / "source-image.bin"
            source_bytes = b"outer-source-fixture"
            source.write_bytes(source_bytes)
            path_provider = row_root / "path-provider.so"
            path_provider_bytes = b"outer-path-provider"
            path_provider.write_bytes(path_provider_bytes)
            invocation_path = row_root / "outer-profile-invocation.json"
            invocation = {
                "schemaVersion": 1,
                "kind": "tls-outer-execveat-profile-invocation",
                "rowId": row_id,
                "model": "local-exec",
                "profile": "outer-execveat",
                "runtime": "glibc",
                "lifecycle": "current-thread",
                "sourcePath": f"{row_id}/source-image.bin",
                "sourceFixture": "native/urprotect-runtime/build/tls-outer-local-exec-fixture",
                "sourceSha256": hashlib.sha256(source_bytes).hexdigest(),
                "functionSymbol": "urp_entry",
                "functionSelector": "dynsym:19",
                "expectedEntryStatus": 43,
                "producerId": "gcc-aarch64-tls-outer-local-exec-fixture",
                "pathProviderFixture": "native/urprotect-runtime/build/libtls-outer-path-provider.so",
                "pathProviderPath": f"{row_id}/path-provider.so",
                "pathProviderSha256": hashlib.sha256(path_provider_bytes).hexdigest(),
            }
            invocation_path.write_text(json.dumps(invocation), encoding="utf-8")
            stdout_path = row_root / "outer-isolation-probe.stdout"
            stderr_path = row_root / "outer-isolation-probe.stderr"
            record_path = row_root / "outer-isolation-probe.json"
            stdout_path.write_bytes(b"")
            stderr = b"bwrap: Creating new namespace failed: Operation not permitted\n"
            stderr_path.write_bytes(stderr)
            record = {
                "schemaVersion": 1,
                "kind": "tls-outer-execveat-environment-probe",
                "rowId": row_id,
                "model": "local-exec",
                "profile": "outer-execveat",
                "runtime": "glibc",
                "lifecycle": "current-thread",
                "stage": "outer-process-isolation-preflight",
                "status": "environment-unavailable",
                "failureCode": "namespace-creation-denied",
                "commandId": "bubblewrap.namespace-probe.v1",
                "command": [
                    "sudo", "-n", "/usr/bin/bwrap", "--new-session", "--unshare-net", "--unshare-pid",
                    "--unshare-ipc", "--unshare-uts", "--ro-bind", "/", "/", "--", "/bin/true",
                ],
                "exitStatus": 1,
                "stdoutPath": f"{row_id}/outer-isolation-probe.stdout",
                "stderrPath": f"{row_id}/outer-isolation-probe.stderr",
                "stdoutSha256": hashlib.sha256(b"").hexdigest(),
                "stderrSha256": hashlib.sha256(stderr).hexdigest(),
                "diagnostic": stderr.decode(),
            }
            record_path.write_text(json.dumps(record), encoding="utf-8")
            def close_row() -> None:
                entries = []
                for path in sorted(row_root.iterdir()):
                    if path.name == "SHA256SUMS":
                        continue
                    entries.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
                (row_root / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")

            close_row()
            row = {
                "rowId": row_id,
                "model": "local-exec",
                "profile": "outer-execveat",
                "runtime": "glibc",
                "lifecycle": "current-thread",
                "result": "environment-unavailable",
                "reason": stderr.decode(),
                "sourceFixture": invocation["sourceFixture"],
                "sourceSha256": invocation["sourceSha256"],
                "expectedEntryStatus": None,
                "protectedSha256": None,
                "nativeSha256": None,
                "perThread": "not-run",
                "zeroFill": "not-run",
                "firstFailureStage": "environment",
                "publicationResult": "not-published",
                "rollbackResult": "not-applicable",
            }
            by_name = {
                "outer-isolation-probe.json": record_path,
                "outer-isolation-probe.stdout": stdout_path,
                "outer-isolation-probe.stderr": stderr_path,
                "outer-profile-invocation.json": invocation_path,
                "source-image.bin": source,
                "path-provider.so": path_provider,
            }
            readelf = subprocess.CompletedProcess(
                ["readelf"], 0,
                stdout="  19: 0000000000000000 0 FUNC GLOBAL DEFAULT 1 urp_entry\n",
                stderr="",
            )
            with mock.patch.object(checker.subprocess, "run", return_value=readelf):
                checker.check_outer_environment_unavailable(root, row, by_name)

            bad_stderr = b"bwrap: invalid option -- unshare-pid\n"
            stderr_path.write_bytes(bad_stderr)
            record["diagnostic"] = bad_stderr.decode()
            record["stderrSha256"] = hashlib.sha256(bad_stderr).hexdigest()
            record_path.write_text(json.dumps(record), encoding="utf-8")
            row["reason"] = record["diagnostic"]
            close_row()
            with mock.patch.object(checker.subprocess, "run", return_value=readelf):
                with self.assertRaisesRegex(SystemExit, "namespace creation denial"):
                    checker.check_outer_environment_unavailable(root, row, by_name)

            stderr_path.write_bytes(stderr)
            record["diagnostic"] = stderr.decode()
            record["stderrSha256"] = hashlib.sha256(stderr).hexdigest()
            record["exitStatus"] = 127
            record_path.write_text(json.dumps(record), encoding="utf-8")
            row["reason"] = record["diagnostic"]
            close_row()
            with mock.patch.object(checker.subprocess, "run", return_value=readelf):
                with self.assertRaisesRegex(SystemExit, "namespace creation denial"):
                    checker.check_outer_environment_unavailable(root, row, by_name)

            missing_stderr = b"bubblewrap is missing\n"
            stderr_path.write_bytes(missing_stderr)
            record["failureCode"] = "bubblewrap-missing"
            record["exitStatus"] = 127
            record["diagnostic"] = missing_stderr.decode()
            record["stderrSha256"] = hashlib.sha256(missing_stderr).hexdigest()
            record_path.write_text(json.dumps(record), encoding="utf-8")
            row["reason"] = record["diagnostic"]
            close_row()
            with mock.patch.object(checker.subprocess, "run", return_value=readelf):
                with self.assertRaisesRegex(SystemExit, "namespace creation denial"):
                    checker.check_outer_environment_unavailable(root, row, by_name)

            stderr_path.write_bytes(stderr)
            record["failureCode"] = "namespace-creation-denied"
            record["exitStatus"] = 1
            record["diagnostic"] = stderr.decode()
            record["stderrSha256"] = hashlib.sha256(stderr).hexdigest()
            record_path.write_text(json.dumps(record), encoding="utf-8")
            row["reason"] = record["diagnostic"]
            bad_invocation = dict(invocation, functionSelector="dynsym:20")
            invocation_path.write_text(json.dumps(bad_invocation), encoding="utf-8")
            close_row()
            with mock.patch.object(checker.subprocess, "run", return_value=readelf):
                with self.assertRaisesRegex(SystemExit, "exact urp_entry dynsym selector"):
                    checker.check_outer_environment_unavailable(root, row, by_name)

    def test_outer_executable_preflight_is_not_host_context_validation_evidence(self) -> None:
        checker = load_matrix_checker()
        row = {
            "rowId": "local-exec.outer-execveat.glibc.current-thread",
            "model": "local-exec",
            "sourceFixture": "native/urprotect-runtime/build/tls-outer-local-exec-fixture",
            "sourceSha256": "a" * 64,
        }
        native = {
            "processStatus": 0,
            "status": -2,
            "rowId": row["rowId"],
            "sourceFixture": row["sourceFixture"],
            "sourceSha256": row["sourceSha256"],
            "probeProfile": "host-context-entry",
            "probeApplicable": False,
            "probeDisposition": "not-applicable-to-outer-execveat",
        }
        checker.check_outer_native_preflight(row, native)
        native["probeApplicable"] = True
        with self.assertRaisesRegex(SystemExit, "must not serve as outer-execveat evidence"):
            checker.check_outer_native_preflight(row, native)

    def test_every_outer_worker_row_has_checker_verified_profile_reason_and_evidence(self) -> None:
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        producer = load_matrix_producer()
        checker = load_matrix_checker()
        reason = registry["policy"]["outerRegisteredWorkerReason"]
        runtime_identity = {
            "version": "glibc 2.43",
            "identitySha256": "1" * 64,
            "libcPath": "/producer/libc.so.6",
            "libcSha256": "2" * 64,
            "loaderPath": "/producer/ld-linux-aarch64.so.1",
            "loaderSha256": "3" * 64,
        }
        expected_rows = checker.expected_rows(registry)
        checker.expected_rows_cache = expected_rows
        facts = {
            "template": b"tls",
            "fileSize": 3,
            "memorySize": 8,
            "zeroFillSize": 5,
            "alignment": 8,
            "owningLoad": 1,
        }

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / "fixture.so"
            fixture.write_bytes(b"source fixture")
            gate = root / "managed-gate.txt"
            gate.write_text("Passed!\n", encoding="utf-8")
            with mock.patch.object(producer, "native_result", return_value={"processStatus": 0, "status": 0}):
                rows = []
                for model in registry["models"]:
                    for runtime in registry["runtimes"]:
                        row_id = f"{model}.outer-execveat.{runtime}.registered-worker"
                        row = producer.base_row(
                            root,
                            row_id,
                            model,
                            fixture,
                            registry["sourceFixtures"][model],
                            "outer-execveat",
                            runtime,
                            "registered-worker",
                            "not-applicable",
                            reason,
                            facts,
                            gate,
                            runtime_identity,
                            managed_status="not-run",
                            loader_status="not-run",
                            toolchain="not-run",
                            loader="not-run",
                            first_failure="scope",
                            publication="not-published",
                            rollback="not-applicable",
                            per_thread="not-run",
                            zero_fill="not-run",
                            lifecycle_order="not-applicable",
                            profile_inapplicability_reason=reason,
                        )
                        profile_evidence_paths = [
                            value for value in row["evidencePaths"]
                            if Path(value).name == "profile-inapplicability.json"
                        ]
                        self.assertEqual(len(profile_evidence_paths), 1)
                        checker.check_row(
                            root,
                            row,
                            expected_rows[row_id],
                            runtime_identity,
                            registry,
                        )
                        rows.append(row)
            self.assertEqual(len(rows), 15)
            self.assertEqual({row["rowId"] for row in rows}, {
                f"{model}.outer-execveat.{runtime}.registered-worker"
                for model in registry["models"]
                for runtime in registry["runtimes"]
            })

    def test_checker_rejects_profile_inapplicability_relabelled_as_host_worker(self) -> None:
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        producer = load_matrix_producer()
        checker = load_matrix_checker()
        reason = registry["policy"]["outerRegisteredWorkerReason"]
        runtime_identity = {
            "version": "glibc 2.43",
            "identitySha256": "1" * 64,
            "libcPath": "/producer/libc.so.6",
            "libcSha256": "2" * 64,
            "loaderPath": "/producer/ld-linux-aarch64.so.1",
            "loaderSha256": "3" * 64,
        }
        expected_rows = checker.expected_rows(registry)
        checker.expected_rows_cache = expected_rows
        facts = {
            "template": b"tls",
            "fileSize": 3,
            "memorySize": 8,
            "zeroFillSize": 5,
            "alignment": 8,
            "owningLoad": 1,
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / "fixture.so"
            fixture.write_bytes(b"source fixture")
            gate = root / "managed-gate.txt"
            gate.write_text("Passed!\n", encoding="utf-8")
            with mock.patch.object(producer, "native_result", return_value={"processStatus": 0, "status": 0}):
                outer_id = "local-exec.outer-execveat.glibc.registered-worker"
                outer_row = producer.base_row(
                    root,
                    outer_id,
                    "local-exec",
                    fixture,
                    registry["sourceFixtures"]["local-exec"],
                    "outer-execveat",
                    "glibc",
                    "registered-worker",
                    "not-applicable",
                    reason,
                    facts,
                    gate,
                    runtime_identity,
                    managed_status="not-run",
                    loader_status="not-run",
                    toolchain="not-run",
                    loader="not-run",
                    first_failure="scope",
                    publication="not-published",
                    rollback="not-applicable",
                    per_thread="not-run",
                    zero_fill="not-run",
                    lifecycle_order="not-applicable",
                    profile_inapplicability_reason=reason,
                )
            relabeled_id = "local-exec.host-context-entry.glibc.registered-worker"
            relabeled = copy.deepcopy(outer_row)
            relabeled["rowId"] = relabeled_id
            relabeled["profile"] = "host-context-entry"
            for index, path in enumerate(relabeled["evidencePaths"]):
                if path.endswith("/profile-inapplicability.json"):
                    relabeled["evidencePaths"][index] = f"{relabeled_id}/profile-inapplicability.json"
            relabeled_root = root / relabeled_id
            relabeled_root.mkdir()
            for name in ("source-image.bin", "pt-tls-template.bin", "managed-semantic-gate.txt", "native-preflight.json"):
                (relabeled_root / name).write_bytes((root / outer_id / name).read_bytes())
            native = json.loads((relabeled_root / "native-preflight.json").read_text(encoding="utf-8"))
            native["rowId"] = relabeled_id
            (relabeled_root / "native-preflight.json").write_text(
                json.dumps(native, sort_keys=True) + "\n", encoding="utf-8",
            )
            evidence = json.loads((root / outer_id / "profile-inapplicability.json").read_text(encoding="utf-8"))
            evidence["rowId"] = relabeled_id
            evidence["profile"] = "host-context-entry"
            (relabeled_root / "profile-inapplicability.json").write_text(
                json.dumps(evidence, sort_keys=True) + "\n", encoding="utf-8",
            )
            for name in ("source-image.bin", "pt-tls-template.bin", "managed-semantic-gate.txt", "native-preflight.json"):
                original = f"{outer_id}/{name}"
                relabeled["evidencePaths"][relabeled["evidencePaths"].index(original)] = f"{relabeled_id}/{name}"
            with self.assertRaisesRegex(SystemExit, "profile-inapplicability"):
                checker.check_row(
                    root,
                    relabeled,
                    expected_rows[relabeled_id],
                    runtime_identity,
                    registry,
                )

    def test_promoted_failure_retains_stage_and_both_streams_after_work_cleanup(self) -> None:
        with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
            spec = importlib.util.spec_from_file_location("tls_matrix_failure_test", MATRIX_RUNNER)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        row_id = "tlsdesc.host-context-entry.glibc.current-thread"
        configuration = module.PROMOTED_MODELS["tlsdesc"]
        fixture_id = Path(configuration["fixture"]).relative_to(ROOT).as_posix()
        with tempfile.TemporaryDirectory() as output:
            artifact_root = Path(output)
            with tempfile.TemporaryDirectory() as work:
                work_root = Path(work)
                row = artifact_root / row_id
                row.mkdir(parents=True)
                record = {
                    "firstFailureStage": "rehydration",
                    "diagnostics": [{"code": "TlsBindingUnresolved", "message": "missing exact call owner"}],
                }
                (row / "rehydration.json").write_text(json.dumps(record), encoding="utf-8")
                completed = subprocess.CompletedProcess(["runner"], 4, stdout="failed stage report on stdout", stderr="")
                with mock.patch.object(module, "tls_facts", return_value={}), \
                     mock.patch.object(module, "find_symbol_selector", return_value="dynsym:2"), \
                     mock.patch.object(module.subprocess, "run", return_value=completed):
                    with self.assertRaisesRegex(SystemExit, "exit 4, stage rehydration"):
                        module.run_promoted_evidence(
                            artifact_root=artifact_root, facts_work=work_root,
                            managed_gate_path=work_root / "gate", tier="pr", model="tlsdesc",
                            row_id=row_id, source_fixture_id=fixture_id, runtime_identity={},
                            configuration=configuration,
                        )
            retained = artifact_root / "failures" / row_id
            result = json.loads((retained / "runner-result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["processStatus"], 4)
            self.assertEqual(result["firstFailureStage"], "rehydration")
            self.assertEqual(result["diagnostics"], record["diagnostics"])
            self.assertEqual((retained / "runner.stdout").read_text(), completed.stdout)
            self.assertEqual((retained / "runner.stderr").read_bytes(), b"")
            self.assertEqual(json.loads((retained / "rehydration.json").read_text()), record)
            for name, digest in result["retainedSha256"].items():
                self.assertEqual(module.sha256(retained / name), digest)
            self.assertFalse((artifact_root / "matrix.json").exists())
            self.assertFalse((artifact_root / "SHA256SUMS").exists())

    def test_failure_retention_is_bounded_and_refuses_overwrite_or_path_escape(self) -> None:
        with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
            spec = importlib.util.spec_from_file_location("tls_matrix_bounds_test", MATRIX_RUNNER)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            row = root / "row"
            row.mkdir()
            (row / "producer.stderr").write_bytes(b"x" * (1024 * 1024 + 1))
            (row / "producer.json").symlink_to(row / "producer.stderr")
            completed = subprocess.CompletedProcess(["runner"], 1, "", "")
            retained = module.retain_failed_promoted_row(root, "tlsdesc", row, completed)
            result = json.loads((retained / "runner-result.json").read_text())
            self.assertEqual((retained / "producer.stderr").stat().st_size, 1024 * 1024)
            self.assertIn("producer.stderr", result["truncatedFiles"])
            self.assertFalse((retained / "producer.json").exists())
            with self.assertRaises(FileExistsError):
                module.retain_failed_promoted_row(root, "tlsdesc", row, completed)
            with self.assertRaises(SystemExit):
                module.retain_failed_promoted_row(root, "../escape", row, completed)

    def test_finalized_row_keeps_producer_files_and_closes_inventory_before_both_gates(self) -> None:
        with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
            spec = importlib.util.spec_from_file_location("tls_matrix_finalization_test", MATRIX_RUNNER)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            row = Path(directory) / "tlsdesc"
            row.mkdir()
            stage_bytes = json.dumps({"artifactPath": str(row / "protected-image.bin")}).encode()
            (row / "stage.json").write_bytes(stage_bytes)
            (row / "protected-image.json").write_text("retained original role")
            (row / "stdout.txt").write_text("")
            (row / "matrix-added.json").write_text("new matrix fact")
            (row / "SHA256SUMS").write_text("old incomplete inventory")

            def gate(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                entries = dict(
                    (name, digest) for digest, name in (
                        line.split("  ", 1) for line in (row / "SHA256SUMS").read_text().splitlines()
                    )
                )
                self.assertEqual(
                    set(entries), {"stage.json", "protected-image.json", "stdout.txt", "matrix-added.json"},
                )
                for name, digest in entries.items():
                    self.assertEqual(module.sha256(row / name), digest)
                self.assertEqual(command[-6:], ["--tier", "pr", "--runtime", "glibc", "--unit", "tlsdesc"])
                return subprocess.CompletedProcess(command, 0, "", "")

            with mock.patch.object(module, "run", side_effect=gate) as run_gate:
                module.finalize_promoted_row(row, "tlsdesc", "pr")
                self.assertEqual(run_gate.call_count, 2)
                self.assertEqual(
                    [Path(call.args[0][1]).name for call in run_gate.call_args_list],
                    ["check-protected-image-evidence.py", "check-rehydration-evidence.py"],
                )
            self.assertEqual((row / "stage.json").read_bytes(), stage_bytes)
            with mock.patch.object(
                module, "run", return_value=subprocess.CompletedProcess(["checker"], 1, "bad role path", ""),
            ):
                with self.assertRaisesRegex(SystemExit, "bad role path"):
                    module.finalize_promoted_row(row, "tlsdesc", "pr")
            (row / "unexpected-link").symlink_to(row / "stage.json")
            with self.assertRaisesRegex(SystemExit, "symlink"):
                module.finalize_promoted_row(row, "tlsdesc", "pr")

    def test_registry_is_a_closed_four_dimensional_contract(self) -> None:
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        self.assertEqual(registry["schemaVersion"], 1)
        self.assertEqual(
            registry["models"],
            ["local-exec", "initial-exec", "local-dynamic", "general-dynamic", "tlsdesc"],
        )
        self.assertEqual(registry["profiles"], ["outer-execveat", "host-context-entry"])
        self.assertEqual(registry["runtimes"], ["glibc", "musl", "bionic"])
        self.assertEqual(registry["lifecycles"], ["current-thread", "registered-worker"])
        self.assertEqual(registry["policy"]["outerRegisteredWorker"], "not-applicable")
        self.assertEqual(
            registry["policy"]["outerRegisteredWorkerReason"],
            "outer-execveat has no registered HostContext worker lifecycle",
        )
        self.assertEqual(
            len(registry["models"])
            * len(registry["profiles"])
            * len(registry["runtimes"])
            * len(registry["lifecycles"]),
            60,
        )
        self.assertEqual(
            registry["controlRow"],
            "initial-exec.host-context-entry.glibc.current-thread",
        )
        expected_promoted_rows = [
            "general-dynamic.host-context-entry.glibc.current-thread",
            "initial-exec.host-context-entry.glibc.current-thread",
            "local-dynamic.host-context-entry.glibc.current-thread",
            "tlsdesc.host-context-entry.glibc.current-thread",
        ]
        self.assertEqual(registry["promotedRows"], expected_promoted_rows)
        self.assertEqual(
            registry["sourceFixtures"],
            {
                "local-exec": "native/urprotect-runtime/build/host-context-tlsle-fixture.so",
                "initial-exec": "native/urprotect-runtime/build/host-context-tls-fixture.so",
                "local-dynamic": "native/urprotect-runtime/build/host-context-tlsld-fixture.so",
                "general-dynamic": "native/urprotect-runtime/build/host-context-tlsgd-fixture.so",
                "tlsdesc": "native/urprotect-runtime/build/host-context-tlsdesc-fixture.so",
            },
        )
        self.assertEqual(
            {
                tuple(row_id.split("."))
                for row_id in registry["promotedRows"]
            },
            {
                (model, "host-context-entry", "glibc", "current-thread")
                for model in ("initial-exec", "local-dynamic", "general-dynamic", "tlsdesc")
            },
        )

    def test_matrix_runner_and_checker_bind_independent_rows(self) -> None:
        runner = MATRIX_RUNNER.read_text(encoding="utf-8")
        checker = MATRIX_CHECKER.read_text(encoding="utf-8")
        for marker in (
            "model",
            "profile",
            "runtime",
            "lifecycle",
            "environment-unavailable",
            "not-applicable",
            "accepted-and-runs",
            "native-preflight.json",
            "SHA256SUMS",
            "controlRow",
        ):
            self.assertIn(marker, runner if marker != "controlRow" else runner + checker)
        self.assertIn("EXPECTED_ROW_COUNT = 60", checker)
        self.assertIn("require_outer_row_dispositions", checker)
        self.assertIn("runtime-failure rows:", checker)
        self.assertIn("is not closed", checker)
        self.assertIn("sourceFixture", checker)
        self.assertIn("sourceSha256", checker)
        self.assertIn("runtimeIdentity", runner)
        self.assertIn("verify_artifact_identity", checker)
        self.assertIn("behavioralOracleSha256", runner)
        self.assertIn("source-handoff.json", runner)
        self.assertIn("check_stage_tls_binding", checker)
        self.assertIn("--lifecycle", runner)
        self.assertIn("find_symbol_selector", runner)
        for fixture in (
            "host-context-tls-fixture.so",
            "host-context-tlsle-fixture.so",
            "host-context-tlsld-fixture.so",
            "host-context-tlsgd-fixture.so",
            "host-context-tlsdesc-fixture.so",
        ):
            self.assertIn(fixture, runner)

    def test_tls_wrapper_requires_explicit_identity_and_has_no_ie_defaults(self) -> None:
        wrapper = (ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh").read_text(encoding="utf-8")
        for field in ("unit", "source_file", "function_id", "model", "profile", "runtime", "lifecycle", "expected_entry_status", "producer_id"):
            self.assertIn(f"{field}=''", wrapper)
        for required in ("--model", "--runtime", "--profile", "--lifecycle", "--unit", "--source", "--function-id", "--producer-id", "--entry-status"):
            self.assertIn(required, wrapper)
        self.assertIn("source fixture does not belong to TLS model", wrapper)
        self.assertIn("function selector does not belong to TLS model", wrapper)
        self.assertNotIn("unit='tls.initial-exec", wrapper)
        self.assertIn("TLS enrichment requires explicit model/runtime/profile/lifecycle/unit", wrapper)

    def test_ci_tls_workflow_invocation_passes_the_complete_tuple(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        start = workflow.index("      - name: Run managed TLS initial-exec transformed-image evidence\n")
        end = workflow.find("\n      - name:", start + 1)
        step = workflow[start:] if end < 0 else workflow[start:end]
        run_marker = step.index("        run: |\n") + len("        run: |\n")
        run_lines = []
        for line in step[run_marker:].splitlines():
            if line.startswith("      - name:"):
                break
            run_lines.append(line[10:] if line.startswith("          ") else line)
        source = "\n".join(run_lines)
        command_lines = source.splitlines()
        call_index = next(i for i, line in enumerate(command_lines) if "./scripts/run-tls-host-context-rehydration-e2e.sh" in line)
        parts = []
        while call_index < len(command_lines):
            line = command_lines[call_index].strip()
            continues = line.endswith("\\")
            parts.append(line[:-1].rstrip() if continues else line)
            call_index += 1
            if not continues:
                break
        invocation = shlex.split(" ".join(parts))
        self.assertEqual(invocation, [
            "./scripts/run-tls-host-context-rehydration-e2e.sh",
            "--tier", "${tier}",
            "--unit", "tls.initial-exec.glibc.host-context-entry",
            "--model", "initial-exec",
            "--profile", "host-context-entry",
            "--runtime", "glibc",
            "--lifecycle", "current-thread",
            "--source", "$source_file",
            "--function-id", "$function_id",
            "--entry-status", "43",
            "--producer-id", "gcc-c-tls-initial-exec",
        ])
        self.assertIn("source_file=native/urprotect-runtime/build/host-context-tls-fixture.so", source)
        self.assertIn("readelf --syms -W", source)
        self.assertLess(source.index("make -C native/urprotect-runtime tls-fixture"), source.index("source_file="))
        self.assertLess(source.index("function_id=\"$(readelf"), source.index("./scripts/run-tls-host-context-rehydration-e2e.sh"))

    def test_non_ie_missing_inputs_and_wrong_selector_fail_before_publication(self) -> None:
        wrapper = ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh"
        with tempfile.TemporaryDirectory(prefix="tls-wrapper-negative-") as temporary:
            artifact_root = Path(temporary) / "out"
            environment = os.environ.copy()
            environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(artifact_root)
            missing = subprocess.run(
                ["bash", str(wrapper), "--tier", "release", "--model", "tlsdesc", "--profile", "host-context-entry", "--runtime", "glibc", "--lifecycle", "current-thread", "--entry-status", "43", "--producer-id", "gcc-aarch64-tlsdesc-fixture"],
                cwd=ROOT, env=environment, capture_output=True, text=True,
            )
            self.assertEqual(missing.returncode, 2)
            self.assertIn("missing required TLS identity input", missing.stderr)
            self.assertFalse(artifact_root.exists())
        fixture = ROOT / "native/urprotect-runtime/build/host-context-tlsdesc-fixture.so"
        if not fixture.is_file():
            self.skipTest("TLS descriptor fixture has not been built in this test environment")
        with tempfile.TemporaryDirectory(prefix="tls-selector-negative-") as temporary:
            artifact_root = Path(temporary) / "out"
            environment = os.environ.copy()
            environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(artifact_root)
            wrong_selector = subprocess.run(
                ["bash", str(wrapper), "--tier", "release", "--unit", "tlsdesc.host-context-entry.glibc.current-thread", "--model", "tlsdesc", "--profile", "host-context-entry", "--runtime", "glibc", "--lifecycle", "current-thread", "--source", str(fixture), "--function-id", "symtab:0", "--entry-status", "43", "--producer-id", "gcc-aarch64-tlsdesc-fixture"],
                cwd=ROOT, env=environment, capture_output=True, text=True,
            )
            self.assertFalse(artifact_root.exists())
        self.assertEqual(wrong_selector.returncode, 2)
        self.assertIn("function selector does not belong", wrong_selector.stderr)
        ie_fixture = ROOT / "native/urprotect-runtime/build/host-context-tls-fixture.so"
        if not ie_fixture.is_file():
            self.skipTest("initial-exec fixture has not been built in this test environment")
        with tempfile.TemporaryDirectory(prefix="tls-source-owner-negative-") as temporary:
            artifact_root = Path(temporary) / "out"
            environment = os.environ.copy()
            environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(artifact_root)
            wrong_source = subprocess.run(
                ["bash", str(wrapper), "--tier", "release", "--unit", "tlsdesc.host-context-entry.glibc.current-thread", "--model", "tlsdesc", "--profile", "host-context-entry", "--runtime", "glibc", "--lifecycle", "current-thread", "--source", str(ie_fixture), "--function-id", "dynsym:0", "--entry-status", "43", "--producer-id", "gcc-aarch64-tlsdesc-fixture"],
                cwd=ROOT, env=environment, capture_output=True, text=True,
            )
            self.assertEqual(wrong_source.returncode, 2)
            self.assertIn("source fixture does not belong", wrong_source.stderr)
            self.assertFalse(artifact_root.exists())

    def test_native_tls_metadata_has_nearest_negative_boundaries(self) -> None:
        native_test = (ROOT / "native/urprotect-runtime/host_context_tls_validation_test.c").read_text(encoding="utf-8")
        native_validation = (ROOT / "native/urprotect-runtime/host_image_validation.c").read_text(encoding="utf-8")
        for marker in (
            "absolute-VA STT_TLS value",
            "STT_TLS extent beyond PT_TLS",
            "TLS module-id PT_TLS requirement",
            "non-dependency vn_file",
            "duplicate libc dependency with loader vn_file",
        ):
            self.assertIn(marker, native_test)
        self.assertIn("STT_TLS st_value is a TLS-block-relative", native_validation)
        self.assertNotIn("urp_tls_relative_value", native_validation)

    def test_prerequisite_probe_covers_all_android_tags_and_pt_tls_cases(self) -> None:
        runner = PREREQ_RUNNER.read_text(encoding="utf-8")
        checker = PREREQ_CHECKER.read_text(encoding="utf-8")
        for marker in (
            "DT_ANDROID_REL",
            "DT_ANDROID_RELSZ",
            "DT_ANDROID_RELA",
            "DT_ANDROID_RELASZ",
            "DT_ANDROID_RELR",
            "DT_ANDROID_RELRCOUNT",
            "DT_ANDROID_RELRSZ",
            "DT_ANDROID_RELRENT",
            "tls-executable",
            "owner-read-only",
            "tls-empty-memory",
            "filesz-exceeds-memsz",
            "non-power-two-alignment",
            "SHA256SUMS",
        ):
            self.assertIn(marker, runner)
        self.assertIn("exactly eight rows", checker)
        self.assertIn("six bounded cases", checker)

    def test_ci_and_regression_matrix_reference_tls_producers(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        regression = (ROOT / "tests/regression-matrix.json").read_text(encoding="utf-8")
        for marker in (
            "run-tls-prerequisite-probes.py",
            "check-tls-prerequisite-evidence.py",
            "run-tls-runtime-matrix.py",
            "check-tls-runtime-matrix-evidence.py",
            ".artifacts/tls-runtime/",
            ".artifacts/tls-prerequisites/",
        ):
            self.assertIn(marker, workflow)
            self.assertIn(marker, regression)
        self.assertIn("Build native launcher for path-preserving TLS outer rows", workflow)
        self.assertIn("launcher check-elf test", workflow)
        self.assertIn("TLS_OUTER_NATIVE_LAUNCHER_PATH", workflow)


if __name__ == "__main__":
    unittest.main()
