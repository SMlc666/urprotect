#!/usr/bin/env python3
"""Validate the closed transformed TLS model/profile/runtime/lifecycle matrix."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from real_sample_schema import ISOLATION_PROTOCOL_VERSION, validate_isolation_result
from tls_runtime_identity import verify_artifact_identity

DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAX_RECORD_BYTES = 1024 * 1024
MAX_STREAM_BYTES = 1024 * 1024
MODELS = (
    "local-exec",
    "initial-exec",
    "local-dynamic",
    "general-dynamic",
    "tlsdesc",
)
PROFILES = ("outer-execveat", "host-context-entry")
RUNTIMES = ("glibc", "musl", "bionic")
LIFECYCLES = ("current-thread", "registered-worker")
EXPECTED_ROW_COUNT = 60
EXPECTED_OPEN_ROW_COUNT = 35
OUTER_WORKER_REASON = "outer-execveat has no registered HostContext worker lifecycle"
PROFILE_INAPPLICABILITY_FILE = "profile-inapplicability.json"
SOURCE_FIXTURES = {
    "local-exec": "native/urprotect-runtime/build/host-context-tlsle-fixture.so",
    "initial-exec": "native/urprotect-runtime/build/host-context-tls-fixture.so",
    "local-dynamic": "native/urprotect-runtime/build/host-context-tlsld-fixture.so",
    "general-dynamic": "native/urprotect-runtime/build/host-context-tlsgd-fixture.so",
    "tlsdesc": "native/urprotect-runtime/build/host-context-tlsdesc-fixture.so",
}
OUTER_SOURCE_FIXTURES = {
    "local-exec": "native/urprotect-runtime/build/tls-outer-local-exec-fixture",
    "initial-exec": "native/urprotect-runtime/build/tls-outer-initial-exec-fixture",
    "local-dynamic": "native/urprotect-runtime/build/tls-outer-local-dynamic-fixture",
    "general-dynamic": "native/urprotect-runtime/build/tls-outer-general-dynamic-fixture",
    "tlsdesc": "native/urprotect-runtime/build/tls-outer-tlsdesc-fixture",
}
OUTER_PATH_FIXTURE = "native/urprotect-runtime/build/libtls-outer-path-provider.so"
OUTER_ACCEPTED_ARTIFACT_NAMES = frozenset({
    "source-image.bin", "protected-image.bin", "native-image.bin", "pt-tls-template.bin",
    "path-provider.so", "outer-profile-invocation.json", "outer-model.json", "outer-pack.json",
    "outer-pack-invocation.json", "outer-wrapper.bin", "outer-launcher", "outer-baseline.stdout",
    "outer-baseline.stderr", "outer-target.stdout", "outer-target.stderr",
    "outer-baseline-isolation.json", "outer-target-isolation.json", "outer-behavior-comparison.json",
    "outer-behavioral-oracle.json", "child-checker-results.json", "outer-isolation-probe.json",
    "outer-isolation-probe.stdout", "outer-isolation-probe.stderr", "native-preflight.json",
    "managed-semantic-gate.txt",
})
PROMOTED_ROWS = (
    "general-dynamic.host-context-entry.glibc.current-thread",
    "initial-exec.host-context-entry.glibc.current-thread",
    "local-dynamic.host-context-entry.glibc.current-thread",
    "tlsdesc.host-context-entry.glibc.current-thread",
)
OUTER_CURRENT_THREAD_ROWS = tuple(
    f"{model}.outer-execveat.glibc.current-thread" for model in MODELS
)
HOST_CONTEXT_RUNTIME_FAILURE_ROWS = ("local-exec.host-context-entry.glibc.current-thread",)
ACCEPTED_ROWS = (
    *PROMOTED_ROWS,
    *OUTER_CURRENT_THREAD_ROWS,
    *HOST_CONTEXT_RUNTIME_FAILURE_ROWS,
)
RESULTS = (
    "accepted-and-runs",
    "environment-unavailable",
    "runtime-failure",
    "not-applicable",
)
ROW_FIELDS = {
    "schemaVersion",
    "rowId",
    "model",
    "sourceFixture",
    "profile",
    "runtime",
    "lifecycle",
    "result",
    "reason",
    "managedStatus",
    "loaderStatus",
    "toolchainIdentity",
    "loaderIdentity",
    "sourceSha256",
    "protectedSha256",
    "nativeSha256",
    "expectedEntryStatus",
    "runtimeVersion",
    "runtimeIdentitySha256",
    "libcPath",
    "libcSha256",
    "loaderPath",
    "loaderSha256",
    "behavioralOracleSha256",
    "behaviorComparisonSha256",
    "ptTls",
    "perThread",
    "zeroFill",
    "lifecycleOrder",
    "firstFailureStage",
    "publicationResult",
    "rollbackResult",
    "evidencePaths",
}


def fail(message: str) -> None:
    raise SystemExit(message)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def safe_path(root: Path, value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value or "\\" in value:
        fail(f"{label} is not a safe relative path")
    candidate = root / value
    if candidate.is_symlink():
        fail(f"{label} is not a retained regular file")
    path = candidate.resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError:
        fail(f"{label} escapes evidence root")
    if not path.is_file():
        fail(f"{label} is not a retained regular file")
    return path


def require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        fail(f"{label} is not a normalized SHA-256 digest")
    return value


def check_closed_manifest(root: Path) -> None:
    manifest = root / "SHA256SUMS"
    if not manifest.is_file() or manifest.is_symlink():
        fail("TLS runtime evidence SHA256SUMS is missing")
    entries: dict[str, str] = {}
    for line_number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        parts = line.split("  ", 1)
        if len(parts) != 2 or not DIGEST.fullmatch(parts[0]):
            fail(f"invalid TLS SHA256SUMS entry at line {line_number}")
        relative = parts[1]
        path = Path(relative)
        if path.is_absolute() or "\\" in relative or ".." in path.parts:
            fail(f"TLS SHA256SUMS path escapes the evidence root: {relative}")
        target = root / path
        if target.is_symlink() or not target.is_file():
            fail(f"TLS SHA256SUMS path is missing or special: {relative}")
        if relative in entries or digest(target) != parts[0]:
            fail(f"TLS SHA256SUMS digest mismatch or duplicate: {relative}")
        entries[relative] = parts[0]
    files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path != manifest
    }
    if files != set(entries):
        fail(f"TLS SHA256SUMS is not closed (missing={sorted(files - set(entries))}, extra={sorted(set(entries) - files)})")


def expected_rows(registry: dict[str, Any]) -> dict[str, tuple[str, str, str, str]]:
    dimensions = {
        "models": MODELS,
        "profiles": PROFILES,
        "runtimes": RUNTIMES,
        "lifecycles": LIFECYCLES,
    }
    for name, expected_values in dimensions.items():
        values = registry.get(name)
        if not isinstance(values, list) or tuple(values) != expected_values:
            fail(f"TLS runtime registry {name} do not match the bounded matrix contract")
    rows = {
        f"{model}.{profile}.{runtime}.{lifecycle}": (model, profile, runtime, lifecycle)
        for model in registry["models"]
        for profile in registry["profiles"]
        for runtime in registry["runtimes"]
        for lifecycle in registry["lifecycles"]
    }
    if len(rows) != EXPECTED_ROW_COUNT:
        fail(f"TLS runtime registry must enumerate exactly {EXPECTED_ROW_COUNT} unique rows")
    return rows


def require_outer_row_dispositions(accepted_outer: set[str], unavailable_outer: set[str]) -> None:
    failed_outer = set(OUTER_CURRENT_THREAD_ROWS) - accepted_outer - unavailable_outer
    if accepted_outer & unavailable_outer or accepted_outer | unavailable_outer != set(OUTER_CURRENT_THREAD_ROWS):
        fail(
            "TLS outer current-thread rows require accepted evidence or exact namespace denial; "
            f"runtime-failure rows: {sorted(failed_outer)}"
        )


def read_json_bounded(path: Path, label: str) -> dict[str, Any]:
    if path.stat().st_size > MAX_RECORD_BYTES:
        fail(f"{label} exceeds its bounded JSON size")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"{label} is invalid JSON: {error}")
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value


def _entry_process_status(entry_status: int) -> int:
    return 1 if entry_status < 0 else 255 if entry_status > 255 else entry_status


def check_behavioral_oracle(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
) -> None:
    row_id = row["rowId"]
    required = {
        "source-handoff.json",
        "handoff.json",
        "behavior-comparison.json",
        "behavioral-oracle.json",
        "baseline.stdout",
        "baseline.stderr",
        "target.stdout",
        "target.stderr",
    }
    missing = sorted(required - set(by_name))
    if missing:
        fail(f"{row_id}: behavioral oracle inputs are missing: {missing}")
    source_handoff_path = by_name["source-handoff.json"]
    target_handoff_path = by_name["handoff.json"]
    comparison_path = by_name["behavior-comparison.json"]
    oracle_path = by_name["behavioral-oracle.json"]
    source_handoff = read_json_bounded(source_handoff_path, f"{row_id}.source-handoff")
    target_handoff = read_json_bounded(target_handoff_path, f"{row_id}.target-handoff")
    comparison = read_json_bounded(comparison_path, f"{row_id}.behavior-comparison")
    oracle = read_json_bounded(oracle_path, f"{row_id}.behavioral-oracle")
    streams = {
        name: by_name[name].read_bytes()
        for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr")
    }
    if any(len(data) > MAX_STREAM_BYTES for data in streams.values()):
        fail(f"{row_id}: retained baseline/target stream exceeds its bound")

    for name, record, expected_hash in (
        ("source", source_handoff, row["sourceSha256"]),
        ("target", target_handoff, row["nativeSha256"]),
    ):
        if (
            record.get("schemaVersion") != 1
            or record.get("stage") != "host-context-handoff"
            or record.get("status") != "passed"
            or record.get("loaderId") != "host-context.sealed-memfd.dlopen"
            or record.get("nativeImageSha256") != expected_hash
            or record.get("entrySymbol") != "urp_entry"
            or not isinstance(record.get("entryStatus"), int)
            or isinstance(record.get("entryStatus"), bool)
            or record.get("releaseStatus") != "passed"
            or record.get("releaseOrder") != "entry-dispatch-before-release-image"
            or record.get("firstFailureStage") is not None
            or type(record.get("processStatus")) is not int
            or not 0 <= record["processStatus"] <= 255
            or record["processStatus"] != _entry_process_status(record["entryStatus"])
        ):
            fail(f"{row_id}: {name} handoff lacks measured process/entry/release evidence")

    source_handoff_sha = digest(source_handoff_path)
    target_handoff_sha = digest(target_handoff_path)
    baseline_stdout_sha = hashlib.sha256(streams["baseline.stdout"]).hexdigest()
    baseline_stderr_sha = hashlib.sha256(streams["baseline.stderr"]).hexdigest()
    target_stdout_sha = hashlib.sha256(streams["target.stdout"]).hexdigest()
    target_stderr_sha = hashlib.sha256(streams["target.stderr"]).hexdigest()
    source_process = source_handoff["processStatus"]
    target_process = target_handoff["processStatus"]
    source_entry = source_handoff["entryStatus"]
    target_entry = target_handoff["entryStatus"]
    expected_entry = row.get("expectedEntryStatus")
    if type(expected_entry) is not int or not 0 <= expected_entry <= 255 or source_entry != expected_entry or target_entry != expected_entry:
        fail(f"{row_id}: observed entry statuses do not match the row-specific expected nonzero semantics")
    status_equal = (
        source_handoff["status"] == target_handoff["status"]
        and source_process == target_process
        and source_entry == target_entry
        and source_handoff["releaseStatus"] == target_handoff["releaseStatus"]
    )
    stdout_equal = streams["baseline.stdout"] == streams["target.stdout"]
    stderr_equal = streams["baseline.stderr"] == streams["target.stderr"]
    observed = {
        "schemaVersion": 1,
        "unitId": row_id,
        "oracleId": "fixture.host-context-entry.v1",
        "sourceSha256": row["sourceSha256"],
        "protectedSha256": row["protectedSha256"],
        "nativeImageSha256": row["nativeSha256"],
        "sourceHandoffSha256": source_handoff_sha,
        "targetHandoffSha256": target_handoff_sha,
        "sourceProcessStatus": source_process,
        "targetProcessStatus": target_process,
        "sourceEntryStatus": source_entry,
        "targetEntryStatus": target_entry,
        "sourceReleaseStatus": source_handoff["releaseStatus"],
        "targetReleaseStatus": target_handoff["releaseStatus"],
        "baselineStdoutSha256": baseline_stdout_sha,
        "baselineStderrSha256": baseline_stderr_sha,
        "targetStdoutSha256": target_stdout_sha,
        "targetStderrSha256": target_stderr_sha,
        "statusEqual": status_equal,
        "stdoutEqual": stdout_equal,
        "stderrEqual": stderr_equal,
    }
    if comparison != observed:
        fail(f"{row_id}: behavioral comparison does not match recomputed retained observations")
    comparison_sha = digest(comparison_path)
    if row.get("behaviorComparisonSha256") != comparison_sha:
        fail(f"{row_id}: matrix behavior comparison digest mismatch")
    expected_oracle = {
        **observed,
        "stage": "behavioral-oracle",
        "status": "passed" if status_equal and stdout_equal and stderr_equal else "failed",
        "comparisonSha256": comparison_sha,
        "baselineStatus": source_process,
        "targetStatus": target_process,
        "entryStatus": target_entry,
        "expectedEntryStatus": expected_entry,
        "firstFailureStage": None if status_equal and stdout_equal and stderr_equal else "behavioral-oracle",
    }
    if oracle != expected_oracle:
        fail(f"{row_id}: behavioral oracle is not derived from measured handoff/stream evidence")
    if row.get("behavioralOracleSha256") != digest(oracle_path):
        fail(f"{row_id}: matrix behavioral oracle digest mismatch")
    if oracle["status"] != "passed":
        fail(f"{row_id}: accepted row has a failing source-vs-transformed oracle")


def check_stage_tls_binding(
    stage_record: dict[str, Any],
    row: dict[str, Any],
    runtime_identity: dict[str, Any],
) -> dict[str, Any]:
    row_id = row["rowId"]
    profile = row["profile"]
    stage_tls = stage_record.get("tlsEvidence")
    if not isinstance(stage_tls, dict):
        fail(f"{row_id}: accepted stage lacks bound tlsEvidence")
    if (
        stage_record.get("profile") != profile
        or stage_tls.get("model") != row["model"]
        or stage_tls.get("runtime") != row["runtime"]
        or stage_tls.get("profile") != profile
        or stage_tls.get("lifecycle") != row["lifecycle"]
        or stage_tls.get("sourceSha256") != row["sourceSha256"]
        or stage_tls.get("artifactSha256") != row["protectedSha256"]
        or stage_tls.get("transformedSha256") != row["protectedSha256"]
        or stage_tls.get("nativeImageSha256") != row["nativeSha256"]
        or stage_tls.get("runtimeIdentitySha256") != row["runtimeIdentitySha256"]
        or stage_tls.get("expectedEntryStatus") != row["expectedEntryStatus"]
        or stage_tls.get("runtimeIdentity") != runtime_identity
        or stage_tls.get("sourcePath") != "source-image.bin"
        or stage_tls.get("artifactPath") != "protected-image.bin"
        or stage_tls.get("nativeImagePath") != "native-image.bin"
        or stage_tls.get("zeroFill") != row["zeroFill"]
        or stage_tls.get("perThread") != row["perThread"]
    ):
        fail(f"{row_id}: nested stage TLS model/runtime/profile/lifecycle/hash binding differs from the row")
    return stage_tls


def check_pt_tls(root: Path, value: Any, row_id: str) -> None:
    if not isinstance(value, dict):
        fail(f"{row_id}: ptTls is not an object")
    required = {
        "templatePath",
        "templateSha256",
        "fileSize",
        "memorySize",
        "zeroFillSize",
        "alignment",
        "owningLoad",
    }
    if set(value) != required:
        fail(f"{row_id}: ptTls fields do not match the bounded contract")
    template = safe_path(root, value["templatePath"], f"{row_id}.ptTls.templatePath")
    if require_digest(value["templateSha256"], f"{row_id}.ptTls.templateSha256") != digest(template):
        fail(f"{row_id}: PT_TLS template hash mismatch")
    numbers = ("fileSize", "memorySize", "zeroFillSize", "alignment", "owningLoad")
    for field in numbers:
        if type(value[field]) is not int or value[field] < 0:
            fail(f"{row_id}: PT_TLS {field} is outside its bound")
    if template.stat().st_size != value["fileSize"]:
        fail(f"{row_id}: PT_TLS template size mismatch")
    if value["fileSize"] > value["memorySize"]:
        fail(f"{row_id}: PT_TLS file size exceeds memory size")
    if value["memorySize"] - value["fileSize"] != value["zeroFillSize"]:
        fail(f"{row_id}: PT_TLS zero-fill mismatch")
    if value["alignment"] == 0 or value["alignment"] & (value["alignment"] - 1):
        fail(f"{row_id}: PT_TLS alignment is not a positive power of two")


def check_profile_inapplicability(
    root: Path,
    row: dict[str, Any],
    evidence_paths: list[Path],
    registry: dict[str, Any],
) -> None:
    """Only the outer-execveat registered-worker profile rule can close an N/A row."""
    policy = registry.get("policy")
    if (
        not isinstance(policy, dict)
        or policy.get("outerRegisteredWorker") != "not-applicable"
        or policy.get("outerRegisteredWorkerReason") != OUTER_WORKER_REASON
    ):
        fail("TLS registry lacks the explicit outer registered-worker profile decision")

    row_id = row["rowId"]
    profile_paths = [path for path in evidence_paths if path.name == PROFILE_INAPPLICABILITY_FILE]
    is_outer_worker = row["profile"] == "outer-execveat" and row["lifecycle"] == "registered-worker"
    if not is_outer_worker:
        if profile_paths or row["reason"] == OUTER_WORKER_REASON:
            fail(f"{row_id}: profile-inapplicability evidence cannot be relabelled to another tuple")
        return

    if (
        row["result"] != "not-applicable"
        or row["reason"] != OUTER_WORKER_REASON
        or row["firstFailureStage"] != "scope"
        or row["publicationResult"] != "not-published"
        or row["protectedSha256"] is not None
        or row["nativeSha256"] is not None
        or row["perThread"] != "not-run"
        or row["zeroFill"] != "not-run"
    ):
        fail(f"{row_id}: outer worker row lacks its non-executed profile-inapplicable result")
    if len(profile_paths) != 1:
        fail(f"{row_id}: profile-inapplicability evidence must be retained exactly once")
    expected_path = root / row_id / PROFILE_INAPPLICABILITY_FILE
    if profile_paths[0] != expected_path.resolve():
        fail(f"{row_id}: profile-inapplicability evidence path is not bound to this row")
    evidence = read_json_bounded(profile_paths[0], f"{row_id}.profile-inapplicability")
    expected_evidence = {
        "schemaVersion": 1,
        "kind": "tls-profile-inapplicability",
        "policyKey": "outerRegisteredWorker",
        "rowId": row_id,
        "model": row["model"],
        "profile": row["profile"],
        "runtime": row["runtime"],
        "lifecycle": row["lifecycle"],
        "result": "not-applicable",
        "reason": OUTER_WORKER_REASON,
    }
    if evidence != expected_evidence:
        fail(f"{row_id}: profile-inapplicability evidence does not bind this exact tuple and policy")


def _outer_tls_template(source: Path, template: Path, row: dict[str, Any]) -> None:
    data = source.read_bytes()
    if len(data) > 128 * 1024 * 1024 or data[:6] != b"\x7fELF\x02\x01":
        fail(f"{row['rowId']}: outer source is not a bounded ELF64 little-endian image")
    phoff = int.from_bytes(data[32:40], "little")
    phentsize = int.from_bytes(data[54:56], "little")
    phnum = int.from_bytes(data[56:58], "little")
    if phentsize != 56 or phnum == 0 or phnum > 4096 or phoff > len(data) or phnum * phentsize > len(data) - phoff:
        fail(f"{row['rowId']}: outer source program headers are outside the bounded contract")
    tls = None
    loads: list[tuple[int, int, int, int, int]] = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        p_type = int.from_bytes(data[offset:offset + 4], "little")
        p_offset = int.from_bytes(data[offset + 8:offset + 16], "little")
        p_vaddr = int.from_bytes(data[offset + 16:offset + 24], "little")
        p_filesz = int.from_bytes(data[offset + 32:offset + 40], "little")
        p_memsz = int.from_bytes(data[offset + 40:offset + 48], "little")
        p_align = int.from_bytes(data[offset + 48:offset + 56], "little")
        if p_type == 1:
            loads.append((index, p_offset, p_vaddr, p_filesz, p_memsz))
        elif p_type == 7:
            if tls is not None:
                fail(f"{row['rowId']}: outer source has duplicate PT_TLS")
            tls = (index, p_offset, p_vaddr, p_filesz, p_memsz, p_align)
    if tls is None:
        fail(f"{row['rowId']}: outer source has no PT_TLS")
    index, p_offset, p_vaddr, p_filesz, p_memsz, p_align = tls
    if p_filesz > p_memsz or p_offset > len(data) or p_filesz > len(data) - p_offset:
        fail(f"{row['rowId']}: outer source PT_TLS range is invalid")
    owners = []
    for load_index, load_offset, load_vaddr, load_filesz, load_memsz in loads:
        if p_vaddr < load_vaddr or p_memsz > load_memsz or p_vaddr - load_vaddr > load_memsz - p_memsz:
            continue
        delta = p_vaddr - load_vaddr
        if p_filesz and (p_offset < load_offset or p_offset - load_offset != delta or p_filesz > load_filesz - delta):
            continue
        owners.append(load_index)
    expected = row["ptTls"]
    actual_template = data[p_offset:p_offset + p_filesz]
    if (
        len(owners) != 1
        or owners[0] != expected["owningLoad"]
        or index < 0
        or p_filesz != expected["fileSize"]
        or p_memsz != expected["memorySize"]
        or p_align != expected["alignment"]
        or actual_template != template.read_bytes()
    ):
        fail(f"{row['rowId']}: retained PT_TLS template facts differ from the actual outer source")


def check_outer_process_isolation_probe(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
    *,
    expected_status: str,
) -> None:
    row_id = row["rowId"]
    required = {
        "outer-isolation-probe.json",
        "outer-isolation-probe.stdout",
        "outer-isolation-probe.stderr",
    }
    if not required <= set(by_name):
        fail(f"{row_id}: outer process isolation probe evidence is incomplete")
    record = read_json_bounded(by_name["outer-isolation-probe.json"], f"{row_id}.outer-isolation-probe")
    expected_fields = {
        "schemaVersion", "kind", "rowId", "model", "profile", "runtime", "lifecycle",
        "stage", "status", "failureCode", "commandId", "command", "exitStatus",
        "stdoutPath", "stderrPath", "stdoutSha256", "stderrSha256", "diagnostic",
    }
    if set(record) != expected_fields:
        fail(f"{row_id}: outer process isolation probe fields differ from the bounded contract")
    if (
        record.get("schemaVersion") != 1
        or record.get("kind") != "tls-outer-execveat-environment-probe"
        or record.get("rowId") != row_id
        or record.get("model") != row["model"]
        or record.get("profile") != "outer-execveat"
        or record.get("runtime") != "glibc"
        or record.get("lifecycle") != "current-thread"
        or record.get("stage") != "outer-process-isolation-preflight"
        or record.get("status") != expected_status
        or record.get("commandId") != "bubblewrap.namespace-probe.v1"
        or record.get("stdoutPath") != f"{row_id}/outer-isolation-probe.stdout"
        or record.get("stderrPath") != f"{row_id}/outer-isolation-probe.stderr"
    ):
        fail(f"{row_id}: outer process isolation probe does not bind the exact tuple and stage")
    command = record.get("command")
    required_command_parts = ("-n", "--new-session", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--ro-bind", "/", "--", "/bin/true")
    if (
        not isinstance(command, list)
        or len(command) > 64
        or any(not isinstance(value, str) or len(value.encode()) > 512 for value in command)
        or not command
        or Path(command[0]).name != "sudo"
        or len(command) < 3
        or Path(command[2]).name != "bwrap"
        or any(part not in command for part in required_command_parts)
    ):
        fail(f"{row_id}: outer process isolation probe did not use the bounded root-mode namespace command")
    stdout = by_name["outer-isolation-probe.stdout"].read_bytes()
    stderr = by_name["outer-isolation-probe.stderr"].read_bytes()
    if len(stdout) > MAX_STREAM_BYTES or len(stderr) > MAX_STREAM_BYTES:
        fail(f"{row_id}: outer process isolation probe output exceeds its bound")
    if (
        type(record.get("exitStatus")) is not int
        or record.get("stdoutSha256") != hashlib.sha256(stdout).hexdigest()
        or record.get("stderrSha256") != hashlib.sha256(stderr).hexdigest()
        or record.get("diagnostic") != stderr.decode("utf-8", errors="replace")
    ):
        fail(f"{row_id}: outer process isolation probe status/streams are not hash-bound")
    if expected_status == "passed":
        if record["failureCode"] is not None or record["exitStatus"] != 0 or stdout or stderr:
            fail(f"{row_id}: successful outer process isolation probe has a failure observation")
        return
    if expected_status == "failed":
        if (
            record.get("failureCode") not in {"unexpected-probe-failure", "bubblewrap-missing", "root-credentials-missing"}
            or record["exitStatus"] == 0
        ):
            fail(f"{row_id}: failed outer process isolation probe lacks a bounded failure observation")
        return
    exact_denial = b"bwrap: Creating new namespace failed: Operation not permitted\n"
    if (
        record.get("failureCode") != "namespace-creation-denied"
        or record["exitStatus"] != 1
        or stdout != b""
        or stderr != exact_denial
    ):
        fail(f"{row_id}: environment-unavailable probe lacks an exact namespace creation denial")


def check_outer_profile_invocation(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
) -> None:
    row_id = row.get("rowId")
    required = {"outer-profile-invocation.json", "source-image.bin", "path-provider.so"}
    if not isinstance(row_id, str) or not required <= set(by_name):
        fail(f"{row_id}: outer profile invocation evidence is incomplete")
    invocation = read_json_bounded(
        by_name["outer-profile-invocation.json"], f"{row_id}.outer-profile-invocation"
    )
    expected_fields = {
        "schemaVersion", "kind", "rowId", "model", "profile", "runtime", "lifecycle",
        "sourcePath", "sourceFixture", "sourceSha256", "functionSymbol", "functionSelector",
        "expectedEntryStatus", "producerId", "pathProviderFixture", "pathProviderPath",
        "pathProviderSha256",
    }
    source = by_name["source-image.bin"]
    provider = by_name["path-provider.so"]
    model = row.get("model")
    expected_source = OUTER_SOURCE_FIXTURES.get(model)
    if (
        set(invocation) != expected_fields
        or model not in OUTER_SOURCE_FIXTURES
        or row_id != f"{model}.outer-execveat.glibc.current-thread"
        or invocation.get("schemaVersion") != 1
        or invocation.get("kind") != "tls-outer-execveat-profile-invocation"
        or invocation.get("rowId") != row_id
        or invocation.get("model") != model
        or invocation.get("profile") != "outer-execveat"
        or invocation.get("runtime") != "glibc"
        or invocation.get("lifecycle") != "current-thread"
        or invocation.get("sourcePath") != f"{row_id}/source-image.bin"
        or invocation.get("sourceFixture") != expected_source
        or invocation.get("sourceFixture") != row.get("sourceFixture")
        or invocation.get("sourceSha256") != row.get("sourceSha256")
        or digest(source) != row.get("sourceSha256")
        or invocation.get("functionSymbol") != "urp_entry"
        or invocation.get("expectedEntryStatus") != 43
        or invocation.get("producerId") != f"gcc-aarch64-tls-outer-{model}-fixture"
        or invocation.get("pathProviderFixture") != OUTER_PATH_FIXTURE
        or invocation.get("pathProviderPath") != f"{row_id}/path-provider.so"
        or invocation.get("pathProviderSha256") != digest(provider)
        or not re.fullmatch(r"dynsym:(0|[1-9][0-9]*)", str(invocation.get("functionSelector")))
    ):
        fail(f"{row_id}: outer profile invocation does not bind the exact model tuple and artifacts")
    try:
        symbols = subprocess.run(
            ["readelf", "--dyn-syms", "-W", str(source)],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        fail(f"{row_id}: could not independently inspect the outer profile selector: {error}")
    if symbols.returncode != 0:
        fail(f"{row_id}: could not independently inspect the outer profile selector")
    selectors = []
    for line in symbols.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[3] == "FUNC" and fields[-1] == "urp_entry" and fields[0].rstrip(":").isdecimal():
            selectors.append(f"dynsym:{fields[0].rstrip(':')}")
    if len(selectors) != 1 or invocation.get("functionSelector") != selectors[0]:
        fail(f"{row_id}: outer profile invocation lacks the exact urp_entry dynsym selector")


def check_outer_environment_unavailable(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
) -> None:
    row_id = row.get("rowId")
    if (
        not isinstance(row_id, str)
        or row_id not in OUTER_CURRENT_THREAD_ROWS
        or row.get("result") != "environment-unavailable"
        or row.get("profile") != "outer-execveat"
        or row.get("runtime") != "glibc"
        or row.get("lifecycle") != "current-thread"
        or row.get("firstFailureStage") != "environment"
        or row.get("expectedEntryStatus") is not None
        or row.get("protectedSha256") is not None
        or row.get("nativeSha256") is not None
        or row.get("perThread") != "not-run"
        or row.get("zeroFill") != "not-run"
        or row.get("publicationResult") != "not-published"
        or row.get("rollbackResult") != "not-applicable"
    ):
        fail("outer environment-unavailable row does not remain open without transformed observations")
    check_outer_profile_invocation(root, row, by_name)
    check_outer_process_isolation_probe(root, row, by_name, expected_status="environment-unavailable")
    probe = read_json_bounded(by_name["outer-isolation-probe.json"], f"{row_id}.outer-isolation-probe")
    if row.get("reason") != probe.get("diagnostic"):
        fail(f"{row_id}: environment-unavailable reason differs from the retained exact probe diagnostic")
    row_root = root / row_id
    if row_root.is_symlink() or not row_root.is_dir():
        fail(f"{row_id}: environment-unavailable outer row root is missing or unsafe")
    check_closed_manifest(row_root)


def check_outer_runtime_failure(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
    runtime_identity: dict[str, Any],
) -> None:
    row_id = row["rowId"]
    failure_path = by_name.get("row-failure.json")
    if failure_path is None:
        fail(f"{row_id}: outer runtime-failure lacks its terminal row record")
    failure = read_json_bounded(failure_path, f"{row_id}.row-failure")
    expected_fields = {
        "schemaVersion", "kind", "rowId", "model", "profile", "runtime", "lifecycle",
        "result", "firstFailureStage", "exceptionType", "exitStatus", "diagnostic",
        "probeRecord", "sourceSha256", "runtimeIdentitySha256", "retainedEvidence",
    }
    if (
        set(failure) != expected_fields
        or failure.get("schemaVersion") != 1
        or failure.get("kind") != "tls-runtime-row-failure"
        or failure.get("rowId") != row_id
        or failure.get("model") != row["model"]
        or failure.get("profile") != "outer-execveat"
        or failure.get("runtime") != "glibc"
        or failure.get("lifecycle") != "current-thread"
        or failure.get("result") != "runtime-failure"
        or not isinstance(failure.get("firstFailureStage"), str)
        or failure.get("firstFailureStage") in {"", "environment"}
        or not isinstance(failure.get("exceptionType"), str)
        or not failure["exceptionType"]
        or len(failure["exceptionType"].encode("utf-8")) > 128
        or (failure.get("exitStatus") is not None and type(failure.get("exitStatus")) is not int)
        or not isinstance(failure.get("diagnostic"), str)
        or not failure["diagnostic"]
        or len(failure["diagnostic"].encode("utf-8")) > 512
        or failure.get("sourceSha256") != row.get("sourceSha256")
        or failure.get("runtimeIdentitySha256") != runtime_identity.get("identitySha256")
        or row.get("result") != "runtime-failure"
        or row.get("firstFailureStage") != failure.get("firstFailureStage")
        or row.get("reason") != failure.get("diagnostic")
        or row.get("expectedEntryStatus") != 43
        or row.get("protectedSha256") is not None
        or row.get("nativeSha256") is not None
        or row.get("perThread") != "not-run"
        or row.get("zeroFill") != "not-run"
        or row.get("publicationResult") != "not-published"
        or row.get("rollbackResult") != "not-applicable"
    ):
        fail(f"{row_id}: outer runtime-failure terminal record is not tuple/status bound")

    retained = failure.get("retainedEvidence")
    if not isinstance(retained, list) or len(retained) > 32:
        fail(f"{row_id}: outer runtime-failure retained evidence is outside its bound")
    expected_retained = []
    failure_relative = f"{row_id}/row-failure.json"
    for relative in row["evidencePaths"]:
        if relative == failure_relative:
            continue
        path = safe_path(root, relative, f"{row_id}.row-failure.retainedEvidence")
        expected_retained.append({"path": relative, "sha256": digest(path)})
    expected_retained.sort(key=lambda item: item["path"])
    if retained != expected_retained or failure_relative not in row["evidencePaths"]:
        fail(f"{row_id}: outer runtime-failure record does not hash-bind its retained files")

    row_root = root / row_id
    if row_root.is_symlink() or not row_root.is_dir():
        fail(f"{row_id}: outer runtime-failure row root is missing or unsafe")
    check_closed_manifest(row_root)
    probe_names = {
        "outer-isolation-probe.json",
        "outer-isolation-probe.stdout",
        "outer-isolation-probe.stderr",
    }
    present_probe_names = probe_names & set(by_name)
    probe_binding = failure.get("probeRecord")
    probe_path = by_name.get("outer-isolation-probe.json")
    expected_probe_binding = None
    if probe_path is not None:
        expected_probe_binding = {
            "path": f"{row_id}/outer-isolation-probe.json",
            "sha256": digest(probe_path),
        }
    if probe_binding != expected_probe_binding:
        fail(f"{row_id}: terminal row record is not bound to its retained outer probe invocation")
    if present_probe_names and present_probe_names != probe_names:
        fail(f"{row_id}: terminal outer probe record and streams are incomplete")
    if present_probe_names:
        if not {"outer-profile-invocation.json", "source-image.bin", "path-provider.so"} <= set(by_name):
            fail(f"{row_id}: terminal outer failure lacks its exact profile invocation")
        check_outer_profile_invocation(root, row, by_name)
        probe = read_json_bounded(probe_path, f"{row_id}.outer-isolation-probe")
        stage = failure.get("firstFailureStage")
        if stage == "outer-process-isolation-preflight":
            expected_probe_status = "failed"
        elif stage == "outer-process-isolation-probe-record":
            expected_probe_status = probe.get("status")
            if expected_probe_status not in {"passed", "failed", "environment-unavailable"}:
                fail(f"{row_id}: terminal row record references an invalid outer probe status")
        else:
            expected_probe_status = "passed"
        check_outer_process_isolation_probe(
            root,
            row,
            by_name,
            expected_status=expected_probe_status,
        )
        if (
            stage == "outer-process-isolation-preflight"
            and failure.get("exitStatus") != probe.get("exitStatus")
        ):
            fail(f"{row_id}: terminal preflight status differs from its retained probe invocation")
        if stage == "outer-execveat-launcher":
            if (
                type(failure.get("exitStatus")) is not int
                or failure.get("exitStatus") == 0
                or not {"outer-runner.stdout", "outer-runner.stderr"} <= set(by_name)
            ):
                fail(f"{row_id}: outer launcher failure lost its nonzero status or retained streams")
    elif failure.get("firstFailureStage") in {
        "outer-process-isolation-preflight",
        "outer-process-isolation-probe-record",
    }:
        fail(f"{row_id}: outer probe failure stage lacks its retained invocation")


def check_accepted_row_runtime_failure(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
    runtime_identity: dict[str, Any],
) -> None:
    row_id = row["rowId"]
    if row_id not in (*PROMOTED_ROWS, *HOST_CONTEXT_RUNTIME_FAILURE_ROWS):
        fail(f"{row_id}: accepted-row terminal record is not registered for this tuple")
    failure_path = by_name.get("row-failure.json")
    if failure_path is None:
        fail(f"{row_id}: accepted-row runtime-failure lacks its terminal record")
    failure = read_json_bounded(failure_path, f"{row_id}.row-failure")
    expected_fields = {
        "schemaVersion", "kind", "rowId", "model", "profile", "runtime", "lifecycle",
        "result", "firstFailureStage", "exceptionType", "exitStatus", "diagnostic",
        "sourceSha256", "runtimeIdentitySha256", "retainedEvidence",
    }
    if (
        set(failure) != expected_fields
        or type(failure.get("schemaVersion")) is not int
        or failure.get("schemaVersion") != 1
        or failure.get("kind") != "tls-runtime-accepted-row-failure"
        or failure.get("rowId") != row_id
        or failure.get("model") != row.get("model")
        or failure.get("profile") != "host-context-entry"
        or failure.get("runtime") != "glibc"
        or failure.get("lifecycle") != "current-thread"
        or failure.get("result") != "runtime-failure"
        or failure.get("firstFailureStage") != "accepted-row-execution"
        or not isinstance(failure.get("exceptionType"), str)
        or not failure["exceptionType"]
        or len(failure["exceptionType"].encode("utf-8")) > 128
        or (failure.get("exitStatus") is not None and type(failure.get("exitStatus")) is not int)
        or not isinstance(failure.get("diagnostic"), str)
        or not failure["diagnostic"]
        or len(failure["diagnostic"].encode("utf-8")) > 512
        or failure.get("sourceSha256") != row.get("sourceSha256")
        or failure.get("runtimeIdentitySha256") != runtime_identity.get("identitySha256")
        or row.get("result") != "runtime-failure"
        or row.get("firstFailureStage") != "accepted-row-execution"
        or row.get("reason") != failure.get("diagnostic")
        or row.get("loaderStatus") != "runtime-failure"
        or row.get("expectedEntryStatus") != 43
        or row.get("protectedSha256") is not None
        or row.get("nativeSha256") is not None
        or row.get("perThread") != "not-run"
        or row.get("zeroFill") != "not-run"
        or row.get("publicationResult") != "not-published"
        or row.get("rollbackResult") != "not-applicable"
    ):
        fail(f"{row_id}: accepted-row terminal record is not tuple/status bound")

    evidence_paths = row.get("evidencePaths")
    failure_relative = f"{row_id}/row-failure.json"
    if (
        not isinstance(evidence_paths, list)
        or failure_relative not in evidence_paths
        or len(evidence_paths) > 32
        or any(not isinstance(relative, str) for relative in evidence_paths)
        or len(set(evidence_paths)) != len(evidence_paths)
        or any(
            not isinstance(relative, str)
            or Path(relative).is_absolute()
            or len(Path(relative).parts) != 2
            or Path(relative).parts[0] != row_id
            for relative in evidence_paths
        )
    ):
        fail(f"{row_id}: accepted-row terminal evidence is not row-local and unique")
    expected_retained = []
    for relative in evidence_paths:
        if relative == failure_relative:
            continue
        path = safe_path(root, relative, f"{row_id}.accepted-row.retainedEvidence")
        expected_retained.append({"path": relative, "sha256": digest(path)})
    expected_retained.sort(key=lambda item: item["path"])
    if failure.get("retainedEvidence") != expected_retained:
        fail(f"{row_id}: accepted-row terminal record does not hash-bind its retained files")
    row_root = root / row_id
    if row_root.is_symlink() or not row_root.is_dir():
        fail(f"{row_id}: accepted-row runtime-failure root is missing or unsafe")
    check_closed_manifest(row_root)


def check_outer_native_preflight(row: dict[str, Any], native: dict[str, Any]) -> None:
    row_id = row.get("rowId")
    if (
        row_id not in OUTER_CURRENT_THREAD_ROWS
        or row.get("sourceFixture") != OUTER_SOURCE_FIXTURES.get(row.get("model"))
        or native.get("processStatus") != 0
        or native.get("status") != -2
        or native.get("rowId") != row_id
        or native.get("sourceFixture") != row.get("sourceFixture")
        or native.get("sourceSha256") != row.get("sourceSha256")
        or native.get("probeProfile") != "host-context-entry"
        or native.get("probeApplicable") is not False
        or native.get("probeDisposition") != "not-applicable-to-outer-execveat"
    ):
        fail(f"{row_id}: HostContext validator result must not serve as outer-execveat evidence")


def check_outer_isolation_result(row_id: str, name: str, record: dict[str, Any]) -> dict[str, Any]:
    protocol_errors = validate_isolation_result(record)
    if protocol_errors:
        fail(f"{row_id}: {name} has an invalid isolation protocol: {'; '.join(protocol_errors)}")
    mode_selection = record.get("modeSelection")
    if (
        record.get("schemaVersion") != ISOLATION_PROTOCOL_VERSION
        or record.get("producer") != "run-isolated-real-sample.py"
        or not isinstance(mode_selection, dict)
        or mode_selection.get("requestedMode") != "auto"
        or mode_selection.get("mode") != "root"
        or mode_selection.get("criterion") != "root-capability-probe-passed"
        or record.get("attempted") is not True
        or record.get("readinessSeen") is not True
        or record.get("helperStatus") is not None
        or type(record.get("processStatus")) is not int
        or record.get("processStatus") != 0
        or record.get("targetStatus") != 0
    ):
        fail(f"{row_id}: {name} did not record the required root isolation mode and completed target")
    return record


def check_outer_accepted_evidence_paths(
    root: Path,
    row: dict[str, Any],
    evidence_paths: list[Path],
) -> dict[str, Path]:
    """Select only unique row-local artifacts and verify the row's closed manifest."""
    row_id = row["rowId"]
    selected: dict[str, Path] = {}
    for name in sorted(OUTER_ACCEPTED_ARTIFACT_NAMES):
        matches = [path for path in evidence_paths if path.name == name]
        if len(matches) != 1:
            fail(f"{row_id}: consumed outer artifact {name} has {len(matches)} copies")
        relative = matches[0].relative_to(root).as_posix()
        if relative != f"{row_id}/{name}":
            fail(f"{row_id}: {name} is not bound to its row-local path")
        selected[name] = matches[0]

    pt_tls = row.get("ptTls")
    if (
        not isinstance(pt_tls, dict)
        or pt_tls.get("templatePath") != f"{row_id}/pt-tls-template.bin"
    ):
        fail(f"{row_id}: ptTls.templatePath is not bound to its row-local path")

    row_manifest_relative = f"{row_id}/SHA256SUMS"
    row_manifests = [
        path for path in evidence_paths
        if path.relative_to(root).as_posix() == row_manifest_relative
    ]
    if len(row_manifests) != 1:
        fail(f"{row_id}: outer evidence must select exactly its top-level SHA256SUMS")
    row_root = root / row_id
    if row_root.is_symlink() or not row_root.is_dir():
        fail(f"{row_id}: outer evidence row root is missing or unsafe")
    check_closed_manifest(row_root)
    return selected


def check_outer_behavioral_oracle(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
) -> None:
    """Recompute outer-wrapper behavior without treating HostContext as its result."""
    row_id = row["rowId"]
    handoff_path = by_name.get("handoff.json")
    if handoff_path is not None:
        handoff = read_json_bounded(handoff_path, f"{row_id}.handoff")
        if handoff.get("stage") == "host-context-handoff":
            fail(f"{row_id}: HostContext handoff cannot serve as an outer-execveat result")

    missing = sorted(OUTER_ACCEPTED_ARTIFACT_NAMES - set(by_name))
    if missing:
        fail(f"{row_id}: outer-execveat evidence is missing: {missing}")
    check_outer_profile_invocation(root, row, by_name)
    model = read_json_bounded(by_name["outer-model.json"], f"{row_id}.outer-model")
    if (
        model.get("schemaVersion") != 1
        or model.get("kind") != "tls-outer-execveat-model"
        or model.get("rowId") != row_id
        or model.get("model") != row["model"]
        or model.get("profile") != "outer-execveat"
        or model.get("runtime") != "glibc"
        or model.get("lifecycle") != "current-thread"
        or model.get("entrySymbol") != "urp_entry"
        or model.get("pathProviderFixture") != OUTER_PATH_FIXTURE
        or model.get("expectedEntryStatus") != row["expectedEntryStatus"]
        or model.get("sourcePath") != f"{row_id}/source-image.bin"
        or model.get("sourceSha256") != row["sourceSha256"]
        or model.get("protectedPath") != f"{row_id}/protected-image.bin"
        or model.get("protectedSha256") != row["protectedSha256"]
        or model.get("nativeImagePath") != f"{row_id}/native-image.bin"
        or model.get("nativeImageSha256") != row["nativeSha256"]
    ):
        fail(f"{row_id}: outer model record does not bind the exact matrix tuple and artifacts")
    check_outer_process_isolation_probe(root, row, by_name, expected_status="passed")
    source = by_name["source-image.bin"]
    if digest(source) != row["sourceSha256"] or digest(by_name["protected-image.bin"]) != row["protectedSha256"]:
        fail(f"{row_id}: outer source/protected artifact hash mismatch")
    if digest(by_name["native-image.bin"]) != row["nativeSha256"]:
        fail(f"{row_id}: outer native image hash mismatch")
    _outer_tls_template(source, by_name["pt-tls-template.bin"], row)

    relocation_names = {
        "local-exec": "R_AARCH64_TLSLE_",
        "initial-exec": "R_AARCH64_TLSIE_",
        "local-dynamic": "R_AARCH64_TLSLD_",
        "general-dynamic": "R_AARCH64_TLSGD_",
        "tlsdesc": "R_AARCH64_TLSDESC",
    }
    relocations = subprocess.run(["readelf", "-rW", str(source)], capture_output=True, text=True, check=False)
    symbols = subprocess.run(["readelf", "--dyn-syms", "-W", str(source)], capture_output=True, text=True, check=False)
    dynamic = subprocess.run(["readelf", "-dW", str(source)], capture_output=True, text=True, check=False)
    if relocations.returncode or symbols.returncode or dynamic.returncode:
        fail(f"{row_id}: could not independently inspect outer TLS executable metadata")
    if relocation_names[row["model"]] not in relocations.stdout:
        fail(f"{row_id}: selected outer executable does not contain its declared TLS relocation family")
    selector_matches = []
    for line in symbols.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[3] == "FUNC" and fields[-1] == "urp_entry" and fields[0].rstrip(":").isdecimal():
            selector_matches.append(f"dynsym:{fields[0].rstrip(':')}")
    if len(selector_matches) != 1 or model.get("functionSelector") != selector_matches[0]:
        fail(f"{row_id}: outer source does not retain its unique exact urp_entry dynsym selector")
    if "libtls-outer-path-provider.so" not in dynamic.stdout or "(RUNPATH)" not in dynamic.stdout:
        fail(f"{row_id}: outer source does not retain its path-provider DT_NEEDED and RUNPATH")
    runpath_lines = [line for line in dynamic.stdout.splitlines() if "(RUNPATH)" in line]
    if len(runpath_lines) != 1 or model.get("pathProviderAbsolutePath") != str(
        Path(runpath_lines[0].split("[", 1)[1].split("]", 1)[0]) / "libtls-outer-path-provider.so"
    ):
        fail(f"{row_id}: outer source RUNPATH does not bind its retained path-provider location")
    provider_path = Path(model.get("pathProviderAbsolutePath", ""))
    if (
        not provider_path.is_absolute()
        or provider_path.is_symlink()
        or not provider_path.is_file()
        or digest(by_name["path-provider.so"]) != model.get("pathProviderSha256")
        or digest(provider_path) != model.get("pathProviderSha256")
    ):
        fail(f"{row_id}: source RUNPATH path provider differs from its retained dependency evidence")

    launcher = by_name["outer-launcher"]
    wrapper = by_name["outer-wrapper.bin"]
    launcher_sha = digest(launcher)
    wrapper_sha = digest(wrapper)
    if model.get("outerLauncherPath") != f"{row_id}/outer-launcher" or model.get("outerLauncherSha256") != launcher_sha:
        fail(f"{row_id}: retained outer native launcher hash/path mismatch")
    launcher_header = subprocess.run(["readelf", "-hW", str(launcher)], capture_output=True, text=True, check=False)
    launcher_dynamic = subprocess.run(["readelf", "-dW", str(launcher)], capture_output=True, text=True, check=False)
    if (
        launcher_header.returncode
        or "AArch64" not in launcher_header.stdout
        or launcher_dynamic.returncode
        or "NEEDED" in launcher_dynamic.stdout
        or b"URPROTECT-AARCH64-LAUNCHER-V3" not in launcher.read_bytes()
    ):
        fail(f"{row_id}: retained launcher is not the static AArch64 outer native launcher")

    invocation = read_json_bounded(by_name["outer-pack-invocation.json"], f"{row_id}.outer-pack-invocation")
    expected_argv = ["urprotect", "pack", "<NATIVE-IMAGE>", "--output", "<WRAPPER>", "--launcher", "<NATIVE-LAUNCHER>", "--profile", "outer-execveat", "--path-preserving"]
    if (
        invocation.get("schemaVersion") != 1
        or invocation.get("commandId") != "urprotect.pack"
        or invocation.get("argvTemplate") != expected_argv
        or invocation.get("dispatchProfile") != "outer-execveat"
        or invocation.get("pathPreserving") is not True
        or invocation.get("executionMode") != "outer-path-preserving"
        or invocation.get("exitStatus") != 0
        or invocation.get("nativeImageSha256") != row["nativeSha256"]
        or invocation.get("launcherSha256") != launcher_sha
        or invocation.get("wrapperSha256") != wrapper_sha
    ):
        fail(f"{row_id}: pack invocation is not bound to path-preserving outer-execveat inputs")
    report = read_json_bounded(by_name["outer-pack.json"], f"{row_id}.outer-pack")
    if (
        model.get("packReportPath") != f"{row_id}/outer-pack.json"
        or model.get("packReportSha256") != digest(by_name["outer-pack.json"])
        or report.get("schemaVersion") != 1
        or report.get("success") is not True
        or report.get("payload", {}).get("profile") != "outer-execveat"
        or report.get("payload", {}).get("launcherSha256") != launcher_sha
        or report.get("input", {}).get("sha256") != row["nativeSha256"]
        or report.get("output", {}).get("published") is not True
        or report.get("output", {}).get("sha256") != wrapper_sha
    ):
        fail(f"{row_id}: outer pack report does not bind the successful profile/launcher/output")
    if model.get("wrapperPath") != f"{row_id}/outer-wrapper.bin" or model.get("wrapperSha256") != wrapper_sha:
        fail(f"{row_id}: packed outer wrapper hash/path mismatch")

    def check_isolation(name: str) -> dict[str, Any]:
        record = read_json_bounded(by_name[name], f"{row_id}.{name}")
        return check_outer_isolation_result(row_id, name, record)

    baseline_result = check_isolation("outer-baseline-isolation.json")
    target_result = check_isolation("outer-target-isolation.json")
    if baseline_result.get("modeSelection") != target_result.get("modeSelection"):
        fail(f"{row_id}: baseline and target outer isolation mode decisions differ")
    streams = {
        name: by_name[name].read_bytes()
        for name in ("outer-baseline.stdout", "outer-baseline.stderr", "outer-target.stdout", "outer-target.stderr")
    }
    if any(len(value) > MAX_STREAM_BYTES for value in streams.values()):
        fail(f"{row_id}: outer baseline/target stream exceeds its evidence bound")
    comparison = {
        "schemaVersion": 1,
        "rowId": row_id,
        "oracleId": "fixture.outer-execveat.path-preserving.v1",
        "baselineStatus": baseline_result["targetStatus"],
        "targetStatus": target_result["targetStatus"],
        "baselineHelperStatus": baseline_result["helperStatus"],
        "targetHelperStatus": target_result["helperStatus"],
        "baselineStdoutSha256": hashlib.sha256(streams["outer-baseline.stdout"]).hexdigest(),
        "targetStdoutSha256": hashlib.sha256(streams["outer-target.stdout"]).hexdigest(),
        "baselineStderrSha256": hashlib.sha256(streams["outer-baseline.stderr"]).hexdigest(),
        "targetStderrSha256": hashlib.sha256(streams["outer-target.stderr"]).hexdigest(),
        "statusEqual": baseline_result["targetStatus"] == target_result["targetStatus"],
        "stdoutEqual": streams["outer-baseline.stdout"] == streams["outer-target.stdout"],
        "stderrEqual": streams["outer-baseline.stderr"] == streams["outer-target.stderr"],
        "expectedStatus": 0,
        "expectedStdout": "TLS:43\n",
        "expectedStderr": "",
    }
    comparison_path = by_name["outer-behavior-comparison.json"]
    canonical_comparison = (json.dumps(comparison, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if comparison != read_json_bounded(comparison_path, f"{row_id}.outer-behavior-comparison"):
        fail(f"{row_id}: outer behavior comparison differs from recomputed process observations")
    comparison_sha = digest(comparison_path)
    if comparison_sha != hashlib.sha256(canonical_comparison).hexdigest():
        fail(f"{row_id}: outer behavior comparison is not canonical")
    passed = (
        comparison["baselineStatus"] == 0
        and comparison["targetStatus"] == 0
        and comparison["baselineHelperStatus"] is None
        and comparison["targetHelperStatus"] is None
        and streams["outer-baseline.stdout"] == b"TLS:43\n"
        and streams["outer-target.stdout"] == b"TLS:43\n"
        and not streams["outer-baseline.stderr"]
        and not streams["outer-target.stderr"]
        and comparison["statusEqual"]
        and comparison["stdoutEqual"]
        and comparison["stderrEqual"]
    )
    oracle = {
        **comparison,
        "stage": "outer-behavioral-oracle",
        "status": "passed" if passed else "failed",
        "firstFailureStage": None if passed else "outer-behavioral-oracle",
        "comparisonSha256": comparison_sha,
    }
    oracle_path = by_name["outer-behavioral-oracle.json"]
    if read_json_bounded(oracle_path, f"{row_id}.outer-behavioral-oracle") != oracle or not passed:
        fail(f"{row_id}: outer source-versus-wrapper behavioral oracle did not pass")
    if row.get("behaviorComparisonSha256") != comparison_sha or row.get("behavioralOracleSha256") != digest(oracle_path):
        fail(f"{row_id}: matrix outer behavioral oracle digest mismatch")

    child_paths = (
        ("childRehydrationRoot", "childRehydrationManifestSha256"),
        ("childProtectedRoot", "childProtectedManifestSha256"),
        ("nearestNegativeRoot", "nearestNegativeManifestSha256"),
    )
    resolved_roots: dict[str, Path] = {}
    for root_field, hash_field in child_paths:
        relative = model.get(root_field)
        if not isinstance(relative, str) or not relative.startswith(f"{row_id}/"):
            fail(f"{row_id}: {root_field} is not row-local")
        candidate = root / relative
        if candidate.is_symlink() or not candidate.is_dir():
            fail(f"{row_id}: {root_field} is missing or unsafe")
        candidate = candidate.resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError:
            fail(f"{row_id}: {root_field} escapes the matrix root")
        check_closed_manifest(candidate)
        manifest_path = candidate / "SHA256SUMS"
        if digest(manifest_path) != model.get(hash_field):
            fail(f"{row_id}: {root_field} closed root hash differs from the outer model record")
        resolved_roots[root_field] = candidate

    child_checks_path = safe_path(root, model.get("childCheckerResultsPath"), f"{row_id}.childCheckerResultsPath")
    checks = read_json_bounded(child_checks_path, f"{row_id}.child-checker-results")
    expected_checks = {"schemaVersion": 1, "rowId": row_id, "protectedImageExitStatus": 0,
                       "rehydrationExitStatus": 0, "nearestNegativeExitStatus": 0}
    if checks != expected_checks or model.get("childCheckers") != {
        "protectedImage": 0, "rehydration": 0, "nearestNegative": 0,
    }:
        fail(f"{row_id}: retained independent child checker results are incomplete")

    matrix_document = read_json_bounded(root / "matrix.json", "TLS runtime matrix")
    tier = matrix_document.get("tier")
    if tier not in {"pr", "nightly", "release"}:
        fail(f"{row_id}: matrix tier is unavailable for independent child rechecks")
    checker_commands = (
        ("check-protected-image-evidence.py", resolved_roots["childProtectedRoot"], "protectedImage"),
        ("check-rehydration-evidence.py", resolved_roots["childRehydrationRoot"], "rehydration"),
        ("check-protected-image-evidence.py", resolved_roots["nearestNegativeRoot"], "nearestNegative"),
    )
    for checker_name, child_root, check_key in checker_commands:
        command = [sys.executable, str(Path(__file__).resolve().with_name(checker_name)), str(child_root),
                   "--tier", tier, "--runtime", "glibc", "--unit", child_root.name]
        if check_key == "rehydration":
            command.extend(["--sanitized-real-sample", "--source-sha256", row["sourceSha256"]])
        elif check_key == "nearestNegative":
            command.append("--expect-failure")
        checked = subprocess.run(command, capture_output=True, text=True, check=False)
        if checked.returncode != 0:
            fail(f"{row_id}: independent {checker_name} child recheck failed: {checked.stdout[-1024:]}{checked.stderr[-1024:]}")
    negative_root = resolved_roots["nearestNegativeRoot"]
    negative_stage = read_json_bounded(negative_root / "stage.json", f"{row_id}.nearest-negative-stage")
    negative_model = model.get("nearestNegative")
    command_record_path = negative_root / "producer-command.json"
    if (
        not isinstance(negative_model, dict)
        or negative_model.get("kind") != "wrong-dynsym-selector"
        or negative_model.get("functionSelector") != "dynsym:0"
        or negative_model.get("runnerExitStatus") == 0
        or negative_model.get("publication") != "not-published"
        or negative_stage.get("status") != "failed"
        or negative_stage.get("unitId") != negative_root.name
        or negative_stage.get("sourceSha256") != row["sourceSha256"]
        or (negative_root / "protected-image.bin").exists()
        or (negative_root / "protected-image.json").exists()
        or not command_record_path.is_file()
    ):
        fail(f"{row_id}: nearest wrong-selector negative lacks atomic no-publication evidence")
    command_record = read_json_bounded(command_record_path, f"{row_id}.nearest-negative-command")
    if not any("dynsym:0" in str(value) for value in command_record.get("argvTemplate", [])):
        fail(f"{row_id}: nearest negative did not retain the exact invalid function selector")


def check_host_context_independent_checker_results(row_id: str, results: dict[str, Any]) -> None:
    bounded_text_fields = (
        "protectedImageCheckerStdout", "protectedImageCheckerStderr",
        "rehydrationCheckerStdout", "rehydrationCheckerStderr",
    )
    if (
        results.get("schemaVersion") != 1
        or type(results.get("runnerStatus")) is not int
        or results["runnerStatus"] == 0
        or type(results.get("protectedImageCheckerStatus")) is not int
        or results["protectedImageCheckerStatus"] != 0
        or type(results.get("rehydrationCheckerStatus")) is not int
        or results["rehydrationCheckerStatus"] == 0
        or any(
            not isinstance(results.get(field), str)
            or len(results[field].encode("utf-8")) > 16384
            for field in bounded_text_fields
        )
        or "PASS protected-image evidence" not in results["protectedImageCheckerStdout"]
        or results["protectedImageCheckerStderr"]
        or results["rehydrationCheckerStdout"]
        or "entry statuses do not match" not in results["rehydrationCheckerStderr"]
    ):
        fail(f"{row_id}: Protected Image checker did not pass or rehydration failed for an unexpected reason")


def check_host_context_local_exec_runtime_failure(
    root: Path,
    row: dict[str, Any],
    by_name: dict[str, Path],
    runtime_identity: dict[str, Any],
) -> None:
    row_id = row["rowId"]
    required = {
        "stage.json", "rehydration.json", "handoff.json", "source-handoff.json",
        "baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr",
        "behavior-comparison.json", "behavioral-oracle.json", "nearest-negative.json",
        "nearest-negative.stdout", "nearest-negative.stderr", "independent-checker-results.json",
    }
    if not required <= set(by_name):
        fail(f"{row_id}: local-exec runtime-failure attempt is missing exact evidence")
    row_root = root / row_id
    check_closed_manifest(row_root)
    stage = read_json_bounded(by_name["stage.json"], f"{row_id}.stage")
    tls = stage.get("tlsEvidence")
    if not isinstance(tls, dict):
        fail(f"{row_id}: local-exec failure stage lacks tuple-bound TLS evidence")
    try:
        recorded_identity = verify_artifact_identity(tls.get("runtimeIdentity"))
    except (ValueError, TypeError) as error:
        fail(f"{row_id}: local-exec failure runtime identity is invalid: {error}")
    if (
        row_id not in HOST_CONTEXT_RUNTIME_FAILURE_ROWS
        or row.get("result") != "runtime-failure"
        or row.get("firstFailureStage") != "behavioral-oracle"
        or row.get("expectedEntryStatus") != 43
        or row.get("sourceFixture") != SOURCE_FIXTURES["local-exec"]
        or stage.get("status") != "passed"
        or stage.get("unitId") != row_id
        or stage.get("profile") != "host-context-entry"
        or stage.get("sourceSha256") != row.get("sourceSha256")
        or stage.get("artifactSha256") != row.get("protectedSha256")
        or tls.get("model") != "local-exec"
        or tls.get("profile") != "host-context-entry"
        or tls.get("runtime") != "glibc"
        or tls.get("lifecycle") != "current-thread"
        or tls.get("result") != "runtime-failure"
        or tls.get("expectedEntryStatus") != 43
        or tls.get("sourceSha256") != row.get("sourceSha256")
        or tls.get("transformedSha256") != row.get("protectedSha256")
        or tls.get("nativeImageSha256") != row.get("nativeSha256")
        or tls.get("runtimeIdentitySha256") != runtime_identity["identitySha256"]
        or recorded_identity != runtime_identity
        or row.get("loaderStatus") != "runtime-failure"
        or row.get("publicationResult") != "published"
        or row.get("perThread") != "observed"
    ):
        fail(f"{row_id}: local-exec failure is not bound to its own runtime tuple and artifacts")
    rehydration = read_json_bounded(by_name["rehydration.json"], f"{row_id}.rehydration")
    if rehydration.get("status") != "passed" or rehydration.get("unitId") != row_id or rehydration.get("nativeImageSha256") != row.get("nativeSha256"):
        fail(f"{row_id}: local-exec runtime failure does not retain successful Native Image rehydration")

    source_handoff = read_json_bounded(by_name["source-handoff.json"], f"{row_id}.source-handoff")
    target_handoff = read_json_bounded(by_name["handoff.json"], f"{row_id}.handoff")
    for label, handoff, expected_hash in (
        ("source", source_handoff, row["sourceSha256"]),
        ("target", target_handoff, row["nativeSha256"]),
    ):
        if (
            handoff.get("schemaVersion") != 1
            or handoff.get("stage") != "host-context-handoff"
            or handoff.get("status") != "passed"
            or handoff.get("loaderId") != "host-context.sealed-memfd.dlopen"
            or handoff.get("nativeImageSha256") != expected_hash
            or handoff.get("entrySymbol") != "urp_entry"
            or type(handoff.get("entryStatus")) is not int
            or type(handoff.get("processStatus")) is not int
            or handoff.get("processStatus") != _entry_process_status(handoff["entryStatus"])
            or handoff.get("releaseStatus") != "passed"
            or handoff.get("releaseOrder") != "entry-dispatch-before-release-image"
        ):
            fail(f"{row_id}: {label} HostContext execution is not status/hash bound")
    if source_handoff["entryStatus"] == 43 and target_handoff["entryStatus"] == 43:
        fail(f"{row_id}: runtime-failure label has no observed expected-status failure")

    streams = {name: by_name[name].read_bytes() for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr")}
    if any(len(value) > MAX_STREAM_BYTES for value in streams.values()):
        fail(f"{row_id}: local-exec baseline/target output exceeds its bound")
    status_equal = (
        source_handoff.get("status") == target_handoff.get("status") == "passed"
        and source_handoff["processStatus"] == target_handoff["processStatus"]
        and source_handoff["entryStatus"] == target_handoff["entryStatus"]
        and source_handoff.get("releaseStatus") == target_handoff.get("releaseStatus") == "passed"
    )
    comparison = {
        "schemaVersion": 1,
        "unitId": row_id,
        "oracleId": "fixture.host-context-entry.v1",
        "sourceSha256": row["sourceSha256"],
        "protectedSha256": row["protectedSha256"],
        "nativeImageSha256": row["nativeSha256"],
        "sourceHandoffSha256": digest(by_name["source-handoff.json"]),
        "targetHandoffSha256": digest(by_name["handoff.json"]),
        "sourceProcessStatus": source_handoff["processStatus"],
        "targetProcessStatus": target_handoff["processStatus"],
        "sourceEntryStatus": source_handoff["entryStatus"],
        "targetEntryStatus": target_handoff["entryStatus"],
        "sourceReleaseStatus": source_handoff.get("releaseStatus"),
        "targetReleaseStatus": target_handoff.get("releaseStatus"),
        "baselineStdoutSha256": hashlib.sha256(streams["baseline.stdout"]).hexdigest(),
        "baselineStderrSha256": hashlib.sha256(streams["baseline.stderr"]).hexdigest(),
        "targetStdoutSha256": hashlib.sha256(streams["target.stdout"]).hexdigest(),
        "targetStderrSha256": hashlib.sha256(streams["target.stderr"]).hexdigest(),
        "statusEqual": status_equal,
        "stdoutEqual": streams["baseline.stdout"] == streams["target.stdout"],
        "stderrEqual": streams["baseline.stderr"] == streams["target.stderr"],
    }
    observed_comparison = read_json_bounded(by_name["behavior-comparison.json"], f"{row_id}.behavior-comparison")
    if observed_comparison != comparison:
        fail(f"{row_id}: baseline/target comparison differs from recomputed local-exec observations")
    oracle = read_json_bounded(by_name["behavioral-oracle.json"], f"{row_id}.behavioral-oracle")
    all_equal = status_equal and comparison["stdoutEqual"] and comparison["stderrEqual"]
    expected_oracle = {
        **comparison,
        "stage": "behavioral-oracle",
        "status": "passed" if all_equal else "failed",
        "comparisonSha256": digest(by_name["behavior-comparison.json"]),
        "baselineStatus": source_handoff["processStatus"],
        "targetStatus": target_handoff["processStatus"],
        "entryStatus": target_handoff["entryStatus"],
        "expectedEntryStatus": 43,
        "firstFailureStage": None if all_equal else "behavioral-oracle",
    }
    if oracle != expected_oracle or all_equal:
        fail(f"{row_id}: local-exec runtime-failure oracle differs from observed behavior")

    negative = read_json_bounded(by_name["nearest-negative.json"], f"{row_id}.nearest-negative")
    negative_stderr = by_name["nearest-negative.stderr"].read_text(encoding="utf-8", errors="replace")
    if (
        negative != {
            "schemaVersion": 1,
            "kind": "tls-host-context-nearest-selector-negative",
            "rowId": row_id,
            "sourceSha256": row["sourceSha256"],
            "functionSelector": "dynsym:0",
            "exitStatus": 2,
            "diagnostic": negative_stderr,
            "publication": "not-published",
            "outputRootCreated": False,
        }
        or "function selector does not belong" not in negative_stderr
        or by_name["nearest-negative.stdout"].read_bytes()
    ):
        fail(f"{row_id}: nearest wrong-selector negative did not fail atomically before publication")
    checker_results = read_json_bounded(by_name["independent-checker-results.json"], f"{row_id}.independent-checker-results")
    check_host_context_independent_checker_results(row_id, checker_results)


def check_row(
    root: Path,
    row: dict[str, Any],
    expected: tuple[str, str, str, str],
    runtime_identity: dict[str, Any],
    registry: dict[str, Any],
) -> None:
    row_id = row.get("rowId")
    if not isinstance(row_id, str) or row_id not in expected_rows_cache:
        fail(f"unknown TLS matrix row: {row_id!r}")
    if set(row) != ROW_FIELDS:
        fail(f"{row_id}: row fields do not match the bounded contract")
    model, profile, runtime, lifecycle = expected
    if (row["model"], row["profile"], row["runtime"], row["lifecycle"]) != expected:
        fail(f"{row_id}: row identity does not match rowId")
    expected_source_fixture = (
        OUTER_SOURCE_FIXTURES[model]
        if profile == "outer-execveat"
        and row_id in OUTER_CURRENT_THREAD_ROWS
        else SOURCE_FIXTURES[model]
    )
    if row["sourceFixture"] != expected_source_fixture:
        fail(f"{row_id}: source fixture is not the declared model-specific fixture")
    if row["schemaVersion"] != 1 or row["result"] not in RESULTS:
        fail(f"{row_id}: unsupported schema or result")
    for field in ("reason", "managedStatus", "loaderStatus", "toolchainIdentity", "loaderIdentity", "lifecycleOrder", "publicationResult", "rollbackResult"):
        if not isinstance(row[field], str) or not row[field] or len(row[field].encode()) > 512:
            fail(f"{row_id}: {field} is outside its bound")
    if runtime == "glibc":
        for field, expected_value in (
            ("runtimeVersion", runtime_identity["version"]),
            ("runtimeIdentitySha256", runtime_identity["identitySha256"]),
            ("libcPath", runtime_identity["libcPath"]),
            ("libcSha256", runtime_identity["libcSha256"]),
            ("loaderPath", runtime_identity["loaderPath"]),
            ("loaderSha256", runtime_identity["loaderSha256"]),
        ):
            if row[field] != expected_value:
                fail(f"{row_id}: {field} does not bind the retained native glibc identity")
    elif any(row[field] is not None for field in ("runtimeVersion", "runtimeIdentitySha256", "libcPath", "libcSha256", "loaderPath", "loaderSha256")):
        fail(f"{row_id}: non-glibc row may not borrow the host glibc identity")
    if not isinstance(row["evidencePaths"], list) or not row["evidencePaths"] or len(row["evidencePaths"]) > 32:
        fail(f"{row_id}: evidencePaths is outside its bound")
    evidence_paths: list[Path] = []
    for index, value in enumerate(row["evidencePaths"]):
        evidence_paths.append(safe_path(root, value, f"{row_id}.evidencePaths[{index}]"))
    if len({path.relative_to(root) for path in evidence_paths}) != len(evidence_paths):
        fail(f"{row_id}: evidencePaths contains duplicates")
    by_name = {path.name: path for path in evidence_paths}
    outer_by_name = None
    if row["result"] == "accepted-and-runs" and profile == "outer-execveat":
        outer_by_name = check_outer_accepted_evidence_paths(root, row, evidence_paths)
    check_profile_inapplicability(root, row, evidence_paths, registry)
    source_paths = [path for path in evidence_paths if path.name == "source-image.bin"]
    if len(source_paths) != 1:
        fail(f"{row_id}: evidencePaths must include exactly one source-image.bin")
    source_path = outer_by_name["source-image.bin"] if outer_by_name is not None else source_paths[0]
    native_paths = [path for path in evidence_paths if path.name == "native-preflight.json"]
    if len(native_paths) != 1:
        fail(f"{row_id}: evidencePaths must include exactly one native-preflight.json")
    native_path = outer_by_name["native-preflight.json"] if outer_by_name is not None else native_paths[0]
    semantic_paths = [path for path in evidence_paths if path.name == "managed-semantic-gate.txt"]
    if len(semantic_paths) != 1:
        fail(f"{row_id}: managed semantic gate evidence is missing or failed")
    semantic_path = outer_by_name["managed-semantic-gate.txt"] if outer_by_name is not None else semantic_paths[0]
    if "Passed!" not in semantic_path.read_text(encoding="utf-8"):
        fail(f"{row_id}: managed semantic gate evidence is missing or failed")
    native = json.loads(native_path.read_text(encoding="utf-8"))
    require_digest(row["sourceSha256"], f"{row_id}.sourceSha256")
    if row["sourceSha256"] != digest(source_path):
        fail(f"{row_id}: source hash mismatch")
    if (
        native.get("processStatus") != 0
        or native.get("rowId") != row_id
        or native.get("sourceFixture") != row["sourceFixture"]
        or native.get("sourceSha256") != row["sourceSha256"]
    ):
        fail(f"{row_id}: native TLS preflight is not bound to this row's source fixture and hash")
    if row_id in OUTER_CURRENT_THREAD_ROWS:
        check_outer_native_preflight(row, native)
    elif native.get("status") != 0:
        fail(f"{row_id}: native TLS preflight is not bound to this row's source fixture and hash")
    for field in ("protectedSha256", "nativeSha256"):
        if row[field] is not None and (not isinstance(row[field], str) or not DIGEST.fullmatch(row[field])):
            fail(f"{row_id}: {field} is not null or a digest")
    if row["result"] == "accepted-and-runs" and profile == "outer-execveat":
        pt_tls = row.get("ptTls")
        if (
            not isinstance(pt_tls, dict)
            or pt_tls.get("templatePath") != f"{row_id}/pt-tls-template.bin"
        ):
            fail(f"{row_id}: ptTls.templatePath is not bound to its row-local path")
    check_pt_tls(root, row["ptTls"], row_id)
    for field in ("perThread", "zeroFill"):
        if row[field] not in {"observed", "not-run", "not-applicable"}:
            fail(f"{row_id}: {field} observation is unsupported")
    if not isinstance(row["lifecycleOrder"], str) or not row["lifecycleOrder"] or len(row["lifecycleOrder"].encode()) > 512:
        fail(f"{row_id}: lifecycleOrder is outside its bounded text contract")
    if row["result"] == "accepted-and-runs" and profile == "outer-execveat":
        if row["expectedEntryStatus"] != 43:
            fail(f"{row_id}: outer row lacks the exact expected selected-entry value")
        if row["protectedSha256"] is None or row["nativeSha256"] is None:
            fail(f"{row_id}: accepted outer row lacks protected/native hashes")
        if row["sourceSha256"] in {row["protectedSha256"], row["nativeSha256"]} or row["protectedSha256"] == row["nativeSha256"]:
            fail(f"{row_id}: accepted outer row aliases source/protected/native artifacts")
        if row["perThread"] != "observed":
            fail(f"{row_id}: accepted outer row lacks a current-thread observation")
        expected_zero_fill = "not-run" if row["ptTls"]["zeroFillSize"] > 0 else "not-applicable"
        if row["zeroFill"] != expected_zero_fill:
            fail(f"{row_id}: outer zero-fill status overstates observations of uninitialized TLS storage")
        if outer_by_name is None:
            fail(f"{row_id}: accepted outer evidence was not row-bound")
        check_outer_behavioral_oracle(root, row, outer_by_name)
        if row["publicationResult"] != "published" or row["rollbackResult"] != "not-applicable":
            fail(f"{row_id}: accepted outer row has invalid publication/rollback")
        if row["firstFailureStage"] is not None:
            fail(f"{row_id}: accepted outer row has a failure stage")
    elif row["result"] == "accepted-and-runs":
        required_names = {
            "source-image.bin",
            "protected-image.bin",
            "native-image.bin",
            "pt-tls-template.bin",
            "tls-template.bin",
            "native-preflight.json",
            "managed-semantic-gate.txt",
            "stage.json",
            "rehydration.json",
            "handoff.json",
            "source-handoff.json",
            "baseline.stdout",
            "baseline.stderr",
            "target.stdout",
            "target.stderr",
            "behavior-comparison.json",
            "behavioral-oracle.json",
        }
        if any(sum(path.name == name for path in evidence_paths) != 1 for name in required_names):
            fail(f"{row_id}: accepted row must bind exactly one copy of each required evidence artifact")
        missing_names = sorted(required_names - set(by_name))
        if missing_names:
            fail(f"{row_id}: accepted row is missing retained lifecycle evidence: {missing_names}")
        stage_record = read_json_bounded(by_name["stage.json"], f"{row_id}.stage")
        rehydration_record = read_json_bounded(by_name["rehydration.json"], f"{row_id}.rehydration")
        handoff_record = read_json_bounded(by_name["handoff.json"], f"{row_id}.handoff")
        behavior_record = read_json_bounded(by_name["behavior-comparison.json"], f"{row_id}.behavior-comparison")
        stage_tls = check_stage_tls_binding(stage_record, row, runtime_identity)
        if (
            stage_record.get("status") != "passed"
            or stage_record.get("unitId") != row_id
            or stage_record.get("sourceSha256") != row["sourceSha256"]
            or stage_record.get("artifactSha256") != row["protectedSha256"]
            or rehydration_record.get("status") != "passed"
            or rehydration_record.get("unitId") != row_id
            or rehydration_record.get("nativeImageSha256") != row["nativeSha256"]
            or handoff_record.get("status") != "passed"
            or handoff_record.get("nativeImageSha256") != row["nativeSha256"]
            or behavior_record.get("unitId") != row_id
            or behavior_record.get("sourceSha256") != row["sourceSha256"]
            or behavior_record.get("nativeImageSha256") != row["nativeSha256"]
            or behavior_record.get("statusEqual") is not True
            or behavior_record.get("stdoutEqual") is not True
            or behavior_record.get("stderrEqual") is not True
            or row["expectedEntryStatus"] is None
        ):
            fail(f"{row_id}: accepted row lifecycle evidence is not hash/status bound")
        if row["protectedSha256"] != digest(by_name["protected-image.bin"]):
            fail(f"{row_id}: protected artifact hash does not match retained evidence")
        tls_template = by_name["tls-template.bin"]
        if (
            stage_tls.get("ptTls", {}).get("templatePath") != "tls-template.bin"
            or stage_tls.get("ptTls", {}).get("templateSha256") != digest(tls_template)
            or stage_tls.get("ptTls", {}).get("fileSize") != row["ptTls"].get("fileSize")
            or stage_tls.get("ptTls", {}).get("memorySize") != row["ptTls"].get("memorySize")
            or stage_tls.get("ptTls", {}).get("zeroFillSize") != row["ptTls"].get("zeroFillSize")
        ):
            fail(f"{row_id}: retained stage PT_TLS template facts differ from the row")
        if row["nativeSha256"] != digest(by_name["native-image.bin"]):
            fail(f"{row_id}: native artifact hash does not match retained evidence")
        if row["protectedSha256"] == row["sourceSha256"] or row["nativeSha256"] in {row["sourceSha256"], row["protectedSha256"]}:
            fail(f"{row_id}: accepted row aliases source/protected/native artifacts")
        if row["protectedSha256"] is None or row["nativeSha256"] is None:
            fail(f"{row_id}: accepted row lacks protected/native hashes")
        if row["runtime"] not in RUNTIMES:
            fail(f"{row_id}: accepted row has unsupported runtime")
        if row["perThread"] != "observed":
            fail(f"{row_id}: accepted row lacks a current-thread observation")
        expected_zero_fill = "not-run" if row["ptTls"]["zeroFillSize"] > 0 else "not-applicable"
        if row["zeroFill"] != expected_zero_fill:
            fail(f"{row_id}: zero-fill status overstates observations of uninitialized TLS storage")
        check_behavioral_oracle(root, row, by_name)
        if row["publicationResult"] != "published" or row["rollbackResult"] != "not-applicable":
            fail(f"{row_id}: accepted row has invalid publication/rollback")
        if row["firstFailureStage"] is not None:
            fail(f"{row_id}: accepted row has a failure stage")
    elif row["result"] == "environment-unavailable":
        if row["firstFailureStage"] != "environment":
            fail(f"{row_id}: environment row lacks environment first failure")
        if row["protectedSha256"] is not None or row["nativeSha256"] is not None:
            fail(f"{row_id}: environment row must not invent runtime artifact hashes")
        if row["perThread"] != "not-run" or row["zeroFill"] != "not-run":
            fail(f"{row_id}: environment row claims observations")
        if row["publicationResult"] != "not-published" or row["rollbackResult"] != "not-applicable":
            fail(f"{row_id}: environment row has invalid publication/rollback")
        if row_id in OUTER_CURRENT_THREAD_ROWS:
            check_outer_environment_unavailable(
                root,
                row,
                {path.name: path for path in evidence_paths},
            )
    elif row["result"] == "not-applicable":
        if row["firstFailureStage"] not in {"scope", "semantic"}:
            fail(f"{row_id}: not-applicable row lacks scope/semantic reason")
        if row["publicationResult"] != "not-published":
            fail(f"{row_id}: not-applicable row claims publication")
    else:
        if row["firstFailureStage"] in {None, "environment"}:
            fail(f"{row_id}: runtime-failure lacks a runtime failure stage")
        if row_id in OUTER_CURRENT_THREAD_ROWS:
            check_outer_runtime_failure(
                root,
                row,
                {path.name: path for path in evidence_paths},
                runtime_identity,
            )
        elif row_id in (*PROMOTED_ROWS, *HOST_CONTEXT_RUNTIME_FAILURE_ROWS):
            row_failure_paths = [path for path in evidence_paths if path.name == "row-failure.json"]
            if row_failure_paths:
                if len(row_failure_paths) != 1:
                    fail(f"{row_id}: accepted-row runtime-failure has duplicate terminal records")
                check_accepted_row_runtime_failure(root, row, by_name, runtime_identity)
            elif row_id in HOST_CONTEXT_RUNTIME_FAILURE_ROWS:
                check_host_context_local_exec_runtime_failure(
                    root,
                    row,
                    by_name,
                    runtime_identity,
                )
            else:
                fail(f"{row_id}: promoted row runtime-failure lacks its tuple-bound terminal record")


expected_rows_cache: dict[str, tuple[str, str, str, str]] = {}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact_root", type=Path)
    parser.add_argument("--registry", type=Path, default=Path("fixtures/tls-runtime-matrix.json"))
    args = parser.parse_args()
    root = args.artifact_root.resolve()
    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    if registry.get("schemaVersion") != 1:
        fail("TLS runtime registry schema is unsupported")
    if tuple(registry.get("models", ())) != MODELS or tuple(registry.get("profiles", ())) != PROFILES:
        fail("TLS runtime registry model/profile set drifted")
    if registry.get("sourceFixtures") != SOURCE_FIXTURES:
        fail("TLS runtime registry sourceFixtures drifted from the bounded model-to-fixture contract")
    if tuple(registry.get("runtimes", ())) != RUNTIMES or tuple(registry.get("lifecycles", ())) != LIFECYCLES:
        fail("TLS runtime registry runtime/lifecycle set drifted")
    global expected_rows_cache
    expected_rows_cache = expected_rows(registry)
    check_closed_manifest(root)
    manifest = root / "matrix.json"
    if not manifest.is_file() or manifest.is_symlink():
        fail("TLS runtime matrix manifest is missing")
    environment_path = root / "environment.json"
    if not environment_path.is_file() or environment_path.is_symlink():
        fail("TLS runtime environment identity is missing")
    environment = read_json_bounded(environment_path, "TLS runtime environment")
    runtime_identity = verify_artifact_identity(environment.get("runtimeIdentity"))
    if environment.get("architecture") not in {"aarch64", "arm64"} or runtime_identity["architecture"] != environment.get("architecture"):
        fail("TLS environment architecture does not match the measured glibc runtime")
    document = read_json_bounded(manifest, "TLS runtime matrix")
    if document.get("schemaVersion") != 1 or document.get("kind") != "tls-runtime-evidence":
        fail("TLS runtime evidence manifest schema is unsupported")
    rows = document.get("rows")
    if document.get("registry") != "fixtures/tls-runtime-matrix.json":
        fail("TLS runtime evidence is not bound to the checked-in registry")
    if not isinstance(rows, list) or len(rows) != EXPECTED_ROW_COUNT or len(rows) != len(expected_rows_cache):
        fail(f"TLS runtime matrix must contain exactly {EXPECTED_ROW_COUNT} rows")
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            fail("TLS runtime row is not an object")
        row_id = row.get("rowId")
        if not isinstance(row_id, str) or row_id not in expected_rows_cache:
            fail(f"unknown TLS runtime row: {row_id!r}")
        if row_id in seen:
            fail(f"duplicate TLS runtime row: {row_id}")
        seen.add(row_id)
        check_row(root, row, expected_rows_cache[row_id], runtime_identity, registry)
    missing = sorted(set(expected_rows_cache) - seen)
    if missing:
        fail(f"TLS runtime matrix is missing rows: {missing}")
    promoted_rows_value = registry.get("promotedRows")
    if (
        not isinstance(promoted_rows_value, list)
        or promoted_rows_value != list(PROMOTED_ROWS)
        or registry.get("controlRow") != "initial-exec.host-context-entry.glibc.current-thread"
    ):
        fail("TLS runtime registry must promote exactly the four glibc HostContext current-thread models")
    if (
        registry.get("sourceFixtures") != SOURCE_FIXTURES
        or registry.get("outerSourceFixtures") != OUTER_SOURCE_FIXTURES
        or registry.get("outerPathFixture") != OUTER_PATH_FIXTURE
    ):
        fail("TLS runtime registry model-specific HostContext/outer source fixtures drifted")
    if (
        environment.get("architecture") not in {"aarch64", "arm64"}
        or environment.get("controlRow") != registry["controlRow"]
        or environment.get("promotedRows") != list(PROMOTED_ROWS)
    ):
        fail("TLS environment identity does not bind the required native-AArch64 promoted rows")
    rows_by_id = {row["rowId"]: row for row in rows}
    accepted = {row["rowId"] for row in rows if row["result"] == "accepted-and-runs"}
    unavailable_outer = {
        row_id for row_id in OUTER_CURRENT_THREAD_ROWS
        if rows_by_id[row_id]["result"] == "environment-unavailable"
    }
    accepted_outer = {
        row_id for row_id in OUTER_CURRENT_THREAD_ROWS
        if rows_by_id[row_id]["result"] == "accepted-and-runs"
    }
    accepted_host_context = {
        row_id for row_id in HOST_CONTEXT_RUNTIME_FAILURE_ROWS
        if rows_by_id[row_id]["result"] == "accepted-and-runs"
    }
    if (
        accepted != set(PROMOTED_ROWS) | accepted_outer | accepted_host_context
    ):
        fail(f"TLS runtime matrix accepted rows drifted: accepted={sorted(accepted)}")
    require_outer_row_dispositions(accepted_outer, unavailable_outer)
    profile_inapplicable = {
        row_id
        for row_id, (_, profile, _, lifecycle) in expected_rows_cache.items()
        if profile == "outer-execveat" and lifecycle == "registered-worker"
    }
    open_rows = set(expected_rows_cache) - accepted - profile_inapplicable
    expected_open_rows = (EXPECTED_OPEN_ROW_COUNT if accepted_host_context else EXPECTED_OPEN_ROW_COUNT + 1) + len(unavailable_outer)
    if len(profile_inapplicable) != 15 or len(open_rows) != expected_open_rows:
        fail("TLS runtime matrix terminal classifications changed outside S0 scope")
    print(
        f"TLS runtime evidence valid: {len(rows)} rows; accepted={len(accepted)}; "
        f"profile-inapplicable={len(profile_inapplicable)}; open={len(open_rows)}; "
        f"S1 HostContext local-exec={rows_by_id[HOST_CONTEXT_RUNTIME_FAILURE_ROWS[0]]['result']}; "
        f"outer environment-unavailable={len(unavailable_outer)}"
    )


if __name__ == "__main__":
    main()
