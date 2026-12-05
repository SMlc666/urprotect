#!/usr/bin/env python3
"""Produce the independent transformed TLS model/profile/runtime/lifecycle matrix."""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from tls_runtime_identity import identify_native_glibc

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "fixtures/tls-runtime-matrix.json"
TLS_FIXTURE = ROOT / "native/urprotect-runtime/build/host-context-tls-fixture.so"
TLSLE_FIXTURE = ROOT / "native/urprotect-runtime/build/host-context-tlsle-fixture.so"
TLSLD_FIXTURE = ROOT / "native/urprotect-runtime/build/host-context-tlsld-fixture.so"
TLSGD_FIXTURE = ROOT / "native/urprotect-runtime/build/host-context-tlsgd-fixture.so"
TLSDESC_FIXTURE = ROOT / "native/urprotect-runtime/build/host-context-tlsdesc-fixture.so"
TLS_RUNNER = ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh"
TLS_OUTER_RUNNER = ROOT / "scripts/run-tls-outer-execveat-e2e.sh"
PROBE = ROOT / "native/urprotect-runtime/build/host-image-validation-probe"
REGISTRY_DIMENSIONS = {
    "models": ("local-exec", "initial-exec", "local-dynamic", "general-dynamic", "tlsdesc"),
    "profiles": ("outer-execveat", "host-context-entry"),
    "runtimes": ("glibc", "musl", "bionic"),
    "lifecycles": ("current-thread", "registered-worker"),
}
EXPECTED_ROW_COUNT = 60
OUTER_WORKER_REASON = "outer-execveat has no registered HostContext worker lifecycle"
PROFILE_INAPPLICABILITY_FILE = "profile-inapplicability.json"
PROMOTED_MODELS = {
    "initial-exec": {
        "fixture": TLS_FIXTURE,
        "selector": ("symtab", "urp_tls_read"),
        "entry_status": 43,
        "producer_id": "gcc-c-tls-initial-exec",
        "reason": "dedicated transformed native AArch64 glibc initial-exec current-thread row",
    },
    "local-dynamic": {
        "fixture": TLSLD_FIXTURE,
        "selector": ("dynsym", "urp_entry"),
        "entry_status": 43,
        "producer_id": "gcc-aarch64-tlsld-fixture",
        "reason": "dedicated transformed native AArch64 glibc local-dynamic current-thread row",
    },
    "general-dynamic": {
        "fixture": TLSGD_FIXTURE,
        "selector": ("dynsym", "urp_entry"),
        "entry_status": 43,
        "producer_id": "gcc-aarch64-tlsgd-fixture",
        "reason": "dedicated transformed native AArch64 glibc general-dynamic current-thread row",
    },
    "tlsdesc": {
        "fixture": TLSDESC_FIXTURE,
        "selector": ("dynsym", "urp_entry"),
        "entry_status": 43,
        "producer_id": "gcc-aarch64-tlsdesc-fixture",
        "reason": "dedicated transformed native AArch64 glibc TLSDESC current-thread row",
    },
}
HOST_CONTEXT_CURRENT_THREAD_MODELS = {
    "local-exec": {
        "fixture": TLSLE_FIXTURE,
        "selector": ("dynsym", "urp_entry"),
        "entry_status": 43,
        "producer_id": "gcc-aarch64-tlsle-fixture",
        "reason": "dedicated transformed native AArch64 glibc local-exec current-thread HostContext row",
    },
    **PROMOTED_MODELS,
}
OUTER_SOURCE_FIXTURES = {
    "local-exec": "native/urprotect-runtime/build/tls-outer-local-exec-fixture",
    "initial-exec": "native/urprotect-runtime/build/tls-outer-initial-exec-fixture",
    "local-dynamic": "native/urprotect-runtime/build/tls-outer-local-dynamic-fixture",
    "general-dynamic": "native/urprotect-runtime/build/tls-outer-general-dynamic-fixture",
    "tlsdesc": "native/urprotect-runtime/build/tls-outer-tlsdesc-fixture",
}
OUTER_PATH_FIXTURE = "native/urprotect-runtime/build/libtls-outer-path-provider.so"
OUTER_EXECVEAT_CURRENT_THREAD_MODELS = {
    model: {
        "fixture": ROOT / source_fixture,
        "path_fixture": ROOT / OUTER_PATH_FIXTURE,
        "selector": ("dynsym", "urp_entry"),
        "entry_status": 43,
        "process_status": 0,
        "producer_id": f"gcc-aarch64-tls-outer-{model}-fixture",
        "reason": f"dedicated transformed native AArch64 glibc {model} current-thread outer-execveat row",
    }
    for model, source_fixture in OUTER_SOURCE_FIXTURES.items()
}
REQUIRED_PROMOTED_ROWS = (
    "general-dynamic.host-context-entry.glibc.current-thread",
    "initial-exec.host-context-entry.glibc.current-thread",
    "local-dynamic.host-context-entry.glibc.current-thread",
    "tlsdesc.host-context-entry.glibc.current-thread",
)
LOCAL_EXEC_HOST_CONTEXT_ROW = "local-exec.host-context-entry.glibc.current-thread"
REQUIRED_ACCEPTED_ROWS = (
    *REQUIRED_PROMOTED_ROWS,
)
REQUIRED_HOST_CONTEXT_ATTEMPT_ROWS = (LOCAL_EXEC_HOST_CONTEXT_ROW,)
REQUIRED_OUTER_CURRENT_THREAD_ROWS = tuple(
    f"{model}.outer-execveat.glibc.current-thread"
    for model in REGISTRY_DIMENSIONS["models"]
)
ROW_FIXTURES = {
    "local-exec": {
        "fixture": TLSLE_FIXTURE,
    },
    **PROMOTED_MODELS,
}


def fail(message: str) -> None:
    raise SystemExit(message)


class OuterProbeRecordError(RuntimeError):
    """A retained outer isolation probe record does not match its own streams."""


class OuterProbeFailure(RuntimeError):
    """The retained outer isolation probe observed an unexpected failure."""

    def __init__(self, message: str, exit_status: int) -> None:
        super().__init__(message)
        self.exit_status = exit_status


class OuterLauncherFailure(RuntimeError):
    """The outer TLS launcher returned a nonzero status after its probe passed."""

    def __init__(self, message: str, exit_status: int) -> None:
        super().__init__(message)
        self.exit_status = exit_status


def enumerate_registry_products(registry: dict[str, Any]) -> list[tuple[str, str, str, str, str]]:
    """Return each registered tuple once, with its identity derived from dimensions."""
    for dimension, expected_values in REGISTRY_DIMENSIONS.items():
        values = registry.get(dimension)
        if not isinstance(values, list) or tuple(values) != expected_values:
            fail(f"TLS registry {dimension} do not match the bounded matrix contract")
    products = [
        (f"{model}.{profile}.{runtime}.{lifecycle}", model, profile, runtime, lifecycle)
        for model, profile, runtime, lifecycle in itertools.product(
            registry["models"],
            registry["profiles"],
            registry["runtimes"],
            registry["lifecycles"],
        )
    ]
    if len(products) != EXPECTED_ROW_COUNT or len({product[0] for product in products}) != EXPECTED_ROW_COUNT:
        fail(f"TLS registry must enumerate exactly {EXPECTED_ROW_COUNT} unique rows")
    return products


def run(command: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, check=check)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tls_facts(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        fail("TLS fixture is not ELF64 little-endian")
    phoff = int.from_bytes(data[32:40], "little")
    phentsize = int.from_bytes(data[54:56], "little")
    phnum = int.from_bytes(data[56:58], "little")
    if phentsize != 56 or phnum == 0 or phnum > 4096:
        fail("TLS fixture has unsupported program headers")
    tls = None
    loads = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        p_type = int.from_bytes(data[offset:offset + 4], "little")
        flags = int.from_bytes(data[offset + 4:offset + 8], "little")
        p_offset = int.from_bytes(data[offset + 8:offset + 16], "little")
        p_vaddr = int.from_bytes(data[offset + 16:offset + 24], "little")
        p_filesz = int.from_bytes(data[offset + 32:offset + 40], "little")
        p_memsz = int.from_bytes(data[offset + 40:offset + 48], "little")
        p_align = int.from_bytes(data[offset + 48:offset + 56], "little")
        if p_type == 1:
            loads.append((index, p_offset, p_vaddr, p_filesz, p_memsz, flags))
        elif p_type == 7:
            if tls is not None:
                fail("TLS fixture has duplicate PT_TLS")
            tls = (index, p_offset, p_vaddr, p_filesz, p_memsz, p_align, flags)
    if tls is None:
        fail("TLS fixture has no PT_TLS")
    index, p_offset, p_vaddr, p_filesz, p_memsz, p_align, flags = tls
    if p_filesz > p_memsz or p_offset + p_filesz > len(data):
        fail("TLS fixture PT_TLS range is invalid")
    owners = []
    for load_index, load_offset, load_vaddr, load_filesz, load_memsz, load_flags in loads:
        if p_vaddr < load_vaddr or p_memsz > load_memsz or p_vaddr - load_vaddr > load_memsz - p_memsz:
            continue
        delta = p_vaddr - load_vaddr
        if p_filesz and (
            p_offset < load_offset
            or p_offset - load_offset != delta
            or p_filesz > load_filesz - delta
        ):
            continue
        owners.append(load_index)
    if len(owners) != 1:
        fail(f"TLS fixture has {len(owners)} PT_TLS owners")
    template = data[p_offset:p_offset + p_filesz]
    return {
        "sourceSha256": sha256(path),
        "fileSize": p_filesz,
        "memorySize": p_memsz,
        "zeroFillSize": p_memsz - p_filesz,
        "alignment": p_align,
        "owningLoad": owners[0],
        "template": template,
        "templateSha256": hashlib.sha256(template).hexdigest(),
        "flags": flags,
    }


def native_result(path: Path) -> dict[str, Any]:
    completed = subprocess.run([str(PROBE), str(path)], cwd=ROOT, text=True, capture_output=True)
    if completed.returncode != 0:
        return {"schemaVersion": 1, "processStatus": completed.returncode, "status": None, "stderr": completed.stderr[-4096:]}
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        fail(f"native TLS validation probe returned invalid JSON: {error}")
    result["processStatus"] = completed.returncode
    return result


def copy_evidence(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def base_row(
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
    facts: dict[str, Any],
    managed_gate_path: Path,
    runtime_identity: dict[str, Any],
    *,
    managed_status: str,
    loader_status: str,
    toolchain: str,
    loader: str,
    first_failure: str | None,
    publication: str,
    rollback: str,
    per_thread: str,
    zero_fill: str,
    lifecycle_order: str,
    expected_entry_status: int | None = None,
    profile_inapplicability_reason: str | None = None,
) -> dict[str, Any]:
    expected_row_id = f"{model}.{profile}.{runtime}.{lifecycle}"
    if row_id != expected_row_id:
        fail(f"TLS row ID {row_id!r} does not bind its model/profile/runtime/lifecycle dimensions")
    row_root = root / row_id
    row_root.mkdir(parents=True, exist_ok=True)
    relative = lambda name: str((Path(row_id) / name).as_posix())
    copy_evidence(source_fixture, row_root / "source-image.bin")
    source_path = row_root / "source-image.bin"
    source_hash = sha256(source_path)
    (row_root / "pt-tls-template.bin").write_bytes(facts["template"])
    copy_evidence(managed_gate_path, row_root / "managed-semantic-gate.txt")
    native_evidence = native_result(source_path)
    native_evidence.update({
        "rowId": row_id,
        "sourceFixture": source_fixture_id,
        "sourceSha256": source_hash,
    })
    if profile == "outer-execveat" and lifecycle == "current-thread":
        native_evidence.update({
            "probeProfile": "host-context-entry",
            "probeApplicable": False,
            "probeDisposition": "not-applicable-to-outer-execveat",
        })
    (row_root / "native-preflight.json").write_text(
        json.dumps(native_evidence, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    evidence_paths = [
        relative("source-image.bin"),
        relative("pt-tls-template.bin"),
        relative("native-preflight.json"),
        relative("managed-semantic-gate.txt"),
    ]
    if profile == "outer-execveat" and lifecycle == "registered-worker":
        if (
            result != "not-applicable"
            or first_failure != "scope"
            or reason != OUTER_WORKER_REASON
            or profile_inapplicability_reason != OUTER_WORKER_REASON
        ):
            fail(f"{row_id}: outer registered-worker row lacks the registered profile rule")
        profile_evidence = {
            "schemaVersion": 1,
            "kind": "tls-profile-inapplicability",
            "policyKey": "outerRegisteredWorker",
            "rowId": row_id,
            "model": model,
            "profile": profile,
            "runtime": runtime,
            "lifecycle": lifecycle,
            "result": result,
            "reason": reason,
        }
        profile_evidence_path = row_root / PROFILE_INAPPLICABILITY_FILE
        profile_evidence_path.write_text(
            json.dumps(profile_evidence, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        evidence_paths.append(relative(PROFILE_INAPPLICABILITY_FILE))
    elif profile_inapplicability_reason is not None:
        fail(f"{row_id}: profile-inapplicability policy supplied for an unrelated tuple")
    return {
        "schemaVersion": 1,
        "rowId": row_id,
        "model": model,
        "sourceFixture": source_fixture_id,
        "profile": profile,
        "runtime": runtime,
        "lifecycle": lifecycle,
        "result": result,
        "reason": reason,
        "managedStatus": managed_status,
        "loaderStatus": loader_status,
        "toolchainIdentity": toolchain,
        "loaderIdentity": loader,
        "sourceSha256": source_hash,
        "protectedSha256": None,
        "nativeSha256": None,
        "expectedEntryStatus": expected_entry_status,
        "runtimeVersion": runtime_identity["version"] if runtime == "glibc" else None,
        "runtimeIdentitySha256": runtime_identity["identitySha256"] if runtime == "glibc" else None,
        "libcPath": runtime_identity["libcPath"] if runtime == "glibc" else None,
        "libcSha256": runtime_identity["libcSha256"] if runtime == "glibc" else None,
        "loaderPath": runtime_identity["loaderPath"] if runtime == "glibc" else None,
        "loaderSha256": runtime_identity["loaderSha256"] if runtime == "glibc" else None,
        "behavioralOracleSha256": None,
        "behaviorComparisonSha256": None,
        "ptTls": {
            "templatePath": relative("pt-tls-template.bin"),
            "templateSha256": sha256(row_root / "pt-tls-template.bin"),
            "fileSize": facts["fileSize"],
            "memorySize": facts["memorySize"],
            "zeroFillSize": facts["zeroFillSize"],
            "alignment": facts["alignment"],
            "owningLoad": facts["owningLoad"],
        },
        "perThread": per_thread,
        "zeroFill": zero_fill,
        "lifecycleOrder": lifecycle_order,
        "firstFailureStage": first_failure,
        "publicationResult": publication,
        "rollbackResult": rollback,
        "evidencePaths": evidence_paths,
    }


def find_symbol_selector(path: Path, table: str, name: str) -> str:
    command = ["readelf", "--dyn-syms", "-W"] if table == "dynsym" else ["readelf", "--syms", "-W"]
    completed = run(command + [str(path)], check=False)
    if completed.returncode != 0:
        fail(f"could not inspect {table} for {name}: {completed.stderr[-4096:]}")
    matches: list[str] = []
    for line in completed.stdout.splitlines():
        fields = line.split()
        if len(fields) < 8 or fields[3] != "FUNC" or fields[-1] != name:
            continue
        symbol_index = fields[0].rstrip(":")
        if symbol_index.isdecimal():
            matches.append(f"{table}:{symbol_index}")
    if len(matches) != 1:
        fail(f"{table} function {name} has {len(matches)} exact matches in {path.name}")
    return matches[0]


def retain_failed_promoted_row(
    artifact_root: Path, row_id: str, runner_root: Path,
    completed: subprocess.CompletedProcess[str],
) -> Path:
    """Retain bounded failure diagnostics outside the disposable matrix work tree."""
    if not row_id or Path(row_id).name != row_id or row_id in (".", ".."):
        fail("invalid failed TLS row identity")
    destination = artifact_root / "failures" / row_id
    destination.mkdir(parents=True, exist_ok=False)
    limit = 1024 * 1024
    truncated: list[str] = []
    retained: dict[str, str] = {}
    for name in (
        "producer.json", "producer.stderr", "protected-image.json", "stage.json",
        "rehydration-command.json", "rehydration-command.stderr", "rehydration.json",
        "native-image.json", "handoff.json", "handoff.stdout", "handoff.stderr",
    ):
        path = runner_root / name
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            truncated.append(name)
        output = destination / name
        output.write_bytes(data[:limit])
        retained[name] = sha256(output)
    for name, content in (("runner.stdout", completed.stdout), ("runner.stderr", completed.stderr)):
        data = (content or "").encode("utf-8")
        if len(data) > limit:
            truncated.append(name)
        output = destination / name
        output.write_bytes(data[:limit])
        retained[name] = sha256(output)
    failure_stage = None
    diagnostics: list[Any] = []
    for name in ("rehydration.json", "rehydration-command.json", "producer.json"):
        path = destination / name
        if not path.is_file() or name in truncated:
            continue
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeError):
            continue
        if isinstance(record, dict):
            failure_stage = record.get("firstFailureStage") or failure_stage
            if isinstance(record.get("diagnostics"), list):
                diagnostics = record["diagnostics"]
            if failure_stage:
                break
    (destination / "runner-result.json").write_text(
        json.dumps({
            "schemaVersion": 1, "status": "failed", "rowId": row_id,
            "processStatus": completed.returncode, "firstFailureStage": failure_stage,
            "diagnostics": diagnostics, "retainedSha256": retained,
            "truncatedFiles": truncated,
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    return destination


def finalize_promoted_row(row_root: Path, row_id: str, tier: str) -> None:
    """Close the complete durable producer row after matrix-specific additions."""
    paths = sorted(row_root.rglob("*"))
    if any(path.is_symlink() for path in paths):
        fail(f"promoted TLS row contains a symlink: {row_id}")
    entries = [
        f"{sha256(path)}  {path.relative_to(row_root).as_posix()}"
        for path in paths if path.is_file() and path != row_root / "SHA256SUMS"
    ]
    (row_root / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")
    for checker in ("check-protected-image-evidence.py", "check-rehydration-evidence.py"):
        completed = run([
            sys.executable, str(ROOT / "scripts" / checker), str(row_root),
            "--tier", tier, "--runtime", "glibc", "--unit", row_id,
        ], check=False)
        if completed.returncode:
            fail(
                f"finalized TLS row {row_id} failed {checker}: "
                + completed.stdout[-2048:] + completed.stderr[-2048:]
            )


def finalize_outer_row(row_root: Path, row_id: str) -> None:
    paths = sorted(row_root.rglob("*"))
    if any(path.is_symlink() for path in paths):
        fail(f"outer TLS row contains a symlink: {row_id}")
    entries = [
        f"{sha256(path)}  {path.relative_to(row_root).as_posix()}"
        for path in paths if path.is_file() and path != row_root / "SHA256SUMS"
    ]
    (row_root / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")


def record_unexpected_outer_row_failure(
    *,
    artifact_root: Path,
    managed_gate_path: Path,
    model: str,
    row_id: str,
    source_fixture_id: str,
    runtime_identity: dict[str, Any],
    configuration: dict[str, Any],
    error: BaseException,
) -> dict[str, Any]:
    fixture = Path(configuration["fixture"])
    message = str(error).strip() or f"{type(error).__name__} without a diagnostic"
    diagnostic = f"{type(error).__name__}: {message}"
    diagnostic_bytes = diagnostic.encode("utf-8", errors="replace")
    if len(diagnostic_bytes) > 512:
        diagnostic = diagnostic_bytes[:509].decode("utf-8", errors="ignore") + "..."

    row = base_row(
        artifact_root,
        row_id,
        model,
        fixture,
        source_fixture_id,
        "outer-execveat",
        "glibc",
        "current-thread",
        "runtime-failure",
        diagnostic,
        tls_facts(fixture),
        managed_gate_path,
        runtime_identity,
        managed_status="semantic-gate-passed",
        loader_status="runtime-failure",
        toolchain="gcc/binutils native AArch64",
        loader="kernel.execveat-at-empty-path via static path-preserving native launcher",
        first_failure="outer-row-execution",
        publication="not-published",
        rollback="not-applicable",
        per_thread="not-run",
        zero_fill="not-run",
        lifecycle_order="outer-execveat-row-execution-terminal-failure",
        expected_entry_status=configuration["entry_status"],
    )
    row_root = artifact_root / row_id
    stage = "outer-row-execution"
    if isinstance(error, OuterProbeRecordError):
        stage = "outer-process-isolation-probe-record"
    elif isinstance(error, OuterProbeFailure):
        stage = "outer-process-isolation-preflight"
    elif isinstance(error, OuterLauncherFailure):
        stage = "outer-execveat-launcher"
    probe_path = row_root / "outer-isolation-probe.json"
    row["firstFailureStage"] = stage
    retained_names = (
        "path-provider.so",
        "outer-profile-invocation.json",
        "outer-isolation-probe.json",
        "outer-isolation-probe.stdout",
        "outer-isolation-probe.stderr",
        "outer-runner.stdout",
        "outer-runner.stderr",
    )
    for name in retained_names:
        candidate = row_root / name
        if candidate.is_file() and not candidate.is_symlink():
            relative = f"{row_id}/{name}"
            if relative not in row["evidencePaths"]:
                row["evidencePaths"].append(relative)

    retained_evidence = []
    for relative in sorted(row["evidencePaths"]):
        evidence_path = artifact_root / relative
        if evidence_path.is_symlink() or not evidence_path.is_file():
            fail(f"cannot retain terminal TLS row failure evidence: {relative}")
        retained_evidence.append({"path": relative, "sha256": sha256(evidence_path)})
    if isinstance(error, (OuterProbeFailure, OuterLauncherFailure)):
        exit_status = error.exit_status
    else:
        exit_status = error.code if isinstance(error, SystemExit) and type(error.code) is int else None
    probe_binding = None
    if probe_path.is_file() and not probe_path.is_symlink():
        probe_binding = {
            "path": f"{row_id}/outer-isolation-probe.json",
            "sha256": sha256(probe_path),
        }
    failure = {
        "schemaVersion": 1,
        "kind": "tls-runtime-row-failure",
        "rowId": row_id,
        "model": model,
        "profile": "outer-execveat",
        "runtime": "glibc",
        "lifecycle": "current-thread",
        "result": "runtime-failure",
        "firstFailureStage": stage,
        "exceptionType": type(error).__name__,
        "exitStatus": exit_status,
        "diagnostic": diagnostic,
        "probeRecord": probe_binding,
        "sourceSha256": row["sourceSha256"],
        "runtimeIdentitySha256": runtime_identity["identitySha256"],
        "retainedEvidence": retained_evidence,
    }
    (row_root / "row-failure.json").write_text(
        json.dumps(failure, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    row["evidencePaths"].append(f"{row_id}/row-failure.json")
    finalize_outer_row(row_root, row_id)
    return row


def record_unexpected_accepted_row_failure(
    *,
    artifact_root: Path,
    managed_gate_path: Path,
    model: str,
    row_id: str,
    source_fixture_id: str,
    runtime_identity: dict[str, Any],
    configuration: dict[str, Any],
    error: BaseException,
) -> dict[str, Any]:
    """Retain an accepted HostContext tuple failure without aborting the matrix."""
    fixture = Path(configuration["fixture"])
    message = str(error).strip() or f"{type(error).__name__} without a diagnostic"
    diagnostic_bytes = f"{type(error).__name__}: {message}".encode("utf-8", errors="replace")
    diagnostic = diagnostic_bytes[:509].decode("utf-8", errors="ignore")
    if len(diagnostic_bytes) > 512:
        diagnostic += "..."
    row = base_row(
        artifact_root,
        row_id,
        model,
        fixture,
        source_fixture_id,
        "host-context-entry",
        "glibc",
        "current-thread",
        "runtime-failure",
        diagnostic,
        tls_facts(fixture),
        managed_gate_path,
        runtime_identity,
        managed_status="semantic-gate-passed",
        loader_status="runtime-failure",
        toolchain="gcc/binutils native AArch64",
        loader="host-context.sealed-memfd.dlopen",
        first_failure="accepted-row-execution",
        publication="not-published",
        rollback="not-applicable",
        per_thread="not-run",
        zero_fill="not-run",
        lifecycle_order="accepted-host-context-row-execution-terminal-failure",
        expected_entry_status=configuration["entry_status"],
    )
    row_root = artifact_root / row_id
    retained = []
    for relative in sorted(row["evidencePaths"]):
        path = artifact_root / relative
        if path.is_symlink() or not path.is_file():
            fail(f"cannot retain terminal accepted TLS row evidence: {relative}")
        retained.append({"path": relative, "sha256": sha256(path)})
    exit_status = error.code if isinstance(error, SystemExit) and type(error.code) is int else None
    failure = {
        "schemaVersion": 1,
        "kind": "tls-runtime-accepted-row-failure",
        "rowId": row_id,
        "model": model,
        "profile": "host-context-entry",
        "runtime": "glibc",
        "lifecycle": "current-thread",
        "result": "runtime-failure",
        "firstFailureStage": "accepted-row-execution",
        "exceptionType": type(error).__name__[:128],
        "exitStatus": exit_status,
        "diagnostic": diagnostic,
        "sourceSha256": row["sourceSha256"],
        "runtimeIdentitySha256": runtime_identity["identitySha256"],
        "retainedEvidence": retained,
    }
    failure_path = row_root / "row-failure.json"
    failure_path.write_text(json.dumps(failure, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    row["evidencePaths"].append(f"{row_id}/row-failure.json")
    finalize_outer_row(row_root, row_id)
    return row


def classify_outer_probe_result(
    probe: dict[str, Any],
    stdout: bytes,
    stderr: bytes,
    *,
    row_id: str,
    model: str,
) -> str:
    expected_denial = b"bwrap: Creating new namespace failed: Operation not permitted\n"
    if not isinstance(probe, dict):
        raise OuterProbeRecordError("outer process isolation probe record is not an object")
    expected_fields = {
        "schemaVersion", "kind", "rowId", "model", "profile", "runtime", "lifecycle",
        "stage", "status", "failureCode", "commandId", "command", "exitStatus",
        "stdoutPath", "stderrPath", "stdoutSha256", "stderrSha256", "diagnostic",
    }
    if (
        set(probe) != expected_fields
        or type(probe.get("schemaVersion")) is not int
        or probe.get("schemaVersion") != 1
        or probe.get("kind") != "tls-outer-execveat-environment-probe"
        or probe.get("rowId") != row_id
        or probe.get("model") != model
        or probe.get("profile") != "outer-execveat"
        or probe.get("runtime") != "glibc"
        or probe.get("lifecycle") != "current-thread"
        or probe.get("stage") != "outer-process-isolation-preflight"
        or probe.get("commandId") != "bubblewrap.namespace-probe.v1"
        or probe.get("stdoutPath") != f"{row_id}/outer-isolation-probe.stdout"
        or probe.get("stderrPath") != f"{row_id}/outer-isolation-probe.stderr"
    ):
        raise OuterProbeRecordError("outer process isolation probe record does not bind the exact tuple and schema")
    command = probe.get("command")
    required_command_parts = (
        "-n", "--new-session", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--ro-bind", "/", "--", "/bin/true",
    )
    if (
        not isinstance(command, list)
        or not command
        or len(command) > 64
        or any(not isinstance(value, str) or len(value.encode("utf-8")) > 512 for value in command)
        or Path(command[0]).name != "sudo"
        or len(command) < 3
        or Path(command[2]).name != "bwrap"
        or any(part not in command for part in required_command_parts)
        or type(probe.get("exitStatus")) is not int
    ):
        raise OuterProbeRecordError("outer process isolation probe record does not bind the exact invocation")
    streams_bound = (
        probe.get("stdoutSha256") == hashlib.sha256(stdout).hexdigest()
        and probe.get("stderrSha256") == hashlib.sha256(stderr).hexdigest()
        and probe.get("diagnostic") == stderr.decode("utf-8", errors="replace")
    )
    if not streams_bound:
        raise OuterProbeRecordError("outer process isolation probe record differs from its retained streams")
    if (
        probe.get("status") == "environment-unavailable"
        and probe.get("failureCode") == "namespace-creation-denied"
        and type(probe.get("exitStatus")) is int
        and probe.get("exitStatus") == 1
        and stdout == b""
        and stderr == expected_denial
    ):
        return "environment-unavailable"
    if (
        probe.get("status") == "passed"
        and probe.get("failureCode") is None
        and type(probe.get("exitStatus")) is int
        and probe.get("exitStatus") == 0
        and stdout == b""
        and stderr == b""
    ):
        return "available"
    if (
        probe.get("status") == "failed"
        and probe.get("failureCode") in {"unexpected-probe-failure", "bubblewrap-missing", "root-credentials-missing"}
        and type(probe.get("exitStatus")) is int
        and probe.get("exitStatus") != 0
    ):
        return "runtime-failure"
    raise OuterProbeRecordError("outer process isolation probe classification differs from its retained invocation")


def run_outer_evidence(
    *,
    artifact_root: Path,
    managed_gate_path: Path,
    tier: str,
    model: str,
    row_id: str,
    source_fixture_id: str,
    runtime_identity: dict[str, Any],
    configuration: dict[str, Any],
) -> dict[str, Any]:
    fixture = Path(configuration["fixture"])
    if fixture.resolve().relative_to(ROOT).as_posix() != source_fixture_id:
        fail(f"TLS outer source fixture registry identity drifted for {row_id}")
    facts = tls_facts(fixture)
    table, symbol_name = configuration["selector"]
    selector = find_symbol_selector(fixture, table, symbol_name)
    row = base_row(
        artifact_root,
        row_id,
        model,
        fixture,
        source_fixture_id,
        "outer-execveat",
        "glibc",
        "current-thread",
        "accepted-and-runs",
        configuration["reason"],
        facts,
        managed_gate_path,
        runtime_identity,
        managed_status="accepted",
        loader_status="accepted-and-runs",
        toolchain="gcc/binutils native AArch64",
        loader="kernel.execveat-at-empty-path via static path-preserving native launcher",
        first_failure=None,
        publication="published",
        rollback="not-applicable",
        per_thread="observed",
        zero_fill="not-run" if facts["zeroFillSize"] > 0 else "not-applicable",
        lifecycle_order="outer-launcher-execveat-before-current-thread-TLS-entry",
        expected_entry_status=configuration["entry_status"],
    )
    environment = os.environ.copy()
    environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(artifact_root)
    environment["URPROTECT_PREBUILT_CLI"] = "1"
    completed = subprocess.run(
        [
            str(TLS_OUTER_RUNNER),
            "--tier", tier,
            "--unit", row_id,
            "--model", model,
            "--profile", "outer-execveat",
            "--runtime", "glibc",
            "--lifecycle", "current-thread",
            "--source", str(fixture),
            "--function-id", selector,
            "--entry-status", str(configuration["entry_status"]),
            "--producer-id", configuration["producer_id"],
        ],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
    )
    row_root = artifact_root / row_id
    (row_root / "outer-runner.stdout").write_text(completed.stdout, encoding="utf-8")
    (row_root / "outer-runner.stderr").write_text(completed.stderr, encoding="utf-8")
    probe_path = row_root / "outer-isolation-probe.json"
    if not probe_path.is_file():
        raise OuterProbeRecordError(f"outer TLS row {row_id} completed without its isolation probe record")
    try:
        probe = json.loads(probe_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise OuterProbeRecordError(f"outer TLS row {row_id} retained an invalid isolation probe record") from error
    probe_stdout_path = row_root / "outer-isolation-probe.stdout"
    probe_stderr_path = row_root / "outer-isolation-probe.stderr"
    if not probe_stdout_path.is_file() or not probe_stderr_path.is_file():
        raise OuterProbeRecordError(f"outer TLS row {row_id} completed without its isolation probe streams")
    probe_disposition = classify_outer_probe_result(
        probe,
        probe_stdout_path.read_bytes(),
        probe_stderr_path.read_bytes(),
        row_id=row_id,
        model=model,
    )
    if probe_disposition == "runtime-failure":
        raise OuterProbeFailure(
            f"outer process isolation preflight failed unexpectedly "
            f"(status {probe['exitStatus']}): {probe['diagnostic']}",
            probe["exitStatus"],
        )
    if probe_disposition == "environment-unavailable":
        row.update({
            "result": "environment-unavailable",
            "reason": probe["diagnostic"],
            "managedStatus": "semantic-gate-passed",
            "loaderStatus": "environment-unavailable",
            "expectedEntryStatus": None,
            "firstFailureStage": "environment",
            "publicationResult": "not-published",
            "rollbackResult": "not-applicable",
            "perThread": "not-run",
            "zeroFill": "not-run",
            "lifecycleOrder": "outer-process-isolation-preflight",
            "evidencePaths": [
                *row["evidencePaths"],
                f"{row_id}/path-provider.so",
                f"{row_id}/outer-profile-invocation.json",
                f"{row_id}/outer-isolation-probe.json",
                f"{row_id}/outer-isolation-probe.stdout",
                f"{row_id}/outer-isolation-probe.stderr",
                f"{row_id}/outer-runner.stdout",
                f"{row_id}/outer-runner.stderr",
                f"{row_id}/SHA256SUMS",
            ],
        })
        finalize_outer_row(row_root, row_id)
        return row
    if completed.returncode != 0:
        raise OuterLauncherFailure(
            f"native glibc outer TLS row {row_id} failed after its isolation probe passed "
            f"(exit {completed.returncode}); retained diagnostics: {row_root}; "
            + completed.stdout[-2048:] + completed.stderr[-2048:],
            completed.returncode,
        )
    for artifact_name in ("protected-image.bin", "native-image.bin", "pt-tls-template.bin"):
        if artifact_name == "pt-tls-template.bin":
            continue
        if not (row_root / artifact_name).is_file():
            fail(f"outer TLS row {row_id} lacks retained {artifact_name}")
    row["sourceSha256"] = sha256(row_root / "source-image.bin")
    row["protectedSha256"] = sha256(row_root / "protected-image.bin")
    row["nativeSha256"] = sha256(row_root / "native-image.bin")
    row["ptTls"]["templateSha256"] = sha256(row_root / "pt-tls-template.bin")
    row["behavioralOracleSha256"] = sha256(row_root / "outer-behavioral-oracle.json")
    row["behaviorComparisonSha256"] = sha256(row_root / "outer-behavior-comparison.json")
    row["evidencePaths"] = [
        f"{row_id}/source-image.bin",
        f"{row_id}/protected-image.bin",
        f"{row_id}/native-image.bin",
        f"{row_id}/pt-tls-template.bin",
        f"{row_id}/native-preflight.json",
        f"{row_id}/managed-semantic-gate.txt",
        f"{row_id}/path-provider.so",
        f"{row_id}/outer-profile-invocation.json",
        f"{row_id}/outer-model.json",
        f"{row_id}/outer-pack.json",
        f"{row_id}/outer-pack-invocation.json",
        f"{row_id}/outer-wrapper.bin",
        f"{row_id}/outer-launcher",
        f"{row_id}/outer-baseline.stdout",
        f"{row_id}/outer-baseline.stderr",
        f"{row_id}/outer-baseline-isolation.json",
        f"{row_id}/outer-target.stdout",
        f"{row_id}/outer-target.stderr",
        f"{row_id}/outer-target-isolation.json",
        f"{row_id}/outer-isolation-probe.json",
        f"{row_id}/outer-isolation-probe.stdout",
        f"{row_id}/outer-isolation-probe.stderr",
        f"{row_id}/outer-behavior-comparison.json",
        f"{row_id}/outer-behavioral-oracle.json",
        f"{row_id}/child-checker-results.json",
        f"{row_id}/children/protected/real-sample.{row_id}.protected/SHA256SUMS",
        f"{row_id}/children/rehydration/real-sample.{row_id}/SHA256SUMS",
        f"{row_id}/children/nearest-negative/real-sample.{row_id}.negative/SHA256SUMS",
        f"{row_id}/SHA256SUMS",
    ]
    finalize_outer_row(row_root, row_id)
    return row


def run_promoted_evidence(
    *,
    artifact_root: Path,
    facts_work: Path,
    managed_gate_path: Path,
    tier: str,
    model: str,
    row_id: str,
    source_fixture_id: str,
    runtime_identity: dict[str, Any],
    configuration: dict[str, Any],
) -> dict[str, Any]:
    fixture = Path(configuration["fixture"])
    if fixture.resolve().relative_to(ROOT).as_posix() != source_fixture_id:
        fail(f"TLS source fixture registry identity drifted for {row_id}")
    facts = tls_facts(fixture)
    table, symbol_name = configuration["selector"]
    selector = find_symbol_selector(fixture, table, symbol_name)
    # Keep the original publication paths durable; a partial copy leaves role
    # and stage paths pointing into deleted temporary work.
    runner_parent = artifact_root
    environment = os.environ.copy()
    environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(runner_parent)
    completed = subprocess.run(
        [
            str(TLS_RUNNER),
            "--tier", tier,
            "--unit", row_id,
            "--source", str(fixture),
            "--function-id", selector,
            "--model", model,
            "--profile", "host-context-entry",
            "--runtime", "glibc",
            "--lifecycle", "current-thread",
            "--entry-status", str(configuration["entry_status"]),
            "--producer-id", configuration["producer_id"],
        ],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
    )
    runner_root = runner_parent / row_id
    if completed.returncode != 0 or not (runner_root / "protected-image.bin").is_file():
        failure_root = retain_failed_promoted_row(artifact_root, row_id, runner_root, completed)
        record = json.loads((failure_root / "runner-result.json").read_text(encoding="utf-8"))
        fail(
            f"native glibc transformed TLS row {row_id} failed "
            f"(exit {completed.returncode}, stage {record['firstFailureStage']}); "
            f"retained diagnostics: {failure_root}; "
            + completed.stdout[-2048:] + completed.stderr[-2048:]
        )

    preflight = native_result(fixture)
    if preflight.get("processStatus") != 0 or preflight.get("status") != 0:
        fail(f"native preflight did not accept promoted TLS source {row_id}: {preflight}")
    row = base_row(
        artifact_root,
        row_id,
        model,
        fixture,
        source_fixture_id,
        "host-context-entry",
        "glibc",
        "current-thread",
        "accepted-and-runs",
        configuration["reason"],
        facts,
        managed_gate_path,
        runtime_identity,
        managed_status="accepted",
        loader_status="accepted-and-runs",
        toolchain="gcc/binutils native AArch64",
        loader="host-context.sealed-memfd.dlopen",
        first_failure=None,
        publication="published",
        rollback="not-applicable",
        per_thread="observed",
        zero_fill="not-run" if facts["zeroFillSize"] > 0 else "not-applicable",
        lifecycle_order="entry-dispatch-before-release-image",
        expected_entry_status=configuration["entry_status"],
    )
    row_root = runner_root
    row["sourceSha256"] = sha256(row_root / "source-image.bin")
    row["protectedSha256"] = sha256(row_root / "protected-image.bin")
    row["nativeSha256"] = sha256(row_root / "native-image.bin")
    row["ptTls"]["templateSha256"] = sha256(row_root / "pt-tls-template.bin")
    row["behavioralOracleSha256"] = sha256(row_root / "behavioral-oracle.json")
    row["behaviorComparisonSha256"] = sha256(row_root / "behavior-comparison.json")
    row["evidencePaths"] = [
        f"{row_id}/source-image.bin",
        f"{row_id}/protected-image.bin",
        f"{row_id}/native-image.bin",
        f"{row_id}/pt-tls-template.bin",
        f"{row_id}/native-preflight.json",
        f"{row_id}/managed-semantic-gate.txt",
        f"{row_id}/stage.json",
        f"{row_id}/tls-template.bin",
        f"{row_id}/rehydration.json",
        f"{row_id}/handoff.json",
        f"{row_id}/source-handoff.json",
        f"{row_id}/baseline.stdout",
        f"{row_id}/baseline.stderr",
        f"{row_id}/target.stdout",
        f"{row_id}/target.stderr",
        f"{row_id}/behavior-comparison.json",
        f"{row_id}/behavioral-oracle.json",
        f"{row_id}/SHA256SUMS",
    ]
    finalize_promoted_row(row_root, row_id, tier)
    return row


def run_host_context_local_exec_evidence(
    *,
    artifact_root: Path,
    managed_gate_path: Path,
    tier: str,
    row_id: str,
    source_fixture_id: str,
    runtime_identity: dict[str, Any],
) -> dict[str, Any]:
    configuration = HOST_CONTEXT_CURRENT_THREAD_MODELS["local-exec"]
    fixture = Path(configuration["fixture"])
    if fixture.resolve().relative_to(ROOT).as_posix() != source_fixture_id:
        fail(f"TLS source fixture registry identity drifted for {row_id}")
    facts = tls_facts(fixture)
    selector = find_symbol_selector(fixture, *configuration["selector"])
    environment = os.environ.copy()
    environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(artifact_root)
    completed = subprocess.run(
        [
            str(TLS_RUNNER), "--tier", tier, "--unit", row_id, "--source", str(fixture),
            "--function-id", selector, "--model", "local-exec", "--profile", "host-context-entry",
            "--runtime", "glibc", "--lifecycle", "current-thread", "--entry-status", "43",
            "--producer-id", configuration["producer_id"],
        ],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
    )
    row_root = artifact_root / row_id
    (row_root / "matrix-runner.stdout").write_text(completed.stdout, encoding="utf-8")
    (row_root / "matrix-runner.stderr").write_text(completed.stderr, encoding="utf-8")
    stage_path = row_root / "stage.json"
    required = ("source-image.bin", "protected-image.bin", "native-image.bin", "stage.json", "rehydration.json", "handoff.json", "source-handoff.json", "behavior-comparison.json", "behavioral-oracle.json")
    if any(not (row_root / name).is_file() for name in required):
        fail(f"HostContext local-exec attempt did not retain baseline/target evidence for {row_id}: {completed.stderr[-2048:]}")
    stage = json.loads(stage_path.read_text(encoding="utf-8"))
    tls_evidence = stage.get("tlsEvidence", {})
    result = tls_evidence.get("result")
    if (completed.returncode == 0) != (result == "accepted-and-runs"):
        fail(f"HostContext local-exec runner status and row evidence disagree for {row_id}")
    if result not in {"accepted-and-runs", "runtime-failure"}:
        fail(f"HostContext local-exec attempt has an unsupported result for {row_id}: {result}")

    negative_parent = row_root / "nearest-negative-output"
    negative_environment = os.environ.copy()
    negative_environment["TLS_EVIDENCE_ARTIFACT_ROOT"] = str(negative_parent)
    negative = subprocess.run(
        [
            str(TLS_RUNNER), "--tier", tier, "--unit", row_id, "--source", str(fixture),
            "--function-id", "dynsym:0", "--model", "local-exec", "--profile", "host-context-entry",
            "--runtime", "glibc", "--lifecycle", "current-thread", "--entry-status", "43",
            "--producer-id", configuration["producer_id"],
        ],
        cwd=ROOT,
        env=negative_environment,
        text=True,
        capture_output=True,
    )
    if negative.returncode != 2 or (negative_parent / row_id).exists() or "function selector does not belong" not in negative.stderr:
        fail(f"HostContext local-exec nearest selector negative did not fail before publication for {row_id}")
    (row_root / "nearest-negative.stdout").write_text(negative.stdout, encoding="utf-8")
    (row_root / "nearest-negative.stderr").write_text(negative.stderr, encoding="utf-8")
    (row_root / "nearest-negative.json").write_text(json.dumps({
        "schemaVersion": 1,
        "kind": "tls-host-context-nearest-selector-negative",
        "rowId": row_id,
        "sourceSha256": sha256(row_root / "source-image.bin"),
        "functionSelector": "dynsym:0",
        "exitStatus": negative.returncode,
        "diagnostic": negative.stderr,
        "publication": "not-published",
        "outputRootCreated": False,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    preflight = native_result(fixture)
    if preflight.get("processStatus") != 0 or preflight.get("status") != 0:
        fail(f"HostContext local-exec native preflight failed for {row_id}: {preflight}")
    behavior = json.loads((row_root / "behavioral-oracle.json").read_text(encoding="utf-8"))
    reason = configuration["reason"] if result == "accepted-and-runs" else (
        f"HostContext source/transformed local-exec behavior failed its expected entry value 43; observed source={behavior.get('sourceEntryStatus')} target={behavior.get('targetEntryStatus')}"
    )
    row = base_row(
        artifact_root, row_id, "local-exec", fixture, source_fixture_id,
        "host-context-entry", "glibc", "current-thread", result, reason, facts,
        managed_gate_path, runtime_identity,
        managed_status="semantic-gate-passed",
        loader_status=result,
        toolchain="gcc/binutils native AArch64",
        loader="host-context.sealed-memfd.dlopen",
        first_failure=None if result == "accepted-and-runs" else "behavioral-oracle",
        publication="published",
        rollback="not-applicable",
        per_thread="observed",
        zero_fill="not-run" if facts["zeroFillSize"] > 0 else "not-applicable",
        lifecycle_order="entry-dispatch-before-release-image",
        expected_entry_status=43,
    )
    row["sourceSha256"] = sha256(row_root / "source-image.bin")
    row["protectedSha256"] = sha256(row_root / "protected-image.bin")
    row["nativeSha256"] = sha256(row_root / "native-image.bin")
    row["ptTls"]["templateSha256"] = sha256(row_root / "pt-tls-template.bin")
    row["behavioralOracleSha256"] = sha256(row_root / "behavioral-oracle.json")
    row["behaviorComparisonSha256"] = sha256(row_root / "behavior-comparison.json")
    row["evidencePaths"] = [
        f"{row_id}/{name}" for name in (
            "source-image.bin", "protected-image.bin", "native-image.bin", "pt-tls-template.bin",
            "native-preflight.json", "managed-semantic-gate.txt", "stage.json", "tls-template.bin",
            "rehydration.json", "handoff.json", "source-handoff.json", "baseline.stdout",
            "baseline.stderr", "target.stdout", "target.stderr", "behavior-comparison.json",
            "behavioral-oracle.json", "host-context-runner.status", "host-context-runner.stdout",
            "host-context-runner.stderr", "independent-checker-results.json",
            "nearest-negative.json", "nearest-negative.stdout", "nearest-negative.stderr",
            "matrix-runner.stdout", "matrix-runner.stderr", "SHA256SUMS",
        )
    ]
    if result == "accepted-and-runs":
        finalize_promoted_row(row_root, row_id, tier)
    else:
        finalize_outer_row(row_root, row_id)
    return row


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tier", choices=("pr", "nightly", "release"), required=True)
    parser.add_argument("--artifact-root", type=Path)
    args = parser.parse_args()

    artifact_root = (args.artifact_root or (ROOT / ".artifacts" / "tls-runtime" / args.tier)).resolve()
    try:
        artifact_root.relative_to((ROOT / ".artifacts" / "tls-runtime").resolve())
    except ValueError:
        fail("TLS matrix artifact root must be under .artifacts/tls-runtime")
    if artifact_root.exists():
        shutil.rmtree(artifact_root)
    artifact_root.mkdir(parents=True)
    facts_work = Path(tempfile.mkdtemp(prefix="urprotect-tls-matrix-", dir=os.environ.get("RUNNER_TEMP", "/tmp")))
    try:
        native_compiler = os.environ.get("NATIVE_LAUNCHER_CC", "cc")
        subprocess.run(
            [
                "make",
                "-C",
                str(ROOT / "native/urprotect-runtime"),
                f"CC={native_compiler}",
                "tls-fixture",
                "tlsle-fixture",
                "tlsld-fixture",
                "tlsgd-fixture",
                "tlsdesc-fixture",
                "tls-outer-fixtures",
                "host-image-validation-probe",
            ],
            check=True,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if not PROBE.is_file() or any(
            not Path(configuration["fixture"]).is_file()
            for configuration in ROW_FIXTURES.values()
        ):
            fail("TLS matrix fixture build did not produce every required row-specific source image")

        managed_gate_path = artifact_root / "managed-semantic-gate.txt"
        managed_gate = subprocess.run(
            [
                "dotnet",
                "test",
                "tests/UrProtect.Core.Tests/UrProtect.Core.Tests.csproj",
                "--configuration",
                "Release",
                "--no-build",
                "--no-restore",
                "--filter",
                "FullyQualifiedName~TlsLocalExecWorkflowTests|FullyQualifiedName~Aarch64TlsSequenceRecognizerTests",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        managed_gate_path.write_text(managed_gate.stdout + managed_gate.stderr, encoding="utf-8")
        if managed_gate.returncode != 0:
            fail("managed TLS semantic gate failed")

        registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
        products = enumerate_registry_products(registry)
        policy = registry.get("policy")
        if (
            not isinstance(policy, dict)
            or policy.get("outerRegisteredWorker") != "not-applicable"
            or policy.get("outerRegisteredWorkerReason") != OUTER_WORKER_REASON
        ):
            fail("TLS registry lacks the explicit outer registered-worker profile decision")
        required_promoted_rows = set(REQUIRED_PROMOTED_ROWS)
        required_accepted_rows = set(REQUIRED_ACCEPTED_ROWS)
        required_outer_rows = set(REQUIRED_OUTER_CURRENT_THREAD_ROWS)
        if (
            registry.get("promotedRows") != list(REQUIRED_PROMOTED_ROWS)
            or registry.get("controlRow") != "initial-exec.host-context-entry.glibc.current-thread"
        ):
            fail("TLS registry promotedRows does not match the four row-specific glibc HostContext current-thread models")
        expected_source_fixtures = {
            model: Path(configuration["fixture"]).resolve().relative_to(ROOT).as_posix()
            for model, configuration in ROW_FIXTURES.items()
        }
        if registry.get("sourceFixtures") != expected_source_fixtures:
            fail("TLS registry sourceFixtures does not match the model-specific native fixtures")
        if registry.get("outerSourceFixtures") != OUTER_SOURCE_FIXTURES:
            fail("TLS registry outerSourceFixtures does not match the model-specific executable fixtures")
        if registry.get("outerPathFixture") != OUTER_PATH_FIXTURE:
            fail("TLS registry outerPathFixture does not match the path-preserving dependency fixture")
        rows: list[dict[str, Any]] = []
        promoted_rows: set[str] = set()
        if platform.machine() not in {"aarch64", "arm64"}:
            fail(f"TLS transformed matrix promotion requires native AArch64; got {platform.machine()}")
        runtime_identity = identify_native_glibc()
        has_musl = shutil.which("musl-gcc") is not None
        has_bionic = shutil.which(os.environ.get("BIONIC_CONTAINER_RUNTIME", "docker")) is not None
        for row_id, model, profile, runtime, lifecycle in products:
            if row_id in required_accepted_rows:
                configuration = HOST_CONTEXT_CURRENT_THREAD_MODELS[model]
                try:
                    accepted_row = run_promoted_evidence(
                        artifact_root=artifact_root,
                        facts_work=facts_work,
                        managed_gate_path=managed_gate_path,
                        tier=args.tier,
                        model=model,
                        row_id=row_id,
                        source_fixture_id=registry["sourceFixtures"][model],
                        runtime_identity=runtime_identity,
                        configuration=configuration,
                    )
                except (Exception, SystemExit) as error:
                    accepted_row = record_unexpected_accepted_row_failure(
                        artifact_root=artifact_root,
                        managed_gate_path=managed_gate_path,
                        model=model,
                        row_id=row_id,
                        source_fixture_id=registry["sourceFixtures"][model],
                        runtime_identity=runtime_identity,
                        configuration=configuration,
                        error=error,
                    )
                rows.append(accepted_row)
                if row_id in required_promoted_rows:
                    promoted_rows.add(row_id)
                continue
            if row_id in REQUIRED_HOST_CONTEXT_ATTEMPT_ROWS:
                configuration = HOST_CONTEXT_CURRENT_THREAD_MODELS[model]
                try:
                    host_context_row = run_host_context_local_exec_evidence(
                        artifact_root=artifact_root,
                        managed_gate_path=managed_gate_path,
                        tier=args.tier,
                        row_id=row_id,
                        source_fixture_id=registry["sourceFixtures"][model],
                        runtime_identity=runtime_identity,
                    )
                except (Exception, SystemExit) as error:
                    host_context_row = record_unexpected_accepted_row_failure(
                        artifact_root=artifact_root,
                        managed_gate_path=managed_gate_path,
                        model=model,
                        row_id=row_id,
                        source_fixture_id=registry["sourceFixtures"][model],
                        runtime_identity=runtime_identity,
                        configuration=configuration,
                        error=error,
                    )
                rows.append(host_context_row)
                continue
            if row_id in required_outer_rows:
                configuration = OUTER_EXECVEAT_CURRENT_THREAD_MODELS[model]
                try:
                    outer_row = run_outer_evidence(
                        artifact_root=artifact_root,
                        managed_gate_path=managed_gate_path,
                        tier=args.tier,
                        model=model,
                        row_id=row_id,
                        source_fixture_id=registry["outerSourceFixtures"][model],
                        runtime_identity=runtime_identity,
                        configuration=configuration,
                    )
                except (Exception, SystemExit) as error:
                    outer_row = record_unexpected_outer_row_failure(
                        artifact_root=artifact_root,
                        managed_gate_path=managed_gate_path,
                        model=model,
                        row_id=row_id,
                        source_fixture_id=registry["outerSourceFixtures"][model],
                        runtime_identity=runtime_identity,
                        configuration=configuration,
                        error=error,
                    )
                rows.append(outer_row)
                continue
            configuration = ROW_FIXTURES[model]
            source_fixture = Path(configuration["fixture"])
            source_fixture_id = registry["sourceFixtures"][model]
            facts = tls_facts(source_fixture)
            if profile == "outer-execveat" and lifecycle == "registered-worker":
                result, reason, first_failure = (
                    "not-applicable",
                    policy["outerRegisteredWorkerReason"],
                    "scope",
                )
            elif lifecycle == "registered-worker":
                result, reason, first_failure = (
                    "not-applicable",
                    "registered-worker transformed TLS requires a dedicated managed lifecycle oracle",
                    "scope",
                )
            elif runtime == "musl" and not has_musl:
                result, reason, first_failure = (
                    "environment-unavailable",
                    "musl transformed TLS requires the pinned musl toolchain/runtime",
                    "environment",
                )
            elif runtime == "musl":
                result, reason, first_failure = (
                    "not-applicable",
                    "an independent transformed musl TLS loader/handoff oracle is not registered",
                    "scope",
                )
            elif runtime == "bionic" and not has_bionic:
                result, reason, first_failure = (
                    "environment-unavailable",
                    "bionic transformed TLS requires the native arm64 Termux container",
                    "environment",
                )
            elif runtime == "bionic":
                result, reason, first_failure = (
                    "not-applicable",
                    "an independent transformed bionic TLS loader/handoff oracle is not registered",
                    "scope",
                )
            elif model not in PROMOTED_MODELS or profile != "host-context-entry":
                result, reason, first_failure = (
                    "not-applicable",
                    "managed semantic/layout support exists but no transformed runtime oracle is registered for this row",
                    "semantic",
                )
            else:
                result, reason, first_failure = (
                    "not-applicable",
                    "runtime-specific transformed oracle is not registered for this row",
                    "scope",
                )
            rows.append(
                base_row(
                    artifact_root,
                    row_id,
                    model,
                    source_fixture,
                    source_fixture_id,
                    profile,
                    runtime,
                    lifecycle,
                    result,
                    reason,
                    facts,
                    managed_gate_path,
                    runtime_identity,
                    managed_status="semantic-gate-passed",
                    loader_status="not-run",
                    toolchain="not-run",
                    loader="not-run",
                    first_failure=first_failure,
                    publication="not-published",
                    rollback="not-applicable",
                    per_thread="not-run",
                    zero_fill="not-run",
                    lifecycle_order="not-applicable",
                    profile_inapplicability_reason=(
                        policy["outerRegisteredWorkerReason"]
                        if profile == "outer-execveat" and lifecycle == "registered-worker"
                        else None
                    ),
                )
            )

        produced_row_ids = [row["rowId"] for row in rows]
        product_row_ids = {product[0] for product in products}
        if (
            len(produced_row_ids) != EXPECTED_ROW_COUNT
            or len(set(produced_row_ids)) != EXPECTED_ROW_COUNT
            or set(produced_row_ids) != product_row_ids
            or promoted_rows != required_promoted_rows
        ):
            fail("TLS matrix producer did not emit exactly one row for every registry product")

        document = {
            "schemaVersion": 1,
            "kind": "tls-runtime-evidence",
            "registry": "fixtures/tls-runtime-matrix.json",
            "tier": args.tier,
            "producer": "scripts/run-tls-runtime-matrix.py",
            "rows": rows,
        }
        (artifact_root / "matrix.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        environment = {
            "schemaVersion": 1,
            "architecture": platform.machine(),
            "kernel": platform.release(),
            "pageSize": os.sysconf("SC_PAGESIZE"),
            "muslToolchain": has_musl,
            "bionicContainerRuntime": shutil.which(os.environ.get("BIONIC_CONTAINER_RUNTIME", "docker")),
            "controlRow": registry["controlRow"],
            "promotedRows": sorted(promoted_rows),
            "runtimeIdentity": runtime_identity,
        }
        (artifact_root / "environment.json").write_text(json.dumps(environment, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        entries = []
        for path in sorted(p for p in artifact_root.rglob("*") if p.is_file()):
            entries.append(f"{sha256(path)}  {path.relative_to(artifact_root).as_posix()}")
        (artifact_root / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")
        checker = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check-tls-runtime-matrix-evidence.py"), str(artifact_root), "--registry", str(REGISTRY_PATH)],
            cwd=ROOT,
            text=True,
        )
        if checker.returncode:
            raise SystemExit(checker.returncode)
        print(
            f"TLS transformed matrix: {len(rows)} rows; "
            f"promoted={sorted(promoted_rows)}; control={registry['controlRow']}"
        )
    finally:
        shutil.rmtree(facts_work, ignore_errors=True)


if __name__ == "__main__":
    main()
