#!/usr/bin/env python3
"""Validate hash-bound Protected Image -> Native Image -> execveat evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import stat
import sys
import types
sys.dont_write_bytecode = True
from pathlib import Path, PureWindowsPath
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from real_sample_schema import (
    ISOLATION_ENVIRONMENT_STATUS,
    ISOLATION_PROTOCOL_VERSION,
    validate_isolation_mode_selection,
    validate_isolation_result,
)

DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAX_FILES = 1000
MAX_DIRECTORIES = 512  # Includes the evidence root.
MAX_ENTRIES = 1024
MAX_TREE_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_RECORD_BYTES = 1024 * 1024
MAX_SOURCE_IMAGE_BYTES = 128 * 1024 * 1024
MAX_NATIVE_IMAGE_BYTES = 128 * 1024 * 1024
MAX_PROTECTED_IMAGE_BYTES = 16 * 1024 * 1024
MAX_STREAM_BYTES = 1024 * 1024
UNIT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
LAYOUT_STRATEGIES = frozenset({
    "existing-rx-load-extension",
    "available-program-header-slot",
    "relocated-program-header-table",
})
LAYOUT_DEFAULT = "generic-elf-layout-v1"


def _load_native_runtime_identity_helper() -> Any:
    helper_path = Path(__file__).resolve(strict=True).with_name("native_runtime_identity.py")
    nofollow = getattr(os, "O_NOFOLLOW", None)
    nonblock = getattr(os, "O_NONBLOCK", None)
    if nofollow is None or nonblock is None:
        raise ImportError("runtime identity helper load requires O_NOFOLLOW and O_NONBLOCK")
    descriptor = os.open(helper_path, os.O_RDONLY | os.O_CLOEXEC | nofollow | nonblock)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > 1024 * 1024:
            raise ImportError("runtime identity helper exceeds its bounded regular-file contract")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise ImportError("runtime identity helper was truncated while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ImportError("runtime identity helper grew while reading")
        after = os.fstat(descriptor)
        identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if identity(before) != identity(after) or not stat.S_ISREG(after.st_mode):
            raise ImportError("runtime identity helper changed while reading")
    finally:
        os.close(descriptor)
    source = b"".join(chunks)
    module_name = f"_urprotect_rehydration_runtime_identity_{hashlib.sha256(source).hexdigest()[:16]}"
    module = types.ModuleType(module_name)
    namespace = types.ModuleType.__getattribute__(module, "__dict__")
    namespace["__file__"] = str(helper_path)
    namespace["__package__"] = ""
    exec(compile(source, str(helper_path), "exec"), namespace)
    return module


_RUNTIME_IDENTITY_HELPER = _load_native_runtime_identity_helper()


def fail(message: str) -> None:
    raise SystemExit(message)


SYNTHETIC_NATIVE_HANDOFF_V1_FIELDS = frozenset({
    "schemaVersion",
    "stage",
    "status",
    "helperStatus",
    "helperExitCode",
    "nativeImageSha256",
    "rehydrationRecordSha256",
    "loaderId",
    "memfdCreated",
    "fchmodStatus",
    "fsyncStatus",
    "sealsSupported",
    "sealsApplied",
    "execveatInvoked",
    "execveatStatus",
    "targetStatus",
    "targetSignal",
    "stdoutBytes",
    "stderrBytes",
    "stdoutTruncated",
    "stderrTruncated",
    "targetDurationNanoseconds",
    "maxRssBytes",
    "firstFailureStage",
    "diagnostic",
})


def check_synthetic_native_handoff_v1(
    record: dict[str, Any],
    *,
    expected_diagnostic: str | None = None,
) -> None:
    """Reject syscall/helper claims from a schema-v1 synthetic handoff record."""
    expected_unknowns = {
        "stage": "native-handoff",
        "status": "failed",
        "helperStatus": "not-observed",
        "helperExitCode": None,
        "nativeImageSha256": None,
        "loaderId": None,
        "memfdCreated": None,
        "fchmodStatus": "not-observed",
        "fsyncStatus": "not-observed",
        "sealsSupported": None,
        "sealsApplied": None,
        "execveatInvoked": None,
        "execveatStatus": "not-observed",
        "targetStatus": None,
        "targetSignal": None,
        "stdoutBytes": None,
        "stderrBytes": None,
        "stdoutTruncated": None,
        "stderrTruncated": None,
        "targetDurationNanoseconds": None,
        "maxRssBytes": None,
        "firstFailureStage": "native-handoff",
    }
    if (
        type(record.get("schemaVersion")) is not int
        or record.get("schemaVersion") != 1
        or set(record) != SYNTHETIC_NATIVE_HANDOFF_V1_FIELDS
        or any(record.get(field) != value for field, value in expected_unknowns.items())
    ):
        fail("synthetic handoff record claims unobserved helper or syscall outcomes")
    require_digest(record.get("rehydrationRecordSha256"), "synthetic handoff rehydration record SHA-256")
    diagnostic = record.get("diagnostic")
    if not isinstance(diagnostic, str) or len(diagnostic.encode("utf-8")) > 256:
        fail("synthetic handoff record diagnostic is malformed")
    if expected_diagnostic is not None and diagnostic != expected_diagnostic:
        fail("synthetic handoff record claims unobserved helper or syscall outcomes")


def _file_limit(relative: str) -> int:
    name = PureWindowsPath(relative).name
    if name == "SHA256SUMS":
        return MAX_MANIFEST_BYTES
    if name == "source-image.bin":
        return MAX_SOURCE_IMAGE_BYTES
    if name == "native-image.bin":
        return MAX_NATIVE_IMAGE_BYTES
    if name == "protected-image.bin":
        return MAX_PROTECTED_IMAGE_BYTES
    if name.endswith((".stdout", ".stderr")):
        return MAX_STREAM_BYTES
    if name.endswith(".json"):
        return MAX_RECORD_BYTES
    return MAX_FILE_BYTES


class BoundedEvidenceTree:
    """No-follow bounded snapshot for a standalone rehydration evidence root."""

    @staticmethod
    def _directory_identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
        return metadata.st_dev, metadata.st_ino, metadata.st_mtime_ns, metadata.st_ctime_ns

    @staticmethod
    def _file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
        return metadata.st_size, metadata.st_dev, metadata.st_ino, metadata.st_mtime_ns, metadata.st_ctime_ns

    def __init__(self, root: Path) -> None:
        self.root = Path(os.path.abspath(root))
        self.files: dict[str, tuple[int, int, int, int, int]] = {}
        self.directories: dict[str, tuple[int, int, int, int]] = {}
        self.root_identity: tuple[int, int, int, int] | None = None
        self.preflighted = False

    def _scan(self) -> tuple[dict[str, tuple[int, int, int, int, int]], dict[str, tuple[int, int, int, int]], tuple[int, int, int, int]]:
        directory_flag = getattr(os, "O_DIRECTORY", None)
        nofollow = getattr(os, "O_NOFOLLOW", None)
        if directory_flag is None or nofollow is None:
            fail("rehydration evidence scans require no-follow directory flags")
        try:
            resolved_root = self.root.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            fail(f"rehydration evidence root cannot be resolved safely: {error}")
        if resolved_root != self.root:
            fail("rehydration evidence root must not contain symlink path components")
        files: dict[str, tuple[int, int, int, int, int]] = {}
        directories: dict[str, tuple[int, int, int, int]] = {}
        total_bytes = 0
        entries_seen = 0
        files_seen = 0
        directories_seen = 1
        root_fd = -1
        pending: list[tuple[tuple[str, ...], str, tuple[int, int, int, int] | None]] = [((), "", None)]
        try:
            root_fd = os.open(self.root, os.O_RDONLY | os.O_CLOEXEC | directory_flag | nofollow)
            root_metadata = os.fstat(root_fd)
            if not stat.S_ISDIR(root_metadata.st_mode):
                fail("rehydration evidence root is not a non-symlink directory")
            root_identity = self._directory_identity(root_metadata)
            if self.root_identity is not None and root_identity != self.root_identity:
                fail("rehydration evidence root changed after bounded tree preflight")
            directories[""] = root_identity

            while pending:
                parts, relative_directory, expected_identity = pending.pop()
                directory_fd = os.dup(root_fd)
                opened_relative = ""
                try:
                    directory_identity = self._directory_identity(os.fstat(directory_fd))
                    for part in parts:
                        next_fd = os.open(
                            part,
                            os.O_RDONLY | os.O_CLOEXEC | directory_flag | nofollow,
                            dir_fd=directory_fd,
                        )
                        os.close(directory_fd)
                        directory_fd = next_fd
                        opened_relative = f"{opened_relative}/{part}".lstrip("/")
                        opened_metadata = os.fstat(directory_fd)
                        opened_identity = self._directory_identity(opened_metadata)
                        if (
                            not stat.S_ISDIR(opened_metadata.st_mode)
                            or opened_identity != directories.get(opened_relative)
                        ):
                            fail("rehydration evidence directory changed during bounded tree scan")
                        directory_identity = opened_identity
                    if relative_directory and expected_identity != directories.get(relative_directory):
                        fail("rehydration evidence directory changed during bounded tree scan")
                    with os.scandir(directory_fd) as children:
                        for child in children:
                            name = child.name
                            relative = f"{relative_directory}/{name}".lstrip("/")
                            safe_relative(relative, "rehydration evidence tree path")
                            entries_seen += 1
                            if entries_seen > MAX_ENTRIES:
                                fail("rehydration evidence entry count exceeds its configured bound")
                            metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                            if stat.S_ISLNK(metadata.st_mode):
                                fail(f"rehydration evidence tree contains a symlink: {relative}")
                            if stat.S_ISDIR(metadata.st_mode):
                                if directories_seen >= MAX_DIRECTORIES:
                                    fail("rehydration evidence directory count exceeds its configured bound")
                                directories_seen += 1
                                identity = self._directory_identity(metadata)
                                child_fd = os.open(
                                    name,
                                    os.O_RDONLY | os.O_CLOEXEC | directory_flag | nofollow,
                                    dir_fd=directory_fd,
                                )
                                try:
                                    child_metadata = os.fstat(child_fd)
                                    if (
                                        not stat.S_ISDIR(child_metadata.st_mode)
                                        or self._directory_identity(child_metadata) != identity
                                    ):
                                        fail("rehydration evidence directory changed during bounded tree scan")
                                finally:
                                    os.close(child_fd)
                                directories[relative] = identity
                                pending.append(((*parts, name), relative, identity))
                                continue
                            if not stat.S_ISREG(metadata.st_mode):
                                fail(f"rehydration evidence tree contains a non-regular file: {relative}")
                            if files_seen >= MAX_FILES:
                                fail("rehydration evidence file count exceeds its configured bound")
                            files_seen += 1
                            limit = _file_limit(relative)
                            if metadata.st_size < 0 or metadata.st_size > limit:
                                fail(f"rehydration evidence file exceeds its per-file byte bound: {relative}")
                            total_bytes += metadata.st_size
                            if total_bytes > MAX_TREE_BYTES:
                                fail("rehydration evidence exceeds the bounded tree size")
                            files[relative] = self._file_identity(metadata)
                    if self._directory_identity(os.fstat(directory_fd)) != directory_identity:
                        fail("rehydration evidence directory changed while scanning")
                finally:
                    os.close(directory_fd)
            if self._directory_identity(os.fstat(root_fd)) != root_identity:
                fail("rehydration evidence root changed during bounded tree scan")
            return files, directories, root_identity
        except OSError as error:
            fail(f"rehydration evidence tree cannot be inspected safely: {error}")
        finally:
            if root_fd >= 0:
                os.close(root_fd)

    def preflight(self) -> None:
        self.files, self.directories, self.root_identity = self._scan()
        self.preflighted = True

    def file_size(self, relative: str) -> int | None:
        fact = self.files.get(relative)
        return fact[0] if fact is not None else None

    def read(self, relative: str, limit: int | None = None) -> bytes:
        if not self.preflighted or self.root_identity is None:
            fail("rehydration evidence root was not bounded before reads")
        safe_relative(relative, "rehydration evidence path")
        fact = self.files.get(relative)
        if fact is None:
            fail(f"rehydration evidence file is outside the preflighted tree: {relative}")
        file_limit = _file_limit(relative)
        if limit is not None:
            file_limit = min(file_limit, limit)
        if fact[0] < 0 or fact[0] > file_limit:
            fail(f"rehydration evidence file exceeds its read bound: {relative}")
        directory_flag = getattr(os, "O_DIRECTORY", None)
        nofollow = getattr(os, "O_NOFOLLOW", None)
        root_fd = -1
        directory_fd = -1
        file_fd = -1
        parts = Path(relative).parts
        try:
            root_fd = os.open(self.root, os.O_RDONLY | os.O_CLOEXEC | directory_flag | nofollow)
            if self._directory_identity(os.fstat(root_fd)) != self.root_identity:
                fail("rehydration evidence root changed after bounded tree preflight")
            directory_fd = root_fd
            parent = ""
            for part in parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_CLOEXEC | directory_flag | nofollow, dir_fd=directory_fd)
                next_relative = f"{parent}/{part}".lstrip("/")
                next_metadata = os.fstat(next_fd)
                if (
                    not stat.S_ISDIR(next_metadata.st_mode)
                    or self._directory_identity(next_metadata) != self.directories.get(next_relative)
                ):
                    os.close(next_fd)
                    fail(f"rehydration evidence directory changed after preflight: {next_relative}")
                if directory_fd != root_fd:
                    os.close(directory_fd)
                directory_fd = next_fd
                parent = next_relative
            file_fd = os.open(parts[-1], os.O_RDONLY | os.O_CLOEXEC | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=directory_fd)
            before = os.fstat(file_fd)
            before_identity = self._file_identity(before)
            if not stat.S_ISREG(before.st_mode) or before_identity != fact:
                fail(f"rehydration evidence file changed after preflight: {relative}")
            chunks: list[bytes] = []
            remaining = fact[0]
            while remaining:
                chunk = os.read(file_fd, min(1024 * 1024, remaining))
                if not chunk:
                    fail(f"rehydration evidence file was truncated while reading: {relative}")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(file_fd, 1):
                fail(f"rehydration evidence file grew while reading: {relative}")
            after = os.fstat(file_fd)
            if not stat.S_ISREG(after.st_mode) or self._file_identity(after) != before_identity:
                fail(f"rehydration evidence file changed while reading: {relative}")
            return b"".join(chunks)
        except OSError as error:
            fail(f"rehydration evidence file cannot be read safely: {relative}: {error}")
        finally:
            if file_fd >= 0:
                os.close(file_fd)
            if directory_fd >= 0 and directory_fd != root_fd:
                os.close(directory_fd)
            if root_fd >= 0:
                os.close(root_fd)

    def verify_unchanged(self) -> None:
        if not self.preflighted:
            fail("rehydration evidence tree was not preflighted")
        files, directories, root_identity = self._scan()
        if files != self.files or directories != self.directories or root_identity != self.root_identity:
            fail("rehydration evidence tree changed after bounded preflight")


_ACTIVE_EVIDENCE_TREE: BoundedEvidenceTree | None = None


def read_evidence_file(path: Path, limit: int) -> bytes:
    if _ACTIVE_EVIDENCE_TREE is not None:
        try:
            relative = path.relative_to(_ACTIVE_EVIDENCE_TREE.root).as_posix()
        except ValueError:
            fail("rehydration evidence read escaped its root")
        return _ACTIVE_EVIDENCE_TREE.read(relative, limit)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        fail("rehydration evidence reads require no-follow file opens")
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | nofollow | getattr(os, "O_NONBLOCK", 0))
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size < 0 or before.st_size > limit:
            fail(f"rehydration evidence file is not bounded: {path.name}")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                fail(f"rehydration evidence file was truncated: {path.name}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            fail(f"rehydration evidence file grew: {path.name}")
        after = os.fstat(descriptor)
        if BoundedEvidenceTree._file_identity(before) != BoundedEvidenceTree._file_identity(after):
            fail(f"rehydration evidence file changed while reading: {path.name}")
        return b"".join(chunks)
    except OSError as error:
        fail(f"rehydration evidence file cannot be read safely: {path.name}: {error}")
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def digest(path: Path) -> str:
    return hashlib.sha256(read_evidence_file(path, MAX_TREE_BYTES)).hexdigest()


def require_file(
    root: Path,
    name: str,
    *,
    allow_empty: bool = False,
    max_bytes: int | None = None,
) -> Path:
    path = root / name
    if _ACTIVE_EVIDENCE_TREE is not None:
        try:
            relative = path.relative_to(_ACTIVE_EVIDENCE_TREE.root).as_posix()
        except ValueError:
            fail("rehydration evidence path escaped its root")
        size = _ACTIVE_EVIDENCE_TREE.file_size(relative)
        if size is None or (not allow_empty and size == 0):
            fail(f"missing or invalid rehydration evidence file: {name}")
        if max_bytes is not None and size > max_bytes:
            fail(f"rehydration evidence file exceeds its bound: {name}")
        return path
    try:
        metadata = path.lstat()
    except OSError:
        fail(f"missing or invalid rehydration evidence file: {name}")
    if not stat.S_ISREG(metadata.st_mode) or (not allow_empty and metadata.st_size == 0):
        fail(f"missing or invalid rehydration evidence file: {name}")
    if max_bytes is not None and metadata.st_size > max_bytes:
        fail(f"rehydration evidence file exceeds its bound: {name}")
    return path


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(read_evidence_file(path, MAX_RECORD_BYTES).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"invalid evidence JSON {path.name}: {error}")
    if not isinstance(value, dict):
        fail(f"evidence record is not an object: {path.name}")
    return value


def safe_relative(value: str, label: str) -> Path:
    candidate = Path(value)
    windows = PureWindowsPath(value)
    if (
        not value
        or "\\" in value
        or candidate.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or any(part in {"", ".", ".."} for part in candidate.parts)
        or any(part in {"", ".", ".."} for part in windows.parts)
    ):
        fail(f"{label} is not a safe relative evidence path: {value!r}")
    return candidate


def check_closed_manifest(root: Path) -> dict[str, str]:
    global _ACTIVE_EVIDENCE_TREE
    snapshot = BoundedEvidenceTree(root)
    snapshot.preflight()
    _ACTIVE_EVIDENCE_TREE = snapshot
    manifest = require_file(snapshot.root, "SHA256SUMS")
    manifest_bytes = snapshot.read("SHA256SUMS", MAX_MANIFEST_BYTES)
    entries: dict[str, str] = {}
    try:
        manifest_text = manifest_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        fail(f"SHA256SUMS is not UTF-8: {error}")
    for line_number, line in enumerate(manifest_text.splitlines(), 1):
        fields = line.split("  ", 1)
        if len(fields) != 2 or not DIGEST.fullmatch(fields[0]):
            fail(f"invalid SHA256SUMS entry at line {line_number}")
        relative = safe_relative(fields[1], f"SHA256SUMS:{line_number}").as_posix()
        if relative in entries:
            fail(f"duplicate SHA256SUMS path: {relative}")
        if relative not in snapshot.files:
            fail(f"SHA256SUMS references a missing, symlink, or non-file path: {relative}")
        actual = hashlib.sha256(snapshot.read(relative)).hexdigest()
        if actual != fields[0]:
            fail(f"SHA256SUMS digest mismatch: {relative}")
        entries[relative] = actual

    files = set(snapshot.files) - {"SHA256SUMS"}
    for relative in files:
        if relative.endswith(".tmp") or ".tmp." in relative:
            fail(f"evidence tree retains a temporary file: {relative}")
    if files != set(entries):
        fail(f"SHA256SUMS is not closed (missing={sorted(files - set(entries))}, extra={sorted(set(entries) - files)})")
    snapshot.verify_unchanged()
    return entries


def check_isolation_helper_diagnostics(root: Path) -> None:
    """Validate helper-environment records without treating target output as safe."""
    outcomes = {"helper-environment", "helper-protocol", "helper-timeout"}
    for side in ("baseline", "handoff"):
        stem = f"{side}-isolation"
        record_path = root / f"{stem}-diagnostic.json"
        companion_paths = (
            root / f"{stem}-result.json",
            root / f"{stem}-helper.stdout",
            root / f"{stem}-helper.stderr",
            root / f"{stem}.stdout",
            root / f"{stem}.stderr",
        )
        if record_path.is_symlink():
            fail(f"{side} isolation diagnostic must not be a symlink")
        if not record_path.exists():
            # A successful baseline run retains its protocol-v2 helper result
            # so the schema-v1 summary can be bound to the selected mode. That
            # normal result is not a helper-failure diagnostic sidecar.
            diagnostic_companions = companion_paths[1:] if side == "baseline" else companion_paths
            if any(path.exists() or path.is_symlink() for path in diagnostic_companions):
                fail(f"{side} isolation diagnostic has orphaned retained files")
            if side == "baseline" and (companion_paths[0].exists() or companion_paths[0].is_symlink()):
                baseline_result = read_json(require_file(root, f"{stem}-result.json"))
                baseline_errors = validate_isolation_result(baseline_result)
                if baseline_errors:
                    fail("baseline isolation helper result is invalid: " + "; ".join(baseline_errors))
                if (
                    baseline_result.get("producer") != "run-isolated-real-sample.py"
                    or baseline_result.get("modeSelection", {}).get("requestedMode") != "auto"
                    or baseline_result.get("attempted") is not True
                    or baseline_result.get("readinessSeen") is not True
                    or baseline_result.get("outcome") != "target-exit"
                    or baseline_result.get("helperStatus") is not None
                    or type(baseline_result.get("targetStatus")) is not int
                ):
                    fail("baseline isolation result without a diagnostic does not prove a completed target observation")
            continue

        record = read_json(record_path)
        expected_fields = {
            "schemaVersion", "kind", "side", "outcome", "attempted",
            "helperStatus", "targetStatus", "modeSelection", "resultPath", "resultSha256",
            "helperStdoutPath", "helperStdoutSha256", "helperStderrPath",
            "helperStderrSha256", "isolationStdoutPath", "isolationStdoutSha256",
            "isolationStderrPath", "isolationStderrSha256",
        }
        if set(record) != expected_fields:
            fail(f"{side} isolation diagnostic fields are unsupported")
        if (
            record.get("schemaVersion") != 1
            or record.get("kind") != "rehydration-isolation-helper-diagnostic"
            or record.get("side") != side
            or record.get("outcome") not in outcomes
            or record.get("attempted") is not False
            or record.get("targetStatus") is not None
        ):
            fail(f"{side} isolation diagnostic does not prove a pre-launch helper failure")
        helper_status = record.get("helperStatus")
        if record["outcome"] in {"helper-environment", "helper-timeout"}:
            expected_status = 125 if record["outcome"] == "helper-environment" else 124
            if type(helper_status) is not int or helper_status != expected_status:
                fail(f"{side} isolation diagnostic status does not match its outcome")
        elif helper_status is not None:
            fail(f"{side} helper-protocol diagnostic must not claim a helper status")

        expected_paths = {
            "resultPath": f"{stem}-result.json",
            "helperStdoutPath": f"{stem}-helper.stdout",
            "helperStderrPath": f"{stem}-helper.stderr",
            "isolationStdoutPath": f"{stem}.stdout",
            "isolationStderrPath": f"{stem}.stderr",
        }
        for path_field, expected_name in expected_paths.items():
            if record.get(path_field) != expected_name:
                fail(f"{side} isolation diagnostic {path_field} is not the exact retained path")
        result_path, stdout_path, stderr_path, isolation_stdout_path, isolation_stderr_path = companion_paths
        if any(path.is_symlink() or not path.is_file() for path in companion_paths):
            fail(f"{side} isolation diagnostic is missing a retained helper file")
        result_bytes = read_evidence_file(result_path, 1024 * 1024)
        try:
            result = json.loads(result_bytes.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as error:
            fail(f"{side} isolation helper result is malformed: {error}")
        if not isinstance(result, dict):
            fail(f"{side} isolation helper result is not an object")
        if set(result) != {
            "schemaVersion", "producer", "attempted", "helperStatus", "targetStatus",
            "readinessSeen", "outcome", "modeSelection",
        }:
            fail(f"{side} isolation helper result fields are unsupported")
        protocol_errors = validate_isolation_result(result)
        if protocol_errors:
            fail(f"{side} isolation helper result is invalid: {'; '.join(protocol_errors)}")
        if (
            result.get("schemaVersion") != ISOLATION_PROTOCOL_VERSION
            or result.get("producer") != "run-isolated-real-sample.py"
            or result.get("modeSelection", {}).get("requestedMode") != "auto"
            or result.get("attempted") is not False
            or result.get("readinessSeen") is not False
            or result.get("outcome") != record.get("outcome")
            or result.get("helperStatus") != helper_status
            or result.get("targetStatus") is not None
            or result.get("modeSelection") != record.get("modeSelection")
        ):
            fail(f"{side} isolation diagnostic differs from the retained helper result")
        retained = (
            (result_path, record.get("resultSha256")),
            (stdout_path, record.get("helperStdoutSha256")),
            (stderr_path, record.get("helperStderrSha256")),
            (isolation_stdout_path, record.get("isolationStdoutSha256")),
            (isolation_stderr_path, record.get("isolationStderrSha256")),
        )
        for path, expected_digest in retained:
            require_digest(expected_digest, f"{side} isolation {path.name} SHA-256")
            if digest(path) != expected_digest:
                fail(f"{side} isolation helper diagnostic hash mismatch: {path.name}")

        if side == "baseline":
            full_result = read_evidence_file(
                require_file(root, "baseline-isolation-result.json"), 1024 * 1024
            )
            if full_result != result_bytes:
                fail("baseline isolation result differs from its retained helper diagnostic")
            baseline = read_json(require_file(root, "baseline-isolation.json"))
            expected_effective_status = helper_status if type(helper_status) is int else 125
            if (
                baseline.get("helperStatus") != helper_status
                or baseline.get("targetStatus") is not None
                or baseline.get("effectiveStatus") != expected_effective_status
                or baseline.get("modeSelection") != result.get("modeSelection")
            ):
                fail("baseline isolation status differs from its retained helper diagnostic")
            if (
                baseline.get("stdoutSha256") != record.get("isolationStdoutSha256")
                or baseline.get("stderrSha256") != record.get("isolationStderrSha256")
            ):
                fail("baseline isolation streams differ from their retained helper diagnostic")
        else:
            full_result = read_evidence_file(require_file(root, "handoff-isolation.json"), 1024 * 1024)
            if full_result != result_bytes:
                fail("handoff isolation result differs from its retained helper diagnostic")
            expected_return = {
                "helper-environment": 125,
                "helper-timeout": 124,
                "helper-protocol": 2,
            }[record["outcome"]]
            command = read_json(require_file(root, "handoff-command.json"))
            if (
                command.get("exitStatus") != expected_return
                or command.get("stdoutSha256") != record.get("helperStdoutSha256")
                or command.get("stderrSha256") != record.get("helperStderrSha256")
            ):
                fail("handoff command differs from its retained isolation helper diagnostic")
            handoff = read_json(require_file(root, "handoff.json"))
            expected_message = (
                f"run-isolated-real-sample reported {record['outcome']} before target execution "
                f"(helper status {helper_status}); handoff target was not invoked"
            )
            if (
                handoff.get("stage") != "native-handoff"
                or handoff.get("status") != "failed"
                or handoff.get("firstFailureStage") != "native-handoff"
                or handoff.get("helperStatus") != "not-run"
                or handoff.get("execveatInvoked") is not False
                or handoff.get("targetStatus") is not None
                or handoff.get("diagnostic") != expected_message
            ):
                fail("handoff stage diagnostic differs from its retained isolation helper result")

    diagnostic_path = root / "handoff-process-diagnostic.json"
    result_path = root / "handoff-isolation.json"
    if diagnostic_path.is_symlink():
        fail("handoff process diagnostic must not be a symlink")
    if not diagnostic_path.exists():
        if result_path.exists() and not result_path.is_symlink():
            result = read_json(require_file(root, "handoff-isolation.json"))
            if (
                result.get("producer") == "run-isolated-real-sample.py"
                and result.get("attempted") is True
                and result.get("readinessSeen") is True
                and result.get("outcome") == "target-exit"
                and type(result.get("targetStatus")) is int
                and result.get("targetStatus") != 0
            ):
                fail("failed handoff process has no retained sanitized diagnostic")
        return

    record = read_json(require_file(root, "handoff-process-diagnostic.json"))
    expected_fields = {
        "schemaVersion", "kind", "producer", "commandId", "resultPath", "resultSha256",
        "outcome", "attempted", "readinessSeen", "modeSelection", "exitStatus",
        "isolationStdoutBytes", "isolationStdoutSha256", "sanitizedStdout",
        "sanitizedStdoutSha256", "isolationStderrBytes", "isolationStderrSha256",
        "sanitizedStderr", "sanitizedStderrSha256", "summary",
    }
    if set(record) != expected_fields:
        fail("handoff process diagnostic fields are unsupported")
    if (
        record.get("schemaVersion") != 1
        or record.get("kind") != "native-handoff-process-diagnostic"
        or record.get("producer") != "rehydration-isolation-diagnostics.py"
        or record.get("commandId") != "real-sample.native-image-handoff"
        or record.get("resultPath") != "handoff-isolation.json"
        or record.get("outcome") != "target-exit"
        or record.get("attempted") is not True
        or record.get("readinessSeen") is not True
        or type(record.get("exitStatus")) is not int
        or record.get("exitStatus") == 0
    ):
        fail("handoff process diagnostic does not prove a failed post-readiness command")

    result_bytes = read_evidence_file(require_file(root, "handoff-isolation.json"), MAX_RECORD_BYTES)
    try:
        result = json.loads(result_bytes.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"handoff isolation result is malformed: {error}")
    if not isinstance(result, dict):
        fail("handoff isolation result is not an object")
    protocol_errors = validate_isolation_result(result)
    if protocol_errors:
        fail("handoff isolation result is invalid: " + "; ".join(protocol_errors))
    require_digest(record.get("resultSha256"), "handoff process result SHA-256")
    if (
        hashlib.sha256(result_bytes).hexdigest() != record["resultSha256"]
        or result.get("producer") != "run-isolated-real-sample.py"
        or result.get("attempted") is not True
        or result.get("readinessSeen") is not True
        or result.get("outcome") != "target-exit"
        or result.get("helperStatus") is not None
        or result.get("targetStatus") != record.get("exitStatus")
        or result.get("modeSelection") != record.get("modeSelection")
    ):
        fail("handoff process diagnostic differs from its retained isolation result")

    command = read_json(require_file(root, "handoff-command.json"))
    if (
        command.get("commandId") != record.get("commandId")
        or command.get("exitStatus") != record.get("exitStatus")
    ):
        fail("handoff process diagnostic differs from its command record")
    for stream in ("Stdout", "Stderr"):
        raw_bytes_field = f"isolation{stream}Bytes"
        raw_digest_field = f"isolation{stream}Sha256"
        sanitized_field = f"sanitized{stream}"
        sanitized_digest_field = f"sanitized{stream}Sha256"
        raw_bytes = record.get(raw_bytes_field)
        if type(raw_bytes) is not int or raw_bytes < 0 or raw_bytes > MAX_STREAM_BYTES:
            fail(f"handoff isolation {stream.lower()} byte count is outside its limit")
        raw_digest = record.get(raw_digest_field)
        require_digest(raw_digest, f"handoff isolation {stream.lower()} stream SHA-256")
        if (
            command.get(raw_bytes_field) != raw_bytes
            or command.get(raw_digest_field) != raw_digest
        ):
            fail(f"handoff command does not bind the isolated {stream.lower()} stream")

        sanitized = record.get(sanitized_field)
        if not isinstance(sanitized, str) or len(sanitized.encode("utf-8")) > 4096:
            fail(f"handoff sanitized {stream.lower()} diagnostic is malformed")
        if any(not character.isprintable() and character not in "\n\t" for character in sanitized):
            fail(f"handoff sanitized {stream.lower()} diagnostic has control characters")
        if (
            re.search(r"(?<![A-Za-z0-9_.-])/(?:[^\s:]+)", sanitized)
            or re.search(r"__URP_ISOLATION_READY__:[0-9a-f]{64}__", sanitized)
            or re.search(r"\b[0-9a-fA-F]{64}\b", sanitized)
        ):
            fail(f"handoff sanitized {stream.lower()} diagnostic retains a path, token, or digest")
        sanitized_digest = record.get(sanitized_digest_field)
        require_digest(sanitized_digest, f"handoff sanitized {stream.lower()} SHA-256")
        if hashlib.sha256(sanitized.encode("utf-8")).hexdigest() != sanitized_digest:
            fail(f"handoff sanitized {stream.lower()} diagnostic hash mismatch")

    summary_stream = record["sanitizedStderr"] or record["sanitizedStdout"]
    if summary_stream:
        expected_summary = (
            f"isolated native-handoff command exited {record['exitStatus']} after readiness: "
            f"{summary_stream.strip().replace(chr(10), ' | ')}"
        )[:240]
    else:
        expected_summary = (
            f"isolated native-handoff command exited {record['exitStatus']} after readiness; "
            "no diagnostic output was emitted"
        )[:240]
    if record.get("summary") != expected_summary:
        fail("handoff process diagnostic summary is not derived from sanitized output")

    handoff = read_json(require_file(root, "handoff.json"))
    if handoff.get("schemaVersion") == 1 and handoff.get("stage") == "native-handoff":
        check_synthetic_native_handoff_v1(handoff, expected_diagnostic=expected_summary)


def check_isolation_mode_records(
    root: Path,
    *,
    required_mode: str | None = None,
    expect_failure: bool = False,
) -> None:
    """Bind sanitized baseline and handoff mode claims to helper protocol results."""
    def require_mode(result: dict[str, Any], side: str) -> None:
        if required_mode is None:
            return
        selection = result.get("modeSelection")
        selected = selection.get("mode") if isinstance(selection, dict) else None
        requested = selection.get("requestedMode") if isinstance(selection, dict) else None
        criterion = selection.get("criterion") if isinstance(selection, dict) else None
        if selected == required_mode and (
            (requested == "auto" and criterion == "root-capability-probe-passed")
            or (requested == required_mode and criterion == "explicit-root-policy")
        ):
            return
        if (
            expect_failure
            and result.get("attempted") is False
            and result.get("readinessSeen") is False
            and result.get("helperStatus") == ISOLATION_ENVIRONMENT_STATUS
            and result.get("targetStatus") is None
            and result.get("outcome") == "helper-environment"
        ):
            return
        fail(f"{side} isolation did not use required root mode")

    baseline_result: dict[str, Any] | None = None
    baseline_record_path = root / "baseline-isolation.json"
    baseline_result_path = root / "baseline-isolation-result.json"
    if baseline_record_path.exists() or baseline_record_path.is_symlink() or baseline_result_path.exists() or baseline_result_path.is_symlink():
        baseline_record = read_json(require_file(root, "baseline-isolation.json"))
        baseline_result = read_json(require_file(root, "baseline-isolation-result.json"))
        baseline_errors = validate_isolation_result(baseline_result)
        if baseline_errors:
            fail("baseline isolation helper result is invalid: " + "; ".join(baseline_errors))
        if (
            baseline_result.get("producer") != "run-isolated-real-sample.py"
            or baseline_result.get("modeSelection", {}).get("requestedMode") != "auto"
            or baseline_record.get("modeSelection") != baseline_result.get("modeSelection")
        ):
            fail("baseline isolation mode selection differs from its retained helper result")
        require_mode(baseline_result, "baseline")
        expected_baseline_status = (
            baseline_result.get("targetStatus")
            if type(baseline_result.get("targetStatus")) is int
            else baseline_result.get("helperStatus")
            if type(baseline_result.get("helperStatus")) is int
            else 125
        )
        if (
            type(baseline_record.get("targetStatus")) is not type(baseline_result.get("targetStatus"))
            or type(baseline_record.get("helperStatus")) is not type(baseline_result.get("helperStatus"))
            or type(baseline_record.get("effectiveStatus")) is not int
            or baseline_record.get("targetStatus") != baseline_result.get("targetStatus")
            or baseline_record.get("helperStatus") != baseline_result.get("helperStatus")
            or baseline_record.get("effectiveStatus") != expected_baseline_status
        ):
            fail("baseline isolation status differs from its retained helper result")

    handoff_result_path = root / "handoff-isolation.json"
    handoff_command_path = root / "handoff-command.json"
    if not handoff_result_path.exists() and not handoff_result_path.is_symlink():
        if handoff_command_path.exists() or handoff_command_path.is_symlink():
            fail("handoff command lacks its retained isolation mode record")
        return
    handoff_result_path = require_file(root, "handoff-isolation.json")
    handoff_result = read_json(handoff_result_path)
    handoff_errors = validate_isolation_result(handoff_result)
    if handoff_errors:
        fail("handoff isolation helper result is invalid: " + "; ".join(handoff_errors))
    if (
        handoff_result.get("producer") != "run-isolated-real-sample.py"
        or handoff_result.get("modeSelection", {}).get("requestedMode") != "auto"
    ):
        fail("handoff isolation result does not retain automatic mode selection")
    require_mode(handoff_result, "handoff")
    if (
        baseline_result is not None
        and baseline_result.get("modeSelection") != handoff_result.get("modeSelection")
    ):
        fail("baseline and handoff isolation mode decisions differ")
    handoff_status = (
        handoff_result.get("targetStatus")
        if type(handoff_result.get("targetStatus")) is int
        else handoff_result.get("helperStatus")
        if type(handoff_result.get("helperStatus")) is int
        else 125
    )
    handoff_command = read_json(require_file(root, "handoff-command.json"))
    if type(handoff_command.get("exitStatus")) is not int or handoff_command.get("exitStatus") != handoff_status:
        fail("handoff command status differs from its retained isolation helper result")


def require_digest(value: Any, label: str, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        fail(f"{label} is not a normalized SHA-256 digest")


def check_diagnostics(record: dict[str, Any], status: str) -> None:
    diagnostics = record.get("diagnostics")
    if not isinstance(diagnostics, list) or len(diagnostics) > 128:
        fail("rehydration diagnostics are outside the bounded schema")
    if status == "failed" and not diagnostics:
        fail("failed rehydration stage has no diagnostic")
    for item in diagnostics:
        if not isinstance(item, dict):
            fail("rehydration diagnostic is malformed")
        for field, maximum in (("severity", 16), ("code", 128), ("message", 4096)):
            value = item.get(field)
            if not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum:
                fail(f"rehydration diagnostic {field} is outside its bound")


def _check_producer_stage_resource_plan(resource_plan: Any, passes: list[str]) -> dict[str, Any] | None:
    if resource_plan is None:
        return None
    if not isinstance(resource_plan, dict):
        fail("producer stage v2 coverage resource plan is malformed")
    register_fields = ("usedGeneralRegisters", "reservedGeneralRegisters", "availableScratchRegisters")
    registers: dict[str, list[int]] = {}
    for field in register_fields:
        values = resource_plan.get(field)
        if (not isinstance(values, list) or len(values) > 31
                or any(type(value) is not int or value < 0 or value > 30 for value in values)
                or len(set(values)) != len(values) or values != sorted(values)):
            fail("producer stage v2 coverage resource-plan registers are malformed")
        registers[field] = values
    pressure = resource_plan.get("pressure")
    sufficient = resource_plan.get("sufficient")
    failure_reason = resource_plan.get("failureReason")
    used = registers["usedGeneralRegisters"]
    reserved = registers["reservedGeneralRegisters"]
    available = registers["availableScratchRegisters"]
    if (type(pressure) is not int or pressure < 0 or pressure > 31 or pressure != len(used)
            or type(sufficient) is not bool
            or (failure_reason is not None and (
                not isinstance(failure_reason, str) or not failure_reason
                or len(failure_reason.encode("utf-8")) > 4096))):
        fail("producer stage v2 coverage resource-plan result is malformed")
    flattening = "control-flow-flattening" in passes
    permutation = "register-permutation" in passes
    expected_reserved = [18]
    if flattening or permutation:
        expected_reserved.append(16)
    if flattening and permutation:
        expected_reserved.append(17)
    expected_reserved.sort()
    expected_available = [register for register in range(31) if register not in used and register not in reserved]
    if reserved != expected_reserved or available != expected_available:
        fail("producer stage v2 coverage resource-plan register sets are inconsistent")
    conflicts = sorted(set(used).intersection(reserved))
    if conflicts:
        expected_failure = "Reserved AArch64 register(s) are used by the selected function: "
        expected_failure += ", ".join(f"x{register}" for register in conflicts) + "."
    elif permutation and (9 not in used or 10 not in used):
        expected_failure = "Register permutation requires both x9 and x10 to carry function values."
    else:
        expected_failure = None
    if sufficient is not (expected_failure is None) or failure_reason != expected_failure:
        fail("producer stage v2 coverage resource-plan provenance is inconsistent")
    return resource_plan


def check_producer_stage_v2_coverage(stage: dict[str, Any]) -> None:
    coverage = stage.get("coverage")
    functions = stage.get("functions")
    selectors = stage.get("selectors")
    passes_value = stage.get("passes")
    if not isinstance(coverage, dict) or not isinstance(functions, list) or len(functions) > 64:
        fail("producer stage v2 coverage records are missing or outside their bound")
    if (not isinstance(selectors, list) or not selectors or len(selectors) > 64
            or any(not isinstance(selector, str) or not selector or len(selector.encode("utf-8")) > 256
                   for selector in selectors)):
        fail("producer stage v2 coverage selectors are malformed")
    if (not isinstance(passes_value, list) or not 1 <= len(passes_value) <= 2
            or any(not isinstance(item, str) or not item or len(item.encode("utf-8")) > 128
                   for item in passes_value)
            or len(set(passes_value)) != len(passes_value)):
        fail("producer stage v2 coverage passes are malformed")
    fallback_policy = stage.get("fallbackPolicy")
    if not isinstance(fallback_policy, str) or fallback_policy not in {"none", "skip-insufficient-register-resources"}:
        fail("producer stage v2 coverage fallback policy is unsupported")

    requested_selector_count = len(selectors)
    counts: dict[str, int] = {}
    for field in (
        "requestedFunctionCount", "attemptedFunctionCount", "transformedFunctionCount",
        "skippedFunctionCount", "failedFunctionCount",
    ):
        value = coverage.get(field)
        if type(value) is not int or value < 0 or value > requested_selector_count:
            fail(f"producer stage v2 coverage {field} is not a bounded exact integer")
        counts[field] = value
    requested = counts["requestedFunctionCount"]
    if (counts["attemptedFunctionCount"] > requested
            or counts["transformedFunctionCount"] + counts["skippedFunctionCount"]
            + counts["failedFunctionCount"] != counts["attemptedFunctionCount"]
            or counts["attemptedFunctionCount"] != len(functions)
            or counts["transformedFunctionCount"] != stage.get("transformedFunctionCount")):
        fail("producer stage v2 coverage counters do not reconcile")
    if type(stage.get("transformedFunctionCount")) is not int or not 0 <= stage["transformedFunctionCount"] <= requested:
        fail("producer stage v2 coverage transformed count is malformed")

    dispositions = {"Transformed": 0, "RetainedOriginal": 0, "Failed": 0}
    identities: set[tuple[str, int]] = set()
    pass_counts = {name: [0, 0] for name in passes_value}
    aggregate_diagnostics = 0
    for function in functions:
        if not isinstance(function, dict):
            fail("producer stage v2 coverage contains a malformed function record")
        for field, maximum in (("name", 128), ("table", 16), ("disposition", 32)):
            value = function.get(field)
            if not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum:
                fail(f"producer stage v2 coverage function {field} is malformed")
        if function["table"] not in {"symtab", "dynsym"} or function["disposition"] not in dispositions:
            fail("producer stage v2 coverage function identity or disposition is unsupported")
        for field, maximum in (("tableIndex", 0xFFFFFFFF), ("address", 0xFFFFFFFFFFFFFFFF), ("size", 0xFFFFFFFFFFFFFFFF)):
            value = function.get(field)
            if type(value) is not int or value < 0 or value > maximum:
                fail(f"producer stage v2 coverage function {field} is invalid")
        identity = (function["table"], function["tableIndex"])
        if identity in identities:
            fail("producer stage v2 coverage contains duplicate function identities")
        identities.add(identity)
        attempted = function.get("attemptedPasses")
        applied = function.get("appliedPasses")
        if (not isinstance(attempted, list) or not isinstance(applied, list)
                or len(attempted) > len(passes_value) or len(applied) > len(attempted)
                or any(not isinstance(item, str) for item in attempted + applied)
                or len(set(attempted)) != len(attempted) or len(set(applied)) != len(applied)
                or any(item not in passes_value for item in attempted)
                or any(item not in attempted for item in applied)
                or (function["disposition"] != "Transformed" and applied)
                or (function["disposition"] == "Transformed" and not applied)):
            fail("producer stage v2 coverage function pass records are inconsistent")
        for item in attempted:
            pass_counts[item][0] += 1
        for item in applied:
            pass_counts[item][1] += 1
        outcome = function.get("outcome")
        if outcome is not None and (not isinstance(outcome, str) or outcome not in {
            "InvalidInput", "ProvenUnsafe", "PassUnsupported", "CandidateNeedsValidation",
            "ValidationFailed", "ValidatedWithinScope",
        }):
            fail("producer stage v2 coverage function outcome is unsupported")
        diagnostics = function.get("diagnostics")
        if not isinstance(diagnostics, list) or len(diagnostics) > 128:
            fail("producer stage v2 coverage function diagnostics are outside their bound")
        aggregate_diagnostics += len(diagnostics)
        if aggregate_diagnostics > 128:
            fail("producer stage v2 coverage aggregate function diagnostics exceed their bound")
        for diagnostic in diagnostics:
            if not isinstance(diagnostic, dict):
                fail("producer stage v2 coverage function diagnostic is malformed")
            for field, maximum in (("severity", 16), ("code", 128), ("message", 4096)):
                value = diagnostic.get(field)
                if not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum:
                    fail(f"producer stage v2 coverage function diagnostic {field} is malformed")
            offset = diagnostic.get("offset")
            if offset is not None and (type(offset) is not int or offset < 0 or offset > 0xFFFFFFFFFFFFFFFF):
                fail("producer stage v2 coverage function diagnostic offset is invalid")
        resource_plan = _check_producer_stage_resource_plan(function.get("resourcePlan"), passes_value)
        if function["disposition"] == "RetainedOriginal":
            if (stage.get("fallbackPolicy") != "skip-insufficient-register-resources"
                    or outcome != "PassUnsupported" or not attempted
                    or resource_plan is None or resource_plan["sufficient"] or len(diagnostics) != 1):
                fail("producer stage v2 coverage retained function lacks its insufficient resource plan")
            diagnostic = diagnostics[0]
            if (diagnostic["severity"] != "Error"
                    or diagnostic["code"] != "FunctionResourceUnavailable"
                    or diagnostic.get("offset") != function["address"]
                    or diagnostic["message"] != resource_plan["failureReason"]):
                fail("producer stage v2 coverage retained diagnostic differs from resource-plan provenance")
        dispositions[function["disposition"]] += 1

    if (counts["transformedFunctionCount"] != dispositions["Transformed"]
            or counts["skippedFunctionCount"] != dispositions["RetainedOriginal"]
            or counts["failedFunctionCount"] != dispositions["Failed"]):
        fail("producer stage v2 coverage disposition counts do not match function records")
    _validate_stage_selector_identity_binding(
        selectors,
        functions,
        identities,
        requested,
        require_all=stage.get("status") == "passed" or coverage.get("status") in {"complete", "partial"},
    )
    if stage.get("status") == "passed" and len(functions) < requested:
        fail("producer stage v2 coverage has fewer function records than requested")

    pass_coverage = coverage.get("passes")
    if not isinstance(pass_coverage, list) or len(pass_coverage) != len(passes_value):
        fail("producer stage v2 coverage pass records are missing or outside their bound")
    seen_passes: set[str] = set()
    for item in pass_coverage:
        if not isinstance(item, dict):
            fail("producer stage v2 coverage pass record is malformed")
        pass_name = item.get("pass")
        if not isinstance(pass_name, str) or pass_name not in pass_counts or pass_name in seen_passes:
            fail("producer stage v2 coverage pass identity is duplicate or unsupported")
        seen_passes.add(pass_name)
        values = (item.get("requestedFunctionCount"), item.get("attemptedFunctionCount"), item.get("appliedFunctionCount"))
        if (any(type(value) is not int or value < 0 or value > requested for value in values)
                or values[0] != requested or values[1] != pass_counts[pass_name][0]
                or values[2] != pass_counts[pass_name][1]):
            fail("producer stage v2 coverage pass counts do not match function records")

    status = coverage.get("status")
    if not isinstance(status, str) or status not in {"complete", "partial", "none", "failed"}:
        fail("producer stage v2 coverage status is unsupported")
    if stage.get("status") == "passed":
        expected_status = "partial" if dispositions["RetainedOriginal"] or dispositions["Transformed"] < requested else "complete"
        expected_transformation_status = "partial" if expected_status == "partial" else "passed"
        if (status != expected_status or dispositions["Transformed"] == 0 or dispositions["Failed"] != 0
                or stage.get("transformationStatus") != expected_transformation_status):
            fail("producer stage v2 coverage does not match its passed status")
    elif status in {"complete", "partial"} and stage.get("transformationStatus") != "publication-failed":
        fail("producer stage v2 coverage claims success without a publication failure")


def _stage_selector_matches_function(selector: str, function: dict[str, Any]) -> bool:
    components = (
        f"name={function['name']}",
        f"table={function['table']}",
        f"index={function['tableIndex']}",
        f"address=0x{function['address']:X}",
    )
    for mask in range(1, 1 << len(components)):
        if mask & (1 << 2) and not mask & (1 << 1):
            continue
        candidate = ", ".join(
            component for index, component in enumerate(components) if mask & (1 << index)
        )
        if selector == candidate:
            return True
    return False


def _validate_stage_selector_identity_binding(
    selectors: list[str],
    functions: list[dict[str, Any]],
    function_identities: set[tuple[str, int]],
    requested: int,
    *,
    require_all: bool,
) -> None:
    resolved_identities: set[tuple[str, int]] = set()
    for selector in selectors:
        matches = [function for function in functions if _stage_selector_matches_function(selector, function)]
        if len(matches) == 1:
            resolved_identities.add((matches[0]["table"], matches[0]["tableIndex"]))
        elif require_all:
            fail("producer stage v2 coverage selector identities do not match requested function records")

    if resolved_identities != function_identities or requested != len(resolved_identities):
        fail("producer stage v2 coverage selector identities do not match requested function records")


def validate_sanitized_real_sample_payloads(root: Path) -> None:
    """Require runner-private source and command output bytes to be absent."""
    source_path = root / "source-image.bin"
    if source_path.is_symlink() or source_path.exists():
        fail("sanitized real-sample evidence retains the raw Source Image")
    for name in (
        "stdout.txt",
        "stderr.txt",
        "baseline.stdout",
        "baseline.stderr",
        "target.stdout",
        "target.stderr",
        "handoff.stdout",
        "handoff.stderr",
        "handoff-build.stdout",
        "handoff-build.stderr",
        "rehydration-command.stdout",
        "rehydration-command.stderr",
        "rehydration-run.stdout",
        "rehydration-run.stderr",
        "negative-command.stdout",
        "negative-command.stderr",
        "producer-check.stderr",
    ):
        path = root / name
        if path.is_symlink():
            fail(f"sanitized real-sample evidence contains a raw behavior stream symlink: {name}")
        if path.exists() and (not path.is_file() or path.stat().st_size != 0):
            fail(f"sanitized real-sample evidence retains a raw behavior stream: {name}")


def check_producer(
    root: Path,
    unit: str,
    *,
    sanitized_source_sha256: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bytes | None, bytes | None]:
    stage = read_json(require_file(root, "stage.json"))
    schema_version = stage.get("schemaVersion")
    if type(schema_version) is not int or schema_version not in {1, 2} or stage.get("stage") != "protected-image-producer":
        fail("producer stage schema or identity is unsupported")
    if not isinstance(stage.get("status"), str) or stage.get("status") not in {"passed", "failed"}:
        fail("producer stage has an unsupported status")
    if stage.get("unitId") != unit:
        fail("producer stage unit does not match the requested unit")
    sanitized_source = sanitized_source_sha256 is not None
    if sanitized_source:
        require_digest(sanitized_source_sha256, "sanitized real-sample source SHA-256")
        validate_sanitized_real_sample_payloads(root)
        if stage.get("sourceSha256") != sanitized_source_sha256:
            fail("sanitized real-sample producer stage does not bind the locked source")
    if schema_version == 2:
        check_producer_stage_v2_coverage(stage)
    if stage.get("status") == "failed":
        if (root / "protected-image.bin").exists() or (root / "protected-image.json").exists():
            fail("failed producer stage retained a Protected Image success artifact")
        return stage, {}, None, None

    role = read_json(require_file(root, "protected-image.json"))
    artifact = require_file(root, "protected-image.bin", max_bytes=16 * 1024 * 1024)
    if sanitized_source:
        source_bytes = None
    else:
        source_path = require_file(root, "source-image.bin", max_bytes=MAX_SOURCE_IMAGE_BYTES)
        source_bytes = read_evidence_file(source_path, MAX_SOURCE_IMAGE_BYTES)
    artifact_bytes = read_evidence_file(artifact, MAX_PROTECTED_IMAGE_BYTES)
    if role.get("schemaVersion") != 1 or role.get("artifactRole") != "protected-image":
        fail("producer role is not a Protected Image v1 role record")
    if role.get("abiId") != "urprotect.protected-image.v1" or role.get("abiVersion") != 1:
        fail("producer role ABI identity is unsupported")
    if role.get("unitId") != unit or stage.get("unitId") != role.get("unitId"):
        fail("producer stage/role unit binding mismatch")
    if role.get("profile") not in {"outer-execveat", "host-context-entry"} or stage.get("profile") != role.get("profile"):
        fail("producer stage/role profile binding mismatch")
    for field in ("sourceSha256", "requestSha256", "producerBuildSha256", "artifactSha256"):
        require_digest(role.get(field), f"producer role {field}")
    for field in ("sourceSha256", "requestSha256", "producerBuildSha256", "artifactSha256"):
        if role.get(field) != stage.get(field):
            fail(f"producer role/stage {field} binding mismatch")
    if sanitized_source:
        if role["sourceSha256"] != sanitized_source_sha256:
            fail("sanitized real-sample role does not bind the locked source")
    elif digest(source_path) != role["sourceSha256"]:
        fail("retained Source Image hash does not match the producer record")
    if digest(artifact) != role["artifactSha256"] or role.get("artifactSize") != len(artifact_bytes):
        fail("Protected Image bytes do not match the producer role")
    if role.get("rehydratorConsumerId") != stage.get("rehydratorConsumerId"):
        fail("producer consumer binding mismatch")
    if artifact_bytes[:4] != b"UPPI" or len(artifact_bytes) < 52:
        fail("Protected Image is not a bounded ABI v1 artifact")
    if int.from_bytes(artifact_bytes[12:16], "little") != len(artifact_bytes):
        fail("Protected Image declared size does not match the retained artifact")
    if hashlib.sha256(artifact_bytes[:-32]).digest() != artifact_bytes[-32:]:
        fail("Protected Image canonical integrity digest mismatch")
    return stage, role, source_bytes, artifact_bytes


def check_rehydration(
    root: Path,
    unit: str,
    producer_stage: dict[str, Any],
    role: dict[str, Any],
    source: bytes | None,
    protected: bytes | None,
    *,
    allow_sanitized_source: bool = False,
) -> tuple[dict[str, Any], str | None]:
    record = read_json(require_file(root, "rehydration.json"))
    if record.get("schemaVersion") != 1 or record.get("stage") != "rehydration":
        fail("rehydration stage schema or identity is unsupported")
    if record.get("status") not in {"passed", "failed"}:
        fail("rehydration stage has an unsupported status")
    if record.get("unitId") != unit:
        fail("rehydration unit binding mismatch")
    if (
        record.get("abiId") != "urprotect.protected-image.v1"
        or record.get("abiVersion") != 1
        or record.get("architecture") != "AArch64"
        or record.get("layoutStrategy") not in LAYOUT_STRATEGIES | {LAYOUT_DEFAULT}
    ):
        fail("rehydration ABI, architecture, or layout binding is unsupported")
    check_diagnostics(record, record["status"])
    if record["status"] == "passed":
        if record.get("layoutStrategy") not in LAYOUT_STRATEGIES:
            fail("passed rehydration stage does not bind a selected generic ELF layout strategy")
        evidence = record.get("layoutEvidence")
        if not isinstance(evidence, dict):
            fail("passed rehydration stage does not retain bounded layout evidence")
        layout_schema = evidence.get("schemaVersion")
        if type(layout_schema) is not int or layout_schema not in {3, 4}:
            fail("rehydration layout evidence schema is unsupported")
        if evidence.get("strategyValue") != record.get("layoutStrategy"):
            fail("rehydration layout evidence strategy does not match the record")
        for field in ("sourceSha256", "outputSha256", "preservedMetadataSha256"):
            require_digest(evidence.get(field), f"rehydration layoutEvidence.{field}")
        if evidence.get("sourceSha256") != record.get("sourceSha256") or evidence.get("outputSha256") != record.get("nativeImageSha256"):
            fail("rehydration layout evidence digest bindings do not match the record")
        if evidence.get("outputLength") != record.get("nativeImageSize"):
            fail("rehydration layout evidence size does not match the record")
        for field in ("placements", "addressMap", "branchDecisions"):
            value = evidence.get(field)
            if not isinstance(value, list) or len(value) > 4096:
                fail(f"rehydration layout evidence {field} is outside its bound")
        if (
            producer_stage.get("status") != "passed"
            or role == {}
            or (source is None and not allow_sanitized_source)
            or protected is None
        ):
            fail("rehydration passed without a passed producer and retained inputs")
        if record.get("firstFailureStage") is not None or record.get("materializationStatus") != "passed":
            fail("passed rehydration stage contains failure state")
        if record.get("handoffRecordPath") != "handoff.json" or record.get("rawEvidenceManifestPath") != "SHA256SUMS":
            fail("rehydration stage does not bind the handoff record and closed evidence manifest")
        handoff = read_json(require_file(root, "handoff.json"))
        require_digest(record.get("handoffRecordSha256"), "rehydration handoff record")
        require_digest(record.get("preHandoffRecordSha256"), "rehydration pre-handoff record")
        if record.get("handoffRecordSha256") != digest(root / "handoff.json"):
            fail("rehydration record does not bind the retained handoff record")
        if record.get("handoffStatus") != handoff.get("status"):
            fail("rehydration record handoff status differs from the handoff record")
        if handoff.get("rehydrationRecordSha256") != record.get("preHandoffRecordSha256"):
            fail("handoff record does not bind the pre-handoff rehydration record")
        bindings = {
            "profile": role["profile"],
            "sourceSha256": role["sourceSha256"],
            "requestSha256": role["requestSha256"],
            "protectedImageSha256": role["artifactSha256"],
            "protectedImageSize": role["artifactSize"],
            "producerId": role["producerId"],
            "producerBuildSha256": role["producerBuildSha256"],
            "consumerId": role["rehydratorConsumerId"],
        }
        for field, expected in bindings.items():
            if record.get(field) != expected:
                fail(f"rehydration {field} binding does not match the producer")
        for field in ("sourceSha256", "requestSha256", "protectedImageSha256", "producerBuildSha256", "consumerBuildSha256", "nativeImageSha256"):
            require_digest(record.get(field), f"rehydration {field}")
        native_path = require_file(root, "native-image.bin", max_bytes=MAX_NATIVE_IMAGE_BYTES)
        native_bytes = read_evidence_file(native_path, MAX_NATIVE_IMAGE_BYTES)
        if len(native_bytes) > MAX_NATIVE_IMAGE_BYTES or len(native_bytes) != record.get("nativeImageSize"):
            fail("Native Image size is outside the bound or differs from the rehydration record")
        if digest(native_path) != record["nativeImageSha256"]:
            fail("Native Image hash differs from the rehydration record")
        if record["nativeImageSha256"] in {role["sourceSha256"], role["artifactSha256"]}:
            fail("Native Image aliases the Source or Protected Image")
        if native_bytes[:6] != b"\x7fELF\x02\x01" or len(native_bytes) < 64:
            fail("Native Image is not ELF64 little-endian")
        if int.from_bytes(native_bytes[18:20], "little") != 183:
            fail("Native Image is not AArch64")
        if native_bytes[16:18] not in {b"\x02\x00", b"\x03\x00"}:
            fail("Native Image type is not ET_EXEC or ET_DYN")
        if layout_schema == 4:
            unwind_edits = evidence.get("unwindEdits")
            if not isinstance(unwind_edits, list) or len(unwind_edits) > 4096:
                fail("compact unwind edits are outside their bound")
            errors = validate_compact_unwind_edits(unwind_edits, native_bytes)
            if errors:
                fail(errors[0])
        native_role = read_json(require_file(root, "native-image.json"))
        if native_role.get("schemaVersion") != 1 or native_role.get("artifactRole") != "native-image":
            fail("Native Image role record is unsupported")
        if native_role.get("abiId") != "urprotect.native-image.v1" or native_role.get("abiVersion") != 1:
            fail("Native Image ABI identity is unsupported")
        if native_role.get("nativeImageSha256") != record["nativeImageSha256"] or native_role.get("nativeImageSize") != len(native_bytes):
            fail("Native Image role bytes do not match its rehydration record")
        if native_role.get("rehydrationRecordSha256") != digest(root / "rehydration.json"):
            fail("Native Image role does not bind the retained rehydration record")
        for field, expected in {
            "unitId": record["unitId"],
            "profile": record["profile"],
            "sourceSha256": record["sourceSha256"],
            "protectedImageSha256": record["protectedImageSha256"],
            "producerId": record["producerId"],
            "producerBuildSha256": record["producerBuildSha256"],
            "consumerId": record["consumerId"],
            "consumerBuildSha256": record["consumerBuildSha256"],
        }.items():
            if native_role.get(field) != expected:
                fail(f"Native Image role {field} binding mismatch")
        return record, record["nativeImageSha256"]

    if (root / "native-image.bin").exists() or (root / "native-image.json").exists():
        fail("failed rehydration stage retained a successful Native Image or role record")
    if producer_stage.get("status") == "passed" and role:
        bindings = {
            "profile": role["profile"],
            "sourceSha256": role["sourceSha256"],
            "requestSha256": role["requestSha256"],
            "protectedImageSha256": role["artifactSha256"],
            "protectedImageSize": role["artifactSize"],
            "producerId": role["producerId"],
            "producerBuildSha256": role["producerBuildSha256"],
            "consumerId": role["rehydratorConsumerId"],
        }
        for field, expected in bindings.items():
            if record.get(field) != expected:
                fail(f"failed rehydration {field} does not retain the producer binding")
    if record.get("nativeImageSha256") is not None or record.get("nativeImageSize") is not None:
        fail("failed rehydration record claims Native Image bytes")
    return record, None


def host_context_exit_status(entry_status: int) -> int:
    return 1 if entry_status < 0 else 255 if entry_status > 255 else entry_status


def validate_compact_unwind_edits(edits: Any, native_bytes: bytes) -> list[str]:
    """Validate schema-v4 edit fields and non-overlap before hashing ranges."""
    if not isinstance(edits, list) or len(edits) > 4096:
        return ["compact unwind edits are outside their bound"]
    ranges: list[tuple[int, int, str]] = []
    for edit in edits:
        if not isinstance(edit, dict) or set(edit) != {"offset", "kind", "byteLength", "bytesSha256"}:
            return ["compact unwind edit fields are unsupported"]
        offset_value = edit.get("offset")
        if not isinstance(offset_value, dict) or set(offset_value) != {"value"}:
            return ["compact unwind edit offset is malformed"]
        offset = offset_value.get("value")
        kind = edit.get("kind")
        byte_length = edit.get("byteLength")
        digest_value = edit.get("bytesSha256")
        if type(offset) is not int or offset < 0:
            return ["compact unwind edit offset is invalid"]
        if type(kind) is not int or kind != 7:
            return ["compact unwind edit kind is unsupported"]
        if type(byte_length) is not int or byte_length <= 0 or byte_length > MAX_NATIVE_IMAGE_BYTES:
            return ["compact unwind edit byte length is outside its bound"]
        if not isinstance(digest_value, str) or not DIGEST.fullmatch(digest_value):
            return ["compact unwind edit digest is malformed"]
        if offset > len(native_bytes) or byte_length > len(native_bytes) - offset:
            return ["compact unwind edit exceeds the retained Native Image"]
        ranges.append((offset, offset + byte_length, digest_value))

    ordered_ranges = sorted(ranges)
    for previous, current in zip(ordered_ranges, ordered_ranges[1:]):
        if current[0] < previous[1]:
            return ["compact unwind edit ranges overlap"]

    native_view = memoryview(native_bytes)
    for offset, end, expected_digest in ranges:
        if hashlib.sha256(native_view[offset:end]).hexdigest() != expected_digest:
            return ["compact unwind edit digest does not match the retained Native Image bytes"]
    return []


def check_handoff(
    root: Path,
    rehydration: dict[str, Any],
    native_hash: str | None,
    expected_runtime: str,
    require_runtime_identity: bool,
    *,
    sanitized_streams: bool = False,
) -> tuple[dict[str, Any], str | None]:
    record = read_json(require_file(root, "handoff.json"))
    if record.get("schemaVersion") == 1 and record.get("stage") == "host-context-handoff":
        if record.get("status") != "passed" or rehydration.get("status") != "passed" or native_hash is None:
            fail("HostContext handoff did not pass after Native Image materialization")
        if record.get("loaderId") != "host-context.sealed-memfd.dlopen":
            fail("HostContext handoff used an unsupported loader identity")
        if record.get("nativeImageSha256") != native_hash:
            fail("HostContext handoff image hash does not match the Native Image")
        if type(record.get("entryStatus")) is not int:
            fail("HostContext handoff entry status is malformed")
        if (
            type(record.get("processStatus")) is not int
            or not 0 <= record["processStatus"] <= 255
            or record["processStatus"] != host_context_exit_status(record["entryStatus"])
            or rehydration.get("processStatus") != record.get("processStatus")
        ):
            fail("HostContext handoff process status does not bind the observed entry status")
        if record.get("releaseStatus") != "passed" or record.get("releaseOrder") != "entry-dispatch-before-release-image":
            fail("HostContext handoff release order did not pass")
        if record.get("rehydrationRecordSha256") != rehydration.get("preHandoffRecordSha256"):
            fail("HostContext handoff does not bind the pre-handoff rehydration record")
        try:
            _RUNTIME_IDENTITY_HELPER.validate_handoff_runtime_identity(
                root,
                record,
                expected_runtime=expected_runtime,
                expected_role="target",
                expected_image_sha256=native_hash,
                required=require_runtime_identity,
            )
        except ValueError as error:
            fail(f"native runtime identity invalid: {error}")
        return record, native_hash
    handoff_schema = record.get("schemaVersion")
    if type(handoff_schema) is not int or handoff_schema not in {1, 2, 3} or record.get("stage") != "native-handoff":
        fail("native handoff record schema or stage is unsupported")
    if record.get("status") not in {"passed", "failed", "not-run"}:
        fail("native handoff record status is unsupported")
    if handoff_schema == 1 and record.get("helperStatus") == "not-observed":
        check_synthetic_native_handoff_v1(record)
    if handoff_schema in {2, 3}:
        for field in ("memfdCreateInvoked", "memfdExecFlagRequested", "legacyMemfdFallback", "memfdCreated", "execveatInvoked"):
            if type(record.get(field)) is not bool:
                fail(f"native handoff syscall observation {field} is malformed")
        scope = record.get("memfdNoexecScope")
        if scope is not None and (type(scope) is not int or scope not in {0, 1, 2}):
            fail("native handoff memfd noexec scope is malformed")
        create_errno = record.get("memfdCreateErrno")
        if record["memfdCreateInvoked"]:
            if type(create_errno) is not int or not 0 <= create_errno <= 65535:
                fail("native handoff memfd_create errno is malformed")
            if record["memfdCreated"] != (create_errno == 0):
                fail("native handoff memfd_create status differs from its errno")
            if not record["memfdExecFlagRequested"]:
                fail("native handoff did not retain its executable memfd request")
        elif create_errno is not None or record["memfdCreated"] or record["memfdExecFlagRequested"] or record["legacyMemfdFallback"]:
            fail("native handoff retained memfd_create results without an invocation")
        exec_errno = record.get("execveatErrno")
        if record.get("diagnostic") == "ExecveatFailed" and (
            not record["execveatInvoked"]
            or type(exec_errno) is not int
            or exec_errno <= 0
            or record.get("helperExitCode") != 67
        ):
            fail("native handoff execveat failure lacks a retained errno")
        if record["execveatInvoked"]:
            if type(exec_errno) is not int or not 0 <= exec_errno <= 65535:
                fail("native handoff execveat errno is malformed")
        elif exec_errno is not None:
            fail("native handoff retained execveat errno without an invocation")
        if handoff_schema == 3:
            if record["execveatInvoked"] and (
                (exec_errno == 0) != (record.get("execveatStatus") == "passed")
            ):
                fail("native handoff primary execveat status differs from its errno")
            fallback_invoked = record.get("execveatFallbackInvoked")
            fallback_status = record.get("execveatFallbackStatus")
            fallback_errno = record.get("execveatFallbackErrno")
            fallback_path = record.get("execveatFallbackPath")
            fallback_loader = "kernel.execveat-at-empty-path-with-proc-self-fd-fallback"
            if type(fallback_invoked) is not bool:
                fail("native handoff fallback invocation flag is malformed")
            if fallback_invoked:
                if (
                    exec_errno != 13
                    or fallback_status not in {"passed", "failed"}
                    or type(fallback_errno) is not int
                    or not 0 <= fallback_errno <= 65535
                    or not isinstance(fallback_path, str)
                    or not re.fullmatch(r"/proc/self/fd/[0-9]+", fallback_path)
                    or record.get("loaderId") != fallback_loader
                ):
                    fail("native handoff fallback path must identify the same proc fd after EACCES")
                if (fallback_status == "passed") != (fallback_errno == 0):
                    fail("native handoff fallback status differs from its retained errno")
            elif (
                fallback_status != "not-run"
                or fallback_errno is not None
                or fallback_path is not None
                or record.get("loaderId") != "kernel.execveat-at-empty-path"
            ):
                fail("native handoff without a fallback retains fallback evidence")
        if record["status"] == "passed":
            primary_passed = exec_errno == 0
            fallback_passed = handoff_schema == 3 and record.get("execveatFallbackStatus") == "passed"
            status_matches_execution = record.get("execveatStatus") == "passed"
            if handoff_schema == 3 and fallback_passed and exec_errno == 13:
                status_matches_execution = record.get("execveatStatus") == "failed"
            if create_errno != 0 or not (primary_passed or fallback_passed) or not status_matches_execution:
                fail("passing native handoff has inconsistent syscall errno observations")
    if record["status"] == "passed":
        if rehydration.get("status") != "passed" or native_hash is None:
            fail("native handoff passed without a passed Native Image stage")
        for field in ("helperStatus", "loaderId", "fchmodStatus", "fsyncStatus", "execveatStatus"):
            if not isinstance(record.get(field), str):
                fail(f"native handoff is missing {field}")
        if record.get("helperStatus") != "passed" or record.get("helperExitCode") != 0:
            fail("native handoff helper status is not a successful helper result")
        supported_loaders = {"kernel.execveat-at-empty-path"}
        if handoff_schema == 3 and record.get("execveatFallbackStatus") == "passed":
            supported_loaders.add("kernel.execveat-at-empty-path-with-proc-self-fd-fallback")
        if record.get("loaderId") not in supported_loaders:
            fail("strict native handoff used an unsupported loader boundary")
        if record.get("nativeImageSha256") != native_hash:
            fail("native handoff image hash does not match the Native Image")
        expected_rehydration_hash = rehydration.get("preHandoffRecordSha256") or digest(root / "rehydration.json")
        if record.get("rehydrationRecordSha256") != expected_rehydration_hash:
            fail("native handoff does not bind the retained rehydration record")
        for field in ("memfdCreated", "sealsSupported", "sealsApplied", "execveatInvoked"):
            if record.get(field) is not True:
                fail(f"strict native handoff did not prove {field}")
        primary_execveat_passed = record.get("execveatStatus") == "passed"
        fallback_execveat_passed = handoff_schema == 3 and record.get("execveatFallbackStatus") == "passed"
        if record.get("fchmodStatus") != "passed" or record.get("fsyncStatus") != "passed" or not (
            primary_execveat_passed or fallback_execveat_passed
        ):
            fail("strict native handoff setup or execveat failed")
        target_status = record.get("targetStatus")
        target_signal = record.get("targetSignal")
        target_exit_observed = (
            type(target_status) is int and 0 <= target_status <= 255 and target_signal is None
        )
        target_signal_observed = (
            target_status is None and type(target_signal) is int and 1 <= target_signal < signal.NSIG
        )
        if not (target_exit_observed or target_signal_observed):
            fail("native handoff target outcome is malformed")
        if sanitized_streams:
            validate_sanitized_real_sample_payloads(root)
            for field in ("stdoutBytes", "stderrBytes"):
                value = record.get(field)
                if type(value) is not int or value < 0 or value > MAX_STREAM_BYTES:
                    fail(f"native handoff {field} is outside the bounded stream limit")
        else:
            stdout = read_evidence_file(require_file(root, "target.stdout", allow_empty=True, max_bytes=MAX_STREAM_BYTES), MAX_STREAM_BYTES)
            stderr = read_evidence_file(require_file(root, "target.stderr", allow_empty=True, max_bytes=MAX_STREAM_BYTES), MAX_STREAM_BYTES)
            if len(stdout) > MAX_STREAM_BYTES or len(stderr) > MAX_STREAM_BYTES:
                fail("native handoff captured streams exceed their output bounds")
            if record.get("stdoutBytes") != len(stdout) or record.get("stderrBytes") != len(stderr):
                fail("native handoff stream byte counts do not match retained streams")
        if record.get("stdoutTruncated") is not False or record.get("stderrTruncated") is not False:
            fail("native handoff streams were truncated on a passing target")
        return record, native_hash

    if record.get("status") == "not-run" and rehydration.get("status") == "passed":
        if record.get("execveatInvoked") is True:
            fail("not-run handoff record claims an execveat invocation")
    elif record.get("status") == "failed" and rehydration.get("status") == "failed":
        if record.get("execveatStatus") == "passed":
            fail("handoff stage passed after failed rehydration")
    if native_hash is not None and record.get("nativeImageSha256") not in {None, native_hash}:
        fail("failed handoff record is bound to a different Native Image")
    if record.get("rehydrationRecordSha256") is not None:
        final_rehydration_hash = digest(root / "rehydration.json")
        pre_handoff_hash = rehydration.get("preHandoffRecordSha256")
        if pre_handoff_hash is not None:
            require_digest(pre_handoff_hash, "rehydration pre-handoff record")
        allowed_rehydration_hashes = {final_rehydration_hash}
        if pre_handoff_hash is not None:
            allowed_rehydration_hashes.add(pre_handoff_hash)
        if record.get("rehydrationRecordSha256") not in allowed_rehydration_hashes:
            fail("handoff record is bound to a different rehydration record")
    return record, None


def check_target_loader(
    root: Path,
    handoff: dict[str, Any],
    handoff_hash: str | None,
    native_hash: str | None,
    *,
    sanitized_streams: bool = False,
) -> dict[str, Any]:
    record = read_json(require_file(root, "target-loader.json"))
    if record.get("schemaVersion") != 1 or record.get("stage") != "target-loader":
        fail("target loader record schema or identity is unsupported")
    if record.get("status") not in {"passed", "failed", "not-run"}:
        fail("target loader record status is unsupported")
    if record.get("status") == "passed":
        if handoff.get("status") != "passed" or native_hash is None or handoff_hash is None:
            fail("target loader passed without a successful handoff")
        expected_loader = "host-context.sealed-memfd.dlopen" if handoff.get("stage") == "host-context-handoff" else handoff.get("loaderId")
        if expected_loader not in {
            "host-context.sealed-memfd.dlopen",
            "kernel.execveat-at-empty-path",
            "kernel.execveat-at-empty-path-with-proc-self-fd-fallback",
        }:
            fail("target loader record names an unsupported loader")
        if record.get("loaderId") != expected_loader:
            fail("target loader record names an unsupported loader")
        if record.get("nativeImageSha256") != native_hash or record.get("evidenceSha256") != handoff_hash:
            fail("target loader does not bind the exact Native Image and handoff record")
        expected_target_status = handoff.get("targetStatus", handoff.get("entryStatus"))
        if record.get("targetStatus") != expected_target_status or record.get("targetSignal") != handoff.get("targetSignal"):
            fail("target loader target status differs from the handoff record")
        if handoff.get("stage") == "host-context-handoff" and record.get("targetProcessStatus") != handoff.get("processStatus"):
            fail("target loader process status differs from the observed HostContext process status")
        for stream_name, field in (("target.stdout", "stdoutSha256"), ("target.stderr", "stderrSha256")):
            if sanitized_streams:
                if not isinstance(record.get(field), str) or not DIGEST.fullmatch(record[field]):
                    fail(f"target loader {field} is not a sanitized stream digest")
                if record.get("stdoutBytes" if stream_name.endswith("stdout") else "stderrBytes") != handoff.get(
                    "stdoutBytes" if stream_name.endswith("stdout") else "stderrBytes"
                ):
                    fail(f"target loader {field} byte count differs from the handoff record")
            elif record.get(field) != digest(require_file(root, stream_name, allow_empty=True, max_bytes=MAX_STREAM_BYTES)):
                fail(f"target loader {field} does not bind its retained stream")
        return record
    if record.get("status") == "not-run" and handoff.get("status") == "passed":
        fail("target loader was marked not-run after a successful handoff")
    if native_hash is not None and record.get("nativeImageSha256") not in {None, native_hash}:
        fail("target loader failure record binds a different Native Image")
    return record


def check_behavior(
    root: Path,
    record: dict[str, Any],
    target_loader: dict[str, Any],
    source_hash: str | None,
    native_hash: str | None,
    expected_entry_status: int | None = None,
    expected_runtime: str = "glibc",
    require_runtime_identity: bool = False,
    *,
    sanitized_streams: bool = False,
) -> dict[str, Any]:
    oracle = read_json(require_file(root, "behavioral-oracle.json"))
    if oracle.get("schemaVersion") == 2:
        return check_signal_behavior_v2(
            root,
            record,
            target_loader,
            oracle,
            source_hash,
            native_hash,
            sanitized_streams=sanitized_streams,
        )
    if oracle.get("schemaVersion") != 1 or oracle.get("stage") != "behavioral-oracle":
        fail("behavioral oracle record schema or identity is unsupported")
    if oracle.get("status") not in {"passed", "failed", "not-run"}:
        fail("behavioral oracle status is unsupported")
    if oracle.get("status") in {"passed", "failed"}:
        if oracle.get("status") == "passed" and (target_loader.get("status") != "passed" or native_hash is None):
            fail("behavior oracle passed without a target loader pass")
        if oracle.get("oracleId") == "fixture.host-context-entry.v1":
            if target_loader.get("status") != "passed" or source_hash is None or native_hash is None:
                fail("HostContext behavior oracle passed without source and transformed execution")
            source_handoff_path = require_file(root, "source-handoff.json", max_bytes=MAX_RECORD_BYTES)
            target_handoff_path = require_file(root, "handoff.json", max_bytes=MAX_RECORD_BYTES)
            comparison_path = require_file(root, "behavior-comparison.json", max_bytes=MAX_RECORD_BYTES)
            source_handoff = read_json(source_handoff_path)
            target_handoff = read_json(target_handoff_path)
            comparison = read_json(comparison_path)
            try:
                source_runtime_identity = _RUNTIME_IDENTITY_HELPER.validate_handoff_runtime_identity(
                    root,
                    source_handoff,
                    expected_runtime=expected_runtime,
                    expected_role="source",
                    expected_image_sha256=source_hash,
                    required=require_runtime_identity,
                )
                target_runtime_identity = _RUNTIME_IDENTITY_HELPER.validate_handoff_runtime_identity(
                    root,
                    target_handoff,
                    expected_runtime=expected_runtime,
                    expected_role="target",
                    expected_image_sha256=native_hash,
                    required=require_runtime_identity,
                )
                _RUNTIME_IDENTITY_HELPER.require_same_runtime_identity(source_runtime_identity, target_runtime_identity)
            except ValueError as error:
                fail(f"native runtime identity invalid: {error}")
            stream_values = {
                name: read_evidence_file(require_file(root, name, allow_empty=True, max_bytes=MAX_STREAM_BYTES), MAX_STREAM_BYTES)
                for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr")
            }
            for label, observed, expected_image in (
                ("source", source_handoff, source_hash),
                ("target", target_handoff, native_hash),
            ):
                if (
                    observed.get("schemaVersion") != 1
                    or observed.get("stage") != "host-context-handoff"
                    or observed.get("status") != "passed"
                    or observed.get("loaderId") != "host-context.sealed-memfd.dlopen"
                    or observed.get("nativeImageSha256") != expected_image
                    or observed.get("entrySymbol") != "urp_entry"
                    or type(observed.get("entryStatus")) is not int
                    or type(observed.get("processStatus")) is not int
                    or not 0 <= observed["processStatus"] <= 255
                    or observed["processStatus"] != host_context_exit_status(observed["entryStatus"])
                    or observed.get("releaseStatus") != "passed"
                    or observed.get("releaseOrder") != "entry-dispatch-before-release-image"
                    or observed.get("firstFailureStage") is not None
                ):
                    fail(f"HostContext {label} handoff lacks observed process, entry, or release evidence")
            observed_source_sha = digest(source_handoff_path)
            observed_target_sha = digest(target_handoff_path)
            source_process = source_handoff["processStatus"]
            target_process = target_handoff["processStatus"]
            source_entry = source_handoff["entryStatus"]
            target_entry = target_handoff["entryStatus"]
            expected_entry = oracle.get("expectedEntryStatus")
            if (
                type(expected_entry) is not int
                or (expected_entry_status is not None and expected_entry != expected_entry_status)
                or source_entry != expected_entry
                or target_entry != expected_entry
            ):
                fail("HostContext baseline and transformed entry statuses do not match the explicit expected status")
            source_stdout_sha = digest(require_file(root, "baseline.stdout", allow_empty=True, max_bytes=MAX_STREAM_BYTES))
            source_stderr_sha = digest(require_file(root, "baseline.stderr", allow_empty=True, max_bytes=MAX_STREAM_BYTES))
            target_stdout_sha = digest(require_file(root, "target.stdout", allow_empty=True, max_bytes=MAX_STREAM_BYTES))
            target_stderr_sha = digest(require_file(root, "target.stderr", allow_empty=True, max_bytes=MAX_STREAM_BYTES))
            status_equal = (
                source_handoff["status"] == target_handoff["status"]
                and source_process == target_process
                and source_entry == target_entry
                and source_handoff["releaseStatus"] == target_handoff["releaseStatus"]
            )
            stdout_equal = stream_values["baseline.stdout"] == stream_values["target.stdout"]
            stderr_equal = stream_values["baseline.stderr"] == stream_values["target.stderr"]
            observed_comparison = {
                "schemaVersion": 1,
                "unitId": record.get("unitId"),
                "oracleId": "fixture.host-context-entry.v1",
                "sourceSha256": source_hash,
                "protectedSha256": record.get("protectedImageSha256"),
                "nativeImageSha256": native_hash,
                "sourceHandoffSha256": observed_source_sha,
                "targetHandoffSha256": observed_target_sha,
                "sourceProcessStatus": source_process,
                "targetProcessStatus": target_process,
                "sourceEntryStatus": source_entry,
                "targetEntryStatus": target_entry,
                "sourceReleaseStatus": source_handoff["releaseStatus"],
                "targetReleaseStatus": target_handoff["releaseStatus"],
                "baselineStdoutSha256": source_stdout_sha,
                "baselineStderrSha256": source_stderr_sha,
                "targetStdoutSha256": target_stdout_sha,
                "targetStderrSha256": target_stderr_sha,
                "statusEqual": status_equal,
                "stdoutEqual": stdout_equal,
                "stderrEqual": stderr_equal,
            }
            if comparison != observed_comparison:
                fail("HostContext behavior comparison differs from recomputed source/transformed observations")
            comparison_sha = digest(comparison_path)
            all_equal = status_equal and stdout_equal and stderr_equal
            expected_oracle = {
                **observed_comparison,
                "stage": "behavioral-oracle",
                "status": "passed" if all_equal else "failed",
                "comparisonSha256": comparison_sha,
                "baselineStatus": source_process,
                "targetStatus": target_process,
                "entryStatus": target_entry,
                "expectedEntryStatus": expected_entry,
                "firstFailureStage": None if all_equal else "behavioral-oracle",
            }
            if oracle != expected_oracle:
                fail("HostContext behavioral oracle claims do not match recomputed observations")
            if oracle.get("sourceSha256") != source_hash or oracle.get("nativeImageSha256") != native_hash:
                fail("HostContext behavior oracle source or Native Image binding mismatch")
            if target_loader.get("targetStatus") != target_entry or target_loader.get("targetProcessStatus") != target_process:
                fail("HostContext behavior oracle status differs from the measured target loader result")
            return oracle
        if oracle.get("status") != "passed":
            if native_hash is not None and oracle.get("nativeImageSha256") not in {None, native_hash}:
                fail("failed behavior oracle binds a different Native Image")
            return oracle
        if oracle.get("oracleId") != "fixture.process-oracle.v1":
            fail("behavior oracle identity differs from the frozen fixture oracle")
        if oracle.get("sourceSha256") != source_hash or oracle.get("nativeImageSha256") != native_hash:
            fail("behavior oracle source or Native Image binding mismatch")
        if oracle.get("statusEqual") is False or oracle.get("stdoutEqual") is False or oracle.get("stderrEqual") is False:
            fail("behavior oracle report records a mismatch despite passing")
        if oracle.get("baselineStatus") != 0 or oracle.get("targetStatus") != 0:
            fail("behavior oracle status must match the frozen zero-exit result")
        comparison_path = require_file(root, "behavior-comparison.json")
        comparison = read_json(comparison_path)
        if digest(comparison_path) != oracle.get("comparisonSha256"):
            fail("behavior comparison digest does not match the oracle record")
        for field, value in (("sourceSha256", source_hash), ("nativeImageSha256", native_hash), ("oracleId", oracle["oracleId"])):
            if comparison.get(field) != value:
                fail(f"behavior comparison {field} binding mismatch")
        if sanitized_streams:
            validate_sanitized_real_sample_payloads(root)
            baseline_isolation = read_json(require_file(root, "baseline-isolation.json"))
            if baseline_isolation.get("schemaVersion") != 1:
                fail("baseline-isolation record schema is unsupported")
            mode_selection = baseline_isolation.get("modeSelection")
            mode_errors = validate_isolation_mode_selection(mode_selection)
            if mode_errors:
                fail("baseline-isolation mode selection is invalid: " + "; ".join(mode_errors))
            if not isinstance(mode_selection, dict) or mode_selection.get("requestedMode") != "auto":
                fail("baseline-isolation must retain the automatic isolation mode request")
            baseline_effective_status = baseline_isolation.get("effectiveStatus")
            if type(baseline_effective_status) is not int or not 0 <= baseline_effective_status <= 255:
                fail("baseline-isolation effectiveStatus is malformed")
            baseline_target_status = baseline_isolation.get("targetStatus")
            baseline_helper_status = baseline_isolation.get("helperStatus")
            for field, value in (("targetStatus", baseline_target_status), ("helperStatus", baseline_helper_status)):
                if value is not None and (type(value) is not int or not 0 <= value <= 255):
                    fail(f"baseline-isolation {field} is malformed")
            baseline_target_signal = baseline_isolation.get("targetSignal")
            if baseline_target_signal is not None and (type(baseline_target_signal) is not int or baseline_target_signal <= 0):
                fail("baseline-isolation targetSignal is malformed")
            expected_effective_status = (
                baseline_target_status
                if type(baseline_target_status) is int
                else baseline_helper_status
                if type(baseline_helper_status) is int
                else 125
            )
            if baseline_effective_status != expected_effective_status:
                fail("baseline-isolation effectiveStatus does not match its target/helper status")
            for field in ("stdoutSha256", "stderrSha256"):
                if not isinstance(baseline_isolation.get(field), str) or not DIGEST.fullmatch(baseline_isolation[field]):
                    fail(f"baseline-isolation {field} is not a SHA-256 digest")
            if comparison.get("baselineStatus") != baseline_effective_status:
                fail("sanitized behavior baselineStatus differs from baseline-isolation effectiveStatus")
            if comparison.get("baselineStdoutSha256") != baseline_isolation.get("stdoutSha256"):
                fail("sanitized behavior baselineStdoutSha256 differs from baseline-isolation")
            if comparison.get("baselineStderrSha256") != baseline_isolation.get("stderrSha256"):
                fail("sanitized behavior baselineStderrSha256 differs from baseline-isolation")
            for field in (
                "baselineStdoutSha256", "targetStdoutSha256", "baselineStderrSha256", "targetStderrSha256"
            ):
                if not isinstance(comparison.get(field), str) or not DIGEST.fullmatch(comparison[field]):
                    fail(f"sanitized behavior comparison {field} is not a SHA-256 digest")
            if comparison["baselineStdoutSha256"] != comparison["targetStdoutSha256"]:
                fail("sanitized baseline and target stdout hashes differ")
            if comparison["baselineStderrSha256"] != comparison["targetStderrSha256"]:
                fail("sanitized baseline and target stderr hashes differ")
            if (
                comparison.get("statusEqual") is not True
                or comparison.get("stdoutEqual") is not True
                or comparison.get("stderrEqual") is not True
            ):
                fail("sanitized behavior comparison does not prove status and stream equality")
            if (
                target_loader.get("stdoutSha256") != comparison["targetStdoutSha256"]
                or target_loader.get("stderrSha256") != comparison["targetStderrSha256"]
            ):
                fail("sanitized behavior comparison differs from target-loader stream hashes")
            if oracle.get("stdoutEqual") is not True or oracle.get("stderrEqual") is not True:
                fail("sanitized behavior oracle does not preserve stream equality")
        else:
            for baseline, target in (("baseline.stdout", "target.stdout"), ("baseline.stderr", "target.stderr")):
                if read_evidence_file(require_file(root, baseline, allow_empty=True, max_bytes=MAX_STREAM_BYTES), MAX_STREAM_BYTES) != read_evidence_file(require_file(root, target, allow_empty=True, max_bytes=MAX_STREAM_BYTES), MAX_STREAM_BYTES):
                    fail("retained baseline and target streams differ")
        if not all(comparison.get(field) is True for field in ("statusEqual", "stdoutEqual", "stderrEqual")):
            fail("behavior comparison failed equivalence")
    elif oracle.get("status") == "not-run" and target_loader.get("status") == "passed":
        fail("behavioral oracle was not run after target loader success")
    if native_hash is not None and oracle.get("nativeImageSha256") not in {None, native_hash}:
        fail("behavior oracle failure binds a different Native Image")
    return oracle


def check_signal_behavior_v2(
    root: Path,
    rehydration: dict[str, Any],
    target_loader: dict[str, Any],
    oracle: dict[str, Any],
    source_hash: str | None,
    native_hash: str | None,
    *,
    sanitized_streams: bool,
) -> dict[str, Any]:
    """Recompute a schema-v2 process comparison that retains exit vs signal."""
    if (
        oracle.get("stage") != "behavioral-oracle"
        or oracle.get("oracleId") != "fixture.process-outcome-oracle.v2"
        or oracle.get("status") not in {"passed", "failed"}
        or not isinstance(source_hash, str)
        or not DIGEST.fullmatch(source_hash)
        or not isinstance(native_hash, str)
        or not DIGEST.fullmatch(native_hash)
        or oracle.get("sourceSha256") != source_hash
        or oracle.get("nativeImageSha256") != native_hash
        or target_loader.get("nativeImageSha256") != native_hash
    ):
        fail("signal-aware behavior oracle identity or image binding is invalid")

    baseline = read_json(require_file(root, "baseline-isolation.json"))
    if baseline.get("schemaVersion") != 1:
        fail("baseline-isolation record schema is unsupported")
    mode_selection = baseline.get("modeSelection")
    mode_errors = validate_isolation_mode_selection(mode_selection)
    if mode_errors:
        fail("baseline-isolation mode selection is invalid: " + "; ".join(mode_errors))
    if not isinstance(mode_selection, dict) or mode_selection.get("requestedMode") != "auto":
        fail("baseline-isolation must retain the automatic isolation mode request")

    baseline_status = baseline.get("targetStatus")
    baseline_signal = baseline.get("targetSignal")
    baseline_exit_observed = (
        type(baseline_status) is int and 0 <= baseline_status <= 255 and baseline_signal is None
    )
    baseline_signal_observed = (
        baseline_status is None and type(baseline_signal) is int and 1 <= baseline_signal < signal.NSIG
    )
    if not (baseline_exit_observed or baseline_signal_observed):
        fail("baseline-isolation target outcome is malformed")
    baseline_outcome = {"exitStatus": baseline_status, "signal": baseline_signal}

    target_status = target_loader.get("targetStatus")
    target_signal = target_loader.get("targetSignal")
    target_exit_observed = (
        type(target_status) is int and 0 <= target_status <= 255 and target_signal is None
    )
    target_signal_observed = (
        target_status is None and type(target_signal) is int and 1 <= target_signal < signal.NSIG
    )
    if not (target_exit_observed or target_signal_observed):
        fail("target loader process outcome is malformed")
    target_outcome = {"exitStatus": target_status, "signal": target_signal}
    if baseline_signal is None and target_signal is None:
        fail("schema-2 behavior comparison requires an observed signal outcome")

    helper_status = baseline.get("helperStatus")
    if helper_status is not None and (type(helper_status) is not int or not 0 <= helper_status <= 255):
        fail("baseline-isolation helperStatus is malformed")
    effective_status = baseline.get("effectiveStatus")
    expected_effective_status = (
        baseline_status
        if type(baseline_status) is int
        else helper_status
        if type(helper_status) is int
        else 125
    )
    if type(effective_status) is not int or effective_status != expected_effective_status:
        fail("baseline-isolation effectiveStatus does not match its target/helper status")

    stream_hashes: dict[str, str] = {}
    stream_bytes: dict[str, bytes] = {}
    for side, source_record in (("baseline", baseline), ("target", target_loader)):
        for stream in ("stdout", "stderr"):
            field = f"{stream}Sha256"
            value = source_record.get(field)
            if not isinstance(value, str) or not DIGEST.fullmatch(value):
                fail(f"{side} {field} is not a SHA-256 digest")
            filename = f"{side}.{stream}"
            path = require_file(root, filename, allow_empty=True, max_bytes=MAX_STREAM_BYTES)
            if sanitized_streams:
                stream_digest = value
            else:
                stream_bytes[filename] = read_evidence_file(path, MAX_STREAM_BYTES)
                stream_digest = hashlib.sha256(stream_bytes[filename]).hexdigest()
                if stream_digest != value:
                    fail(f"{side} {field} does not bind its retained stream")
            stream_hashes[f"{side}{stream.title()}Sha256"] = stream_digest
    if sanitized_streams:
        validate_sanitized_real_sample_payloads(root)

    comparison_path = require_file(root, "behavior-comparison.json", max_bytes=MAX_RECORD_BYTES)
    comparison = read_json(comparison_path)
    expected_comparison = {
        "schemaVersion": 2,
        "unitId": rehydration.get("unitId"),
        "oracleId": "fixture.process-outcome-oracle.v2",
        "sourceSha256": source_hash,
        "nativeImageSha256": native_hash,
        "baselineOutcome": baseline_outcome,
        "targetOutcome": target_outcome,
        **stream_hashes,
        "statusEqual": baseline_outcome == target_outcome,
        "stdoutEqual": (
            stream_hashes["baselineStdoutSha256"] == stream_hashes["targetStdoutSha256"]
            if sanitized_streams
            else stream_bytes["baseline.stdout"] == stream_bytes["target.stdout"]
        ),
        "stderrEqual": (
            stream_hashes["baselineStderrSha256"] == stream_hashes["targetStderrSha256"]
            if sanitized_streams
            else stream_bytes["baseline.stderr"] == stream_bytes["target.stderr"]
        ),
    }
    if comparison != expected_comparison:
        fail("signal-aware behavior comparison differs from retained process outcomes or streams")
    comparison_hash = digest(comparison_path)
    passed = (
        expected_comparison["statusEqual"]
        and expected_comparison["stdoutEqual"]
        and expected_comparison["stderrEqual"]
        and baseline_outcome == {"exitStatus": 0, "signal": None}
    )
    expected_oracle = {
        "schemaVersion": 2,
        "stage": "behavioral-oracle",
        "status": "passed" if passed else "failed",
        "oracleId": "fixture.process-outcome-oracle.v2",
        "sourceSha256": source_hash,
        "nativeImageSha256": native_hash,
        "comparisonSha256": comparison_hash,
        "baselineOutcome": baseline_outcome,
        "targetOutcome": target_outcome,
        "statusEqual": expected_comparison["statusEqual"],
        "stdoutEqual": expected_comparison["stdoutEqual"],
        "stderrEqual": expected_comparison["stderrEqual"],
        "firstFailureStage": None if passed else "behavioral-oracle",
    }
    if oracle != expected_oracle:
        fail("signal-aware behavior oracle differs from recomputed process comparison")
    return oracle

def check_negative_witness(root: Path, unit: str) -> None:
    witness = read_json(require_file(root, "negative-rollback.json"))
    if (
        witness.get("schemaVersion") != 1
        or witness.get("kind") != "strict-chain-negative-witness"
        or witness.get("status") != "passed"
        or witness.get("unitId") != unit
        or witness.get("rollbackStatus") != "passed"
        or witness.get("nativeImagePublished") is not False
        or witness.get("loaderInvoked") is not False
        or witness.get("loaderMarkerObserved") is not False
        or witness.get("stage") not in {"protected-image", "rehydration", "native-image", "target-loader"}
        or not isinstance(witness.get("failureClass"), str)
        or not witness.get("failureClass")
    ):
        fail("negative rollback witness does not prove blocked/no-publication behavior")
    for field in ("artifactPath", "nativeImagePath", "loaderMarkerPath"):
        value = witness.get(field)
        if value is not None:
            try:
                safe_relative(value, f"negative witness {field}")
            except SystemExit:
                raise

def check_benchmark(root: Path, first_failure: str | None, native_hash: str | None) -> None:
    record = read_json(require_file(root, "benchmark.json"))
    if record.get("schemaVersion") != 1:
        fail("rehydration benchmark record schema is unsupported")
    if record.get("firstFailureStage") != first_failure:
        fail("benchmark first-failure stage differs from the observed evidence")
    for field in (
        "rehydrationCpuMilliseconds",
        "rehydrationDurationMilliseconds",
        "producerEmissionDurationMilliseconds",
        "nativeImageSize",
        "handoffDurationNanoseconds",
        "maxRssBytes",
    ):
        value = record.get(field)
        if value is not None and (not isinstance(value, int) or value < 0):
            fail(f"benchmark {field} is not a non-negative integer")
    if native_hash is None and record.get("nativeImageSize") is not None:
        fail("benchmark records a Native Image size without a Native Image")


def check_first_failure(
    producer: dict[str, Any],
    rehydration: dict[str, Any],
    handoff: dict[str, Any],
    target_loader: dict[str, Any],
    oracle: dict[str, Any],
) -> str | None:
    statuses = (
        producer.get("status"),
        rehydration.get("status"),
        handoff.get("status"),
        target_loader.get("status"),
        oracle.get("status"),
    )
    stage_names = (
        "protected-image-producer",
        "rehydration",
        "native-handoff",
        "target-loader",
        "behavioral-oracle",
    )
    first_index = next((index for index, status in enumerate(statuses) if status != "passed"), None)
    first_failure = None if first_index is None else stage_names[first_index]
    if first_index is not None and any(status == "passed" for status in statuses[first_index + 1 :]):
        fail("a later rehydration stage passed after the first failed stage")

    records = (rehydration, handoff, target_loader, oracle)
    for index, record in enumerate(records, 1):
        expected = None
        if first_index is not None and index >= first_index:
            expected = first_failure
        if record.get("firstFailureStage") != expected:
            fail(f"{stage_names[index]} first-failure binding differs from the observed stage order")
    return first_failure


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_root", type=Path)
    parser.add_argument("--tier", choices=("pr", "nightly", "release"), required=True)
    parser.add_argument("--runtime", choices=("glibc", "musl", "bionic"), required=True)
    parser.add_argument("--require-runtime-identity", action="store_true")
    parser.add_argument("--unit", required=True)
    parser.add_argument("--expect-failure", action="store_true")
    parser.add_argument(
        "--require-isolation-mode",
        choices=("root",),
        default=None,
        help="require the selected isolation mode for any stage that executes the handoff target",
    )
    parser.add_argument(
        "--sanitized-real-sample",
        action="store_true",
        help="recheck retained real-sample child evidence after source and raw streams were removed",
    )
    parser.add_argument("--source-sha256")
    args = parser.parse_args()
    if not UNIT_PATTERN.fullmatch(args.unit):
        fail("rehydration unit is not a safe bounded identifier")
    if args.sanitized_real_sample:
        if not args.unit.startswith("real-sample.") or args.runtime != "glibc":
            fail("sanitized real-sample mode is restricted to the locked glibc pilot unit")
        require_digest(args.source_sha256, "sanitized real-sample source SHA-256")
    elif args.source_sha256 is not None:
        fail("--source-sha256 requires --sanitized-real-sample")
    root = Path(os.path.abspath(args.artifact_root))
    if root.name != args.unit:
        fail("rehydration evidence root does not end in the selected unit")
    if args.sanitized_real_sample:
        validate_sanitized_real_sample_payloads(root)
    manifest_entries = check_closed_manifest(root)
    check_isolation_helper_diagnostics(root)
    if args.sanitized_real_sample or args.require_isolation_mode is not None:
        check_isolation_mode_records(
            root,
            required_mode=args.require_isolation_mode,
            expect_failure=args.expect_failure,
        )
    producer_stage, role, source, protected = check_producer(
        root,
        args.unit,
        sanitized_source_sha256=args.source_sha256 if args.sanitized_real_sample else None,
    )
    if producer_stage.get("status") == "passed":
        for name in ("stdout.txt", "stderr.txt"):
            require_file(root, name, allow_empty=True)
        for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr"):
            require_file(root, name, allow_empty=True)
    else:
        for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr"):
            require_file(root, name, allow_empty=True)

    rehydration, native_hash = check_rehydration(
        root,
        args.unit,
        producer_stage,
        role,
        source,
        protected,
        allow_sanitized_source=args.sanitized_real_sample,
    )
    handoff, passed_handoff_hash = check_handoff(
        root,
        rehydration,
        native_hash,
        args.runtime,
        args.require_runtime_identity,
        sanitized_streams=args.sanitized_real_sample,
    )
    handoff_hash = digest(root / "handoff.json") if handoff.get("status") == "passed" else None
    target_loader = check_target_loader(
        root,
        handoff,
        handoff_hash,
        native_hash if handoff.get("status") == "passed" else None,
        sanitized_streams=args.sanitized_real_sample,
    )
    source_hash = role.get("sourceSha256") if role else rehydration.get("sourceSha256")
    tls_evidence = producer_stage.get("tlsEvidence")
    expected_tls_entry_status = tls_evidence.get("expectedEntryStatus") if isinstance(tls_evidence, dict) else None
    oracle = check_behavior(
        root,
        rehydration,
        target_loader,
        source_hash,
        native_hash if target_loader.get("status") == "passed" else None,
        expected_tls_entry_status,
        args.runtime,
        args.require_runtime_identity,
        sanitized_streams=args.sanitized_real_sample,
    )
    if producer_stage.get("status") == "passed" and rehydration.get("status") == "passed":
        check_negative_witness(root, args.unit)
    first_failure = check_first_failure(producer_stage, rehydration, handoff, target_loader, oracle)
    check_benchmark(root, first_failure, native_hash)

    all_passed = all(
        record.get("status") == "passed"
        for record in (producer_stage, rehydration, handoff, target_loader, oracle)
    )
    if args.expect_failure and all_passed:
        fail("evidence unexpectedly completed all rehydration and handoff stages")
    if _ACTIVE_EVIDENCE_TREE is not None:
        _ACTIVE_EVIDENCE_TREE.verify_unchanged()
    if all_passed:
        print(f"PASS rehydration evidence: root={root} unit={args.unit} stages=producer,protected-image,rehydration,native-image,target-loader,behavioral-oracle")
    else:
        print(f"PASS rehydration failure evidence: root={root} unit={args.unit} firstFailureStage={first_failure}")
    del manifest_entries, passed_handoff_hash


if __name__ == "__main__":
    main()
