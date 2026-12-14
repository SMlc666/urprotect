#!/usr/bin/env python3
"""Run one locked real-sample protection row and retain sanitized evidence.

The acquired input and candidate stay in runner temporary storage. Only
normalized reports, digest bindings, bounded replay records, and the existing
Protected Image / rehydration publication tree are retained.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
from real_sample_schema import project_handoff_process_diagnostic

STAGE_NAMES = (
    "original-input",
    "candidate",
    "protected-image",
    "rehydrated-native-image",
    "baseline-target-behavior",
    "byte-dependent-source-checks",
    "independent-retained-evidence-checks",
)
REPLAY_COMMANDS = frozenset({
    "urprotect.protect",
    "urprotect.protect-image",
    "urprotect.rehydrate-image",
    "real-sample.baseline-isolation",
    "real-sample.native-image-handoff",
    "real-sample.source-byte-checker",
    "real-sample.independent-evidence-checker",
})
DIAGNOSTIC_CODE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
SAFE_MESSAGE = re.compile(r"^[A-Za-z0-9 .,;:()_'_-]{1,256}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
BLR_TARGET_PROVENANCE = re.compile(
    r"(?P<summary>BLR X(?:[0-9]|[12][0-9]|3[01]) target provenance is missing or conflicts across control-flow paths, "
    r"register writes, stack slots, or AAPCS call clobbers); incoming registers: "
    r"(?P<registers>x(?:0|[1-9]|[12][0-9]|3[01])="
    r"(?:Unknown|InvalidOwner|Constant|StackAddress|ElfAddress):[0-9]{1,20}:"
    r"(?:0|[0-9A-F]{1,16}):-?[0-9]{1,20}"
    r"(?:,x(?:0|[1-9]|[12][0-9]|3[01])="
    r"(?:Unknown|InvalidOwner|Constant|StackAddress|ElfAddress):[0-9]{1,20}:"
    r"(?:0|[0-9A-F]{1,16}):-?[0-9]{1,20}){0,31}); guards: \."
)
MAX_PRODUCER_REPORT_BYTES = 16 * 1024 * 1024
MAX_PRODUCER_PROCESS_OUTPUT_BYTES = MAX_PRODUCER_REPORT_BYTES
MAX_PRODUCER_DIAGNOSTIC_CHARS = 4096
CHECKER_SUPERVISOR_FAILURE_STATUSES = frozenset({124, 125, 127})
INDEPENDENT_CHECKER_UNAVAILABLE_CODE = "IndependentCheckerUnavailable"
PRODUCER_CLASSIFICATIONS = frozenset({
    "InvalidInput",
    "ProvenUnsafe",
    "PassUnsupported",
    "CandidateNeedsValidation",
    "ValidationFailed",
    "ValidatedWithinScope",
})
SEMANTIC_PLAN_DIAGNOSTIC_CLASSIFICATIONS = {
    "UnwindMetadataMalformed": "InvalidInput",
}
GLOBDAT_OWNER_UNRESOLVED_MESSAGE = (
    "The selected-function GLOB_DAT data reference lacks a matching validated dynamic-symbol import owner."
)
BLR_CLOSED_ENTRY_INVENTORY_MESSAGE = (
    "BLR target provenance requires a source-digest-bound closed-entry inventory covering incoming "
    "direct-control-flow and exception/unwind landing-pad transfers for the selected extent; current "
    "symbol/FDE and relocation evidence does not establish that inventory."
)
BLR_CLOSED_ENTRY_INVENTORY_FAILURE = re.compile(
    r"^BLR target provenance requires a source-digest-bound closed-entry inventory\. "
    r"Producer disposition for source SHA-256 (?P<sha256>[A-F0-9]{64}): "
    r"(?P<disposition>function-owner-[A-Za-z0-9-]+(?::[A-Za-z0-9._-]+){0,3})\.$"
)
BLR_CLOSED_ENTRY_INVENTORY_SUMMARY = (
    "BLR target provenance requires a source-bound closed-entry inventory for direct-control-flow, "
    "exception, and unwind transfers."
)
UNKNOWN_PRODUCER_OUTCOME = {
    "classification": "Unknown",
    "diagnostic": {
        "code": "ProducerOutcomeUnavailable",
        "message": "No sanitized producer classification was retained.",
    },
}
MAX_ELF_BYTES = 128 * 1024 * 1024
MAX_SECTION_COUNT = 65536
MAX_SECTION_BYTES = 64 * 1024 * 1024
MAX_SYMBOL_NAME_BYTES = 1024
MAX_COMMAND_OUTPUT_BYTES = 1024 * 1024
BASH_TEST_BINOP_BEHAVIOR_PROBE = {
    "name": "test-binop-numeric-greater-than",
    "argv": ["/bin/bash", "-c", "test 7 -gt 4"],
    "purpose": "Exercise the selected Bash test_binop implementation in baseline and transformed runs.",
}


class RowError(Exception):
    pass


def json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json_bytes(value))


def load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RowError(f"{label} is missing or malformed") from error


def _load_producer_report(path: Path) -> dict[str, Any]:
    descriptor = -1
    try:
        before = regular_file(path, "candidate producer report", maximum=MAX_PRODUCER_REPORT_BYTES)
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino, opened.st_size)
            != (before.st_dev, before.st_ino, before.st_size)
        ):
            return {}
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            encoded = stream.read(MAX_PRODUCER_REPORT_BYTES + 1)
        if len(encoded) > MAX_PRODUCER_REPORT_BYTES:
            return {}
        value = json.loads(
            encoded.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except (OSError, RowError, UnicodeError, json.JSONDecodeError):
        return {}
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return value if isinstance(value, dict) else {}


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise RowError("candidate producer report contains a duplicate JSON key")
        value[key] = item
    return value


def _producer_diagnostic_is_well_formed(diagnostic: Any) -> bool:
    if not isinstance(diagnostic, dict) or set(diagnostic) not in (
        {"severity", "code", "message"},
        {"severity", "code", "message", "offset"},
    ):
        return False
    severity = diagnostic.get("severity")
    if not isinstance(severity, str) or severity not in {"Info", "Warning", "Error"}:
        return False
    code = diagnostic.get("code")
    message = diagnostic.get("message")
    if (
        not isinstance(code, str)
        or not DIAGNOSTIC_CODE.fullmatch(code)
        or not isinstance(message, str)
        or len(message) > MAX_PRODUCER_DIAGNOSTIC_CHARS
    ):
        return False
    if "offset" in diagnostic:
        offset = diagnostic.get("offset")
        if (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or offset < 0
            or offset > 0xFFFFFFFFFFFFFFFF
        ):
            return False
    return True


def regular_file(
    path: Path,
    label: str,
    *,
    maximum: int = MAX_ELF_BYTES,
    allow_empty: bool = False,
) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise RowError(f"{label} is unavailable") from error
    if (
        path.is_symlink()
        or not path.is_file()
        or metadata.st_size < 0
        or (metadata.st_size == 0 and not allow_empty)
        or metadata.st_size > maximum
    ):
        raise RowError(f"{label} is not a bounded regular file")
    return metadata


def _load_handoff_process_diagnostic(
    unit_root: Path,
    *,
    expected_exit_status: int,
) -> dict[str, Any] | None:
    path = unit_root / "handoff-process-diagnostic.json"
    if not path.exists() and not path.is_symlink():
        return None
    regular_file(path, "handoff process diagnostic", maximum=64 * 1024)
    return project_handoff_process_diagnostic(
        load_json(path, "handoff process diagnostic"),
        expected_exit_status=expected_exit_status,
    )


def file_sha256(path: Path, *, maximum: int = MAX_ELF_BYTES, allow_empty: bool = False) -> str:
    before = regular_file(path, str(path), maximum=maximum, allow_empty=allow_empty)
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino, opened.st_size) != (before.st_dev, before.st_ino, before.st_size):
            raise RowError("file changed while opening for hashing")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > maximum:
                raise RowError("file grew beyond its hashing bound")
            digest.update(chunk)
        after = os.fstat(descriptor)
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns
        ):
            raise RowError("file changed while hashing")
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def _runtime_loader_sha256(runtime_root: Path, loader_path: str) -> str:
    """Hash the loader resolved as the runtime closure's root would resolve it."""
    if (
        not isinstance(loader_path, str)
        or not loader_path.startswith("/")
        or len(loader_path.encode("utf-8", errors="replace")) > 4096
        or "\x00" in loader_path
    ):
        raise RowError("runtime loader path is invalid")
    pending = loader_path[1:].split("/")
    if not pending or len(pending) > 256 or any(part in {"", ".", ".."} for part in pending):
        raise RowError("runtime loader path is not canonical")

    root = Path(os.path.abspath(runtime_root))
    try:
        root_metadata = root.lstat()
    except OSError as error:
        raise RowError("runtime closure root is unavailable for loader measurement") from error
    if (
        stat.S_ISLNK(root_metadata.st_mode)
        or not stat.S_ISDIR(root_metadata.st_mode)
        or Path(os.path.realpath(root)) != root
    ):
        raise RowError("runtime closure root is unsafe for loader measurement")

    directory_flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        root_fd = os.open(root, directory_flags | nofollow)
    except OSError as error:
        raise RowError("runtime closure root could not be opened for loader measurement") from error
    directory_fds = [root_fd]
    link_count = 0
    try:
        opened_root = os.fstat(root_fd)
        if (opened_root.st_dev, opened_root.st_ino) != (root_metadata.st_dev, root_metadata.st_ino):
            raise RowError("runtime closure root changed during loader measurement")

        while pending:
            component = pending.pop(0)
            if component == "..":
                if len(directory_fds) == 1:
                    raise RowError("runtime loader symlink escapes its closure")
                os.close(directory_fds.pop())
                continue
            try:
                metadata = os.stat(component, dir_fd=directory_fds[-1], follow_symlinks=False)
            except OSError as error:
                raise RowError("runtime loader is unavailable inside its closure") from error

            if stat.S_ISLNK(metadata.st_mode):
                link_count += 1
                if link_count > 40:
                    raise RowError("runtime loader symlink chain exceeds its bound")
                try:
                    target = os.readlink(component, dir_fd=directory_fds[-1])
                except OSError as error:
                    raise RowError("runtime loader symlink could not be read safely") from error
                if (
                    not isinstance(target, str)
                    or not target
                    or len(target.encode("utf-8", errors="replace")) > 4096
                    or "\x00" in target
                ):
                    raise RowError("runtime loader symlink target is invalid")
                target_parts = [part for part in target.split("/") if part not in {"", "."}]
                if target.startswith("/"):
                    while len(directory_fds) > 1:
                        os.close(directory_fds.pop())
                pending = target_parts + pending
                if len(pending) > 256:
                    raise RowError("runtime loader resolution exceeds its component bound")
                continue

            if pending:
                if not stat.S_ISDIR(metadata.st_mode):
                    raise RowError("runtime loader path contains a non-directory component")
                directory_fd = -1
                try:
                    directory_fd = os.open(
                        component,
                        directory_flags | nofollow,
                        dir_fd=directory_fds[-1],
                    )
                    opened_directory = os.fstat(directory_fd)
                except OSError as error:
                    if directory_fd >= 0:
                        os.close(directory_fd)
                    raise RowError("runtime loader directory changed during measurement") from error
                if (
                    not stat.S_ISDIR(opened_directory.st_mode)
                    or (opened_directory.st_dev, opened_directory.st_ino)
                    != (metadata.st_dev, metadata.st_ino)
                ):
                    os.close(directory_fd)
                    raise RowError("runtime loader directory changed during measurement")
                directory_fds.append(directory_fd)
                continue

            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size <= 0 or metadata.st_size > MAX_ELF_BYTES:
                raise RowError("runtime loader is not a bounded regular file")
            try:
                loader_fd = os.open(
                    component,
                    os.O_RDONLY | os.O_CLOEXEC | nofollow,
                    dir_fd=directory_fds[-1],
                )
            except OSError as error:
                raise RowError("runtime loader changed during measurement") from error
            try:
                opened_loader = os.fstat(loader_fd)
                if (
                    not stat.S_ISREG(opened_loader.st_mode)
                    or (opened_loader.st_dev, opened_loader.st_ino, opened_loader.st_size)
                    != (metadata.st_dev, metadata.st_ino, metadata.st_size)
                ):
                    raise RowError("runtime loader changed during measurement")
                digest = hashlib.sha256()
                total = 0
                while True:
                    chunk = os.read(loader_fd, min(1024 * 1024, MAX_ELF_BYTES + 1 - total))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ELF_BYTES:
                        raise RowError("runtime loader exceeds its measurement bound")
                    digest.update(chunk)
                final_loader = os.fstat(loader_fd)
                if (
                    total != opened_loader.st_size
                    or (final_loader.st_dev, final_loader.st_ino, final_loader.st_size, final_loader.st_mtime_ns)
                    != (
                        opened_loader.st_dev,
                        opened_loader.st_ino,
                        opened_loader.st_size,
                        opened_loader.st_mtime_ns,
                    )
                ):
                    raise RowError("runtime loader changed while being hashed")
                return digest.hexdigest()
            finally:
                os.close(loader_fd)

        raise RowError("runtime loader path resolves to no file")
    finally:
        while directory_fds:
            os.close(directory_fds.pop())


def bounded_read(path: Path, *, maximum: int = MAX_ELF_BYTES) -> bytes:
    regular_file(path, str(path), maximum=maximum)
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > maximum:
            raise RowError("file exceeds its read bound")
        return bytes(data)
    finally:
        os.close(descriptor)


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _checked_slice(data: bytes, offset: int, size: int, label: str) -> bytes:
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise RowError(f"ELF {label} is outside the bounded input")
    return data[offset : offset + size]


def _elf_sections(data: bytes) -> list[tuple[int, ...]]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise RowError("input is not a little-endian ELF64 image")
    if _u16(data, 18) != 183:
        raise RowError("input is not an AArch64 ELF image")
    section_offset = _u64(data, 40)
    section_entry_size = _u16(data, 58)
    section_count = _u16(data, 60)
    if section_entry_size < 64 or section_count < 1 or section_count > MAX_SECTION_COUNT:
        raise RowError("ELF section table exceeds its structural bound")
    _checked_slice(data, section_offset, section_entry_size * section_count, "section table")
    sections: list[tuple[int, ...]] = []
    for index in range(section_count):
        offset = section_offset + index * section_entry_size
        values = struct.unpack_from("<IIQQQQIIQQ", data, offset)
        sections.append(values)
        if values[5] > MAX_SECTION_BYTES:
            raise RowError("ELF section exceeds its byte bound")
        if values[5] and values[1] != 8:
            _checked_slice(data, values[4], values[5], "section payload")
    return sections


def elf_function(path: Path, table: str, *, index: int | None = None, name: str | None = None) -> tuple[dict[str, Any], bytes]:
    data = bounded_read(path)
    sections = _elf_sections(data)
    wanted_type = {"symtab": 2, "dynsym": 11}.get(table)
    if wanted_type is None:
        raise RowError("ELF function table is unsupported")
    matches: list[tuple[dict[str, Any], bytes]] = []
    for section in sections:
        if section[1] != wanted_type:
            continue
        entry_size = section[9]
        if entry_size != 24 or section[5] % entry_size != 0:
            raise RowError("ELF symbol table entry size is unsupported")
        count = section[5] // entry_size
        if count > MAX_SECTION_COUNT or section[6] >= len(sections):
            raise RowError("ELF symbol table exceeds its structural bound")
        string_section = sections[section[6]]
        if string_section[1] != 3 or string_section[5] > MAX_SECTION_BYTES:
            raise RowError("ELF symbol string table is invalid")
        strings = _checked_slice(data, string_section[4], string_section[5], "symbol string table")
        for symbol_index in range(count):
            if index is not None and symbol_index != index:
                continue
            symbol_offset = section[4] + symbol_index * entry_size
            name_offset, info, _other, section_index, value, size = struct.unpack_from("<IBBHQQ", data, symbol_offset)
            if name_offset >= len(strings):
                raise RowError("ELF symbol name offset is invalid")
            end = strings.find(b"\0", name_offset, min(len(strings), name_offset + MAX_SYMBOL_NAME_BYTES + 1))
            if end < 0:
                raise RowError("ELF symbol name exceeds its bound")
            try:
                symbol_name = strings[name_offset:end].decode("utf-8")
            except UnicodeDecodeError as error:
                raise RowError("ELF symbol name is not valid UTF-8") from error
            if name is not None and symbol_name != name:
                continue
            if (info & 0x0F) != 2 or section_index == 0 or section_index >= len(sections) or size == 0:
                continue
            symbol_section = sections[section_index]
            if value < symbol_section[3]:
                raise RowError("ELF function address precedes its section")
            relative = value - symbol_section[3]
            if relative > symbol_section[5] or size > symbol_section[5] - relative:
                raise RowError("ELF function bytes exceed their section")
            byte_offset = symbol_section[4] + relative
            function_bytes = _checked_slice(data, byte_offset, size, "function bytes")
            identity = {
                "table": table,
                "index": symbol_index,
                "name": symbol_name,
                "address": f"0x{value:x}",
                "size": size,
            }
            matches.append((identity, function_bytes))
    if len(matches) != 1:
        raise RowError("ELF function selector did not resolve to exactly one defined function")
    return matches[0]


def make_replay_record(
    command_id: str,
    argv_template: list[str],
    exit_status: int,
    stdout_sha256: str,
    stderr_sha256: str,
) -> dict[str, Any]:
    if command_id not in REPLAY_COMMANDS:
        raise ValueError("replay commandId is unsupported")
    if not isinstance(argv_template, list) or not argv_template or len(argv_template) > 32:
        raise ValueError("replay argvTemplate exceeds its bound")
    for argument in argv_template:
        if (
            not isinstance(argument, str)
            or not argument
            or len(argument.encode("utf-8")) > 256
            or "/" in argument
            or "\\" in argument
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in argument)
        ):
            raise ValueError("replay argvTemplate is not sanitized")
    if not isinstance(exit_status, int) or isinstance(exit_status, bool) or not 0 <= exit_status <= 255:
        raise ValueError("replay exitStatus must be an integer from 0 through 255")
    if not SHA256.fullmatch(stdout_sha256) or not SHA256.fullmatch(stderr_sha256):
        raise ValueError("replay streams must be SHA-256 digests")
    return {
        "commandId": command_id,
        "argvTemplate": argv_template,
        "exitStatus": exit_status,
        "stdoutSha256": stdout_sha256,
        "stderrSha256": stderr_sha256,
    }


def project_independent_checker_outcome(
    *,
    protected_status: int,
    rehydration_status: int,
    protected_diagnostic: dict[str, str] | None,
    rehydration_diagnostic: dict[str, str] | None,
    replay: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Project the independent retained-evidence checkers as their own stage."""
    checks = []
    check_labels = {
        "protected-image-evidence": "Protected Image",
        "rehydration-evidence": "rehydration",
    }
    for check_id, status, diagnostic in (
        ("protected-image-evidence", protected_status, protected_diagnostic),
        ("rehydration-evidence", rehydration_status, rehydration_diagnostic),
    ):
        if status == 0:
            if diagnostic is not None:
                raise RowError("a passing independent checker retained a failure diagnostic")
            checks.append({"id": check_id, "status": "passed"})
            continue
        if status in CHECKER_SUPERVISOR_FAILURE_STATUSES:
            if diagnostic is not None:
                raise RowError("an unavailable independent checker cannot claim a rejection diagnostic")
            unavailable_diagnostic = {
                "code": INDEPENDENT_CHECKER_UNAVAILABLE_CODE,
                "message": f"The independent {check_labels[check_id]} evidence checker did not complete under the bounded runner.",
            }
            checks.append({
                "id": check_id,
                "status": "unavailable",
                "supervisorStatus": status,
                "diagnostic": unavailable_diagnostic,
            })
            continue
        if not isinstance(diagnostic, dict) or set(diagnostic) != {"code", "message"}:
            raise RowError("a rejected independent checker lacks a sanitized reason")
        if (
            not isinstance(diagnostic.get("code"), str)
            or not DIAGNOSTIC_CODE.fullmatch(diagnostic["code"])
            or not isinstance(diagnostic.get("message"), str)
            or not SAFE_MESSAGE.fullmatch(diagnostic["message"])
        ):
            raise RowError("an independent checker rejection reason is not sanitized")
        checks.append({"id": check_id, "status": "failed", "diagnostic": diagnostic})

    failed = next((check for check in checks if check["status"] == "failed"), None)
    unavailable = next((check for check in checks if check["status"] == "unavailable"), None)
    stage_status = "failed" if failed is not None else "environment-unavailable" if unavailable is not None else "passed"
    stage = _stage(
        "independent-retained-evidence-checks",
        stage_status,
        checks=checks,
    )
    if failed is None and unavailable is None:
        return stage, None
    first_unavailable = failed if failed is not None else unavailable
    assert first_unavailable is not None
    return stage, _first_failure(
        "independent-retained-evidence-checks",
        first_unavailable["diagnostic"]["code"],
        first_unavailable["diagnostic"]["message"],
        replay,
    )


def _independent_checker_diagnostic(checker: str, stderr_path: Path) -> dict[str, str]:
    """Retain bounded checker reasons through an explicit safe projection."""
    label = {
        "protected-image-evidence": "Protected Image",
        "rehydration-evidence": "rehydration",
    }.get(checker)
    if label is None:
        raise RowError("independent checker identity is unsupported")
    message = f"The independent {label} evidence checker rejected retained evidence."
    try:
        regular_file(stderr_path, "independent checker diagnostic", maximum=MAX_COMMAND_OUTPUT_BYTES, allow_empty=True)
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, RowError):
        stderr = ""
    if checker == "rehydration-evidence" and any(
        line.strip() == "rehydration evidence file exceeds its per-file byte bound: rehydration.json"
        for line in stderr.splitlines()
    ):
        return {
            "code": "EvidenceRecordOverBound",
            "message": "The retained rehydration.json exceeds the independent checker per-file byte bound.",
        }
    return {"code": "IndependentCheckerRejected", "message": message}


def build_function_outcome(
    identity: dict[str, Any],
    source_sha256: str,
    *,
    candidate_sha256: str | None,
    phase1_transformed: bool,
    candidate_generated: bool,
    candidate_rejected: bool,
    end_to_end: dict[str, Any],
) -> dict[str, Any]:
    if not SHA256.fullmatch(source_sha256):
        raise ValueError("source SHA-256 is invalid")
    if candidate_generated != (candidate_sha256 is not None):
        raise ValueError("candidate digest state does not match candidate generation")
    if candidate_sha256 is not None and not SHA256.fullmatch(candidate_sha256):
        raise ValueError("candidate SHA-256 is invalid")
    if phase1_transformed and not candidate_generated:
        raise ValueError("a transformed function requires a generated candidate")
    if candidate_rejected and (not candidate_generated or phase1_transformed):
        raise ValueError("candidate rejection state is inconsistent")
    failure = end_to_end.get("firstFailure")
    if candidate_rejected:
        failure_stage = "candidate-rejection"
        validation_status = "not-run"
    elif not candidate_generated:
        failure_stage = "candidate-generation"
        validation_status = "not-run"
    elif (
        end_to_end.get("status") == "environment-unavailable"
        and isinstance(failure, dict)
        and failure.get("stage") == "independent-retained-evidence-checks"
        and isinstance(failure.get("diagnostic"), dict)
        and failure["diagnostic"].get("code") == INDEPENDENT_CHECKER_UNAVAILABLE_CODE
    ):
        failure_stage = "independent-validation-unavailable"
        validation_status = "not-run"
    elif end_to_end.get("status") == "passed" and failure is None and phase1_transformed:
        failure_stage = None
        validation_status = "passed"
    else:
        failure_stage = "independent-validation"
        validation_status = "failed"
    diagnostic = failure.get("diagnostic") if isinstance(failure, dict) else None
    first_failure = None
    if failure_stage is not None:
        if not isinstance(diagnostic, dict):
            raise ValueError("a terminal function failure requires a sanitized diagnostic")
        first_failure = {"stage": failure_stage, "diagnostic": diagnostic}
    return {
        "identity": identity,
        "eligible": True,
        "attempted": True,
        "candidateGenerated": candidate_generated,
        "rejected": candidate_rejected,
        "validationStatus": validation_status,
        "sourceSha256": source_sha256,
        "productSha256": candidate_sha256,
        "phase1Transformed": phase1_transformed,
        "skipped": False,
        "firstFailure": first_failure,
    }


def counts_for(functions: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "eligible": sum(item["eligible"] is True for item in functions),
        "attempted": sum(item["attempted"] is True for item in functions),
        "candidateGenerated": sum(item["candidateGenerated"] is True for item in functions),
        "rejected": sum(item["rejected"] is True for item in functions),
        "validatedPassed": sum(item["validationStatus"] == "passed" for item in functions),
        "validatedFailed": sum(item["validationStatus"] == "failed" for item in functions),
        "skipped": sum(item["skipped"] is True for item in functions),
        "actuallyTransformed": sum(
            item["candidateGenerated"] is True
            and item["phase1Transformed"] is True
            and item["validationStatus"] == "passed"
            for item in functions
        ),
    }


def _bounded_process(
    argv: list[str],
    *,
    cwd: Path,
    stdout_path: Path,
    stderr_path: Path,
    timeout_seconds: int,
    environment: dict[str, str] | None = None,
    max_output_bytes: int = MAX_COMMAND_OUTPUT_BYTES,
) -> int:
    if (
        not isinstance(max_output_bytes, int)
        or isinstance(max_output_bytes, bool)
        or max_output_bytes < len(b"\n[output-limit-exceeded]\n")
        or max_output_bytes > MAX_PRODUCER_PROCESS_OUTPUT_BYTES
    ):
        raise ValueError("bounded process output limit is outside the reviewed capture bounds")
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    selector = selectors.DefaultSelector()
    process: subprocess.Popen[bytes] | None = None
    timed_out = False
    output_limited = False
    terminated_at: float | None = None

    def kill_group() -> None:
        if process is None:
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def append_output(name: str, chunk: bytes) -> bool:
        current = buffers[name]
        if len(current) + len(chunk) <= max_output_bytes:
            current.extend(chunk)
            return False
        marker = b"\n[output-limit-exceeded]\n"
        payload_limit = max(0, max_output_bytes - len(marker))
        remaining = max(0, payload_limit - len(current))
        current.extend(chunk[:remaining])
        if len(current) + len(marker) > max_output_bytes:
            del current[max_output_bytes - len(marker) :]
        current.extend(marker)
        return True

    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
        assert process.stdout is not None and process.stderr is not None
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + timeout_seconds
        while process.poll() is None or selector.get_map():
            now = time.monotonic()
            if terminated_at is None and now >= deadline:
                timed_out = True
                terminated_at = now
                kill_group()
            if terminated_at is not None and now - terminated_at >= 5:
                for key in list(selector.get_map().values()):
                    selector.unregister(key.fileobj)
                break
            wait_for = 0.1 if terminated_at is not None else min(0.25, deadline - now)
            for key, _ in selector.select(timeout=max(0.0, wait_for)):
                try:
                    chunk = os.read(key.fd, 64 * 1024)
                except OSError:
                    chunk = b""
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if append_output(key.data, chunk) and not output_limited:
                    output_limited = True
                    if terminated_at is None:
                        terminated_at = time.monotonic()
                    kill_group()
        if process.poll() is None:
            kill_group()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            kill_group()
            process.wait()
    except (OSError, ValueError):
        if process is not None:
            kill_group()
            process.wait()
        return 127
    finally:
        selector.close()
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

    try:
        stdout_path.write_bytes(bytes(buffers["stdout"]))
        stderr_path.write_bytes(bytes(buffers["stderr"]))
    except OSError:
        return 127
    if timed_out:
        return 124
    if output_limited:
        return 125
    if process is None or process.returncode is None:
        return 127
    return int(process.returncode) % 256


def _hash_log(path: Path, *, maximum: int = MAX_COMMAND_OUTPUT_BYTES) -> str:
    if not path.exists():
        return hashlib.sha256(b"").hexdigest()
    return file_sha256(path, maximum=maximum, allow_empty=True)


def _load_runtime_replay(root: Path, name: str, expected_command: str) -> dict[str, Any] | None:
    path = root / name
    if not path.is_file() or path.is_symlink():
        return None
    record = load_json(path, name)
    if not isinstance(record, dict) or record.get("commandId") != expected_command:
        raise RowError(f"{name} does not match the expected replay command")
    replay = make_replay_record(
        record.get("commandId"),
        record.get("argvTemplate"),
        record.get("exitStatus"),
        record.get("stdoutSha256"),
        record.get("stderrSha256"),
    )
    return replay


def _first_failure(
    stage_name: str,
    code: str,
    message: str,
    replay: dict[str, Any],
    *,
    environment_unavailable: bool = False,
) -> dict[str, Any]:
    if not DIAGNOSTIC_CODE.fullmatch(code) or not SAFE_MESSAGE.fullmatch(message):
        raise RowError("failure diagnostic is not within the sanitized contract")
    return {
        "stage": stage_name,
        "diagnostic": {"code": code, "message": message},
        "replay": replay,
        "_environmentUnavailable": environment_unavailable,
    }


def _attach_handoff_process_diagnostic(
    first_failure: dict[str, Any],
    unit_root: Path,
    handoff_command: dict[str, Any] | None,
) -> None:
    if (
        first_failure.get("stage") != "baseline-target-behavior"
        or not isinstance(handoff_command, dict)
        or handoff_command.get("commandId") != "real-sample.native-image-handoff"
        or isinstance(handoff_command.get("exitStatus"), bool)
        or not isinstance(handoff_command.get("exitStatus"), int)
        or handoff_command["exitStatus"] == 0
    ):
        return
    projection = _load_handoff_process_diagnostic(
        unit_root,
        expected_exit_status=handoff_command["exitStatus"],
    )
    if projection is not None:
        first_failure["processDiagnostic"] = projection


def _normalized_semantic_plan_producer_outcome(
    function: dict[str, Any],
    producer_report: Any,
) -> dict[str, Any] | None:
    if (
        function.get("selected") is not True
        or function.get("transformed") is not True
        or function.get("diagnostics") != []
        or not isinstance(producer_report, dict)
        or producer_report.get("success") is not False
        or producer_report.get("firstFailureStage") != "SemanticPlan"
        or not isinstance(producer_report.get("output"), dict)
        or producer_report["output"].get("published") is not False
    ):
        return None

    diagnostics = producer_report.get("diagnostics")
    if (
        not isinstance(diagnostics, list)
        or not all(_producer_diagnostic_is_well_formed(item) for item in diagnostics)
    ):
        return None
    error_diagnostics = [
        diagnostic for diagnostic in diagnostics
        if diagnostic.get("severity") == "Error"
    ]
    if not error_diagnostics:
        return None

    if all(
        diagnostic.get("code") == "IndirectTargetUnresolved"
        and diagnostic.get("message") == GLOBDAT_OWNER_UNRESOLVED_MESSAGE
        and isinstance(diagnostic.get("offset"), int)
        and not isinstance(diagnostic.get("offset"), bool)
        and 0 <= diagnostic["offset"] <= 0xFFFFFFFFFFFFFFFF
        for diagnostic in error_diagnostics
    ):
        offsets = [diagnostic["offset"] for diagnostic in error_diagnostics]
        if len(offsets) != len(set(offsets)):
            return None
        diagnostic = {
            "code": "IndirectTargetUnresolved",
            "message": GLOBDAT_OWNER_UNRESOLVED_MESSAGE,
        }
        if len(offsets) == 1:
            diagnostic["offset"] = offsets[0]
        return {
            "classification": "CandidateNeedsValidation",
            "diagnostic": diagnostic,
        }

    if len(error_diagnostics) != 1:
        return None

    diagnostic = error_diagnostics[0]
    code = diagnostic.get("code")
    message = diagnostic.get("message")
    offset = diagnostic.get("offset")
    classification = SEMANTIC_PLAN_DIAGNOSTIC_CLASSIFICATIONS.get(code)
    if (
        classification not in PRODUCER_CLASSIFICATIONS
        or not isinstance(message, str)
        or not SAFE_MESSAGE.fullmatch(message)
        or not isinstance(offset, int)
        or isinstance(offset, bool)
        or offset < 0
        or offset > 0xFFFFFFFFFFFFFFFF
    ):
        return None

    return {
        "classification": classification,
        "diagnostic": {"code": code, "message": message, "offset": offset},
    }


def _closed_entry_failure_is_bound_to_producer_report(
    function: dict[str, Any],
    diagnostic: dict[str, Any],
    producer_report: Any,
) -> bool:
    if (
        function.get("selected") is not True
        or function.get("transformed") is not False
        or not isinstance(producer_report, dict)
        or producer_report.get("success") is not False
        or producer_report.get("firstFailureStage") != "SemanticPlan"
        or not isinstance(producer_report.get("output"), dict)
        or producer_report["output"].get("published") is not False
    ):
        return False
    producer_diagnostics = producer_report.get("diagnostics")
    if (
        not isinstance(producer_diagnostics, list)
        or not all(_producer_diagnostic_is_well_formed(item) for item in producer_diagnostics)
    ):
        return False
    error_diagnostics = [
        item for item in producer_diagnostics
        if item.get("severity") == "Error"
    ]
    return len(error_diagnostics) == 1 and error_diagnostics[0] == diagnostic


def _normalized_producer_outcome(
    function: Any,
    producer_report: Any = None,
) -> dict[str, Any]:
    if not isinstance(function, dict):
        return UNKNOWN_PRODUCER_OUTCOME.copy()
    classification = function.get("outcome")
    diagnostics = function.get("diagnostics")
    if classification is None and diagnostics == []:
        semantic_plan_outcome = _normalized_semantic_plan_producer_outcome(function, producer_report)
        if semantic_plan_outcome is not None:
            return semantic_plan_outcome
    if (
        not isinstance(classification, str)
        or classification not in PRODUCER_CLASSIFICATIONS
        or not isinstance(diagnostics, list)
        or not all(_producer_diagnostic_is_well_formed(item) for item in diagnostics)
    ):
        return UNKNOWN_PRODUCER_OUTCOME.copy()
    error_diagnostics = [
        diagnostic for diagnostic in diagnostics
        if isinstance(diagnostic, dict) and diagnostic.get("severity") == "Error"
    ]
    if len(error_diagnostics) != 1:
        return UNKNOWN_PRODUCER_OUTCOME.copy()
    diagnostic = error_diagnostics[0]
    code = diagnostic.get("code")
    message = diagnostic.get("message")
    if not isinstance(code, str) or not DIAGNOSTIC_CODE.fullmatch(code) or not isinstance(message, str):
        return UNKNOWN_PRODUCER_OUTCOME.copy()
    if code == "IndirectTargetUnresolved" and (
        message == BLR_CLOSED_ENTRY_INVENTORY_MESSAGE
        or BLR_CLOSED_ENTRY_INVENTORY_FAILURE.fullmatch(message) is not None
    ):
        if (
            classification != "CandidateNeedsValidation"
            or "offset" not in diagnostic
            or not _closed_entry_failure_is_bound_to_producer_report(
                function,
                diagnostic,
                producer_report,
            )
        ):
            return UNKNOWN_PRODUCER_OUTCOME.copy()
        sanitized_message = BLR_CLOSED_ENTRY_INVENTORY_SUMMARY
    elif SAFE_MESSAGE.fullmatch(message):
        sanitized_message = message
    elif code == "IndirectTargetUnresolved":
        match = BLR_TARGET_PROVENANCE.fullmatch(message)
        if match is None:
            return UNKNOWN_PRODUCER_OUTCOME.copy()
        registers = [int(value) for value in re.findall(r"(?:^|,)x([0-9]{1,2})=", match.group("registers"))]
        if not registers or registers != sorted(set(registers)):
            return UNKNOWN_PRODUCER_OUTCOME.copy()
        sanitized_message = match.group("summary")
    else:
        return UNKNOWN_PRODUCER_OUTCOME.copy()
    normalized_diagnostic: dict[str, Any] = {"code": code, "message": sanitized_message}
    if "offset" in diagnostic:
        offset = diagnostic.get("offset")
        if (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or offset < 0
            or offset > 0xFFFFFFFFFFFFFFFF
        ):
            return UNKNOWN_PRODUCER_OUTCOME.copy()
        normalized_diagnostic["offset"] = offset
    return {
        "classification": classification,
        "diagnostic": normalized_diagnostic,
    }


def select_behavior_argv(
    project_id: str,
    selector: str,
    policy_row: dict[str, Any],
    locked_baseline_command: list[str],
    *,
    tier: str | None = None,
) -> list[str]:
    if project_id == "gnu-bash" and selector == "dynsym:260":
        amendment = policy_row.get("selectorAmendment")
        if (
            not isinstance(amendment, dict)
            or amendment.get("behaviorProbe") != BASH_TEST_BINOP_BEHAVIOR_PROBE
        ):
            raise RowError("gnu-bash test_binop behavior probe is not locked to the reviewed command")
        return list(BASH_TEST_BINOP_BEHAVIOR_PROBE["argv"])
    probe = policy_row.get("selectedFunctionBehaviorProbe")
    if probe is not None:
        # The selected-function baseline/target comparison is its own tiered
        # probe. It remains explicit even when the separate project runtime
        # baseline layer is not applicable for a tier.
        tiers = probe.get("tiers") if isinstance(probe, dict) else None
        argv = probe.get("argv") if isinstance(probe, dict) else None
        if not isinstance(tiers, list) or tier not in tiers:
            raise RowError(f"{project_id} selected-function behavior probe is not locked for tier {tier}")
        if not isinstance(argv, list) or not argv or argv != locked_baseline_command:
            raise RowError(
                f"{project_id} selected-function behavior probe does not match the manifest and runtime-closure lock"
            )
        return list(argv)
    return list(locked_baseline_command)


def resolve_selected_row_policy(
    project_id: str,
    project: dict[str, Any],
    policy: dict[str, Any],
) -> tuple[str, str, dict[str, Any]]:
    """Resolve one explicitly selected glibc/musl row or the frozen Node.js row."""
    candidates = policy.get("pilotCandidates")
    candidate = candidates.get(project_id) if isinstance(candidates, dict) else None
    projects = policy.get("projects")
    policy_row = projects.get(project_id) if isinstance(projects, dict) else None
    target = project.get("target")
    provenance = project.get("provenance")
    runtime = target.get("runtime") if isinstance(target, dict) else None
    if not isinstance(candidate, dict) or not isinstance(policy_row, dict):
        raise RowError("project is not in the locked function-protection tranche")
    if policy_row.get("selectionStatus", "selected") == "ineligible":
        raise RowError("measured-ineligible project must not run a selected-function candidate")
    if policy_row.get("selectionStatus", "selected") != "selected":
        raise RowError("project has an unsupported function-selection status")
    if runtime not in {"glibc", "musl", "bionic"} or (runtime == "bionic" and project_id != "nodejs"):
        raise RowError("end-to-end protection is limited to selected glibc/musl rows and the frozen Node.js Bionic row")
    if (
        candidate.get("runtime") != runtime
        or candidate.get("memberPath") != (provenance.get("artifactPath") if isinstance(provenance, dict) else None)
        or policy_row.get("runtime") != runtime
        or policy_row.get("memberPath") != (provenance.get("artifactPath") if isinstance(provenance, dict) else None)
        or policy_row.get("archiveSha256") != (provenance.get("archiveSha256") if isinstance(provenance, dict) else None)
        or policy_row.get("passes") != candidate.get("passes")
    ):
        raise RowError("selected candidate does not match its locked project/runtime policy")
    selectors = policy_row.get("selectors")
    if not isinstance(selectors, list) or len(selectors) != 1 or not isinstance(selectors[0], str):
        raise RowError("selected project must have exactly one locked selector")
    passes = policy_row.get("passes")
    if not isinstance(passes, list) or not passes:
        raise RowError("selected project has no locked protection pass")
    return runtime, selectors[0], policy_row


def _stage(name: str, status: str, **fields: Any) -> dict[str, Any]:
    result = {"name": name, "status": status}
    result.update(fields)
    return result


def _read_command_status(record: dict[str, Any] | None) -> int:
    if record is None:
        return 125
    value = record.get("exitStatus")
    return value if isinstance(value, int) and not isinstance(value, bool) else 125


def _read_identity(report_root: Path, selector: str, source_sha256: str) -> dict[str, Any]:
    inventory = load_json(report_root / "inventory.json", "bounded symbol inventory")
    report = load_json(report_root / "report.json", "function selection report")
    if (
        not isinstance(inventory, dict)
        or inventory.get("status") != "complete"
        or inventory.get("sourceSha256") != source_sha256
        or not isinstance(report, dict)
        or report.get("sourceSha256") != source_sha256
    ):
        raise RowError("locked symbol inventory does not bind the acquired input")
    selection = report.get("selection")
    resolutions = selection.get("resolutions") if isinstance(selection, dict) else None
    if not isinstance(resolutions, list) or len(resolutions) != 1:
        raise RowError("locked selector did not retain exactly one resolution")
    resolution = resolutions[0]
    if not isinstance(resolution, dict):
        raise RowError("locked selector resolution is malformed")
    matches = resolution.get("matches") if isinstance(resolution, dict) else None
    if resolution.get("selector") != selector or not isinstance(matches, list) or len(matches) != 1:
        raise RowError("locked selector is not uniquely selectable")
    identity = matches[0]
    if not isinstance(identity, dict) or set(identity) != {"table", "index", "name", "address", "size"}:
        raise RowError("locked selector identity is malformed")
    return identity


def _identity_in_report(function: dict[str, Any], identity: dict[str, Any]) -> bool:
    if isinstance(function.get("identity"), dict):
        return function["identity"] == identity
    address = function.get("address")
    if not isinstance(address, int) or isinstance(address, bool):
        return False
    return (
        function.get("table") == identity.get("table")
        and function.get("tableIndex") == identity.get("index")
        and function.get("name") == identity.get("name")
        and f"0x{address:x}" == identity.get("address")
        and function.get("size") == identity.get("size")
    )


def _selected_identity_matches_exact_elf(
    selected_identity: dict[str, Any], exact_identity: dict[str, Any]
) -> bool:
    """Bind readelf's symbol label to a raw ELF symbol-table identity.

    GNU readelf appends @VERSION or @@VERSION to versioned dynamic symbols;
    that annotation lives in the GNU version tables, not the ELF string table.
    The source hash, table/index, address, and size remain exact bindings.
    """
    if any(
        selected_identity.get(field) != exact_identity.get(field)
        for field in ("table", "index", "address", "size")
    ):
        return False
    selected_name = selected_identity.get("name")
    exact_name = exact_identity.get("name")
    if not isinstance(selected_name, str) or not isinstance(exact_name, str):
        return False
    if selected_name == exact_name:
        return True
    versioned_name = re.fullmatch(r"(?P<name>[^@]+)@{1,2}[A-Za-z0-9_.+-]+", selected_name)
    return versioned_name is not None and versioned_name.group("name") == exact_name


def _normalize_product_report(
    *,
    project_id: str,
    source_sha256: str,
    identity: dict[str, Any],
    product_sha256: str | None,
    phase1_transformed: bool,
    candidate_generated: bool,
    candidate_rejected: bool,
) -> dict[str, Any]:
    return {
        "schemaVersion": 1,
        "projectId": project_id,
        "inputSha256": source_sha256,
        "outputSha256": product_sha256 if candidate_generated else None,
        "functions": [{
            "identity": identity,
            "transformed": phase1_transformed,
            "eligible": True,
            "attempted": True,
            "candidateGenerated": candidate_generated,
            "rejected": candidate_rejected,
            "skipped": False,
        }],
    }


def _close_function_root(root: Path) -> None:
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise RowError("function-protection evidence contains a symlink")
        if path.is_file() and path.name != "checksums.json":
            files[path.relative_to(root).as_posix()] = file_sha256(path, maximum=16 * 1024 * 1024)
    payload = {"schemaVersion": 1, "files": files}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["rootSha256"] = hashlib.sha256(canonical).hexdigest()
    write_json(root / "checksums.json", payload)


def _safe_remove_protected_root(root: Path, expected_parent: Path, unit: str) -> None:
    if root.name != unit or root.parent.resolve() != expected_parent.resolve():
        raise RowError("Protected Image output root is outside the selected unit")
    if root.is_symlink():
        raise RowError("Protected Image output root is a symlink")
    if root.exists():
        if not root.is_dir():
            raise RowError("Protected Image output root is not a directory")
        shutil.rmtree(root)


def _tool_environment() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C.UTF-8"
    env["LANG"] = "C.UTF-8"
    return env


def run_row(arguments: argparse.Namespace) -> dict[str, Any]:
    repo_root = arguments.repo_root.resolve(strict=True)
    sample_root = arguments.sample_root.resolve(strict=True)
    input_path = arguments.input.resolve(strict=True)
    runtime_root = arguments.runtime_root.absolute()
    protected_root = arguments.protected_root.absolute()
    project_id = arguments.project_id
    tier = arguments.tier
    unit = f"real-sample.{project_id}"
    if tier not in {"pr", "nightly", "release"}:
        raise RowError("end-to-end protection tier is unsupported")

    manifest = load_json(arguments.manifest, "real-sample manifest")
    policy = load_json(arguments.protection_policy, "protection policy")
    project_rows = manifest.get("corpus", {}).get("projects", []) if isinstance(manifest, dict) else []
    project = next((item for item in project_rows if item.get("projectId") == project_id), None)
    if not isinstance(project, dict):
        raise RowError("selected real-sample project is missing from the locked manifest or policy")
    expected_runtime, selector, policy_row = resolve_selected_row_policy(project_id, project, policy)
    target = project.get("target", {})
    source_sha256 = policy_row.get("sourceSha256")
    if not isinstance(source_sha256, str) or not SHA256.fullmatch(source_sha256):
        raise RowError("locked pilot source digest is invalid")
    actual_source_sha256 = file_sha256(input_path)
    if actual_source_sha256 != source_sha256:
        raise RowError("acquired input bytes do not match the locked pilot digest")
    identity = _read_identity(sample_root / "function-protection", selector, source_sha256)
    exact_identity, _original_function_bytes = elf_function(input_path, identity["table"], index=identity["index"])
    if not _selected_identity_matches_exact_elf(identity, exact_identity):
        raise RowError("bounded ELF symbol bytes do not match the unique locked selector")

    closure_path = sample_root / "runtime-closure.json"
    closure_sha256 = file_sha256(closure_path, maximum=16 * 1024 * 1024)
    loader_path = target.get("loader") if isinstance(target, dict) else None
    if not isinstance(loader_path, str) or not loader_path.startswith("/"):
        raise RowError("locked pilot loader path is invalid")
    loader_sha256: str | None = None
    runtime_identity: dict[str, Any] = {
        "runtime": expected_runtime,
        "closureSha256": closure_sha256,
        "loaderPath": loader_path,
        "loaderSha256": None,
    }
    if expected_runtime == "bionic":
        bionic_lock_path = ROOT / "fixtures/real-samples/bionic-node-runtime-lock.json"
        bionic_lock = load_json(bionic_lock_path, "reviewed Bionic Node.js runtime lock")
        execution = bionic_lock.get("execution") if isinstance(bionic_lock, dict) else None
        base_image = bionic_lock.get("baseImage") if isinstance(bionic_lock, dict) else None
        closure = load_json(closure_path, "Bionic runtime closure")
        lock_sha256 = file_sha256(bionic_lock_path, maximum=16 * 1024 * 1024)
        if (
            not isinstance(execution, dict)
            or not isinstance(base_image, dict)
            or execution.get("loader") != loader_path
            or not isinstance(closure, dict)
            or closure.get("projectId") != project_id
            or closure.get("runtime") != expected_runtime
            or closure.get("loader") != loader_path
            or closure.get("lockSha256") != lock_sha256
            or closure.get("image") != base_image.get("requestedRef")
            or closure.get("imageId") != base_image.get("id")
            or closure.get("sourceArtifactSha256") != source_sha256
            or closure.get("status") not in {"assembled", "environment-unavailable"}
        ):
            raise RowError("Bionic closure does not match the reviewed Node.js lock, loader, and input")
        runtime_identity.update({
            "lockSha256": lock_sha256,
            "image": base_image.get("requestedRef"),
            "imageId": base_image.get("id"),
        })
    else:
        loader_sha256 = _runtime_loader_sha256(runtime_root, loader_path)
        runtime_identity["loaderSha256"] = loader_sha256

    protection_root = sample_root / "function-protection"
    selection_report = load_json(protection_root / "report.json", "function selection report")
    selection_report["runtimeClosureSha256"] = closure_sha256
    unit_root = protected_root
    expected_protected_parent = repo_root / ".artifacts/protected-image" / tier / expected_runtime
    _safe_remove_protected_root(unit_root, expected_protected_parent, unit)
    unit_root.parent.mkdir(parents=True, exist_ok=True)

    function_dir = protection_root
    function_dir.mkdir(parents=True, exist_ok=True)
    work_parent = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    work_parent.mkdir(parents=True, exist_ok=True)
    function: dict[str, Any] | None = None
    end_to_end: dict[str, Any] = {
        "schemaVersion": 1,
        "projectId": project_id,
        "tier": tier,
        "status": "rejected",
        "sourceSha256": source_sha256,
        "selectorIdentity": identity,
        "candidateSha256": None,
        "protectedImageSha256": None,
        "nativeImageSha256": None,
        "runtimeIdentity": runtime_identity,
        "firstFailure": None,
        "stages": [],
    }
    product_sha256: str | None = None
    phase1_transformed = False
    candidate_generated = False
    candidate_rejected = False
    raw_product: dict[str, Any] = {}
    replay_for_failure: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="real-sample-protection-", dir=work_parent) as temporary:
        work = Path(temporary)
        candidate_path = work / "candidate.elf"
        product_path = work / "product-report.json"
        candidate_stdout = work / "protect.stdout"
        candidate_stderr = work / "protect.stderr"
        cli_path = repo_root / "src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll"
        command = [
            "dotnet", str(cli_path), "protect", str(input_path),
            "--output", str(candidate_path), "--function-id", selector,
            "--pass", *policy_row["passes"], "--json", str(product_path),
        ]
        candidate_status = _bounded_process(
            command,
            cwd=repo_root,
            stdout_path=candidate_stdout,
            stderr_path=candidate_stderr,
            timeout_seconds=300,
            environment=_tool_environment(),
            # `protect` writes every warning to stdout before it publishes the
            # bounded JSON report. Keep the ordinary 1 MiB limit for other
            # subprocesses, but allow this producer up to the same hard bound
            # as its report so large ELF warning sets can finish and classify.
            max_output_bytes=MAX_PRODUCER_PROCESS_OUTPUT_BYTES,
        )
        if candidate_path.is_file() and not candidate_path.is_symlink() and candidate_path.stat().st_size > 0:
            candidate_generated = True
            product_sha256 = file_sha256(candidate_path)
        raw_product = _load_producer_report(product_path)
        raw_functions = raw_product.get("functions")
        matching_functions = [
            item for item in raw_functions if isinstance(item, dict) and _identity_in_report(item, exact_identity)
        ] if isinstance(raw_functions, list) else []
        if len(matching_functions) == 1:
            phase1_transformed = (
                candidate_status == 0
                and raw_product.get("success") is True
                and matching_functions[0].get("transformed") is True
            )
        candidate_rejected = candidate_generated and not phase1_transformed
        end_to_end["candidateSha256"] = product_sha256
        stages: list[dict[str, Any]] = [
            _stage("original-input", "passed", sourceSha256=source_sha256),
        ]
        candidate_ok = candidate_generated and phase1_transformed and candidate_status == 0
        if candidate_ok and expected_runtime == "bionic":
            raise RowError("Bionic transformed-function validation path is not qualified")
        if candidate_ok:
            stages.append(_stage("candidate", "passed", candidateSha256=product_sha256))
        else:
            producer_outcome = _normalized_producer_outcome(
                matching_functions[0] if len(matching_functions) == 1 else None,
                raw_product,
            )
            end_to_end["producerOutcome"] = producer_outcome
            if candidate_rejected:
                candidate_code = "CandidateRejected"
                candidate_message = "Selected function producer rejected the generated candidate."
            else:
                candidate_code = "CandidateUnavailable"
                candidate_message = "Selected function producer did not publish a candidate."
            replay_for_failure = make_replay_record(
                "urprotect.protect",
                ["urprotect", "protect", "<SOURCE>", "--output", "<CANDIDATE>", "--function-id", selector, "--pass", *policy_row["passes"]],
                candidate_status,
                _hash_log(candidate_stdout, maximum=MAX_PRODUCER_PROCESS_OUTPUT_BYTES),
                _hash_log(candidate_stderr, maximum=MAX_PRODUCER_PROCESS_OUTPUT_BYTES),
            )
            end_to_end["status"] = "rejected"
            end_to_end["firstFailure"] = _first_failure(
                "candidate", candidate_code, candidate_message, replay_for_failure
            )
            stages.append(_stage(
                "candidate", "failed", **({"candidateSha256": product_sha256} if candidate_generated else {})
            ))
            stages.extend(_stage(name, "not-run") for name in STAGE_NAMES[2:])
            end_to_end["stages"] = stages
        if candidate_ok:
            runtime_root.mkdir(parents=True, exist_ok=True)
            baseline_command = project.get("executionPolicy", {}).get("baseline", {}).get("command")
            if not isinstance(baseline_command, list) or not baseline_command:
                raise RowError("locked baseline argv is missing for the selected pilot")
            baseline_command = select_behavior_argv(
                project_id, selector, policy_row, baseline_command, tier=tier
            )
            argv_json = json.dumps(baseline_command, separators=(",", ":"))
            runner_env = _tool_environment()
            runner_env["PROTECTED_IMAGE_ARTIFACT_ROOT"] = str(unit_root)
            runner_env["URPROTECT_PREBUILT_CLI"] = "1"
            runner_status = _bounded_process(
                [
                    str(repo_root / "scripts/run-rehydration-e2e.sh"),
                    "--tier", tier,
                    "--runtime", expected_runtime,
                    "--unit", unit,
                    "--real-sample-input", str(input_path),
                    "--function-id", selector,
                    "--runtime-root", str(runtime_root),
                    "--baseline-argv-json", argv_json,
                    "--source-sha256", source_sha256,
                ],
                cwd=repo_root,
                stdout_path=work / "rehydration-run.stdout",
                stderr_path=work / "rehydration-run.stderr",
                timeout_seconds=900,
                environment=runner_env,
            )
            stages = [
                _stage("original-input", "passed", sourceSha256=source_sha256),
                _stage("candidate", "passed", candidateSha256=product_sha256),
            ]
            protected_stage_path = unit_root / "stage.json"
            rehydration_path = unit_root / "rehydration.json"
            handoff_path = unit_root / "handoff.json"
            target_loader_path = unit_root / "target-loader.json"
            behavior_path = unit_root / "behavioral-oracle.json"
            producer_stage = load_json(protected_stage_path, "Protected Image producer stage") if protected_stage_path.is_file() else {}
            rehydration_record = load_json(rehydration_path, "rehydration record") if rehydration_path.is_file() else {}
            handoff_record = load_json(handoff_path, "native handoff record") if handoff_path.is_file() else {}
            target_loader = load_json(target_loader_path, "target loader record") if target_loader_path.is_file() else {}
            behavior = load_json(behavior_path, "behavioral oracle record") if behavior_path.is_file() else {}

            protected_image_sha256 = None
            if (unit_root / "protected-image.bin").is_file() and not (unit_root / "protected-image.bin").is_symlink():
                protected_image_sha256 = file_sha256(unit_root / "protected-image.bin", maximum=16 * 1024 * 1024)
            native_image_sha256 = None
            if (unit_root / "native-image.bin").is_file() and not (unit_root / "native-image.bin").is_symlink():
                native_image_sha256 = file_sha256(unit_root / "native-image.bin")

            protected_command = _load_runtime_replay(unit_root, "producer-command.json", "urprotect.protect-image")
            rehydrate_command = _load_runtime_replay(unit_root, "rehydration-command.json", "urprotect.rehydrate-image")
            baseline_command_replay = _load_runtime_replay(unit_root, "baseline-command.json", "real-sample.baseline-isolation")
            handoff_command = _load_runtime_replay(unit_root, "handoff-command.json", "real-sample.native-image-handoff")

            if producer_stage.get("status") == "passed" and protected_command is not None:
                stages.append(_stage("protected-image", "passed", protectedImageSha256=protected_image_sha256))
            else:
                environment_unavailable = producer_stage.get("status") == "failed" and any(
                    token in str(diagnostic.get("code", "")).lower()
                    for diagnostic in producer_stage.get("diagnostics", []) if isinstance(diagnostic, dict)
                    for token in ("environment", "unavailable")
                )
                replay = protected_command or make_replay_record(
                    "urprotect.protect-image", ["urprotect", "protect-image", "<SOURCE>", "--function-id", selector],
                    runner_status, _hash_log(work / "rehydration-run.stdout"), _hash_log(work / "rehydration-run.stderr")
                )
                end_to_end["firstFailure"] = _first_failure(
                    "protected-image", "ProtectedImageRejected", "Protected Image producer did not pass independent checks.",
                    replay, environment_unavailable=environment_unavailable,
                )
                stages.append(_stage("protected-image", "environment-unavailable" if environment_unavailable else "failed"))

            if end_to_end["firstFailure"] is None:
                if rehydration_record.get("status") == "passed" and native_image_sha256 is not None and rehydrate_command is not None:
                    stages.append(_stage("rehydrated-native-image", "passed", nativeImageSha256=native_image_sha256))
                else:
                    replay = rehydrate_command or make_replay_record(
                        "urprotect.rehydrate-image", ["urprotect", "rehydrate-image", "<SOURCE>", "--artifact", "<PROTECTED>"],
                        runner_status, _hash_log(work / "rehydration-run.stdout"), _hash_log(work / "rehydration-run.stderr")
                    )
                    end_to_end["firstFailure"] = _first_failure(
                        "rehydrated-native-image", "RehydrationRejected", "Native Image rehydration did not pass independent checks.",
                        replay, environment_unavailable=rehydration_record.get("status") == "environment-unavailable",
                    )
                    stages.append(_stage("rehydrated-native-image", "failed"))

            if end_to_end["firstFailure"] is None:
                behavior_passed = all(
                    record.get("status") == "passed"
                    for record in (handoff_record, target_loader, behavior)
                ) and handoff_command is not None
                if behavior_passed:
                    comparison = load_json(unit_root / "behavior-comparison.json", "baseline and target behavior comparison")
                    baseline_iso = load_json(unit_root / "baseline-isolation.json", "baseline isolation result") if (unit_root / "baseline-isolation.json").is_file() else {}
                    stages.append(_stage(
                        "baseline-target-behavior", "passed",
                        baselineStatus=comparison.get("baselineStatus"),
                        targetStatus=comparison.get("targetStatus"),
                        baselineSignal=baseline_iso.get("targetSignal"),
                        targetSignal=handoff_record.get("targetSignal"),
                        baselineStdoutSha256=comparison.get("baselineStdoutSha256"),
                        targetStdoutSha256=comparison.get("targetStdoutSha256"),
                        baselineStderrSha256=comparison.get("baselineStderrSha256"),
                        targetStderrSha256=comparison.get("targetStderrSha256"),
                        stdoutEqual=comparison.get("stdoutEqual"),
                        stderrEqual=comparison.get("stderrEqual"),
                    ))
                else:
                    replay = handoff_command or baseline_command_replay or make_replay_record(
                        "real-sample.baseline-isolation", ["real-sample.baseline-isolation", "<LOCKED-ARGV>"],
                        runner_status, _hash_log(work / "rehydration-run.stdout"), _hash_log(work / "rehydration-run.stderr")
                    )
                    environment_unavailable = any(
                        record.get("status") == "environment-unavailable"
                        for record in (handoff_record, target_loader, behavior)
                    ) or _read_command_status(baseline_command_replay) == 125
                    end_to_end["firstFailure"] = _first_failure(
                        "baseline-target-behavior", "BehaviorValidationFailed",
                        "Baseline and rehydrated target behavior did not both pass.", replay,
                        environment_unavailable=environment_unavailable,
                    )
                    _attach_handoff_process_diagnostic(
                        end_to_end["firstFailure"],
                        unit_root,
                        handoff_command,
                    )
                    stages.append(_stage(
                        "baseline-target-behavior", "environment-unavailable" if environment_unavailable else "failed"
                    ))

            if end_to_end["firstFailure"] is None:
                checks: list[dict[str, str]] = []
                check_results: dict[str, str] = {}
                try:
                    source_identity, source_function_bytes = elf_function(
                        input_path, identity["table"], index=identity["index"]
                    )
                    check_results["source-symbol-identity"] = "passed" if source_identity == identity else "failed"
                    candidate_identity, candidate_function_bytes = elf_function(
                        candidate_path, identity["table"], name=identity["name"]
                    )
                    check_results["candidate-function-bytes"] = (
                        "passed" if candidate_identity["name"] == identity["name"]
                        and candidate_function_bytes != source_function_bytes else "failed"
                    )
                    role = load_json(unit_root / "protected-image.json", "Protected Image role")
                    stage_hash_ok = (
                        producer_stage.get("sourceSha256") == source_sha256
                        and role.get("sourceSha256") == source_sha256
                        and role.get("artifactSha256") == protected_image_sha256
                    )
                    check_results["protected-image-source-binding"] = "passed" if stage_hash_ok else "failed"
                    native_role = load_json(unit_root / "native-image.json", "Native Image role")
                    rehydration_hash_ok = (
                        rehydration_record.get("sourceSha256") == source_sha256
                        and rehydration_record.get("protectedImageSha256") == protected_image_sha256
                        and native_role.get("sourceSha256") == source_sha256
                        and native_role.get("nativeImageSha256") == native_image_sha256
                    )
                    check_results["native-image-source-binding"] = "passed" if rehydration_hash_ok else "failed"
                except (OSError, RowError, KeyError, TypeError, ValueError):
                    for check_name in (
                        "source-symbol-identity", "candidate-function-bytes",
                        "protected-image-source-binding", "native-image-source-binding",
                    ):
                        check_results.setdefault(check_name, "failed")
                for check_name in (
                    "source-symbol-identity", "candidate-function-bytes",
                    "protected-image-source-binding", "native-image-source-binding",
                ):
                    checks.append({"id": check_name, "status": check_results[check_name]})
                checks_passed = all(check["status"] == "passed" for check in checks)
                source_replay = make_replay_record(
                    "real-sample.source-byte-checker",
                    ["real-sample.source-byte-checker", "<SOURCE>", "<CANDIDATE>", selector],
                    0 if checks_passed else 1,
                    hashlib.sha256(b"source-byte-checks").hexdigest(),
                    hashlib.sha256(b"" if checks_passed else b"source byte check failed").hexdigest(),
                )
                stages.append(_stage(
                    "byte-dependent-source-checks", "passed" if checks_passed else "failed",
                    performedBeforeCleanup=True,
                    sourceSha256=source_sha256,
                    candidateSha256=product_sha256,
                    selectorIdentity=identity,
                    checks=checks,
                ))
                if not checks_passed:
                    end_to_end["firstFailure"] = _first_failure(
                        "byte-dependent-source-checks", "SourceByteCheckFailed",
                        "A required byte-dependent source check failed.", source_replay,
                    )
            if end_to_end["firstFailure"] is None:
                end_to_end["status"] = "passed"
            else:
                end_to_end["status"] = (
                    "environment-unavailable"
                    if end_to_end["firstFailure"].get("_environmentUnavailable") is True
                    else "rejected"
                )
                end_to_end["firstFailure"].pop("_environmentUnavailable", None)
            end_to_end["candidateSha256"] = product_sha256
            end_to_end["protectedImageSha256"] = protected_image_sha256
            end_to_end["nativeImageSha256"] = native_image_sha256
            end_to_end["stages"] = stages + [
                _stage(name, "not-run") for name in STAGE_NAMES[len(stages):]
            ]

            child_chain_passed = all(
                record.get("status") == "passed"
                for record in (producer_stage, rehydration_record, handoff_record, target_loader, behavior)
            )
            checker_env = runner_env.copy()
            protected_check_argv = [
                "python3", str(repo_root / "scripts/check-protected-image-evidence.py"), str(unit_root),
                "--tier", tier, "--runtime", expected_runtime, "--unit", unit,
            ]
            if producer_stage.get("status") != "passed":
                protected_check_argv.append("--expect-failure")
            protected_check_status = _bounded_process(
                protected_check_argv, cwd=repo_root,
                stdout_path=work / "protected-check.stdout", stderr_path=work / "protected-check.stderr",
                timeout_seconds=60, environment=checker_env,
            )
            rehydration_check_argv = [
                "python3", str(repo_root / "scripts/check-rehydration-evidence.py"), str(unit_root),
                "--tier", tier, "--runtime", expected_runtime, "--unit", unit,
                "--sanitized-real-sample", "--source-sha256", source_sha256,
            ]
            if not child_chain_passed:
                rehydration_check_argv.append("--expect-failure")
            rehydration_check_status = _bounded_process(
                rehydration_check_argv, cwd=repo_root,
                stdout_path=work / "rehydration-check.stdout", stderr_path=work / "rehydration-check.stderr",
                timeout_seconds=60, environment=checker_env,
            )
            if end_to_end["firstFailure"] is None:
                protected_diagnostic = (
                    _independent_checker_diagnostic("protected-image-evidence", work / "protected-check.stderr")
                    if protected_check_status != 0
                    and protected_check_status not in CHECKER_SUPERVISOR_FAILURE_STATUSES
                    else None
                )
                rehydration_diagnostic = (
                    _independent_checker_diagnostic("rehydration-evidence", work / "rehydration-check.stderr")
                    if rehydration_check_status != 0
                    and rehydration_check_status not in CHECKER_SUPERVISOR_FAILURE_STATUSES
                    else None
                )
                completed_rejection = (
                    ("protected-image-evidence", protected_check_status, "protected-check")
                    if protected_check_status != 0
                    and protected_check_status not in CHECKER_SUPERVISOR_FAILURE_STATUSES else
                    ("rehydration-evidence", rehydration_check_status, "rehydration-check")
                    if rehydration_check_status != 0
                    and rehydration_check_status not in CHECKER_SUPERVISOR_FAILURE_STATUSES else None
                )
                unavailable_checker = (
                    ("protected-image-evidence", protected_check_status, "protected-check")
                    if protected_check_status in CHECKER_SUPERVISOR_FAILURE_STATUSES else
                    ("rehydration-evidence", rehydration_check_status, "rehydration-check")
                    if rehydration_check_status in CHECKER_SUPERVISOR_FAILURE_STATUSES else None
                )
                replay_checker = completed_rejection or unavailable_checker
                replay_prefix = replay_checker[2] if replay_checker is not None else "protected-check"
                replay = make_replay_record(
                    "real-sample.independent-evidence-checker",
                    ["real-sample.independent-evidence-checker", "<EVIDENCE-ROOT>"],
                    0 if replay_checker is None else replay_checker[1],
                    _hash_log(work / f"{replay_prefix}.stdout"),
                    _hash_log(work / f"{replay_prefix}.stderr"),
                )
                checker_stage, checker_failure = project_independent_checker_outcome(
                    protected_status=protected_check_status,
                    rehydration_status=rehydration_check_status,
                    protected_diagnostic=protected_diagnostic,
                    rehydration_diagnostic=rehydration_diagnostic,
                    replay=replay,
                )
                stages.append(checker_stage)
                end_to_end["stages"] = stages
                if checker_failure is not None:
                    end_to_end["status"] = (
                        "environment-unavailable"
                        if checker_failure["diagnostic"].get("code") == INDEPENDENT_CHECKER_UNAVAILABLE_CODE
                        else "rejected"
                    )
                    end_to_end["firstFailure"] = checker_failure

    candidate_generated = product_sha256 is not None
    candidate_rejected = candidate_generated and not phase1_transformed
    if not end_to_end["stages"]:
        raise RowError("end-to-end row did not produce an ordered stage record")
    function = build_function_outcome(
        identity,
        source_sha256,
        candidate_sha256=product_sha256,
        phase1_transformed=phase1_transformed,
        candidate_generated=candidate_generated,
        candidate_rejected=candidate_rejected,
        end_to_end=end_to_end,
    )
    normalized_product = _normalize_product_report(
        project_id=project_id,
        source_sha256=source_sha256,
        identity=identity,
        product_sha256=product_sha256,
        phase1_transformed=phase1_transformed,
        candidate_generated=candidate_generated,
        candidate_rejected=candidate_rejected,
    )
    selection_report["candidateRunStatus"] = "completed"
    selection_report["functions"] = [function]
    selection_report["counts"] = counts_for([function])
    selection_report["runtimeClosureSha256"] = closure_sha256
    selection_report["endToEnd"] = end_to_end
    write_json(function_dir / "report.json", selection_report)
    write_json(function_dir / "product-report.json", normalized_product)

    if function["validationStatus"] in {"passed", "failed"}:
        stage_checks: list[dict[str, str]] = []
        for stage in end_to_end["stages"]:
            if stage["name"] == "original-input" or stage["name"] == "candidate":
                continue
            if stage["status"] == "not-run":
                continue
            if stage["name"] == "byte-dependent-source-checks":
                stage_checks.extend({"id": check["id"], "status": check["status"]} for check in stage.get("checks", []))
            else:
                stage_checks.append({
                    "id": stage["name"],
                    "status": "passed" if stage["status"] == "passed" else "failed",
                })
        if function["validationStatus"] == "failed" and not any(item["status"] == "failed" for item in stage_checks):
            stage_checks.append({"id": "independent-validation", "status": "failed"})
        validation = {
            "schemaVersion": 1,
            "projectId": project_id,
            "functions": [{
                "identity": identity,
                "status": function["validationStatus"],
                "sourceSha256": source_sha256,
                "productSha256": product_sha256,
                "checks": stage_checks,
                "firstFailure": function["firstFailure"],
            }],
        }
        write_json(function_dir / "validation.json", validation)

    _close_function_root(function_dir)
    return {
        "projectId": project_id,
        "tier": tier,
        "status": end_to_end["status"],
        "function": function,
        "endToEnd": end_to_end,
        "protectedRoot": str(unit_root),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--manifest", type=Path, default=ROOT / "fixtures/real-samples/manifest.json")
    parser.add_argument("--protection-policy", type=Path, default=ROOT / "fixtures/real-samples/protection-policy.json")
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--tier", required=True, choices=("pr", "nightly", "release"))
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--sample-root", type=Path, required=True)
    parser.add_argument("--runtime-root", type=Path, required=True)
    parser.add_argument("--protected-root", type=Path, required=True)
    return parser.parse_args()


def safe_failure_message(error: Exception) -> str:
    if isinstance(error, RowError):
        message = " ".join(str(error).split())
        if len(message) <= 256 and SAFE_MESSAGE.fullmatch(message):
            return message
    return f"row validation failed ({type(error).__name__})"


def main() -> int:
    arguments = parse_args()
    try:
        result = run_row(arguments)
    except (OSError, RowError, ValueError, KeyError, TypeError, IndexError, struct.error) as error:
        print(f"real-sample protection E2E failed safely: {safe_failure_message(error)}", file=sys.stderr)
        return 1
    print(f"real-sample protection E2E {result['status']}: {result['projectId']} ({result['tier']})")
    terminal_statuses = {"passed", "rejected", "environment-unavailable"}
    end_to_end = result.get("endToEnd")
    if (
        result.get("status") not in terminal_statuses
        or not isinstance(end_to_end, dict)
        or end_to_end.get("status") != result.get("status")
    ):
        print(
            "real-sample protection E2E failed safely: row did not produce a matching terminal outcome",
            file=sys.stderr,
        )
        return 1
    # The row disposition is evidence, not the process result. The independent
    # real-sample evidence gate decides whether a recorded rejection is allowed.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
