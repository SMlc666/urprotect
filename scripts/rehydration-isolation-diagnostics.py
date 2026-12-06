#!/usr/bin/env python3
"""Retain sanitized diagnostics for isolation and native-handoff failures."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any


MAX_FILE_BYTES = 1024 * 1024
MAX_RETAINED_PROCESS_DIAGNOSTIC_BYTES = 4096
HELPER_FAILURE_OUTCOMES = frozenset({"helper-environment", "helper-protocol", "helper-timeout"})
READY_TOKEN = re.compile(r"__URP_ISOLATION_READY__:[0-9a-f]{64}__")
ABSOLUTE_PATH = re.compile(r"(?<![A-Za-z0-9_.-])/(?:[^\s:]+)")
SHA256_VALUE = re.compile(r"\b[0-9a-fA-F]{64}\b")
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from real_sample_schema import ISOLATION_PROTOCOL_VERSION, validate_isolation_result


def _read_regular(path: Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} is not a regular file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{label} exceeds the retained output limit")
    return path.read_bytes()


def _write_closed(path: Path, content: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write while retaining isolation diagnostic")
            view = view[written:]
    finally:
        os.close(descriptor)


def _write_or_verify_closed(path: Path, content: bytes, label: str) -> None:
    """Accept an exact runner copy of a protocol result without replacing it."""
    try:
        _write_closed(path, content)
    except FileExistsError:
        if _read_regular(path, label) != content:
            raise ValueError(f"existing {label} differs from the retained helper result")


def retain_helper_failure(
    root: Path,
    side: str,
    result_path: Path,
    wrapper_stdout_path: Path,
    wrapper_stderr_path: Path,
    isolation_stdout_path: Path,
    isolation_stderr_path: Path,
) -> dict[str, Any] | None:
    """Copy helper-only output iff the protocol proves no target was invoked."""
    if side not in {"baseline", "handoff"}:
        raise ValueError("isolation diagnostic side must be baseline or handoff")
    if result_path.is_symlink() or not result_path.is_file():
        return None
    result_bytes = _read_regular(result_path, "isolation helper result")
    result = json.loads(result_bytes.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("isolation helper result must be an object")
    protocol_errors = validate_isolation_result(result)
    if protocol_errors:
        raise ValueError("isolation helper result is invalid: " + "; ".join(protocol_errors))
    if (
        result.get("schemaVersion") != ISOLATION_PROTOCOL_VERSION
        or result.get("producer") != "run-isolated-real-sample.py"
        or not isinstance(result.get("modeSelection"), dict)
        or result["modeSelection"].get("requestedMode") != "auto"
        or type(result.get("attempted")) is not bool
        or result.get("outcome") not in HELPER_FAILURE_OUTCOMES
        or result.get("targetStatus") is not None
        or result.get("attempted") is not False
        or result.get("readinessSeen") is not False
    ):
        return None
    helper_status = result.get("helperStatus")
    outcome = result.get("outcome")
    if outcome in {"helper-environment", "helper-timeout"}:
        expected_status = 125 if outcome == "helper-environment" else 124
        if type(helper_status) is not int or helper_status != expected_status:
            raise ValueError("isolation helper status does not match its pre-launch outcome")
    elif helper_status is not None:
        raise ValueError("helper-protocol result must not claim a helper status")

    if root.is_symlink() or not root.is_dir():
        raise ValueError("rehydration evidence root is not a regular directory")
    root = root.resolve(strict=True)
    stdout_bytes = _read_regular(wrapper_stdout_path, "isolation helper stdout")
    stderr_bytes = _read_regular(wrapper_stderr_path, "isolation helper stderr")
    isolation_stdout_bytes = _read_regular(isolation_stdout_path, "pre-launch isolation stdout")
    isolation_stderr_bytes = _read_regular(isolation_stderr_path, "pre-launch isolation stderr")
    stem = f"{side}-isolation"
    result_name = f"{stem}-result.json"
    stdout_name = f"{stem}-helper.stdout"
    stderr_name = f"{stem}-helper.stderr"
    isolation_stdout_name = f"{stem}.stdout"
    isolation_stderr_name = f"{stem}.stderr"
    record_name = f"{stem}-diagnostic.json"
    _write_or_verify_closed(root / result_name, result_bytes, "isolation helper result")
    _write_closed(root / stdout_name, stdout_bytes)
    _write_closed(root / stderr_name, stderr_bytes)
    _write_closed(root / isolation_stdout_name, isolation_stdout_bytes)
    _write_closed(root / isolation_stderr_name, isolation_stderr_bytes)

    record = {
        "schemaVersion": 1,
        "kind": "rehydration-isolation-helper-diagnostic",
        "side": side,
        "outcome": result["outcome"],
        "attempted": False,
        "helperStatus": helper_status,
        "targetStatus": None,
        "modeSelection": result["modeSelection"],
        "resultPath": result_name,
        "resultSha256": hashlib.sha256(result_bytes).hexdigest(),
        "helperStdoutPath": stdout_name,
        "helperStdoutSha256": hashlib.sha256(stdout_bytes).hexdigest(),
        "helperStderrPath": stderr_name,
        "helperStderrSha256": hashlib.sha256(stderr_bytes).hexdigest(),
        "isolationStdoutPath": isolation_stdout_name,
        "isolationStdoutSha256": hashlib.sha256(isolation_stdout_bytes).hexdigest(),
        "isolationStderrPath": isolation_stderr_name,
        "isolationStderrSha256": hashlib.sha256(isolation_stderr_bytes).hexdigest(),
    }
    _write_closed(
        root / record_name,
        (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return record


def _sanitize_handoff_process_output(content: bytes, label: str) -> str:
    if len(content) > MAX_FILE_BYTES:
        raise ValueError(f"{label} exceeds the retained output limit")
    try:
        value = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"{label} is not UTF-8 diagnostic text") from error
    if any(not character.isprintable() and character not in "\r\n\t" for character in value):
        raise ValueError(f"{label} contains unsupported control characters")
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = READY_TOKEN.sub("<ready-token>", value)
    value = ABSOLUTE_PATH.sub("<path>", value)
    value = SHA256_VALUE.sub("<sha256>", value)
    if len(value.encode("utf-8")) > MAX_RETAINED_PROCESS_DIAGNOSTIC_BYTES:
        raise ValueError(f"{label} exceeds the sanitized diagnostic limit")
    return value


def retain_handoff_process_failure(
    root: Path,
    result_path: Path,
    isolation_stdout_path: Path,
    isolation_stderr_path: Path,
) -> dict[str, Any] | None:
    """Retain sanitized process diagnostics for an attempted failed handoff command.

    The native handoff helper captures its nested target's stdout/stderr into
    separate bounded files. These outer isolation streams therefore contain
    only dropper/helper startup diagnostics, never the target behavior streams.
    """
    if result_path.is_symlink() or not result_path.is_file():
        return None
    result_bytes = _read_regular(result_path, "handoff isolation result")
    result = json.loads(result_bytes.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("handoff isolation result must be an object")
    protocol_errors = validate_isolation_result(result)
    if protocol_errors:
        raise ValueError("handoff isolation result is invalid: " + "; ".join(protocol_errors))
    if (
        result.get("schemaVersion") != ISOLATION_PROTOCOL_VERSION
        or result.get("producer") != "run-isolated-real-sample.py"
        or not isinstance(result.get("modeSelection"), dict)
        or result["modeSelection"].get("requestedMode") != "auto"
        or result.get("attempted") is not True
        or result.get("readinessSeen") is not True
        or result.get("outcome") != "target-exit"
        or result.get("helperStatus") is not None
        or type(result.get("targetStatus")) is not int
        or result["targetStatus"] == 0
    ):
        return None

    if root.is_symlink() or not root.is_dir():
        raise ValueError("rehydration evidence root is not a regular directory")
    root = root.resolve(strict=True)
    command_path = root / "handoff-command.json"
    if command_path.is_symlink() or not command_path.is_file():
        raise ValueError("failed handoff process has no regular command record")
    command_bytes = _read_regular(command_path, "handoff command record")
    command = json.loads(command_bytes.decode("utf-8"))
    if (
        not isinstance(command, dict)
        or command.get("commandId") != "real-sample.native-image-handoff"
        or type(command.get("exitStatus")) is not int
        or command["exitStatus"] != result["targetStatus"]
    ):
        raise ValueError("handoff command status does not match the isolation result")

    stdout_bytes = _read_regular(isolation_stdout_path, "handoff process stdout")
    stderr_bytes = _read_regular(isolation_stderr_path, "handoff process stderr")
    sanitized_stdout = _sanitize_handoff_process_output(stdout_bytes, "handoff process stdout")
    sanitized_stderr = _sanitize_handoff_process_output(stderr_bytes, "handoff process stderr")
    summary_stream = sanitized_stderr or sanitized_stdout
    if summary_stream:
        summary = (
            f"isolated native-handoff command exited {result['targetStatus']} after readiness: "
            f"{summary_stream.strip().replace(chr(10), ' | ')}"
        )
    else:
        summary = (
            f"isolated native-handoff command exited {result['targetStatus']} after readiness; "
            "no diagnostic output was emitted"
        )
    summary = summary[:240]

    record = {
        "schemaVersion": 1,
        "kind": "native-handoff-process-diagnostic",
        "producer": "rehydration-isolation-diagnostics.py",
        "commandId": command["commandId"],
        "resultPath": "handoff-isolation.json",
        "resultSha256": hashlib.sha256(result_bytes).hexdigest(),
        "outcome": result["outcome"],
        "attempted": True,
        "readinessSeen": True,
        "modeSelection": result["modeSelection"],
        "exitStatus": result["targetStatus"],
        "isolationStdoutBytes": len(stdout_bytes),
        "isolationStdoutSha256": hashlib.sha256(stdout_bytes).hexdigest(),
        "sanitizedStdout": sanitized_stdout,
        "sanitizedStdoutSha256": hashlib.sha256(sanitized_stdout.encode("utf-8")).hexdigest(),
        "isolationStderrBytes": len(stderr_bytes),
        "isolationStderrSha256": hashlib.sha256(stderr_bytes).hexdigest(),
        "sanitizedStderr": sanitized_stderr,
        "sanitizedStderrSha256": hashlib.sha256(sanitized_stderr.encode("utf-8")).hexdigest(),
        "summary": summary,
    }
    command.update({
        "isolationStdoutBytes": len(stdout_bytes),
        "isolationStdoutSha256": record["isolationStdoutSha256"],
        "isolationStderrBytes": len(stderr_bytes),
        "isolationStderrSha256": record["isolationStderrSha256"],
    })
    temporary_command = root / "handoff-command.json.tmp"
    if temporary_command.exists() or temporary_command.is_symlink():
        raise ValueError("handoff command diagnostic update temporary path already exists")
    _write_closed(temporary_command, (json.dumps(command, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    os.replace(temporary_command, command_path)
    diagnostic_path = root / "handoff-process-diagnostic.json"
    _write_closed(
        diagnostic_path,
        (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return record


def describe_handoff_process_failure(record: dict[str, Any]) -> str:
    return record["summary"]


def describe_helper_failure(record: dict[str, Any]) -> str:
    side = record["side"]
    return (
        f"run-isolated-real-sample reported {record['outcome']} before target execution "
        f"(helper status {record['helperStatus']}); {side} target was not invoked"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--side", choices=("baseline", "handoff"), required=True)
    parser.add_argument(
        "--retain-handoff-process-failure",
        action="store_true",
        help="retain bounded sanitized output for a failed post-readiness native handoff command",
    )
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--wrapper-stdout", type=Path, required=True)
    parser.add_argument("--wrapper-stderr", type=Path, required=True)
    parser.add_argument("--isolation-stdout", type=Path, required=True)
    parser.add_argument("--isolation-stderr", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.retain_handoff_process_failure:
            if args.side != "handoff":
                raise ValueError("post-readiness process diagnostics are supported only for handoff")
            record = retain_handoff_process_failure(
                args.root,
                args.result,
                args.isolation_stdout,
                args.isolation_stderr,
            )
        else:
            record = retain_helper_failure(
                args.root,
                args.side,
                args.result,
                args.wrapper_stdout,
                args.wrapper_stderr,
                args.isolation_stdout,
                args.isolation_stderr,
            )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))
    if record is not None:
        if args.retain_handoff_process_failure:
            print(describe_handoff_process_failure(record))
        else:
            print(describe_helper_failure(record))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
