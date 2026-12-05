#!/usr/bin/env python3
"""Retain helper-level diagnostics when an isolated target never launched."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any


MAX_FILE_BYTES = 1024 * 1024
HELPER_FAILURE_OUTCOMES = frozenset({"helper-environment", "helper-protocol", "helper-timeout"})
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
    _write_closed(root / result_name, result_bytes)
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
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--wrapper-stdout", type=Path, required=True)
    parser.add_argument("--wrapper-stderr", type=Path, required=True)
    parser.add_argument("--isolation-stdout", type=Path, required=True)
    parser.add_argument("--isolation-stderr", type=Path, required=True)
    args = parser.parse_args()
    try:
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
        print(describe_helper_failure(record))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
