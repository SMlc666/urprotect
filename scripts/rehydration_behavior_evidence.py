#!/usr/bin/env python3
"""Retain a hash-bound process-outcome comparison when a target is signaled."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import tempfile
from typing import Any


DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAX_STREAM_BYTES = 1024 * 1024
UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("retained behavior input contains duplicate JSON keys")
        result[key] = value
    return result


def _read_regular(path: Path, maximum: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("retained behavior input is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise ValueError("retained behavior stream exceeds its bound")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_json(root: Path, name: str) -> dict[str, Any]:
    try:
        value = json.loads(_read_regular(root / name, 1024 * 1024), object_pairs_hook=_reject_duplicate_keys)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"retained behavior record {name} is unreadable") from error
    if not isinstance(value, dict):
        raise ValueError(f"retained behavior record {name} is not an object")
    return value


def _process_outcome(status: Any, signal_number: Any, label: str) -> dict[str, int | None]:
    if type(status) is int and 0 <= status <= 255 and signal_number is None:
        return {"exitStatus": status, "signal": None}
    if status is None and type(signal_number) is int and 1 <= signal_number < signal.NSIG:
        return {"exitStatus": None, "signal": signal_number}
    raise ValueError(f"{label} process outcome is malformed")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(root: Path, name: str, value: dict[str, Any]) -> bytes:
    encoded = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    fd, temporary_name = tempfile.mkstemp(prefix=f"{name}.", suffix=".tmp", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, root / name)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
    return encoded


def _write_text(root: Path, name: str, value: str) -> None:
    fd, temporary_name = tempfile.mkstemp(prefix=f"{name}.", suffix=".tmp", dir=root)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, root / name)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def retain_signal_behavior(root: Path, unit: str) -> dict[str, Any]:
    """Write a strictly bound failure comparison without retaining target output."""
    if not UNIT.fullmatch(unit) or root.name != unit:
        raise ValueError("behavior unit does not match its evidence root")

    baseline = _read_json(root, "baseline-isolation.json")
    handoff = _read_json(root, "handoff.json")
    target_loader = _read_json(root, "target-loader.json")
    rehydration = _read_json(root, "rehydration.json")
    if baseline.get("schemaVersion") != 1 or target_loader.get("status") != "passed":
        raise ValueError("signal-aware comparison requires observed baseline and target-loader stages")
    if handoff.get("status") != "passed" or target_loader.get("nativeImageSha256") != handoff.get("nativeImageSha256"):
        raise ValueError("target-loader record does not bind the passed handoff image")
    if target_loader.get("evidenceSha256") != _digest(_read_regular(root / "handoff.json", 1024 * 1024)):
        raise ValueError("target-loader record does not bind the retained handoff record")

    source_hash = rehydration.get("sourceSha256")
    native_hash = handoff.get("nativeImageSha256")
    if not isinstance(source_hash, str) or not DIGEST.fullmatch(source_hash):
        raise ValueError("rehydration source identity is malformed")
    if not isinstance(native_hash, str) or not DIGEST.fullmatch(native_hash):
        raise ValueError("native image identity is malformed")
    if rehydration.get("unitId") != unit:
        raise ValueError("rehydration unit identity does not match the selected unit")

    baseline_outcome = _process_outcome(
        baseline.get("targetStatus"), baseline.get("targetSignal"), "baseline target"
    )
    target_outcome = _process_outcome(
        handoff.get("targetStatus"), handoff.get("targetSignal"), "transformed target"
    )
    if target_loader.get("targetStatus") != target_outcome["exitStatus"] or target_loader.get("targetSignal") != target_outcome["signal"]:
        raise ValueError("target-loader outcome differs from the native handoff")

    streams: dict[str, bytes] = {}
    for name in ("baseline.stdout", "target.stdout", "baseline.stderr", "target.stderr"):
        streams[name] = _read_regular(root / name, MAX_STREAM_BYTES)
    stream_hashes = {
        "baselineStdoutSha256": _digest(streams["baseline.stdout"]),
        "targetStdoutSha256": _digest(streams["target.stdout"]),
        "baselineStderrSha256": _digest(streams["baseline.stderr"]),
        "targetStderrSha256": _digest(streams["target.stderr"]),
    }
    for source_record, names in (
        (baseline, ("baselineStdoutSha256", "baselineStderrSha256")),
        (target_loader, ("targetStdoutSha256", "targetStderrSha256")),
    ):
        for field in names:
            value = source_record.get("stdoutSha256" if "Stdout" in field else "stderrSha256")
            if not isinstance(value, str) or not DIGEST.fullmatch(value) or value != stream_hashes[field]:
                raise ValueError("retained behavior stream digest differs from its stage record")
    if target_loader.get("stdoutBytes") != len(streams["target.stdout"]) or target_loader.get("stderrBytes") != len(streams["target.stderr"]):
        raise ValueError("target-loader stream byte count differs from retained stream")
    if handoff.get("stdoutBytes") != len(streams["target.stdout"]) or handoff.get("stderrBytes") != len(streams["target.stderr"]):
        raise ValueError("native handoff stream byte count differs from retained stream")

    status_equal = baseline_outcome == target_outcome
    stdout_equal = streams["baseline.stdout"] == streams["target.stdout"]
    stderr_equal = streams["baseline.stderr"] == streams["target.stderr"]
    passed = (
        status_equal and stdout_equal and stderr_equal
        and baseline_outcome == {"exitStatus": 0, "signal": None}
    )
    comparison = {
        "schemaVersion": 2,
        "unitId": unit,
        "oracleId": "fixture.process-outcome-oracle.v2",
        "sourceSha256": source_hash,
        "nativeImageSha256": native_hash,
        "baselineOutcome": baseline_outcome,
        "targetOutcome": target_outcome,
        **stream_hashes,
        "statusEqual": status_equal,
        "stdoutEqual": stdout_equal,
        "stderrEqual": stderr_equal,
    }
    comparison_bytes = _write_json(root, "behavior-comparison.json", comparison)
    oracle = {
        "schemaVersion": 2,
        "stage": "behavioral-oracle",
        "status": "passed" if passed else "failed",
        "oracleId": "fixture.process-outcome-oracle.v2",
        "sourceSha256": source_hash,
        "nativeImageSha256": native_hash,
        "comparisonSha256": _digest(comparison_bytes),
        "baselineOutcome": baseline_outcome,
        "targetOutcome": target_outcome,
        "statusEqual": status_equal,
        "stdoutEqual": stdout_equal,
        "stderrEqual": stderr_equal,
        "firstFailureStage": None if passed else "behavioral-oracle",
    }
    _write_json(root, "behavioral-oracle.json", oracle)
    _write_text(root, "behavior-check.status", "0\n" if passed else "1\n")
    return oracle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--unit", required=True)
    args = parser.parse_args()
    try:
        retain_signal_behavior(args.root, args.unit)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
