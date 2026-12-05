#!/usr/bin/env python3
"""Finalize row elapsed time and sanitized evidence-byte measurements."""

from __future__ import annotations

import argparse
import errno
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any


MAX_EVIDENCE_ENTRIES = 100_000
MAX_MEASUREMENT_INPUT_BYTES = 16 * 1024 * 1024
START_MARKER = "e2e-row-start-ns.txt"
END_MARKER = "e2e-row-end-ns.txt"
MEASUREMENT_NAME = "e2e-measurement.json"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
HASH_LINE = re.compile(r"^(?:sourceArtifactSha256|artifactSha256)=([0-9a-f]{64})$", re.MULTILINE)


class MeasurementError(Exception):
    pass


def _load_json(path: Path, label: str, *, optional: bool = False) -> Any:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise MeasurementError(f"{label} is unavailable") from None
    except OSError as error:
        raise MeasurementError(f"{label} is unavailable") from error
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_MEASUREMENT_INPUT_BYTES:
        raise MeasurementError(f"{label} is unsafe or exceeds its read bound")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                raise MeasurementError(f"{label} changed while opening")
            if opened.st_size > MAX_MEASUREMENT_INPUT_BYTES:
                raise MeasurementError(f"{label} exceeds its read bound")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read(MAX_MEASUREMENT_INPUT_BYTES + 1)
        finally:
            os.close(descriptor)
        if len(data) > MAX_MEASUREMENT_INPUT_BYTES:
            raise MeasurementError(f"{label} exceeds its read bound")
        return json.loads(data.decode("utf-8"))
    except MeasurementError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise MeasurementError(f"{label} is missing or malformed") from error


def _read_optional_source_digest(sample_root: Path, report: Any, result: Any) -> str | None:
    if isinstance(report, dict):
        value = report.get("sourceSha256")
        if value is not None:
            if not isinstance(value, str) or not SHA256.fullmatch(value):
                raise MeasurementError("function-protection source digest is invalid")
            return value
    if isinstance(result, dict):
        for key in ("sourceArtifactSha256", "artifactSha256"):
            value = result.get(key)
            if value is not None:
                if not isinstance(value, str) or not SHA256.fullmatch(value):
                    raise MeasurementError("real-sample result source digest is invalid")
                return value
    hashes_path = sample_root / "hashes.txt"
    try:
        metadata = hashes_path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise MeasurementError("real-sample hash record is unavailable") from error
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 64 * 1024:
        raise MeasurementError("real-sample hash record is unsafe or exceeds its read bound")
    try:
        descriptor = os.open(hashes_path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                raise MeasurementError("real-sample hash record changed while opening")
            data = os.read(descriptor, 64 * 1024 + 1)
        finally:
            os.close(descriptor)
        if len(data) > 64 * 1024:
            raise MeasurementError("real-sample hash record exceeds its read bound")
        text = data.decode("utf-8")
    except MeasurementError:
        raise
    except (OSError, UnicodeError) as error:
        raise MeasurementError("real-sample hash record is unreadable") from error
    match = HASH_LINE.search(text)
    return match.group(1) if match else None


def _row_disposition(report: Any, result: Any) -> tuple[str, dict[str, Any] | None]:
    if isinstance(report, dict):
        end_to_end = report.get("endToEnd")
        if isinstance(end_to_end, dict):
            status = end_to_end.get("status")
            if status not in {"passed", "rejected", "environment-unavailable"}:
                raise MeasurementError("end-to-end row disposition is not terminal")
            stages = end_to_end.get("stages")
            if not isinstance(stages, list):
                raise MeasurementError("end-to-end row has no terminal stage list")
            return status, end_to_end
        selection = report.get("selection")
        if isinstance(selection, dict) and selection.get("status") == "ineligible":
            return "ineligible", None
    if isinstance(result, dict):
        layers = result.get("layers")
        if isinstance(layers, dict):
            actuals = [layer.get("actual") for layer in layers.values() if isinstance(layer, dict)]
            if "environment-unavailable" in actuals:
                return "environment-unavailable", None
    return "incomplete", None


def _write_measurement(path: Path, record: dict[str, Any]) -> None:
    encoded = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(encoded) > MAX_MEASUREMENT_INPUT_BYTES:
        raise MeasurementError("measurement record exceeds its write bound")
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise MeasurementError("measurement output is not a regular file")
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except MeasurementError:
        raise
    except OSError as error:
        raise MeasurementError("measurement output could not be written safely") from error


def _read_monotonic_marker(sample_root: Path, marker_name: str) -> int:
    marker = sample_root / marker_name
    try:
        marker_stat = marker.lstat()
        if not stat.S_ISREG(marker_stat.st_mode) or marker_stat.st_size > 32:
            raise MeasurementError(f"row marker {marker_name} is unsafe or invalid")
        descriptor = os.open(marker, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino, opened.st_size)
                != (marker_stat.st_dev, marker_stat.st_ino, marker_stat.st_size)
            ):
                raise MeasurementError(f"row marker {marker_name} changed while opening")
            marker_value = os.read(descriptor, 33).decode("ascii").strip()
        finally:
            os.close(descriptor)
    except MeasurementError:
        raise
    except (OSError, UnicodeError) as error:
        raise MeasurementError(f"row marker {marker_name} is missing or malformed") from error
    if not re.fullmatch(r"[0-9]{1,24}", marker_value):
        raise MeasurementError(f"row marker {marker_name} is unsafe or invalid")
    value = int(marker_value)
    if value <= 0:
        raise MeasurementError(f"row marker {marker_name} is unsafe or invalid")
    return value


def regular_file_bytes(roots: tuple[Path, ...]) -> int:
    total = 0
    visited = 0
    for root in roots:
        if root.is_symlink() or not root.is_dir():
            raise MeasurementError("a measured evidence root is missing or unsafe")
        if Path(os.path.realpath(root)) != root:
            raise MeasurementError("a measured evidence root has a symlinked ancestor")
        pending = [root]
        while pending:
            directory = pending.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError as error:
                raise MeasurementError("measured evidence cannot be enumerated safely") from error
            for entry in entries:
                visited += 1
                if visited > MAX_EVIDENCE_ENTRIES:
                    raise MeasurementError("measured evidence exceeds its entry-count bound")
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as error:
                    raise MeasurementError("measured evidence changed during enumeration") from error
                if entry.is_symlink():
                    raise MeasurementError("measured evidence contains a symlink")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
                    continue
                if not entry.is_file(follow_symlinks=False) or metadata.st_size < 0:
                    raise MeasurementError("measured evidence contains a non-regular file")
                total += metadata.st_size
    return total


def finalize_measurement(
    sample_root: Path,
    protected_root: Path,
    *,
    tier: str,
    project_id: str,
    runtime: str,
) -> dict[str, Any]:
    sample_root = Path(os.path.abspath(sample_root))
    protected_root = Path(os.path.abspath(protected_root))
    if sample_root.is_symlink() or protected_root.is_symlink():
        raise MeasurementError("a measured evidence root is a symlink")
    if sample_root.name != project_id or sample_root.parent.name != tier:
        raise MeasurementError("project or tier path does not match the measurement identity")
    expected_unit = f"real-sample.{project_id}"
    if runtime not in {"glibc", "musl", "bionic"}:
        raise MeasurementError("measurement runtime is unsupported")
    if (
        protected_root.name != expected_unit
        or protected_root.parent.name != runtime
        or protected_root.parent.parent.name != tier
    ):
        raise MeasurementError("Protected Image root does not match the selected row")
    if Path(os.path.realpath(sample_root)) != sample_root or Path(os.path.realpath(protected_root.parent)) != protected_root.parent:
        raise MeasurementError("a measured evidence root has a symlinked ancestor")
    report = _load_json(sample_root / "function-protection" / "report.json", "function-protection report", optional=True)
    result = _load_json(sample_root / "result.json", "real-sample result", optional=True)
    closure = _load_json(sample_root / "runtime-closure.json", "runtime closure", optional=True)
    for value, label in ((report, "function-protection report"), (result, "real-sample result"), (closure, "runtime closure")):
        if value is not None and not isinstance(value, dict):
            raise MeasurementError(f"{label} root must be an object")
    if isinstance(report, dict) and (report.get("projectId") != project_id or report.get("tier") != tier):
        raise MeasurementError("function-protection report identity does not match the measurement")
    if isinstance(result, dict) and (result.get("projectId") != project_id or result.get("tier") != tier):
        raise MeasurementError("real-sample result identity does not match the measurement")
    if isinstance(closure, dict) and closure.get("runtime") != runtime:
        raise MeasurementError("runtime closure does not match the measurement runtime")
    disposition, end_to_end = _row_disposition(report, result)
    protected_stage = None
    if end_to_end is not None:
        stages = end_to_end["stages"]
        protected_stage = next(
            (stage for stage in stages if isinstance(stage, dict) and stage.get("name") == "protected-image"),
            None,
        )
        if protected_stage is None or protected_stage.get("status") not in {
            "passed", "failed", "environment-unavailable", "not-run"
        }:
            raise MeasurementError("measurement requires a terminal Protected Image stage")
    source_sha256 = _read_optional_source_digest(sample_root, report, result)
    start_ns = _read_monotonic_marker(sample_root, START_MARKER)
    end_ns = _read_monotonic_marker(sample_root, END_MARKER)
    now_ns = time.monotonic_ns()
    if start_ns > end_ns:
        raise MeasurementError("row end marker precedes its start marker")
    if end_ns > now_ns:
        raise MeasurementError("row end marker is later than the current monotonic clock")
    for marker_name in (START_MARKER, END_MARKER):
        try:
            (sample_root / marker_name).unlink()
        except OSError as error:
            raise MeasurementError(f"row marker {marker_name} could not be removed") from error

    protected_root_present = protected_root.exists()
    if protected_root.is_symlink():
        raise MeasurementError("Protected Image evidence root is a symlink")
    if not protected_root_present and protected_stage is not None and protected_stage.get("status") == "passed":
        raise MeasurementError("passed Protected Image evidence root is missing")
    roots = (sample_root, protected_root) if protected_root_present else (sample_root,)
    evidence_roots = [f"real-samples/{tier}/{project_id}"]
    if protected_root_present:
        evidence_roots.append(f"protected-image/{tier}/{runtime}/{expected_unit}")
    measurement_path = sample_root / MEASUREMENT_NAME
    record: dict[str, Any] = {
        "schemaVersion": 2,
        "tier": tier,
        "projectId": project_id,
        "runtime": runtime,
        "rowDisposition": disposition,
        "sourceSha256": source_sha256,
        "startMonotonicNanoseconds": start_ns,
        "endMonotonicNanoseconds": end_ns,
        "elapsedMilliseconds": (end_ns - start_ns) // 1_000_000,
        "sanitizedEvidenceBytes": 0,
        "evidenceRoots": evidence_roots,
        "protectedImageRootPresent": protected_root_present,
        "includesMeasurementFile": True,
    }
    for _ in range(20):
        observed_bytes = regular_file_bytes(roots)
        record["sanitizedEvidenceBytes"] = observed_bytes
        _write_measurement(measurement_path, record)
        actual_bytes = regular_file_bytes(roots)
        if actual_bytes == observed_bytes:
            record["sanitizedEvidenceBytes"] = actual_bytes
            return record
    raise MeasurementError("sanitized evidence byte total did not converge")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-root", type=Path, required=True)
    parser.add_argument("--protected-root", type=Path, required=True)
    parser.add_argument("--tier", required=True, choices=("pr", "nightly", "release"))
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--runtime", required=True, choices=("glibc", "musl", "bionic"))
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    try:
        result = finalize_measurement(
            arguments.sample_root,
            arguments.protected_root,
            tier=arguments.tier,
            project_id=arguments.project_id,
            runtime=arguments.runtime,
        )
    except MeasurementError as error:
        detail = str(error)
        print(f"real-sample measurement finalization failed: {detail}", file=sys.stderr)
        return 1
    except OSError as error:
        error_name = errno.errorcode.get(error.errno, "IOError")
        detail = error.strerror or "filesystem operation failed"
        print(f"real-sample measurement finalization failed: {error_name}: {detail}", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"real-sample measurement finalization failed: invalid value: {error}", file=sys.stderr)
        return 1
    print(
        f"real-sample measurement: {result['projectId']} {result['tier']} "
        f"elapsed={result['elapsedMilliseconds']}ms bytes={result['sanitizedEvidenceBytes']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
