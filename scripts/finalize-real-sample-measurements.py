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
START_MARKER = "e2e-row-start-ns.txt"
MEASUREMENT_NAME = "e2e-measurement.json"
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class MeasurementError(Exception):
    pass


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise MeasurementError("function-protection report is unavailable") from error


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
) -> dict[str, Any]:
    sample_root = Path(os.path.abspath(sample_root))
    protected_root = Path(os.path.abspath(protected_root))
    if sample_root.is_symlink() or protected_root.is_symlink():
        raise MeasurementError("a measured evidence root is a symlink")
    if sample_root.name != project_id or sample_root.parent.name != tier:
        raise MeasurementError("project or tier path does not match the measurement identity")
    expected_unit = f"real-sample.{project_id}"
    if protected_root.name != expected_unit or protected_root.parent.name != "glibc":
        raise MeasurementError("Protected Image root does not match the selected row")
    if Path(os.path.realpath(sample_root)) != sample_root or Path(os.path.realpath(protected_root.parent)) != protected_root.parent:
        raise MeasurementError("a measured evidence root has a symlinked ancestor")
    report = _load_json(sample_root / "function-protection" / "report.json")
    end_to_end = report.get("endToEnd") if isinstance(report, dict) else None
    if (
        not isinstance(report, dict)
        or report.get("projectId") != project_id
        or report.get("tier") != tier
        or not isinstance(end_to_end, dict)
        or end_to_end.get("status") not in {"passed", "rejected", "environment-unavailable"}
        or not isinstance(report.get("sourceSha256"), str)
        or not SHA256.fullmatch(report["sourceSha256"])
    ):
        raise MeasurementError("measurement requires a terminal end-to-end row report")
    stages = end_to_end.get("stages")
    if not isinstance(stages, list):
        raise MeasurementError("measurement requires terminal end-to-end stages")
    protected_stage = next(
        (stage for stage in stages if isinstance(stage, dict) and stage.get("name") == "protected-image"),
        None,
    )
    if protected_stage is None or protected_stage.get("status") not in {
        "passed", "failed", "environment-unavailable", "not-run"
    }:
        raise MeasurementError("measurement requires a terminal Protected Image stage")
    marker = sample_root / START_MARKER
    try:
        marker_stat = marker.lstat()
        if not stat.S_ISREG(marker_stat.st_mode) or marker_stat.st_size > 32:
            raise MeasurementError("row start marker is unsafe or invalid")
        descriptor = os.open(marker, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (marker_stat.st_dev, marker_stat.st_ino):
                raise MeasurementError("row start marker changed while opening")
            marker_value = os.read(descriptor, 33).decode("ascii").strip()
        finally:
            os.close(descriptor)
        start_ns = int(marker_value)
    except MeasurementError:
        raise
    except (OSError, UnicodeError, ValueError) as error:
        raise MeasurementError("row start marker is missing or malformed") from error
    if len(marker_value) > 24 or start_ns <= 0:
        raise MeasurementError("row start marker is unsafe or invalid")
    now_ns = time.monotonic_ns()
    if start_ns > now_ns:
        raise MeasurementError("row start marker is later than the current monotonic clock")
    try:
        marker.unlink()
    except OSError as error:
        raise MeasurementError("row start marker could not be removed") from error

    protected_root_present = protected_root.exists()
    if protected_root.is_symlink():
        raise MeasurementError("Protected Image evidence root is a symlink")
    if not protected_root_present and protected_stage.get("status") == "passed":
        raise MeasurementError("passed Protected Image evidence root is missing")
    roots = (sample_root, protected_root) if protected_root_present else (sample_root,)
    evidence_roots = [f"real-samples/{tier}/{project_id}"]
    if protected_root_present:
        evidence_roots.append(f"protected-image/{tier}/glibc/{expected_unit}")
    measurement_path = sample_root / MEASUREMENT_NAME
    record: dict[str, Any] = {
        "schemaVersion": 1,
        "tier": tier,
        "projectId": project_id,
        "sourceSha256": report.get("sourceSha256"),
        "elapsedMilliseconds": 0,
        "sanitizedEvidenceBytes": 0,
        "evidenceRoots": evidence_roots,
        "protectedImageRootPresent": protected_root_present,
        "includesMeasurementFile": True,
    }
    for _ in range(20):
        elapsed = max(0, (time.monotonic_ns() - start_ns) // 1_000_000)
        observed_bytes = regular_file_bytes(roots)
        record["elapsedMilliseconds"] = elapsed
        record["sanitizedEvidenceBytes"] = observed_bytes
        measurement_path.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8")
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
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    try:
        result = finalize_measurement(
            arguments.sample_root,
            arguments.protected_root,
            tier=arguments.tier,
            project_id=arguments.project_id,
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
