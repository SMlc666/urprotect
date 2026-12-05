#!/usr/bin/env python3
"""Render tracked row costs and the sanitized evidence payload selected for CI upload."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from real_sample_measurement_budgets import (
    RATIFIED_PER_ROW_RUNTIME_MS,
    RATIFIED_PER_ROW_SANITIZED_BYTES,
    RATIFIED_PER_TIER_UPLOAD_BYTES,
)

PROTECTION_POLICY = SCRIPT_DIR.parent / "fixtures/real-samples/protection-policy.json"
TIERS = {"pr", "nightly", "release"}
ROW_DISPOSITIONS = {"passed", "rejected", "environment-unavailable", "ineligible", "incomplete"}
LAYER_RESULTS = {
    "validated",
    "accepted-and-runs",
    "expected-rejected",
    "unexpected-rejection",
    "unexpected-acceptance",
    "runtime-failure",
    "environment-unavailable",
    "not-applicable",
}
UPLOAD_OUTCOMES = {"success", "failure", "cancelled", "skipped", "unknown"}
MAX_UPLOAD_ENTRIES = 1_000_000


def _read_object(path: Path) -> dict[str, Any] | None:
    try:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 16 * 1024 * 1024:
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _nonnegative_integer(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def tracked_rows() -> tuple[tuple[str, str], ...]:
    policy = _read_object(PROTECTION_POLICY)
    candidates = policy.get("pilotCandidates") if isinstance(policy, dict) else None
    if not isinstance(candidates, dict):
        raise ValueError("protection policy tracked rows are missing or malformed")
    rows: list[tuple[str, str]] = []
    for project_id, row in sorted(candidates.items()):
        runtime = row.get("runtime") if isinstance(row, dict) else None
        if not isinstance(project_id, str) or not project_id or not isinstance(runtime, str) or not runtime:
            raise ValueError("protection policy contains a malformed tracked row")
        rows.append((project_id, runtime))
    return tuple(rows)


def _row(root: Path, tier: str, project_id: str, runtime: str) -> dict[str, str]:
    sample_root = root / "real-samples" / tier / project_id
    measurement = _read_object(sample_root / "e2e-measurement.json")
    elapsed_budget_value: int | None = None
    evidence_budget_value: int | None = None
    if measurement is None:
        disposition = "missing" if not (sample_root / "e2e-measurement.json").exists() else "invalid"
        elapsed = "—"
        evidence_bytes = "—"
    elif (
        measurement.get("schemaVersion") != 2
        or measurement.get("tier") != tier
        or measurement.get("projectId") != project_id
        or measurement.get("runtime") != runtime
    ):
        disposition = "invalid"
        elapsed = "—"
        evidence_bytes = "—"
    else:
        disposition_value = measurement.get("rowDisposition")
        disposition = (
            disposition_value
            if isinstance(disposition_value, str) and disposition_value in ROW_DISPOSITIONS
            else "invalid"
        )
        elapsed_value = _nonnegative_integer(measurement.get("elapsedMilliseconds"))
        byte_value = _nonnegative_integer(measurement.get("sanitizedEvidenceBytes"))
        elapsed_budget_value = elapsed_value
        evidence_budget_value = byte_value
        elapsed = str(elapsed_value) if elapsed_value is not None else "invalid"
        evidence_bytes = str(byte_value) if byte_value is not None else "invalid"
    if elapsed_budget_value is None or evidence_budget_value is None:
        budget_status = "unmeasured"
    elif (
        elapsed_budget_value > RATIFIED_PER_ROW_RUNTIME_MS
        or evidence_budget_value > RATIFIED_PER_ROW_SANITIZED_BYTES
    ):
        budget_status = "over-budget"
    else:
        budget_status = "within-budget"

    result = _read_object(sample_root / "result.json")
    if result is None or result.get("tier") != tier or result.get("projectId") != project_id:
        baseline = "missing" if not (sample_root / "result.json").exists() else "invalid"
        outer = baseline
    else:
        layers = result.get("layers") if isinstance(result.get("layers"), dict) else {}
        baseline_value = layers.get("baseline", {}).get("actual") if isinstance(layers.get("baseline"), dict) else None
        outer_value = layers.get("outerWrapper", {}).get("actual") if isinstance(layers.get("outerWrapper"), dict) else None
        baseline = baseline_value if isinstance(baseline_value, str) and baseline_value in LAYER_RESULTS else "invalid"
        outer = outer_value if isinstance(outer_value, str) and outer_value in LAYER_RESULTS else "invalid"
    return {
        "projectId": project_id,
        "runtime": runtime,
        "disposition": disposition,
        "baseline": baseline,
        "outerWrapper": outer,
        "elapsedMilliseconds": elapsed,
        "sanitizedEvidenceBytes": evidence_bytes,
        "budgetStatus": budget_status,
    }


def uploaded_payload_bytes(artifact_root: Path) -> int:
    artifact_root = Path(os.path.abspath(artifact_root))
    if artifact_root.is_symlink() or Path(os.path.realpath(artifact_root)) != artifact_root:
        raise ValueError("artifact upload root is missing or has a symlinked path")
    total = 0
    visited = 0
    for relative_root in ("real-samples", "protected-image"):
        root = artifact_root / relative_root
        if not root.exists() and not root.is_symlink():
            continue
        if root.is_symlink() or not root.is_dir() or Path(os.path.realpath(root)) != root:
            raise ValueError("artifact upload tree contains an unsafe root")
        pending = [root]
        while pending:
            directory = pending.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError as error:
                raise ValueError("artifact upload tree could not be enumerated") from error
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                visited += 1
                if visited > MAX_UPLOAD_ENTRIES:
                    raise ValueError("artifact upload tree exceeds its entry bound")
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as error:
                    raise ValueError("artifact upload tree changed during enumeration") from error
                if stat.S_ISLNK(metadata.st_mode):
                    raise ValueError("artifact upload tree contains a symlink")
                if stat.S_ISDIR(metadata.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(metadata.st_mode):
                    if metadata.st_size < 0:
                        raise ValueError("artifact upload tree contains an invalid file size")
                    total += metadata.st_size
                else:
                    raise ValueError("artifact upload tree contains a non-regular file")
    return total


def render_summary(
    artifact_root: Path,
    tier: str,
    *,
    job_start_monotonic_ns: int | None,
    now_monotonic_ns: int,
    upload_outcome: str,
) -> str:
    if tier not in TIERS:
        raise ValueError("real-sample tier is unsupported")
    if upload_outcome not in UPLOAD_OUTCOMES:
        upload_outcome = "unknown"
    rows = [_row(artifact_root, tier, project_id, runtime) for project_id, runtime in tracked_rows()]
    if (
        job_start_monotonic_ns is None
        or isinstance(job_start_monotonic_ns, bool)
        or not isinstance(job_start_monotonic_ns, int)
        or isinstance(now_monotonic_ns, bool)
        or not isinstance(now_monotonic_ns, int)
        or now_monotonic_ns < job_start_monotonic_ns
    ):
        job_wall = "unavailable"
    else:
        job_wall = str((now_monotonic_ns - job_start_monotonic_ns) // 1_000_000)
    payload_bytes = uploaded_payload_bytes(artifact_root)
    upload_budget_status = (
        "over-budget" if payload_bytes > RATIFIED_PER_TIER_UPLOAD_BYTES else "within-budget"
    )

    lines = [
        "## Real-sample tracked row costs",
        "",
        f"Real-sample tier: **{tier}**",
        f"Real-sample job wall time: **{job_wall} ms**" if job_wall != "unavailable" else "Real-sample job wall time: **unavailable**",
        f"Artifact upload step outcome: **{upload_outcome}**",
        "",
        "| Project | Runtime | Row disposition | Baseline | Outer wrapper | Elapsed (ms) | Sanitized row evidence (bytes) | Ratified row budgets |",
        "| --- | --- | --- | --- | --- | ---: | ---: | --- |",
    ]
    lines.extend(
        "| {projectId} | {runtime} | {disposition} | {baseline} | {outerWrapper} | {elapsedMilliseconds} | {sanitizedEvidenceBytes} | {budgetStatus} |".format(
            **{
                **row,
                "elapsedMilliseconds": row["elapsedMilliseconds"],
            }
        )
        for row in rows
    )
    lines.extend([
        "",
        f"Sanitized evidence payload bytes selected for upload (uncompressed file contents): **{payload_bytes}**",
        f"Ratified row ceilings: **{RATIFIED_PER_ROW_RUNTIME_MS} ms** and **{RATIFIED_PER_ROW_SANITIZED_BYTES} bytes**; row budget status: **{', '.join(sorted({row['budgetStatus'] for row in rows})) or 'unmeasured'}**",
        f"Ratified per-tier upload ceiling: **{RATIFIED_PER_TIER_UPLOAD_BYTES} bytes**; upload budget status: **{upload_budget_status}**",
        "",
        "Row measurements include rejection, ineligibility, environment-unavailable, and incomplete dispositions when retained; `missing` means no valid measurement file was found.",
        "",
    ])
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--tier", required=True, choices=sorted(TIERS))
    parser.add_argument("--job-start-monotonic-ns", type=int)
    parser.add_argument("--upload-outcome", default="unknown")
    parser.add_argument("--summary-file", type=Path)
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    try:
        markdown = render_summary(
            arguments.artifact_root,
            arguments.tier,
            job_start_monotonic_ns=arguments.job_start_monotonic_ns,
            now_monotonic_ns=time.monotonic_ns(),
            upload_outcome=arguments.upload_outcome,
        )
    except (OSError, ValueError) as error:
        print(f"real-sample measurement summary failed safely: {error}", file=sys.stderr)
        return 1
    if arguments.summary_file is None:
        print(markdown, end="")
    else:
        try:
            with arguments.summary_file.open("a", encoding="utf-8") as summary:
                summary.write(markdown)
        except OSError as error:
            print("real-sample measurement summary could not be published", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
