#!/usr/bin/env python3
"""Fail closed before upload when sanitized real-sample evidence exceeds its ceiling."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import sys


SCRIPT_DIR = Path(__file__).resolve().parent
GATE_PATH = SCRIPT_DIR / "check-real-sample-evidence.py"
SPEC = importlib.util.spec_from_file_location("real_sample_upload_budget_gate", GATE_PATH)
if SPEC is None or SPEC.loader is None:
    raise SystemExit("real-sample upload budget checker could not load the independent evidence gate")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=Path, required=True)
    arguments = parser.parse_args()
    errors = GATE.check_uploaded_payload_budget(arguments.artifact_root)
    if errors:
        for error in errors:
            print(f"FAIL real-sample upload budget: {error}", file=sys.stderr)
        return 1
    print("PASS real-sample upload budget: sanitized uncompressed payload is within the ratified 512 MiB ceiling")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
