#!/usr/bin/env python3
"""Authorize downstream outer TLS diagnostics after a verified handoff failure."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
PROC_FD = re.compile(r"^/proc/self/fd/[0-9]+$")


def read_json(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"required diagnostic evidence is missing or unsafe: {path.name}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"diagnostic evidence is not an object: {path.name}")
    return value


def sha256_file(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"required diagnostic artifact is missing or unsafe: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def authorize_diagnostic_continuation(child_status: int, root: Path) -> bool:
    """Allow only a checked, materialized Native Image with a failed exec handoff."""
    if child_status <= 0:
        return False
    if root.is_symlink() or not root.is_dir():
        return False

    rehydration_path = root / "rehydration.json"
    handoff_path = root / "handoff.json"
    rehydration = read_json(rehydration_path)
    handoff = read_json(handoff_path)

    native_image_sha = rehydration.get("nativeImageSha256")
    protected_image_sha = rehydration.get("protectedImageSha256")
    pre_handoff_sha = rehydration.get("preHandoffRecordSha256")
    if not all(
        isinstance(value, str) and HEX_SHA256.fullmatch(value)
        for value in (native_image_sha, protected_image_sha, pre_handoff_sha)
    ):
        return False
    if (
        rehydration.get("status") != "passed"
        or rehydration.get("materializationStatus") != "passed"
        or rehydration.get("handoffStatus") != "failed"
        or rehydration.get("handoffRecordSha256") != sha256_file(handoff_path)
        or sha256_file(root / "native-image.bin") != native_image_sha
        or sha256_file(root / "protected-image.bin") != protected_image_sha
    ):
        return False

    return bool(
        handoff.get("schemaVersion") == 3
        and handoff.get("stage") == "native-handoff"
        and handoff.get("status") == "failed"
        and handoff.get("firstFailureStage") == "native-handoff"
        and handoff.get("diagnostic") == "ExecveatFailed"
        and handoff.get("nativeImageSha256") == native_image_sha
        and handoff.get("rehydrationRecordSha256") == pre_handoff_sha
        and handoff.get("execveatInvoked") is True
        and handoff.get("execveatStatus") == "failed"
        and handoff.get("execveatErrno") == 13
        and handoff.get("execveatFallbackInvoked") is True
        and handoff.get("execveatFallbackStatus") == "failed"
        and handoff.get("execveatFallbackErrno") == 13
        and isinstance(handoff.get("execveatFallbackPath"), str)
        and PROC_FD.fullmatch(handoff["execveatFallbackPath"]) is not None
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child-status", type=int, required=True)
    parser.add_argument("--rehydration-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        allowed = authorize_diagnostic_continuation(args.child_status, args.rehydration_root)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"outer TLS diagnostic continuation rejected: {error}", file=sys.stderr)
        return 1
    if not allowed:
        print("outer TLS diagnostic continuation rejected: failed handoff evidence is not a verified materialization", file=sys.stderr)
        return 1
    print("diagnostic-only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
