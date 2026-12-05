#!/usr/bin/env python3
"""Remove the runner's absolute checksum path from retained stage evidence."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile


MAX_STAGE_BYTES = 4 * 1024 * 1024


def normalize(stage_path: Path, role_path: Path, manifest_path: Path) -> None:
    stage_metadata = stage_path.lstat()
    if stage_path.is_symlink() or not stage_path.is_file() or stage_metadata.st_size > MAX_STAGE_BYTES:
        raise ValueError("stage.json is not a bounded regular file")

    stage_root = stage_path.parent.resolve(strict=True)
    if (
        manifest_path.name != "SHA256SUMS"
        or manifest_path.parent.resolve(strict=True) != stage_root
        or manifest_path.is_symlink()
        or role_path.name != "protected-image.json"
        or role_path.parent.resolve(strict=True) != stage_root
    ):
        raise ValueError("role and manifest must be the Protected Image files beside stage.json")

    expected_artifact = stage_root / "protected-image.bin"
    expected_role = stage_root / "protected-image.json"
    if (expected_artifact.parent.resolve(strict=True) != stage_root
            or expected_role.parent.resolve(strict=True) != stage_root):
        raise ValueError("Protected Image output paths are outside the evidence root")

    def normalize_reference(document: dict, field: str, expected: Path, relative: str) -> None:
        value = document.get(field)
        accepted = {relative, str(expected), str(expected.resolve(strict=False))}
        if not isinstance(value, str) or value not in accepted:
            raise ValueError(f"stage {field} does not identify its unit output")
        document[field] = relative

    document = json.loads(stage_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("stage.json must contain an object")
    normalize_reference(document, "artifactPath", expected_artifact, "protected-image.bin")
    normalize_reference(document, "rolePath", expected_role, "protected-image.json")
    normalize_reference(document, "rawEvidenceManifestPath", manifest_path, "SHA256SUMS")

    if role_path.is_symlink():
        raise ValueError("Protected Image role is a symlink")
    role_document: dict | None = None
    if role_path.exists():
        role_metadata = role_path.lstat()
        if not role_path.is_file() or role_metadata.st_size > MAX_STAGE_BYTES:
            raise ValueError("Protected Image role is not a bounded regular file")
        role_document = json.loads(role_path.read_text(encoding="utf-8"))
        if not isinstance(role_document, dict):
            raise ValueError("Protected Image role must contain an object")
        normalize_reference(role_document, "rawArtifactPath", expected_artifact, "protected-image.bin")

    _write_json_atomically(stage_path, stage_root, document)
    if role_document is not None:
        _write_json_atomically(role_path, stage_root, role_document)


def _write_json_atomically(path: Path, root: Path, document: dict) -> None:
    payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_STAGE_BYTES:
        raise ValueError(f"normalized {path.name} exceeds its byte bound")
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=root,
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(payload)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", type=Path)
    parser.add_argument("role", type=Path)
    parser.add_argument("manifest", type=Path)
    arguments = parser.parse_args()
    try:
        normalize(arguments.stage, arguments.role, arguments.manifest)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        print(f"could not normalize Protected Image stage: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
