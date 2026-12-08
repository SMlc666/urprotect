"""Strict, byte-backed PT_LOAD mapping for evidence validators.

This helper intentionally validates only caller-selected ranges. It does not
impose a disjointness policy on unrelated ELF segments.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any

MAX_U64_ENDPOINT = 1 << 64
MAX_COMPACT_UNWIND_EDIT_COUNT = 4096
COMPACT_UNWIND_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def validate_compact_unwind_edits(layout: Any, native_image: bytes) -> list[str]:
    """Validate schema-v4 compact unwind summaries against retained Native bytes."""
    if not isinstance(layout, dict) or type(layout.get("schemaVersion")) is not int:
        return ["compact unwind layout schema is malformed"]
    if layout["schemaVersion"] == 3:
        return []
    if layout["schemaVersion"] != 4:
        return ["compact unwind layout schema is unsupported"]

    edits = layout.get("unwindEdits")
    if not isinstance(edits, list) or len(edits) > MAX_COMPACT_UNWIND_EDIT_COUNT:
        return ["compact unwind edits are outside their bound"]

    ranges: list[tuple[int, int, str]] = []
    expected_fields = {"offset", "kind", "byteLength", "bytesSha256"}
    for edit in edits:
        if not isinstance(edit, dict) or set(edit) != expected_fields:
            return ["compact unwind edit fields are unsupported"]
        offset_record = edit.get("offset")
        if not isinstance(offset_record, dict) or set(offset_record) != {"value"}:
            return ["compact unwind edit offset is malformed"]
        offset = offset_record.get("value")
        byte_length = edit.get("byteLength")
        if type(offset) is not int or offset < 0:
            return ["compact unwind edit offset is invalid"]
        if type(edit.get("kind")) is not int or edit["kind"] != 7:
            return ["compact unwind edit kind is unsupported"]
        if type(byte_length) is not int or byte_length <= 0 or byte_length > len(native_image):
            return ["compact unwind edit byte length is outside its bound"]
        digest = edit.get("bytesSha256")
        if not isinstance(digest, str) or COMPACT_UNWIND_DIGEST.fullmatch(digest) is None:
            return ["compact unwind edit digest is malformed"]
        if offset > len(native_image) or byte_length > len(native_image) - offset:
            return ["compact unwind edit exceeds the retained Native Image"]
        ranges.append((offset, offset + byte_length, digest))

    ordered_ranges = sorted(ranges)
    for previous, current in zip(ordered_ranges, ordered_ranges[1:]):
        if current[0] < previous[1]:
            return ["compact unwind edit ranges overlap"]

    native_view = memoryview(native_image)
    for offset, end, expected_digest in ranges:
        native_digest = hashlib.sha256(native_view[offset:end]).hexdigest()
        if native_digest != expected_digest:
            return ["compact unwind edit digest does not match retained Native Image bytes"]
    return []


def resolve_isolated_evidence_root(path: Path, label: str) -> Path:
    """Resolve a real artifact directory and reject symlinks/special files.

    Evidence roots are closed snapshots, not aliases into another tree. Walk
    without following links so an unlisted link directory cannot hide files
    or redirect later evidence reads.
    """
    try:
        candidate = Path(os.path.abspath(path))
        root = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(f"{label} is not a resolvable artifact directory") from error
    if candidate != root or not root.is_dir():
        raise ValueError(f"{label} must be an isolated non-symlink directory")

    def raise_walk_error(error: OSError) -> None:
        raise error

    try:
        for directory, subdirectories, filenames in os.walk(
            root, topdown=True, onerror=raise_walk_error, followlinks=False
        ):
            for name in (*subdirectories, *filenames):
                entry = Path(directory) / name
                mode = entry.lstat().st_mode
                if stat.S_ISLNK(mode):
                    raise ValueError(f"{label} contains a symlink: {entry.relative_to(root).as_posix()}")
                if name in subdirectories:
                    if not stat.S_ISDIR(mode):
                        raise ValueError(f"{label} contains a non-directory tree entry")
                elif not stat.S_ISREG(mode):
                    raise ValueError(f"{label} contains a non-regular evidence file")
    except OSError as error:
        raise ValueError(f"{label} tree cannot be inspected safely") from error
    return root


def unique_file_backed_pt_load(
    image: bytes,
    segments: list[dict[str, int]],
    address: int,
    size: int,
    label: str,
    *,
    virtual_address_key: str,
    file_offset_key: str,
    file_size_key: str,
    memory_size_key: str,
) -> tuple[int, dict[str, int]]:
    """Return the exact file mapping if one PT_LOAD uniquely owns the range.

    All intervals are half-open. Every PT_LOAD intersecting the requested
    memory interval is considered, including non-file-backed tails; a partial
    or duplicate memory overlap is rejected even when one segment fully backs
    the requested bytes.
    """
    if type(address) is not int or type(size) is not int or address < 0 or size <= 0:
        raise ValueError(f"{label} has a malformed or empty virtual interval")
    if address >= MAX_U64_ENDPOINT or size > MAX_U64_ENDPOINT - address:
        raise ValueError(f"{label} virtual interval overflows ELF64")
    end = address + size

    owners: list[tuple[int, dict[str, int]]] = []
    intersections: list[tuple[int, dict[str, int]]] = []
    for index, segment in enumerate(segments):
        values = (
            segment.get(virtual_address_key),
            segment.get(file_offset_key),
            segment.get(file_size_key),
            segment.get(memory_size_key),
        )
        if any(type(value) is not int for value in values):
            raise ValueError(f"{label} intersects a PT_LOAD with malformed range fields")
        segment_va, file_offset, file_size, memory_size = values
        if (
            segment_va < 0
            or segment_va >= MAX_U64_ENDPOINT
            or file_offset < 0
            or file_offset > len(image)
            or file_size < 0
            or memory_size < 0
            or file_size > memory_size
            or file_size > len(image) - file_offset
            or memory_size > MAX_U64_ENDPOINT - segment_va
        ):
            raise ValueError(f"{label} intersects a PT_LOAD with an invalid file or memory range")
        memory_end = segment_va + memory_size
        file_end = segment_va + file_size
        if memory_size > 0 and max(address, segment_va) < min(end, memory_end):
            intersections.append((index, segment))
        if segment_va <= address and end <= file_end:
            owners.append((index, segment))

    if len(owners) != 1:
        raise ValueError(
            f"{label} does not have exactly one fully containing file-backed PT_LOAD owner"
        )
    owner_index, owner = owners[0]
    if len(intersections) != 1 or intersections[0][0] != owner_index:
        raise ValueError(f"{label} partially intersects another PT_LOAD memory interval")

    owner_va = owner[virtual_address_key]
    owner_offset = owner[file_offset_key]
    translated = owner_offset + address - owner_va
    if translated > len(image) or size > len(image) - translated:
        raise ValueError(f"{label} file translation exceeds the retained image")
    return translated, owner
