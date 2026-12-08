from __future__ import annotations

import hashlib
import unittest
from unittest import mock

from scripts import evidence_load_range as RANGE
from scripts.evidence_load_range import unique_file_backed_pt_load
from scripts.evidence_load_range import validate_compact_unwind_edits


class EvidenceLoadRangeTests(unittest.TestCase):
    def test_compact_unwind_overlaps_are_rejected_before_hashing_any_range(self) -> None:
        native = b"N" * (2 * 1024 * 1024)
        digest = hashlib.sha256(native).hexdigest()
        edit = {
            "offset": {"value": 0},
            "kind": 7,
            "byteLength": len(native),
            "bytesSha256": digest,
        }
        hash_inputs: list[tuple[type, int]] = []
        original_sha256 = hashlib.sha256

        def tracked_sha256(data=b""):
            hash_inputs.append((type(data), len(data)))
            return original_sha256(data)

        with mock.patch.object(RANGE.hashlib, "sha256", side_effect=tracked_sha256):
            errors = validate_compact_unwind_edits(
                {"schemaVersion": 4, "unwindEdits": [edit, edit]}, native
            )

        self.assertIn("ranges overlap", errors[0])
        self.assertEqual([], hash_inputs)

    def test_compact_unwind_disjoint_hashes_use_views_not_range_copies(self) -> None:
        native = b"abcdefghijklmnop"
        edits = []
        for offset in (0, 8):
            segment = native[offset : offset + 8]
            edits.append({
                "offset": {"value": offset},
                "kind": 7,
                "byteLength": len(segment),
                "bytesSha256": hashlib.sha256(segment).hexdigest(),
            })
        hash_inputs: list[tuple[type, int]] = []
        original_sha256 = hashlib.sha256

        def tracked_sha256(data=b""):
            hash_inputs.append((type(data), len(data)))
            return original_sha256(data)

        with mock.patch.object(RANGE.hashlib, "sha256", side_effect=tracked_sha256):
            errors = validate_compact_unwind_edits(
                {"schemaVersion": 4, "unwindEdits": edits}, native
            )

        self.assertEqual([], errors)
        self.assertEqual(2, len(hash_inputs))
        self.assertTrue(all(data_type is memoryview for data_type, _ in hash_inputs))

    def test_half_open_adjacent_segment_is_not_an_intersection(self) -> None:
        image = b"abcdefgh"
        segments = [
            {"vaddr": 0x1000, "offset": 0, "filesz": 4, "memsz": 4},
            {"vaddr": 0x1004, "offset": 4, "filesz": 4, "memsz": 4},
        ]
        offset, owner = unique_file_backed_pt_load(
            image, segments, 0x1000, 4, "test range",
            virtual_address_key="vaddr", file_offset_key="offset",
            file_size_key="filesz", memory_size_key="memsz",
        )
        self.assertEqual(0, offset)
        self.assertIs(segments[0], owner)

    def test_exclusive_endpoint_at_two_to_the_sixty_four_is_valid(self) -> None:
        image = b"abcd"
        segment = {"vaddr": (1 << 64) - 4, "offset": 0, "filesz": 4, "memsz": 4}
        offset, owner = unique_file_backed_pt_load(
            image, [segment], (1 << 64) - 4, 4, "top-of-address-space range",
            virtual_address_key="vaddr", file_offset_key="offset",
            file_size_key="filesz", memory_size_key="memsz",
        )
        self.assertEqual(0, offset)
        self.assertIs(segment, owner)

    def test_overflow_partial_bss_overlap_and_duplicate_full_owner_fail_closed(self) -> None:
        image = b"abcdefgh"
        args = dict(
            virtual_address_key="vaddr", file_offset_key="offset",
            file_size_key="filesz", memory_size_key="memsz",
        )
        with self.assertRaisesRegex(ValueError, "overflows ELF64"):
            unique_file_backed_pt_load(
                image, [], (1 << 64) - 2, 3, "overflow", **args
            )

        owner = {"vaddr": 0x1000, "offset": 0, "filesz": 4, "memsz": 4}
        bss_overlap = {"vaddr": 0x1003, "offset": 4, "filesz": 0, "memsz": 2}
        with self.assertRaisesRegex(ValueError, "partially intersects"):
            unique_file_backed_pt_load(
                image, [owner, bss_overlap], 0x1000, 4, "BSS overlap", **args
            )
        with self.assertRaisesRegex(ValueError, "exactly one fully containing"):
            unique_file_backed_pt_load(
                image, [owner, dict(owner)], 0x1000, 4, "duplicate owner", **args
            )


if __name__ == "__main__":
    unittest.main()
