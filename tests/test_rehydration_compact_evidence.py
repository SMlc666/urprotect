"""Tests for bounded compact rehydration unwind-edit evidence."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECKER_SPEC = importlib.util.spec_from_file_location(
    "real_sample_rehydration_evidence_checker", ROOT / "scripts/check-rehydration-evidence.py"
)
assert CHECKER_SPEC is not None and CHECKER_SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(CHECKER_SPEC)
CHECKER_SPEC.loader.exec_module(CHECKER)


class CompactRehydrationEvidenceTests(unittest.TestCase):
    def test_compact_unwind_edit_projection_retains_native_image_binding(self) -> None:
        native = b"prefix:rewritten-eh-frame:tail"
        edit_bytes = b"rewritten-eh-frame"
        start = native.index(edit_bytes)
        edit = {
            "offset": {"value": start},
            "kind": 7,
            "byteLength": len(edit_bytes),
            "bytesSha256": hashlib.sha256(edit_bytes).hexdigest(),
        }

        self.assertEqual([], CHECKER.validate_compact_unwind_edits([edit], native))
        self.assertTrue(CHECKER.validate_compact_unwind_edits([{**edit, "bytes": "raw"}], native))
        self.assertTrue(CHECKER.validate_compact_unwind_edits([
            {**edit, "offset": {"value": len(native) + 1}},
        ], native))
        self.assertTrue(CHECKER.validate_compact_unwind_edits([
            {**edit, "bytesSha256": "0" * 64},
        ], native))


if __name__ == "__main__":
    unittest.main()
