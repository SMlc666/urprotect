from __future__ import annotations

import ast
import base64
import errno
import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/ci.yml"
RUNNER = ROOT / "scripts/run-rehydration-e2e.sh"
CHECKER = ROOT / "scripts/check-rehydration-evidence.py"
SIGNAL_BEHAVIOR_EVIDENCE = ROOT / "scripts/rehydration_behavior_evidence.py"
ISOLATION_DIAGNOSTICS = ROOT / "scripts/rehydration-isolation-diagnostics.py"
INDIRECT_RUNNER = ROOT / "scripts/run-indirect-control-e2e.sh"
HANDOFF = ROOT / "native/urprotect-runtime/native_image_handoff.c"
INDIRECT_CHECKER = ROOT / "scripts/check-indirect-control-evidence.py"
INDIRECT_MUTATOR = ROOT / "scripts/mutate-indirect-jump-table.py"
INDIRECT_UNIT = "runtime.indirect-control.jump-table.glibc.host-context-entry"
INDIRECT_NEGATIVES = {
    "negative-malformed-table": "A signed relative jump-table entry resolves outside the selected function closure.",
    "negative-out-of-range-target": "A signed relative jump-table entry resolves outside an executable PT_LOAD range.",
    "negative-index-clobber": "The bounded jump-table index aliases the table-base register.",
    "negative-external-table": (
        "The indexed-load base is not preserved from one exact selected ADRP/ADD producer "
        "on the guarded path."
    ),
}
INDIRECT_CHECKER_SPEC = importlib.util.spec_from_file_location(
    "rehydration_test_indirect_checker", INDIRECT_CHECKER
)
if INDIRECT_CHECKER_SPEC is None or INDIRECT_CHECKER_SPEC.loader is None:
    raise RuntimeError("could not import indirect-control checker by explicit file path")
INDIRECT_PRIVATE_CHECKER = importlib.util.module_from_spec(INDIRECT_CHECKER_SPEC)
INDIRECT_CHECKER_SPEC.loader.exec_module(INDIRECT_PRIVATE_CHECKER)
REHYDRATION_CHECKER_SPEC = importlib.util.spec_from_file_location(
    "rehydration_test_checker_runtime", CHECKER
)
if REHYDRATION_CHECKER_SPEC is None or REHYDRATION_CHECKER_SPEC.loader is None:
    raise RuntimeError("could not import rehydration checker by explicit file path")
REHYDRATION_PRIVATE_CHECKER = importlib.util.module_from_spec(REHYDRATION_CHECKER_SPEC)
REHYDRATION_CHECKER_SPEC.loader.exec_module(REHYDRATION_PRIVATE_CHECKER)
ISOLATION_DIAGNOSTICS_SPEC = importlib.util.spec_from_file_location(
    "rehydration_test_isolation_diagnostics", ISOLATION_DIAGNOSTICS
)
if ISOLATION_DIAGNOSTICS_SPEC is None or ISOLATION_DIAGNOSTICS_SPEC.loader is None:
    raise RuntimeError("could not import isolation diagnostic helper by explicit file path")
ISOLATION_DIAGNOSTICS_MODULE = importlib.util.module_from_spec(ISOLATION_DIAGNOSTICS_SPEC)
ISOLATION_DIAGNOSTICS_SPEC.loader.exec_module(ISOLATION_DIAGNOSTICS_MODULE)
SIGNAL_BEHAVIOR_SPEC = importlib.util.spec_from_file_location(
    "rehydration_test_signal_behavior", SIGNAL_BEHAVIOR_EVIDENCE
)
if SIGNAL_BEHAVIOR_SPEC is None or SIGNAL_BEHAVIOR_SPEC.loader is None:
    raise RuntimeError("could not import signal-aware behavior evidence helper by explicit file path")
SIGNAL_BEHAVIOR_MODULE = importlib.util.module_from_spec(SIGNAL_BEHAVIOR_SPEC)
SIGNAL_BEHAVIOR_SPEC.loader.exec_module(SIGNAL_BEHAVIOR_MODULE)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def synthetic_unobserved_native_handoff(diagnostic: str, rehydration_sha256: str = "a" * 64) -> dict[str, object]:
    return {
        "schemaVersion": 1,
        "stage": "native-handoff",
        "status": "failed",
        "helperStatus": "not-observed",
        "helperExitCode": None,
        "nativeImageSha256": None,
        "rehydrationRecordSha256": rehydration_sha256,
        "loaderId": None,
        "memfdCreated": None,
        "fchmodStatus": "not-observed",
        "fsyncStatus": "not-observed",
        "sealsSupported": None,
        "sealsApplied": None,
        "execveatInvoked": None,
        "execveatStatus": "not-observed",
        "targetStatus": None,
        "targetSignal": None,
        "stdoutBytes": None,
        "stderrBytes": None,
        "stdoutTruncated": None,
        "stderrTruncated": None,
        "targetDurationNanoseconds": None,
        "maxRssBytes": None,
        "firstFailureStage": "native-handoff",
        "diagnostic": diagnostic,
    }


ROOTLESS_MODE_SELECTION = {
    "requestedMode": "auto",
    "mode": "rootless",
    "criterion": "root-capability-probe-denied",
    "callerEuid": 1000,
    "credentialPath": "sudo-setpriv",
    "rootProbe": {
        "status": 125,
        "stdoutHex": "",
        "stderrHex": b"dropper: setgid: Operation not permitted\n".hex(),
        "stdoutTruncated": False,
        "stderrTruncated": False,
    },
}
ROOT_MODE_SELECTION = {
    "requestedMode": "auto",
    "mode": "root",
    "criterion": "root-capability-probe-passed",
    "callerEuid": 1001,
    "credentialPath": "sudo-root",
    "rootProbe": {
        "status": 0,
        "stdoutHex": "",
        "stderrHex": b"__URP_ROOT_MODE_PROBE_OK__".hex(),
        "stdoutTruncated": False,
        "stderrTruncated": False,
    },
}


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _producer_stage_v2(unit: str) -> dict[str, object]:
    failure_reason = "Register permutation requires both x9 and x10 to carry function values."
    used = [9]
    reserved = [16, 18]
    available = [register for register in range(31) if register not in used and register not in reserved]
    function = {
        "name": "urp_api_v1",
        "table": "symtab",
        "tableIndex": 23,
        "address": 820,
        "size": 8,
        "attemptedPasses": ["register-permutation"],
        "appliedPasses": [],
        "disposition": "RetainedOriginal",
        "outcome": "PassUnsupported",
        "resourcePlan": {
            "usedGeneralRegisters": used,
            "reservedGeneralRegisters": reserved,
            "availableScratchRegisters": available,
            "pressure": len(used),
            "sufficient": False,
            "failureReason": failure_reason,
        },
        "diagnostics": [{
            "severity": "Error",
            "code": "FunctionResourceUnavailable",
            "message": failure_reason,
            "offset": 820,
        }],
    }
    return {
        "schemaVersion": 2,
        "stage": "protected-image-producer",
        "status": "failed",
        "unitId": unit,
        "profile": "outer-execveat",
        "transformationStatus": "failed",
        "transformedFunctionCount": 0,
        "selectors": ["table=symtab, index=23"],
        "passes": ["register-permutation"],
        "fallbackPolicy": "skip-insufficient-register-resources",
        "coverage": {
            "status": "none",
            "requestedFunctionCount": 1,
            "attemptedFunctionCount": 1,
            "transformedFunctionCount": 0,
            "skippedFunctionCount": 1,
            "failedFunctionCount": 0,
            "passes": [{
                "pass": "register-permutation",
                "requestedFunctionCount": 1,
                "attemptedFunctionCount": 1,
                "appliedFunctionCount": 0,
            }],
        },
        "functions": [function],
        "diagnostics": [{
            "severity": "Error",
            "code": "ProtectionPassFailed",
            "message": "No selected function could be transformed; no protection artifact was produced.",
            "offset": None,
        }],
        "publicationComplete": False,
    }


def _refresh_indirect_manifest(root: Path) -> None:
    rows = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            rows.append(f"{_sha(path.read_bytes())}  {path.relative_to(root).as_posix()}")
    (root / "SHA256SUMS").write_text("\n".join(rows) + "\n", encoding="utf-8")


def _jump_table_elf(*, transformed: bool) -> bytes:
    original_segments = (
        (5, 0x200, 0x1000, 0x100, 0x100),
        (4, 0x400, 0x2000, 0x10, 0x10),
    )
    output_segments = (
        (5, 0x600, 0x3000, 0x100, 0x100),
        (4, 0x700, 0x4000, 0x10, 0x10),
    )
    segments = original_segments + (output_segments if transformed else ())
    image = bytearray(0xD00)
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        3,
        183,
        1,
        0,
        64,
        0xB00,
        0,
        64,
        56,
        len(segments),
        64,
        6,
        5,
    )
    for index, (flags, file_offset, virtual_address, file_size, memory_size) in enumerate(segments):
        struct.pack_into(
            "<IIQQQQQQ",
            image,
            64 + index * 56,
            1,
            flags,
            file_offset,
            virtual_address,
            virtual_address,
            file_size,
            memory_size,
            1,
        )

    dynstr = bytearray(b"\0")
    name_offsets: dict[str, int] = {}
    for name in (
        "urp_jump_table_case1",
        "urp_entry",
        "urp_jump_table_case2",
        "urp_jump_table",
        "urp_jump_table_case3",
        "urp_jump_table_case0",
        "urp_jump_table_outside_closure",
    ):
        name_offsets[name] = len(dynstr)
        dynstr.extend(name.encode("ascii") + b"\0")
    image[0xA00 : 0xA00 + len(dynstr)] = dynstr
    dynamic_rows = (
        ("urp_jump_table_case1", 0x10, 0x1030, 0, 1),
        ("urp_entry", 0x12, 0x1000, 0x7C, 1),
        ("urp_jump_table_case2", 0x10, 0x1038, 0, 1),
        ("urp_jump_table", 0x10, 0x2000, 0, 2),
        ("urp_jump_table_case3", 0x10, 0x1040, 0, 1),
        ("urp_jump_table_case0", 0x10, 0x1028, 0, 1),
        ("urp_jump_table_outside_closure", 0x12, 0x107C, 4, 1),
    )
    for index, (name, info, value, size, section_index) in enumerate(dynamic_rows, start=1):
        struct.pack_into(
            "<IBBHQQ",
            image,
            0x900 + index * 24,
            name_offsets[name],
            info,
            0,
            section_index,
            value,
            size,
        )

    section_names = b"\0.text\0.rodata\0.dynsym\0.dynstr\0.shstrtab\0"
    image[0xAA0 : 0xAA0 + len(section_names)] = section_names
    sh_name = {
        ".text": section_names.index(b".text"),
        ".rodata": section_names.index(b".rodata"),
        ".dynsym": section_names.index(b".dynsym"),
        ".dynstr": section_names.index(b".dynstr"),
        ".shstrtab": section_names.index(b".shstrtab"),
    }
    sections = (
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_name[".text"], 1, 6, 0x1000, 0x200, 0x100, 0, 0, 4, 0),
        (sh_name[".rodata"], 1, 2, 0x2000, 0x400, 0x10, 0, 0, 4, 0),
        (sh_name[".dynsym"], 11, 2, 0, 0x900, 8 * 24, 4, 1, 8, 24),
        (sh_name[".dynstr"], 3, 2, 0, 0xA00, len(dynstr), 0, 0, 1, 0),
        (sh_name[".shstrtab"], 3, 0, 0, 0xAA0, len(section_names), 0, 0, 1, 0),
    )
    for index, section in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", image, 0xB00 + index * 64, *section)
    struct.pack_into("<iiii", image, 0x400, 0, 8, 16, 24)
    source_dispatch = (0xB0000001, 0x91000021, 0xB8A05822, 0x10000063, 0x8B020061, 0xD61F0020)
    output_dispatch = source_dispatch
    struct.pack_into("<6I", image, 0x210, *source_dispatch)
    if transformed:
        struct.pack_into("<6I", image, 0x610, *output_dispatch)
        struct.pack_into("<iiii", image, 0x700, 0, 8, 16, 24)
        # The live Native Image entry starts with B to the mapped generated body.
        struct.pack_into("<I", image, 0x200, 0x14000800)
        # Keep a valid but dead safe-default chain in emitted bytes for stub-target tampering tests.
        struct.pack_into("<II", image, 0x640, 0x12800000, 0xD65F03C0)
    struct.pack_into("<I", image, 0x238, 0xD65F03C0)
    return bytes(image)


def _external_jump_table_elf() -> bytes:
    image = bytearray(0x3000)
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    dynamic_entries = (
        (0x6FFFFEF5, 0x2200),
        (5, 0x2300),
        (10, 1 + len("urp_external_jump_table") + 1 + len("urp_entry") + 1),
        (6, 0x2240),
        (11, 24),
        (7, 0x2340),
        (8, 24),
        (9, 24),
        (0, 0),
    )
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        3,
        183,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        3,
        64,
        0,
        0,
    )
    program_headers = (
        (1, 5, 0x1000, 0x1000, 0x100, 0x100, 0x1000),
        (1, 6, 0x2000, 0x2000, 0x1000, 0x1000, 0x1000),
        (2, 6, 0x2100, 0x2100, len(dynamic_entries) * 16, len(dynamic_entries) * 16, 8),
    )
    for index, (kind, flags, file_offset, address, file_size, memory_size, alignment) in enumerate(program_headers):
        struct.pack_into(
            "<IIQQQQQQ",
            image,
            64 + index * 56,
            kind,
            flags,
            file_offset,
            address,
            address,
            file_size,
            memory_size,
            alignment,
        )
    for index, entry in enumerate(dynamic_entries):
        struct.pack_into("<qQ", image, 0x2100 + index * 16, *entry)

    dynstr = b"\0urp_external_jump_table\0urp_entry\0"
    import_name = 1
    entry_name = import_name + len("urp_external_jump_table") + 1
    image[0x2300 : 0x2300 + len(dynstr)] = dynstr
    struct.pack_into("<IIII", image, 0x2200, 1, 1, 1, 5)
    struct.pack_into("<Q", image, 0x2210, 0)
    struct.pack_into("<I", image, 0x2218, 1)

    def gnu_hash(name: bytes) -> int:
        value = 5381
        for character in name:
            value = ((value << 5) + value + character) & 0xFFFFFFFF
        return value

    struct.pack_into("<II", image, 0x221C, gnu_hash(b"urp_external_jump_table") & 0xFFFFFFFE, gnu_hash(b"urp_entry") | 1)
    struct.pack_into("<IBBHQQ", image, 0x2240 + 24, import_name, 0x11, 0, 0, 0, 0)
    struct.pack_into("<IBBHQQ", image, 0x2240 + 48, entry_name, 0x12, 0, 1, 0x1000, 0x48)
    struct.pack_into("<QQq", image, 0x2340, 0x2400, (1 << 32) | 1025, 0)

    cmp_word = 0x71000C1F
    bhi_word = 0x540001E8
    adrp_immediate = 1
    adrp_word = 0x90000009 | ((adrp_immediate & 3) << 29) | ((adrp_immediate >> 2) << 5)
    ldr_word = 0xF9400000 | ((0x400 // 8) << 10) | (9 << 5) | 9
    adr_immediate = 3 << 2
    adr_word = 0x10000000 | ((adr_immediate & 3) << 29) | ((adr_immediate >> 2) << 5) | 3
    instructions = (
        cmp_word,
        bhi_word,
        adrp_word,
        ldr_word,
        0xB8A05922,
        adr_word,
        0x8B020061,
        0xD61F0020,
        0x52800220,
        0xD65F03C0,
        0x52800CE0,
        0xD65F03C0,
        0x128000C0,
        0xD65F03C0,
        0x52800B60,
        0xD65F03C0,
        0x12800000,
        0xD65F03C0,
    )
    struct.pack_into(f"<{len(instructions)}I", image, 0x1000, *instructions)
    return bytes(image)


class RehydrationEvidenceContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = WORKFLOW.read_text(encoding="utf-8")
        self.runner = RUNNER.read_text(encoding="utf-8")
        self.checker = CHECKER.read_text(encoding="utf-8")

    def test_rehydration_overlaps_are_rejected_before_hashing_any_summary_range(self) -> None:
        checker = REHYDRATION_PRIVATE_CHECKER
        unit = "runtime.rehydration.schema-four-overlap"
        native_data = bytearray(128)
        native_data[:6] = b"\x7fELF\x02\x01"
        native_data[16:18] = b"\x03\x00"
        native_data[18:20] = (183).to_bytes(2, "little")
        native_data[64:96] = bytes(range(32))
        native = bytes(native_data)
        source_hash = "a" * 64
        request_hash = "b" * 64
        protected_hash = "c" * 64
        producer_build_hash = "d" * 64
        consumer_build_hash = "e" * 64
        native_hash = "f" * 64
        handoff_hash = "1" * 64
        pre_handoff_hash = "2" * 64
        metadata_hash = "3" * 64
        role = {
            "profile": "host-context-entry",
            "sourceSha256": source_hash,
            "requestSha256": request_hash,
            "artifactSha256": protected_hash,
            "artifactSize": 19,
            "producerId": "test-producer",
            "producerBuildSha256": producer_build_hash,
            "rehydratorConsumerId": "test-consumer",
        }
        edit_bytes = native[64:96]
        edit = {
            "offset": {"value": 64},
            "kind": 7,
            "byteLength": len(edit_bytes),
            "bytesSha256": hashlib.sha256(edit_bytes).hexdigest(),
        }
        record = {
            "schemaVersion": 1,
            "stage": "rehydration",
            "status": "passed",
            "diagnostics": [],
            "unitId": unit,
            "abiId": "urprotect.protected-image.v1",
            "abiVersion": 1,
            "architecture": "AArch64",
            "layoutStrategy": "existing-rx-load-extension",
            "layoutEvidence": {
                "schemaVersion": 4,
                "strategyValue": "existing-rx-load-extension",
                "sourceSha256": source_hash,
                "outputSha256": native_hash,
                "preservedMetadataSha256": metadata_hash,
                "outputLength": len(native),
                "placements": [],
                "addressMap": [],
                "branchDecisions": [],
                "unwindEdits": [edit, edit],
            },
            "profile": role["profile"],
            "sourceSha256": source_hash,
            "requestSha256": request_hash,
            "protectedImageSha256": protected_hash,
            "protectedImageSize": role["artifactSize"],
            "producerId": role["producerId"],
            "producerBuildSha256": producer_build_hash,
            "consumerBuildSha256": consumer_build_hash,
            "consumerId": role["rehydratorConsumerId"],
            "nativeImageSha256": native_hash,
            "nativeImageSize": len(native),
            "firstFailureStage": None,
            "materializationStatus": "passed",
            "handoffRecordPath": "handoff.json",
            "rawEvidenceManifestPath": "SHA256SUMS",
            "handoffRecordSha256": handoff_hash,
            "preHandoffRecordSha256": pre_handoff_hash,
            "handoffStatus": "passed",
        }
        handoff = {"status": "passed", "rehydrationRecordSha256": pre_handoff_hash}
        with tempfile.TemporaryDirectory(prefix="rehydration-schema-four-overlap-") as directory:
            root = Path(directory)
            (root / "rehydration.json").write_text("{}", encoding="utf-8")
            (root / "handoff.json").write_text("{}", encoding="utf-8")
            (root / "native-image.bin").write_bytes(native)

            def fake_read_json(path: Path):
                if path.name == "rehydration.json":
                    return record
                if path.name == "handoff.json":
                    return handoff
                raise AssertionError(f"unexpected evidence record read: {path.name}")

            def fake_digest(path: Path):
                if path.name == "handoff.json":
                    return handoff_hash
                if path.name == "native-image.bin":
                    return native_hash
                raise AssertionError(f"unexpected evidence digest: {path.name}")

            hash_inputs: list[tuple[type, int]] = []
            original_sha256 = hashlib.sha256

            def tracked_sha256(data=b""):
                hash_inputs.append((type(data), len(data)))
                return original_sha256(data)

            with (
                mock.patch.object(checker, "read_json", side_effect=fake_read_json),
                mock.patch.object(checker, "digest", side_effect=fake_digest),
                mock.patch.object(checker.hashlib, "sha256", side_effect=tracked_sha256),
                self.assertRaisesRegex(SystemExit, "compact unwind edit ranges overlap"),
            ):
                checker.check_rehydration(
                    root,
                    unit,
                    {"status": "passed"},
                    role,
                    b"source bytes",
                    b"protected bytes",
                )

        self.assertEqual([], hash_inputs)

    def test_workflow_runs_and_checks_rehydration_after_build(self) -> None:
        build = self.workflow.index("- name: Build\n")
        run = self.workflow.index("Run Generic Rehydration and Native Image handoff")
        check = self.workflow.index("Check retained Generic Rehydration and Native Image evidence", run)
        upload = self.workflow.index("- name: Upload protection-tls evidence", check)
        self.assertLess(build, run)
        self.assertLess(run, check)
        self.assertLess(check, upload)
        self.assertIn("if: always()", self.workflow[run:check])
        self.assertIn("if: always()", self.workflow[check:upload])
        self.assertIn(".artifacts/protected-image/", self.workflow[upload : upload + 800])
        self.assertIn("--profile host-context-entry", self.workflow)
        self.assertIn("compat.protection-host-context-fixture.glibc.host-context-entry", self.workflow)

    def test_runner_retains_all_stage_records_and_closes_manifest(self) -> None:
        for marker in (
            "protected-image.bin",
            "rehydration.json",
            "native-image.bin",
            "handoff.json",
            "target-loader.json",
            "behavioral-oracle.json",
            "SHA256SUMS",
            "close_manifest",
        ):
            self.assertIn(marker, self.runner)
        self.assertIn("run-protected-image-e2e.sh", self.runner)
        self.assertIn("run-host-context-rehydration-e2e.sh", self.runner)
        self.assertIn("host-context-entry", self.runner)
        self.assertIn("execveat", self.runner)

    def test_signal_terminated_target_uses_reconciled_writer_before_exit_status_conversion(self) -> None:
        signal_probe = self.runner.index("signal_outcome_observed=")
        signal_writer = self.runner.index("rehydration_behavior_evidence.py")
        legacy_exit_conversion = self.runner.index('target_status="$(python3 -c')
        self.assertLess(signal_probe, signal_writer)
        self.assertLess(signal_writer, legacy_exit_conversion)
        self.assertIn("targetOutcome", SIGNAL_BEHAVIOR_EVIDENCE.read_text(encoding="utf-8"))

    def test_real_sample_exit_cleanup_defines_manifest_closer_before_prerequisite_guard(self) -> None:
        definition = self.runner.index("\nclose_manifest() {")
        sanitizer = self.runner.index("\nreal_sample_sanitize() {")
        prerequisite_guard = self.runner.index("if ! command -v musl-gcc")
        self.assertLess(definition, sanitizer)
        self.assertLess(definition, prerequisite_guard)

    def test_workflow_runs_the_managed_tls_initial_exec_evidence_lane(self) -> None:
        self.assertIn("run-tls-host-context-rehydration-e2e.sh", self.workflow)
        self.assertIn("tls.initial-exec.glibc.host-context-entry", self.workflow)
        self.assertIn("runtime.host-context.protected-image-tls-initial-exec", self.workflow)
        self.assertIn("--entry-status 43", (ROOT / "scripts/run-tls-host-context-rehydration-e2e.sh").read_text(encoding="utf-8"))

    def test_indirect_runner_closes_and_checks_positive_child_before_outer_manifest(self) -> None:
        runner = INDIRECT_RUNNER.read_text(encoding="utf-8")
        child_close = runner.index('>"$positive/SHA256SUMS"')
        child_check = runner.index('check-rehydration-evidence.py" "$positive"', child_close)
        outer_close = runner.index('>"$root/SHA256SUMS"', child_check)
        outer_check = runner.index('check-indirect-control-evidence.py" "$root"', outer_close)
        self.assertLess(child_close, child_check)
        self.assertLess(child_check, outer_close)
        self.assertLess(outer_close, outer_check)
        self.assertIn("--artifact-root PATH", runner)
        self.assertIn("refusing to overwrite existing indirect evidence root", runner)

    def test_musl_jump_table_runners_separate_compiler_and_linker_and_retain_build_status(self) -> None:
        indirect_runner = INDIRECT_RUNNER.read_text(encoding="utf-8")
        host_context_runner = (ROOT / "scripts/run-host-context-rehydration-e2e.sh").read_text(encoding="utf-8")
        shared_runner = (ROOT / "scripts/run-shared-jump-table-copy-e2e.sh").read_text(encoding="utf-8")
        for runner in (indirect_runner, host_context_runner, shared_runner):
            self.assertIn('"CC=$runtime_cc"', runner)
            self.assertIn('"LD=ld"', runner)
            self.assertNotIn('"LD=$runtime_cc"', runner)

        self.assertIn('native_build_diagnostics_root="${root}.native-build-diagnostics"', indirect_runner)
        self.assertIn('native-build.command.txt', indirect_runner)
        self.assertIn('native-build.status', indirect_runner)
        self.assertIn('native_build_status=$?', indirect_runner)
        self.assertIn('exit "$native_build_status"', indirect_runner)
        self.assertIn('URP_NATIVE_BUILD_DIAGNOSTICS_ROOT="$native_build_diagnostics_root"', indirect_runner)
        self.assertIn('rehydration_status=$?', indirect_runner)
        self.assertIn('exit "$rehydration_status"', indirect_runner)
        self.assertIn('"${native_build_command[@]}"', indirect_runner)
        self.assertIn('make_args+=("HOST_ADAPTER_CFLAGS=-mno-outline-atomics")', host_context_runner)
        self.assertIn('native_build_dir_relative=build/musl-shared-jump-table', shared_runner)
        self.assertIn('native_build_command=(make -C "$native_root" "${make_args[@]}" shared-jump-table-fixture host-context-image-handoff)', shared_runner)
        self.assertIn('native-build.command.txt', shared_runner)
        self.assertIn('native-build.status', shared_runner)
        self.assertIn('exit "$native_build_status"', shared_runner)
        self.assertIn('--native-build-dir "$native_build_dir_relative"', shared_runner)
        self.assertIn('make_args+=("CC=$runtime_cc" "LD=ld" "HOST_ADAPTER_CFLAGS=-mno-outline-atomics")', shared_runner)
        self.assertIn('shared_checker_args=(--unit "$unit" --selected-function "$function_id" --runtime "$runtime")', shared_runner)
        makefile = (ROOT / "native/urprotect-runtime/Makefile").read_text(encoding="utf-8")
        self.assertIn("HOST_ADAPTER_CFLAGS ?=", makefile)
        adapter_rule = makefile.split("$(BUILD_DIR)/host_adapter.o:", 1)[1].split(
            "$(BUILD_DIR)/host_image_validation.o:", 1
        )[0]
        validation_rule = makefile.split("$(BUILD_DIR)/host_image_validation.o:", 1)[1].split(
            "$(BUILD_DIR)/sha256.o:", 1
        )[0]
        self.assertIn("$(CFLAGS) $(HOST_ADAPTER_CFLAGS) -DURP_HOST_ADAPTER_TEST_DIAGNOSTICS=1", adapter_rule)
        self.assertNotIn("HOST_ADAPTER_CFLAGS", validation_rule)
        self.assertIn("HOST_ADAPTER_CONFIG_STAMP := $(BUILD_DIR)/host_adapter.compile-config", makefile)

    def test_musl_shared_jump_table_runner_retains_and_propagates_stubbed_make_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="musl-shared-jump-table-build-status-") as temporary_directory:
            temporary_root = Path(temporary_directory)
            repository = temporary_root / "repo"
            scripts = repository / "scripts"
            native_root = repository / "native" / "urprotect-runtime"
            stub_bin = temporary_root / "stub-bin"
            scripts.mkdir(parents=True)
            native_root.mkdir(parents=True)
            stub_bin.mkdir()

            isolated_runner = scripts / "run-shared-jump-table-copy-e2e.sh"
            shutil.copy2(ROOT / "scripts/run-shared-jump-table-copy-e2e.sh", isolated_runner)
            isolated_runner.chmod(0o755)

            uname_stub = stub_bin / "uname"
            uname_stub.write_text(
                "#!/bin/sh\n"
                "if [ \"$#\" -eq 1 ] && [ \"$1\" = '-m' ]; then printf 'aarch64\\n'; exit 0; fi\n"
                "exit 98\n",
                encoding="utf-8",
            )
            uname_stub.chmod(0o755)

            compiler_stub = stub_bin / "musl-gcc"
            compiler_invoked = temporary_root / "musl-gcc-was-invoked"
            compiler_stub.write_text(
                "#!/bin/sh\n"
                f": > {shlex.quote(str(compiler_invoked))}\n"
                "exit 97\n",
                encoding="utf-8",
            )
            compiler_stub.chmod(0o755)

            make_stub = stub_bin / "make"
            make_stub.write_text(
                "#!/bin/sh\n"
                "printf 'SHARED_STUB_MAKE_STDOUT\\n'\n"
                "printf 'SHARED_STUB_MAKE_STDERR\\n' >&2\n"
                "exit 23\n",
                encoding="utf-8",
            )
            make_stub.chmod(0o755)

            run_id = "shared-musl-test-run"
            run_attempt = "1"
            upload_parent = repository / ".artifacts" / "indirect-control" / f"musl-{run_id}-{run_attempt}"
            artifact_root = upload_parent / "shared"
            environment = {
                "PATH": os.pathsep.join((str(stub_bin), "/usr/bin", "/bin")),
                "HOME": str(temporary_root),
                "TMPDIR": str(temporary_root),
                "LANG": "C",
                "LC_ALL": "C",
            }
            result = subprocess.run(
                [
                    str(isolated_runner),
                    "--tier",
                    "pr",
                    "--runtime",
                    "musl",
                    "--unit",
                    "runtime.indirect-control.shared-table.musl.host-context-entry",
                    "--artifact-root",
                    str(artifact_root),
                ],
                cwd=repository,
                env=environment,
                capture_output=True,
                timeout=20,
                check=False,
            )

            self.assertEqual(23, result.returncode, result.stderr.decode(errors="replace"))
            self.assertEqual(b"", result.stdout)
            self.assertEqual(b"shared jump-table native fixture/helper build failed with status 23\n", result.stderr)
            self.assertEqual(b"SHARED_STUB_MAKE_STDOUT\n", (artifact_root / "native-build.stdout").read_bytes())
            self.assertEqual(b"SHARED_STUB_MAKE_STDERR\n", (artifact_root / "native-build.stderr").read_bytes())
            self.assertEqual(b"23\n", (artifact_root / "native-build.status").read_bytes())
            self.assertFalse(compiler_invoked.exists(), "the availability-only musl-gcc stub must never execute")

            command_lines = dict(
                line.split("=", 1)
                for line in (artifact_root / "native-build.command.txt").read_text(encoding="utf-8").splitlines()
            )
            expected_native_root = str(native_root.resolve())
            self.assertEqual(expected_native_root, command_lines["cwd"])
            self.assertEqual("musl", command_lines["runtime"])
            argv = shlex.split(command_lines["argv"])
            self.assertEqual("make", argv[0])
            self.assertEqual(["-C", expected_native_root], argv[1:3])
            self.assertIn(f"CC={compiler_stub}", argv)
            self.assertIn("LD=ld", argv)
            self.assertIn("HOST_ADAPTER_CFLAGS=-mno-outline-atomics", argv)
            self.assertIn("BUILD_DIR=build/musl-shared-jump-table", argv)
            self.assertEqual(
                ["shared-jump-table-fixture", "host-context-image-handoff"],
                argv[-2:],
            )
            self.assertTrue(artifact_root.resolve().is_relative_to(upload_parent.resolve()))

    def test_musl_jump_table_runner_retains_and_propagates_stubbed_make_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pr29-musl-build-status-") as temporary_directory:
            temporary_root = Path(temporary_directory)
            repository = temporary_root / "repo"
            scripts = repository / "scripts"
            native_root = repository / "native" / "urprotect-runtime"
            stub_bin = temporary_root / "stub-bin"
            scripts.mkdir(parents=True)
            native_root.mkdir(parents=True)
            stub_bin.mkdir()

            isolated_runner = scripts / "run-indirect-control-e2e.sh"
            shutil.copy2(INDIRECT_RUNNER, isolated_runner)
            isolated_runner.chmod(0o755)

            uname_stub = stub_bin / "uname"
            uname_stub.write_text(
                "#!/bin/sh\n"
                "if [ \"$#\" -eq 1 ] && [ \"$1\" = '-m' ]; then\n"
                "  printf 'aarch64\\n'\n"
                "  exit 0\n"
                "fi\n"
                "exit 98\n",
                encoding="utf-8",
            )
            uname_stub.chmod(0o755)

            compiler_stub = stub_bin / "musl-gcc"
            compiler_invoked = temporary_root / "musl-gcc-was-invoked"
            compiler_stub.write_text(
                "#!/bin/sh\n"
                f": > {shlex.quote(str(compiler_invoked))}\n"
                "exit 97\n",
                encoding="utf-8",
            )
            compiler_stub.chmod(0o755)

            make_stub = stub_bin / "make"
            make_stub.write_text(
                "#!/bin/sh\n"
                "printf 'PR29_STUB_MAKE_STDOUT\\n'\n"
                "printf 'PR29_STUB_MAKE_STDERR\\n' >&2\n"
                "exit 23\n",
                encoding="utf-8",
            )
            make_stub.chmod(0o755)

            run_id = "pr29-test-run"
            run_attempt = "1"
            upload_parent = repository / ".artifacts" / "indirect-control" / f"musl-{run_id}-{run_attempt}"
            artifact_root = upload_parent / "ordinary"
            environment = {
                "PATH": os.pathsep.join((str(stub_bin), "/usr/bin", "/bin")),
                "HOME": str(temporary_root),
                "TMPDIR": str(temporary_root),
                "RUNNER_TEMP": str(temporary_root),
                "GITHUB_RUN_ID": run_id,
                "GITHUB_RUN_ATTEMPT": run_attempt,
                "LANG": "C",
                "LC_ALL": "C",
            }
            result = subprocess.run(
                [
                    str(isolated_runner),
                    "--tier",
                    "pr",
                    "--runtime",
                    "musl",
                    "--unit",
                    "runtime.indirect-control.jump-table.musl.host-context-entry",
                    "--artifact-root",
                    str(artifact_root),
                ],
                cwd=repository,
                env=environment,
                capture_output=True,
                timeout=20,
                check=False,
            )

            self.assertEqual(23, result.returncode, result.stderr.decode(errors="replace"))
            self.assertEqual(b"", result.stdout)
            self.assertEqual(
                b"native fixture build failed at native-build with status 23\n",
                result.stderr,
            )
            self.assertEqual(b"PR29_STUB_MAKE_STDOUT\n", (artifact_root / "native-build.stdout").read_bytes())
            self.assertEqual(b"PR29_STUB_MAKE_STDERR\n", (artifact_root / "native-build.stderr").read_bytes())
            self.assertFalse(compiler_invoked.exists(), "the availability-only musl-gcc stub must never execute")

            diagnostics_root = Path(f"{artifact_root}.native-build-diagnostics")
            status_path = diagnostics_root / "native-build.status"
            command_path = diagnostics_root / "native-build.command.txt"
            self.assertTrue(status_path.is_file())
            self.assertTrue(command_path.is_file())
            self.assertEqual(b"23\n", status_path.read_bytes())
            self.assertEqual(upload_parent, diagnostics_root.parent)
            self.assertTrue(diagnostics_root.resolve().is_relative_to(upload_parent.resolve()))

            command_lines = dict(
                line.split("=", 1)
                for line in command_path.read_text(encoding="utf-8").splitlines()
            )
            expected_native_root = str(native_root.resolve())
            self.assertEqual(expected_native_root, command_lines["cwd"])
            self.assertEqual("musl", command_lines["runtime"])
            argv = shlex.split(command_lines["argv"])
            self.assertEqual("make", argv[0])
            self.assertEqual(["-C", expected_native_root], argv[1:3])
            self.assertIn(f"CC={compiler_stub}", argv)
            self.assertIn("LD=ld", argv)
            self.assertIn("BUILD_DIR=build/musl-indirect-control", argv)
            self.assertEqual(
                [
                    "jump-table-fixture",
                    "jump-table-index-clobber-fixture",
                    "external-jump-table-fixture",
                ],
                argv[-3:],
            )

            workflow = WORKFLOW.read_text(encoding="utf-8")
            self.assertIn(
                ".artifacts/indirect-control/musl-${{ github.run_id }}-${{ github.run_attempt }}/",
                workflow,
            )

    def test_musl_host_context_helper_build_failure_retains_nested_make_and_propagates_status(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pr29-musl-nested-build-") as temporary_directory:
            temporary_root = Path(temporary_directory)
            repository = temporary_root / "repo"
            scripts = repository / "scripts"
            native_root = repository / "native" / "urprotect-runtime"
            stub_bin = temporary_root / "stub-bin"
            scripts.mkdir(parents=True)
            native_root.mkdir(parents=True)
            stub_bin.mkdir()

            isolated_runner = scripts / "run-host-context-rehydration-e2e.sh"
            shutil.copy2(ROOT / "scripts/run-host-context-rehydration-e2e.sh", isolated_runner)
            isolated_runner.chmod(0o755)

            uname_stub = stub_bin / "uname"
            uname_stub.write_text(
                "#!/bin/sh\n"
                "if [ \"$#\" -eq 1 ] && [ \"$1\" = '-m' ]; then printf 'aarch64\n'; exit 0; fi\n"
                "exit 98\n",
                encoding="utf-8",
            )
            uname_stub.chmod(0o755)

            compiler_stub = stub_bin / "musl-gcc"
            compiler_invoked = temporary_root / "musl-gcc-was-invoked"
            compiler_stub.write_text(
                "#!/bin/sh\n"
                f": > {shlex.quote(str(compiler_invoked))}\n"
                "exit 97\n",
                encoding="utf-8",
            )
            compiler_stub.chmod(0o755)

            make_stub = stub_bin / "make"
            make_stub.write_text(
                "#!/bin/sh\n"
                "printf 'PR29_NESTED_MAKE_STDOUT\\n'\n"
                "printf 'PR29_NESTED_MAKE_STDERR\\n' >&2\n"
                "exit 23\n",
                encoding="utf-8",
            )
            make_stub.chmod(0o755)

            upload_parent = repository / ".artifacts" / "indirect-control" / "musl-run"
            artifact_root = upload_parent / "ordinary" / "runtime.indirect-control.jump-table.musl.host-context-entry"
            diagnostics_root = upload_parent / "ordinary.native-build-diagnostics"
            diagnostics_root.mkdir(parents=True)
            environment = {
                "PATH": os.pathsep.join((str(stub_bin), "/usr/bin", "/bin")),
                "HOME": str(temporary_root),
                "TMPDIR": str(temporary_root),
                "RUNNER_TEMP": str(temporary_root),
                "PROTECTED_IMAGE_ARTIFACT_ROOT": str(artifact_root),
                "URP_NATIVE_BUILD_DIAGNOSTICS_ROOT": str(diagnostics_root),
                "LANG": "C",
                "LC_ALL": "C",
            }
            result = subprocess.run(
                [
                    str(isolated_runner),
                    "--tier",
                    "pr",
                    "--runtime",
                    "musl",
                    "--native-build-dir",
                    "build/musl-indirect-control",
                    "--unit",
                    "runtime.indirect-control.jump-table.musl.host-context-entry",
                ],
                cwd=repository,
                env=environment,
                capture_output=True,
                timeout=20,
                check=False,
            )

            self.assertEqual(23, result.returncode, result.stderr.decode(errors="replace"))
            self.assertEqual(b"", result.stdout)
            self.assertEqual(
                b"HostContext native fixture/helper build failed with status 23\n",
                result.stderr,
            )
            self.assertFalse(compiler_invoked.exists(), "the musl-gcc availability stub must not execute")
            self.assertEqual([], list(artifact_root.iterdir()), "failed helper build polluted positive evidence")

            nested_diagnostics = diagnostics_root / "host-context-image-handoff"
            self.assertTrue(nested_diagnostics.resolve().is_relative_to(upload_parent.resolve()))
            self.assertTrue(nested_diagnostics.resolve().is_relative_to(diagnostics_root.resolve()))
            self.assertFalse(nested_diagnostics.resolve().is_relative_to(artifact_root.resolve()))
            self.assertEqual(b"23\n", (nested_diagnostics / "native-build.status").read_bytes())
            self.assertEqual(
                b"PR29_NESTED_MAKE_STDOUT\n",
                (nested_diagnostics / "native-build.stdout").read_bytes(),
            )
            self.assertEqual(
                b"PR29_NESTED_MAKE_STDERR\n",
                (nested_diagnostics / "native-build.stderr").read_bytes(),
            )
            command_lines = dict(
                line.split("=", 1)
                for line in (nested_diagnostics / "native-build.command.txt")
                .read_text(encoding="utf-8")
                .splitlines()
            )
            expected_native_root = str(native_root.resolve())
            self.assertEqual(expected_native_root, command_lines["cwd"])
            self.assertEqual("musl", command_lines["runtime"])
            argv = shlex.split(command_lines["argv"])
            self.assertEqual(
                [
                    "make",
                    "-C",
                    expected_native_root,
                    "BUILD_DIR=build/musl-indirect-control",
                    f"CC={compiler_stub}",
                    "LD=ld",
                    "HOST_ADAPTER_CFLAGS=-mno-outline-atomics",
                    "host-context-entry-fixture",
                    "host-context-image-handoff",
                ],
                argv,
            )

    def test_host_adapter_make_rule_rebuilds_only_when_compile_configuration_changes(self) -> None:
        make = shutil.which("make")
        self.assertIsNotNone(make, "make is required to exercise the native object rule")
        makefile_root = ROOT / "native/urprotect-runtime"
        with tempfile.TemporaryDirectory(prefix="pr29-host-adapter-flags-") as temporary_directory:
            temporary_root = Path(temporary_directory)
            compiler_stub = temporary_root / "cc-capture"
            compiler_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "with pathlib.Path(os.environ['URP_TEST_CC_CAPTURE']).open('a', encoding='utf-8') as capture:\n"
                "    capture.write(json.dumps(args) + '\\n')\n"
                "output = pathlib.Path(args[args.index('-o') + 1])\n"
                "output.parent.mkdir(parents=True, exist_ok=True)\n"
                "output.write_bytes(b'compiler-stub-output')\n",
                encoding="utf-8",
            )
            compiler_stub.chmod(0o755)
            standard_cflags = "-std=c11 -O2 -g0 -Wall -Wextra -Werror -Wshadow -Wconversion -pthread"
            environment = os.environ.copy()
            for key in ("CFLAGS", "HOST_ADAPTER_CFLAGS", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"):
                environment.pop(key, None)

            build_dir = temporary_root / "build-reused-by-default-and-musl"
            capture_path = temporary_root / "compiler-argv.jsonl"
            configurations = (
                ("default", []),
                ("musl", ["HOST_ADAPTER_CFLAGS=-mno-outline-atomics"]),
                ("musl-unchanged", ["HOST_ADAPTER_CFLAGS=-mno-outline-atomics"]),
                ("default-again", []),
            )
            compile_counts = (1, 2, 2, 3)
            config_snapshots: list[bytes] = []
            unchanged_stamp_mtime: int | None = None
            for index, (label, extra_flags) in enumerate(configurations):
                result = subprocess.run(
                    [
                        str(make),
                        "-C",
                        str(makefile_root),
                        f"BUILD_DIR={build_dir}",
                        f"CC={compiler_stub}",
                        f"CFLAGS={standard_cflags}",
                        *extra_flags,
                        str(build_dir / "host_adapter.o"),
                    ],
                    cwd=makefile_root,
                    env={**environment, "URP_TEST_CC_CAPTURE": str(capture_path)},
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(0, result.returncode, f"{label}: {result.stderr.decode(errors='replace')}")
                stamp = build_dir / "host_adapter.compile-config"
                stamp_bytes = stamp.read_bytes()
                config_snapshots.append(stamp_bytes)
                stamp_values = dict(line.split("=", 1) for line in stamp_bytes.decode().splitlines())
                self.assertEqual(str(compiler_stub), stamp_values["CC"])
                self.assertEqual("-Iinclude -I../urprotect-launcher -I../../third_party/miniz", stamp_values["CPPFLAGS"])
                self.assertEqual(standard_cflags, stamp_values["CFLAGS"])
                expected_host_adapter_flags = "-mno-outline-atomics" if label.startswith("musl") else ""
                self.assertEqual(expected_host_adapter_flags, stamp_values["HOST_ADAPTER_CFLAGS"])
                captured = capture_path.read_text(encoding="utf-8").splitlines() if capture_path.exists() else []
                self.assertEqual(compile_counts[index], len(captured), f"{label}: compiler invocation count")
                if label == "musl":
                    unchanged_stamp_mtime = stamp.stat().st_mtime_ns
                elif label == "musl-unchanged":
                    self.assertEqual(unchanged_stamp_mtime, stamp.stat().st_mtime_ns)

            self.assertEqual(config_snapshots[1], config_snapshots[2], "unchanged musl config must keep its provenance stamp")
            self.assertNotEqual(config_snapshots[0], config_snapshots[1])
            self.assertEqual(config_snapshots[0], config_snapshots[3], "returning to default config must restore its stamp content")

            compiler_invocations = [json.loads(line) for line in capture_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(3, len(compiler_invocations))
            cppflags = ["-Iinclude", "-I../urprotect-launcher", "-I../../third_party/miniz"]
            cflags = standard_cflags.split()
            for argv, expected_musl in zip(compiler_invocations, (False, True, False), strict=True):
                self.assertEqual(cppflags, argv[: len(cppflags)])
                self.assertEqual(cflags, argv[len(cppflags) : len(cppflags) + len(cflags)])
                next_flag = len(cppflags) + len(cflags)
                if expected_musl:
                    self.assertEqual("-mno-outline-atomics", argv[next_flag])
                    next_flag += 1
                self.assertEqual("-DURP_HOST_ADAPTER_TEST_DIAGNOSTICS=1", argv[next_flag])
                self.assertEqual(str(build_dir / "host_adapter.o"), argv[argv.index("-o") + 1])

    def test_checker_requires_stage_specific_bindings_and_closed_evidence(self) -> None:
        for marker in (
            "SHA256SUMS is not closed",
            "preHandoffRecordSha256",
            "handoffRecordSha256",
            "native-image.json",
            "target-loader",
            "behavioral-oracle",
            "execveat-at-empty-path",
            "layoutEvidence",
            "relocated-program-header-table",
        ):
            self.assertIn(marker, self.checker)

    def test_real_sample_rehydration_mode_uses_the_locked_runtime_closure(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        for marker in (
            "--real-sample-input",
            "--runtime-root",
            "--baseline-argv-json",
            "--write-bind",
            "--sanitized-real-sample",
            "--source-sha256",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, runner)

    def test_root_mode_baseline_stages_only_the_locked_source_executable(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        for marker in (
            "baseline-runtime",
            "libtls-outer-path-provider.so",
            "--read-bind",
            "--library-path-dir",
            "baseline_runtime_container='/tmp/urp-baseline-runtime'",
            'baseline_exec_argv[0]="$baseline_runtime_container/source-image"',
            '--dropper "$isolation_dropper" --argv0 "$baseline_argv0"',
            'if [[ "${baseline_argv[0]}" == "$real_sample_input" ]]; then',
            'baseline_argv0="${baseline_argv[0]}"',
            'baseline_exec_argv=("${baseline_argv[@]}")',
            "baseline_runtime_bind_args=()",
            "baseline_library_path_args=()",
            'baseline_runtime_bind_args=(--read-bind "$baseline_runtime_root" "$baseline_runtime_container")',
            'baseline_library_path_args=(--library-path-dir "$baseline_runtime_container")',
            '"${baseline_runtime_bind_args[@]}"',
            '"${baseline_library_path_args[@]}"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, runner)
        self.assertNotIn("real-sample baseline argv executable does not match", runner)
        self.assertLess(
            runner.index('baseline_exec_argv=("${baseline_argv[@]}")'),
            runner.index('if [[ "${baseline_argv[0]}" == "$real_sample_input" ]]; then'),
        )
        self.assertLess(
            runner.index('if [[ "${baseline_argv[0]}" == "$real_sample_input" ]]; then'),
            runner.index('baseline_exec_argv[0]="$baseline_runtime_container/source-image"'),
        )
        self.assertEqual(
            runner.count('"${baseline_runtime_bind_args[@]}"'),
            2,
            "baseline and memfd handoff must use the same optional read-only runtime bind",
        )
        self.assertEqual(
            runner.count('"${baseline_library_path_args[@]}"'),
            2,
            "baseline and memfd handoff must use the same optional provider search directory",
        )

    def test_shared_isolation_auto_mode_is_explicit_and_retained_for_both_children(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        checker = CHECKER.read_text(encoding="utf-8")
        self.assertEqual(runner.count("--mode auto"), 2)
        self.assertEqual(runner.count("--require-mode root"), 2)
        self.assertIn("--require-isolation-mode root", runner)
        self.assertIn('"modeSelection": result.get("modeSelection")', runner)
        self.assertIn('handoff-isolation.json', runner)
        self.assertIn("modeSelection", checker)

    def test_root_mode_handoff_reclaims_private_child_outputs_before_copy(self) -> None:
        helper = ROOT / "scripts/reclaim-root-isolated-evidence.py"
        self.assertTrue(helper.is_file(), "root-mode evidence ownership helper is missing")
        runner = RUNNER.read_text(encoding="utf-8")
        reclaim_call = runner.index("reclaim-root-isolated-evidence.py")
        copy_call = runner.index('for evidence_name in handoff.json target.stdout target.stderr')
        self.assertLess(reclaim_call, copy_call)

        sudo = shutil.which("sudo")
        if os.geteuid() != 0 and (sudo is None or subprocess.run(
            [sudo, "-n", "true"], check=False, capture_output=True
        ).returncode != 0):
            self.skipTest("the root ownership integration requires passwordless sudo")
        with tempfile.TemporaryDirectory(prefix="root-isolated-evidence-ownership-") as directory:
            root = Path(directory) / "target-evidence"
            root.mkdir()
            root.chmod(0o733)
            expected = {
                "handoff.json": b'{"status":"passed"}\n',
                "target.stdout": b"TLS:43\n",
                "target.stderr": b"",
            }
            for name, contents in expected.items():
                path = root / name
                path.write_bytes(contents)
                path.chmod(0o600)
                if os.geteuid() == 0:
                    os.chown(path, 65534, 65534)
                else:
                    assert sudo is not None
                    changed = subprocess.run(
                        [sudo, "-n", "chown", "65534:65534", "--", str(path)],
                        check=False,
                        capture_output=True,
                    )
                    self.assertEqual(0, changed.returncode, changed.stderr.decode(errors="replace"))

            completed = subprocess.run(
                [sys.executable, str(helper), "--root", str(root), "--child-uid", "65534", "--child-gid", "65534"],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)
            for name, contents in expected.items():
                path = root / name
                self.assertEqual(contents, path.read_bytes())
                self.assertEqual(os.getuid(), path.stat().st_uid)
                self.assertEqual(os.getgid(), path.stat().st_gid)
                self.assertEqual(0o600, path.stat().st_mode & 0o777)

    def test_required_root_checker_rejects_executed_rootless_handoff(self) -> None:
        previous_evidence_tree = REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE
        self.addCleanup(
            setattr,
            REHYDRATION_PRIVATE_CHECKER,
            "_ACTIVE_EVIDENCE_TREE",
            previous_evidence_tree,
        )
        REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE = None
        with tempfile.TemporaryDirectory(prefix="rehydration-required-root-binding-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            baseline_result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 0,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOT_MODE_SELECTION,
            }
            _write_json(root / "baseline-isolation-result.json", baseline_result)
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "modeSelection": ROOT_MODE_SELECTION,
                "helperStatus": None,
                "targetStatus": 0,
                "targetSignal": None,
                "effectiveStatus": 0,
                "stdoutSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "stderrSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            })
            handoff_result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 67,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            }
            _write_json(root / "handoff-isolation.json", handoff_result)
            _write_json(root / "handoff-command.json", {"exitStatus": 67})

            with self.assertRaisesRegex(SystemExit, "handoff isolation did not use required root mode"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_mode_records(
                    root,
                    required_mode="root",
                    expect_failure=False,
                )

    def test_sanitized_isolation_mode_records_bind_to_both_helper_results(self) -> None:
        previous_evidence_tree = REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE
        self.addCleanup(
            setattr,
            REHYDRATION_PRIVATE_CHECKER,
            "_ACTIVE_EVIDENCE_TREE",
            previous_evidence_tree,
        )
        REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE = None
        with tempfile.TemporaryDirectory(prefix="rehydration-isolation-mode-binding-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            baseline_result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": False,
                "helperStatus": 125,
                "targetStatus": None,
                "readinessSeen": False,
                "outcome": "helper-environment",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            }
            _write_json(root / "baseline-isolation-result.json", baseline_result)
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "helperStatus": 125,
                "targetStatus": None,
                "effectiveStatus": 125,
                "modeSelection": ROOTLESS_MODE_SELECTION,
                "stdoutSha256": "a" * 64,
                "stderrSha256": "b" * 64,
            })
            handoff_result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 0,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            }
            _write_json(root / "handoff-isolation.json", handoff_result)
            _write_json(root / "handoff-command.json", {"exitStatus": 0})

            REHYDRATION_PRIVATE_CHECKER.check_isolation_mode_records(root)

            handoff_result["modeSelection"] = {**ROOTLESS_MODE_SELECTION, "callerEuid": 1001}
            _write_json(root / "handoff-isolation.json", handoff_result)
            with self.assertRaisesRegex(SystemExit, "baseline and handoff isolation mode decisions differ"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_mode_records(root)
            handoff_result["modeSelection"] = ROOTLESS_MODE_SELECTION
            _write_json(root / "handoff-isolation.json", handoff_result)

            baseline = json.loads((root / "baseline-isolation.json").read_text(encoding="utf-8"))
            baseline["modeSelection"] = {
                **ROOTLESS_MODE_SELECTION,
                "callerEuid": 1001,
            }
            _write_json(root / "baseline-isolation.json", baseline)
            with self.assertRaisesRegex(SystemExit, "baseline isolation mode selection differs"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_mode_records(root)

    def test_gnu_bash_ci_protocol_v2_mode_records_are_not_orphaned_diagnostics(self) -> None:
        """Keep the successful Round 10 gnu-bash baseline/handoff records checkable."""
        previous_evidence_tree = REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE
        self.addCleanup(
            setattr,
            REHYDRATION_PRIVATE_CHECKER,
            "_ACTIVE_EVIDENCE_TREE",
            previous_evidence_tree,
        )
        REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE = None
        with tempfile.TemporaryDirectory(prefix="rehydration-gnu-bash-protocol-v2-") as directory:
            root = Path(directory) / "real-sample.gnu-bash"
            root.mkdir()
            baseline_result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 0,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOT_MODE_SELECTION,
            }
            _write_json(root / "baseline-isolation-result.json", baseline_result)
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "modeSelection": ROOT_MODE_SELECTION,
                "helperStatus": None,
                "targetStatus": 0,
                "targetSignal": None,
                "effectiveStatus": 0,
                "stdoutSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "stderrSha256": "949f3a5561f0120221468e025c0993aa070921bcdc9194ebbc53c9b53402a0cd",
            })
            handoff_result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 1,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOT_MODE_SELECTION,
            }
            _write_json(root / "handoff-isolation.json", handoff_result)
            _write_json(root / "handoff-command.json", {
                "schemaVersion": 1,
                "commandId": "real-sample.native-image-handoff",
                "argvTemplate": ["native-image-handoff", "<NATIVE-IMAGE>", "<LOCKED-ARGV>"],
                "exitStatus": 1,
                "stdoutSha256": _sha(b""),
                "stderrSha256": _sha(b""),
            })

            with tempfile.TemporaryDirectory(prefix="rehydration-gnu-bash-process-output-") as output_directory:
                isolation_stdout = Path(output_directory) / "handoff.stdout"
                isolation_stderr = Path(output_directory) / "handoff.stderr"
                isolation_stdout.write_bytes(b"")
                isolation_stderr.write_bytes(b"")
                process_diagnostic = ISOLATION_DIAGNOSTICS_MODULE.retain_handoff_process_failure(
                    root,
                    root / "handoff-isolation.json",
                    isolation_stdout,
                    isolation_stderr,
                )
            assert process_diagnostic is not None
            _write_json(root / "handoff.json", synthetic_unobserved_native_handoff(process_diagnostic["summary"]))

            # The v1 baseline summary and its v2 helper result agree. The
            # nonzero handoff process also has bounded sanitized diagnostics.
            REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)
            REHYDRATION_PRIVATE_CHECKER.check_isolation_mode_records(root)

    def test_real_sample_isolation_helper_failures_keep_their_own_protocol_diagnostics(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        checker = CHECKER.read_text(encoding="utf-8")
        for marker in (
            "rehydration-isolation-diagnostics.py",
            '--side "$side"',
            "baseline \"$work_root/baseline-result.json\"",
            "handoff \"$work_root/handoff-isolation-result.json\"",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, runner)
        self.assertIn("check_isolation_helper_diagnostics", checker)
        self.assertIn("retain_handoff_process_failure", runner)
        self.assertIn("--retain-handoff-process-failure", runner)
        self.assertIn("handoff-process-diagnostic.json", runner)
        self.assertIn('"memfdCreated": None if process_observed else False', runner)
        self.assertIn('"execveatInvoked": None if process_observed else False', runner)

    def test_native_handoff_keeps_nested_target_output_out_of_process_diagnostics(self) -> None:
        handoff = HANDOFF.read_text(encoding="utf-8")
        self.assertIn("dup2(stdout_pipe[1], STDOUT_FILENO)", handoff)
        self.assertIn("dup2(stderr_pipe[1], STDERR_FILENO)", handoff)
        self.assertIn("capture_child_streams(", handoff)
        self.assertIn("drain_stream(&stdout_fd, stdout_file", handoff)
        self.assertIn("drain_stream(&stderr_fd, stderr_file", handoff)

    def test_real_sample_rehydration_uses_the_shared_launch_boundary_dropper(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn('isolation_dropper_source="$repo_root/scripts/isolation-dropper.c"', runner)
        self.assertIn('musl-gcc -static -O2 -s "$isolation_dropper_source" -o "$isolation_dropper"', runner)
        self.assertEqual(runner.count('--dropper "$isolation_dropper"'), 2)

    def test_tls_handoff_stages_files_and_outputs_in_the_bound_tmpfs_directory(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn('target_evidence_root="$work_root/target-evidence"', runner)
        self.assertIn('target_runtime_host="$target_evidence_root/$unit"', runner)
        self.assertIn('target_runtime_bin="/tmp/urprotect-evidence/${unit}"', runner)
        self.assertIn('chmod 0733 "$target_evidence_root"', runner)
        self.assertIn('--write-bind "$target_evidence_root" /tmp/urprotect-evidence', runner)
        self.assertIn('/tmp/urprotect-evidence/handoff.json', runner)
        self.assertIn('/tmp/urprotect-evidence/target.stdout', runner)
        self.assertIn('/tmp/urprotect-evidence/target.stderr', runner)
        self.assertNotIn('"$runtime_root_arg${target_runtime_bin}"', runner)
        self.assertNotIn('/opt/urprotect-e2e/', runner)

    def test_prelaunch_isolation_failure_retains_protocol_and_bwrap_streams(self) -> None:
        previous_evidence_tree = REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE
        self.addCleanup(
            setattr,
            REHYDRATION_PRIVATE_CHECKER,
            "_ACTIVE_EVIDENCE_TREE",
            previous_evidence_tree,
        )
        with tempfile.TemporaryDirectory(prefix="rehydration-isolation-diagnostic-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            _write_json(result_path, {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": False,
                "helperStatus": 125,
                "targetStatus": None,
                "readinessSeen": False,
                "outcome": "helper-environment",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            })
            wrapper_stdout = inputs / "wrapper.stdout"
            wrapper_stdout.write_bytes(b"")
            wrapper_stderr = inputs / "wrapper.stderr"
            wrapper_stderr.write_bytes(b"environment-unavailable: bubblewrap setup failed\n")
            isolation_stdout = inputs / "isolation.stdout"
            isolation_stdout.write_bytes(b"")
            isolation_stderr = inputs / "isolation.stderr"
            isolation_stderr.write_bytes(b"bwrap: Creating new namespace failed: Operation not permitted\n")

            record = ISOLATION_DIAGNOSTICS_MODULE.retain_helper_failure(
                root,
                "handoff",
                result_path,
                wrapper_stdout,
                wrapper_stderr,
                isolation_stdout,
                isolation_stderr,
            )

            self.assertIsNotNone(record)
            assert record is not None
            self.assertEqual("helper-environment", record["outcome"])
            self.assertIs(False, record["attempted"])
            self.assertIsNone(record["targetStatus"])
            self.assertEqual(ROOTLESS_MODE_SELECTION, record["modeSelection"])
            self.assertEqual(
                b"bwrap: Creating new namespace failed: Operation not permitted\n",
                (root / "handoff-isolation.stderr").read_bytes(),
            )
            expected_message = ISOLATION_DIAGNOSTICS_MODULE.describe_helper_failure(record)
            self.assertIn("handoff target was not invoked", expected_message)
            _write_json(root / "handoff-command.json", {
                "exitStatus": record["helperStatus"],
                "stdoutSha256": record["helperStdoutSha256"],
                "stderrSha256": record["helperStderrSha256"],
            })
            _write_json(root / "handoff-isolation.json", json.loads(result_path.read_text(encoding="utf-8")))
            _write_json(root / "handoff.json", {
                "schemaVersion": 1,
                "stage": "native-handoff",
                "status": "failed",
                "diagnostic": expected_message,
                "helperStatus": "not-run",
                "firstFailureStage": "native-handoff",
                "execveatInvoked": False,
                "targetStatus": None,
            })
            def close_manifest() -> None:
                entries = []
                for path in sorted(root.iterdir()):
                    if path.name == "SHA256SUMS":
                        continue
                    entries.append(f"{_sha(path.read_bytes())}  {path.name}\n")
                (root / "SHA256SUMS").write_text("".join(entries), encoding="utf-8")

            close_manifest()
            REHYDRATION_PRIVATE_CHECKER.check_closed_manifest(root)
            REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

            stage_path = root / "handoff.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["diagnostic"] = "native handoff helper returned status 125"
            _write_json(stage_path, stage)
            close_manifest()
            REHYDRATION_PRIVATE_CHECKER.check_closed_manifest(root)
            with self.assertRaisesRegex(SystemExit, "handoff stage diagnostic differs"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

            stage["diagnostic"] = expected_message
            _write_json(stage_path, stage)
            (root / "handoff-isolation.stderr").write_bytes(b"changed\n")
            close_manifest()
            REHYDRATION_PRIVATE_CHECKER.check_closed_manifest(root)
            with self.assertRaisesRegex(SystemExit, "helper diagnostic hash mismatch"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

    def test_baseline_isolation_diagnostic_accepts_runner_copied_matching_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-baseline-isolation-existing-result-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            _write_json(result_path, {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": False,
                "helperStatus": 125,
                "targetStatus": None,
                "readinessSeen": False,
                "outcome": "helper-environment",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            })
            # The runner retains this protocol result before asking the
            # diagnostic writer to add the helper-only sidecar files.
            copied_result_path = root / "baseline-isolation-result.json"
            copied_result_path.write_bytes(result_path.read_bytes())
            helper_stdout = inputs / "helper.stdout"
            helper_stdout.write_bytes(b"")
            helper_stderr = inputs / "helper.stderr"
            helper_stderr.write_bytes(b"environment-unavailable: setup failed\n")
            isolation_stdout = inputs / "isolation.stdout"
            isolation_stdout.write_bytes(b"")
            isolation_stderr = inputs / "isolation.stderr"
            isolation_stderr.write_bytes(b"bwrap: Creating new namespace failed\n")

            record = ISOLATION_DIAGNOSTICS_MODULE.retain_helper_failure(
                root,
                "baseline",
                result_path,
                helper_stdout,
                helper_stderr,
                isolation_stdout,
                isolation_stderr,
            )

            self.assertIsNotNone(record)
            assert record is not None
            self.assertEqual(result_path.read_bytes(), copied_result_path.read_bytes())
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "helperStatus": 125,
                "targetStatus": None,
                "effectiveStatus": 125,
                "modeSelection": ROOTLESS_MODE_SELECTION,
                "stdoutSha256": record["isolationStdoutSha256"],
                "stderrSha256": record["isolationStderrSha256"],
            })
            REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

    def test_baseline_isolation_diagnostic_rejects_conflicting_runner_copy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-baseline-isolation-conflicting-result-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            _write_json(result_path, {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": False,
                "helperStatus": 125,
                "targetStatus": None,
                "readinessSeen": False,
                "outcome": "helper-environment",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            })
            conflicting_copy = root / "baseline-isolation-result.json"
            conflicting_copy.write_bytes(b"different result bytes\n")
            helper_stdout = inputs / "helper.stdout"
            helper_stdout.write_bytes(b"")
            helper_stderr = inputs / "helper.stderr"
            helper_stderr.write_bytes(b"environment-unavailable: setup failed\n")
            isolation_stdout = inputs / "isolation.stdout"
            isolation_stdout.write_bytes(b"")
            isolation_stderr = inputs / "isolation.stderr"
            isolation_stderr.write_bytes(b"bwrap: Creating new namespace failed\n")

            with self.assertRaisesRegex(ValueError, "existing isolation helper result differs"):
                ISOLATION_DIAGNOSTICS_MODULE.retain_helper_failure(
                    root,
                    "baseline",
                    result_path,
                    helper_stdout,
                    helper_stderr,
                    isolation_stdout,
                    isolation_stderr,
                )
            self.assertEqual(b"different result bytes\n", conflicting_copy.read_bytes())

    def test_baseline_isolation_diagnostic_binds_recorded_baseline_status_and_streams(self) -> None:
        previous_evidence_tree = REHYDRATION_PRIVATE_CHECKER._ACTIVE_EVIDENCE_TREE
        self.addCleanup(
            setattr,
            REHYDRATION_PRIVATE_CHECKER,
            "_ACTIVE_EVIDENCE_TREE",
            previous_evidence_tree,
        )
        with tempfile.TemporaryDirectory(prefix="rehydration-baseline-isolation-binding-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            _write_json(result_path, {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": False,
                "helperStatus": 125,
                "targetStatus": None,
                "readinessSeen": False,
                "outcome": "helper-environment",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            })
            helper_stdout = inputs / "helper.stdout"
            helper_stdout.write_bytes(b"")
            helper_stderr = inputs / "helper.stderr"
            helper_stderr.write_bytes(b"environment-unavailable: setup failed\n")
            isolation_stdout = inputs / "isolation.stdout"
            isolation_stdout.write_bytes(b"")
            isolation_stderr = inputs / "isolation.stderr"
            isolation_stderr.write_bytes(b"bwrap: Creating new namespace failed\n")

            record = ISOLATION_DIAGNOSTICS_MODULE.retain_helper_failure(
                root,
                "baseline",
                result_path,
                helper_stdout,
                helper_stderr,
                isolation_stdout,
                isolation_stderr,
            )
            assert record is not None
            (root / "baseline-isolation-result.json").write_bytes(result_path.read_bytes())
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "helperStatus": 125,
                "targetStatus": None,
                "effectiveStatus": 125,
                "modeSelection": ROOTLESS_MODE_SELECTION,
                "stdoutSha256": record["isolationStdoutSha256"],
                "stderrSha256": record["isolationStderrSha256"],
            })
            entries = []
            for path in sorted(root.iterdir()):
                entries.append(f"{_sha(path.read_bytes())}  {path.name}\n")
            (root / "SHA256SUMS").write_text("".join(entries), encoding="utf-8")
            REHYDRATION_PRIVATE_CHECKER.check_closed_manifest(root)
            REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

            baseline = json.loads((root / "baseline-isolation.json").read_text(encoding="utf-8"))
            baseline["effectiveStatus"] = 0
            _write_json(root / "baseline-isolation.json", baseline)
            entries = []
            for path in sorted(root.iterdir()):
                if path.name != "SHA256SUMS":
                    entries.append(f"{_sha(path.read_bytes())}  {path.name}\n")
            (root / "SHA256SUMS").write_text("".join(entries), encoding="utf-8")
            REHYDRATION_PRIVATE_CHECKER.check_closed_manifest(root)
            with self.assertRaisesRegex(SystemExit, "baseline isolation status differs"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

    def test_isolation_helper_diagnostics_never_retain_attempted_target_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-isolation-target-output-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            _write_json(result_path, {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 7,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOTLESS_MODE_SELECTION,
            })
            paths = []
            for name in ("wrapper.stdout", "wrapper.stderr", "isolation.stdout", "isolation.stderr"):
                path = inputs / name
                path.write_bytes(b"possible target output\n")
                paths.append(path)

            record = ISOLATION_DIAGNOSTICS_MODULE.retain_helper_failure(
                root, "handoff", result_path, *paths
            )

            self.assertIsNone(record)
            self.assertEqual([], list(root.iterdir()))

    def test_handoff_process_failure_retains_only_sanitized_post_readiness_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-handoff-process-diagnostic-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            result = {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 1,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOT_MODE_SELECTION,
            }
            _write_json(result_path, result)
            (root / "handoff-isolation.json").write_bytes(result_path.read_bytes())
            _write_json(root / "handoff-command.json", {
                "schemaVersion": 1,
                "commandId": "real-sample.native-image-handoff",
                "argvTemplate": ["native-image-handoff", "<NATIVE-IMAGE>", "<LOCKED-ARGV>"],
                "exitStatus": 1,
                "stdoutSha256": _sha(b""),
                "stderrSha256": _sha(b""),
            })
            isolation_stdout = inputs / "isolation.stdout"
            isolation_stdout.write_bytes(b"")
            isolation_stderr = inputs / "isolation.stderr"
            isolation_stderr.write_bytes(
                b"error while loading shared libraries: /tmp/urprotect-evidence/private/libhelper.so: "
                b"cannot open shared object file\n"
            )

            record = ISOLATION_DIAGNOSTICS_MODULE.retain_handoff_process_failure(
                root, result_path, isolation_stdout, isolation_stderr
            )

            self.assertIsNotNone(record)
            assert record is not None
            self.assertEqual(1, record["exitStatus"])
            self.assertTrue(record["readinessSeen"])
            self.assertEqual(
                "error while loading shared libraries: <path>: cannot open shared object file\n",
                record["sanitizedStderr"],
            )
            self.assertNotIn("/tmp/urprotect-evidence/private", json.dumps(record))
            self.assertFalse((root / "handoff-isolation.stderr").exists())
            rehydration = {"schemaVersion": 1, "stage": "rehydration", "status": "failed"}
            _write_json(root / "rehydration.json", rehydration)
            rehydration_sha256 = _sha((root / "rehydration.json").read_bytes())
            handoff = synthetic_unobserved_native_handoff(record["summary"], rehydration_sha256)
            handoff_path = root / "handoff.json"
            _write_json(handoff_path, handoff)
            REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)
            checked_handoff, checked_native_hash = REHYDRATION_PRIVATE_CHECKER.check_handoff(
                root, rehydration, None, "glibc", False,
            )
            self.assertEqual(handoff, checked_handoff)
            self.assertIsNone(checked_native_hash)

            incomplete_handoff = synthetic_unobserved_native_handoff(record["summary"], rehydration_sha256)
            incomplete_handoff.pop("sealsApplied")
            _write_json(handoff_path, incomplete_handoff)
            with self.assertRaisesRegex(SystemExit, "synthetic handoff record claims unobserved helper or syscall outcomes"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)
            with self.assertRaisesRegex(SystemExit, "synthetic handoff record claims unobserved helper or syscall outcomes"):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(root, rehydration, None, "glibc", False)

            syscall_claims = (
                ("memfdCreated", True),
                ("memfdCreated", False),
                ("fchmodStatus", "passed"),
                ("fsyncStatus", "passed"),
                ("sealsSupported", True),
                ("sealsApplied", True),
                ("sealsApplied", False),
                ("execveatInvoked", True),
                ("execveatInvoked", False),
                ("execveatStatus", "passed"),
                ("targetStatus", 0),
                ("targetSignal", 9),
                ("stdoutBytes", 0),
                ("stdoutTruncated", False),
                ("memfdCreateInvoked", True),
                ("memfdCreateErrno", 0),
                ("memfdExecFlagRequested", True),
                ("legacyMemfdFallback", False),
                ("memfdNoexecScope", 0),
                ("execveatErrno", 0),
                ("execveatFallbackInvoked", True),
                ("execveatFallbackStatus", "passed"),
                ("execveatFallbackErrno", 0),
                ("execveatFallbackPath", "/proc/self/fd/7"),
            )
            for field, claimed_value in syscall_claims:
                with self.subTest(field=field):
                    claimed_handoff = synthetic_unobserved_native_handoff(record["summary"], rehydration_sha256)
                    claimed_handoff[field] = claimed_value
                    _write_json(handoff_path, claimed_handoff)
                    with self.assertRaisesRegex(SystemExit, "synthetic handoff record claims unobserved helper or syscall outcomes"):
                        REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)
                    with self.assertRaisesRegex(SystemExit, "synthetic handoff record claims unobserved helper or syscall outcomes"):
                        REHYDRATION_PRIVATE_CHECKER.check_handoff(
                            root, rehydration, None, "glibc", False,
                        )

            record["sanitizedStderr"] = "tampered diagnostic\n"
            _write_json(root / "handoff-process-diagnostic.json", record)
            with self.assertRaisesRegex(SystemExit, "sanitized stderr diagnostic hash mismatch"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

    def test_handoff_process_diagnostic_does_not_retain_non_failure_target_streams(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-handoff-process-success-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            inputs = Path(directory) / "inputs"
            inputs.mkdir()
            result_path = inputs / "result.json"
            _write_json(result_path, {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 0,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOT_MODE_SELECTION,
            })
            stdout = inputs / "isolation.stdout"
            stdout.write_bytes(b"target output must not be retained\n")
            stderr = inputs / "isolation.stderr"
            stderr.write_bytes(b"")

            record = ISOLATION_DIAGNOSTICS_MODULE.retain_handoff_process_failure(
                root, result_path, stdout, stderr
            )

            self.assertIsNone(record)
            self.assertEqual([], list(root.iterdir()))

    def test_checker_rejects_failed_handoff_process_without_sanitized_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-handoff-process-missing-diagnostic-") as directory:
            root = Path(directory) / "real-sample.unit"
            root.mkdir()
            _write_json(root / "handoff-isolation.json", {
                "schemaVersion": 2,
                "producer": "run-isolated-real-sample.py",
                "attempted": True,
                "helperStatus": None,
                "targetStatus": 1,
                "readinessSeen": True,
                "outcome": "target-exit",
                "modeSelection": ROOT_MODE_SELECTION,
            })

            with self.assertRaisesRegex(SystemExit, "no retained sanitized diagnostic"):
                REHYDRATION_PRIVATE_CHECKER.check_isolation_helper_diagnostics(root)

    def test_real_sample_handoff_retention_does_not_dereference_symlinks(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn(
            'cp --no-dereference -- "$target_evidence_root/$evidence_name" "$artifact_root/$evidence_name"',
            runner,
        )

        with tempfile.TemporaryDirectory(prefix="rehydration-handoff-copy-symlink-") as directory:
            root = Path(directory)
            secret = root / "outside-secret"
            secret.write_text("must not be copied through a link\n", encoding="utf-8")
            source = root / "target.stdout"
            source.symlink_to(secret)
            destination = root / "retained-target.stdout"

            result = subprocess.run(
                ["cp", "--no-dereference", "--", str(source), str(destination)],
                capture_output=True,
                check=False,
            )

            self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
            self.assertTrue(destination.is_symlink())
            self.assertEqual(str(secret), os.readlink(destination))

    def test_producer_v2_stage_reconciles_function_and_pass_coverage(self) -> None:
        unit = "producer-stage-coverage-test"

        def check(stage: dict[str, object]) -> None:
            with tempfile.TemporaryDirectory(prefix="rehydration-producer-stage-") as directory:
                root = Path(directory) / unit
                root.mkdir()
                _write_json(root / "stage.json", stage)
                REHYDRATION_PRIVATE_CHECKER.check_producer(root, unit)

        valid = _producer_stage_v2(unit)
        with tempfile.TemporaryDirectory(prefix="rehydration-producer-stage-valid-") as directory:
            root = Path(directory) / unit
            root.mkdir()
            _write_json(root / "stage.json", valid)
            self.assertEqual("failed", REHYDRATION_PRIVATE_CHECKER.check_producer(root, unit)[0]["status"])

        bad_pass_count = json.loads(json.dumps(valid))
        bad_pass_count["coverage"]["passes"][0]["attemptedFunctionCount"] = 0
        with self.assertRaisesRegex(SystemExit, "coverage"):
            check(bad_pass_count)

        duplicate_identity = json.loads(json.dumps(valid))
        duplicate_function = json.loads(json.dumps(duplicate_identity["functions"][0]))
        duplicate_function["name"] = "other"
        duplicate_identity["functions"].append(duplicate_function)
        duplicate_identity["selectors"].append("name=other")
        duplicate_identity["coverage"].update({
            "requestedFunctionCount": 2,
            "attemptedFunctionCount": 2,
            "skippedFunctionCount": 2,
            "passes": [{
                "pass": "register-permutation",
                "requestedFunctionCount": 2,
                "attemptedFunctionCount": 2,
                "appliedFunctionCount": 0,
            }],
        })
        with self.assertRaisesRegex(SystemExit, "coverage"):
            check(duplicate_identity)

        no_attempt = json.loads(json.dumps(valid))
        no_attempt["functions"][0]["attemptedPasses"] = []
        no_attempt["coverage"]["passes"][0]["attemptedFunctionCount"] = 0
        with self.assertRaisesRegex(SystemExit, "coverage"):
            check(no_attempt)

        missing_resource_plan = json.loads(json.dumps(valid))
        missing_resource_plan["functions"][0].pop("resourcePlan")
        with self.assertRaisesRegex(SystemExit, "coverage"):
            check(missing_resource_plan)

        passed_partial_missing_record = json.loads(json.dumps(valid))
        passed_partial_missing_record["status"] = "passed"
        passed_partial_missing_record["transformationStatus"] = "partial"
        passed_partial_missing_record["transformedFunctionCount"] = 1
        passed_partial_missing_record["functions"] = [{
            "name": "target",
            "table": "symtab",
            "tableIndex": 21,
            "address": 4096,
            "size": 8,
            "attemptedPasses": ["register-permutation"],
            "appliedPasses": ["register-permutation"],
            "disposition": "Transformed",
            "outcome": "ValidatedWithinScope",
            "diagnostics": [],
        }]
        passed_partial_missing_record["coverage"].update({
            "status": "partial",
            "requestedFunctionCount": 2,
            "attemptedFunctionCount": 1,
            "transformedFunctionCount": 1,
            "skippedFunctionCount": 0,
            "passes": [{
                "pass": "register-permutation",
                "requestedFunctionCount": 2,
                "attemptedFunctionCount": 1,
                "appliedFunctionCount": 1,
            }],
        })
        passed_partial_missing_record["selectors"].append("table=symtab, index=21")
        with self.assertRaisesRegex(SystemExit, "coverage"):
            check(passed_partial_missing_record)

        boolean_version = json.loads(json.dumps(valid))
        boolean_version["schemaVersion"] = True
        with self.assertRaises(SystemExit):
            check(boolean_version)

        boolean_count = json.loads(json.dumps(valid))
        boolean_count["coverage"]["requestedFunctionCount"] = True
        with self.assertRaisesRegex(SystemExit, "coverage"):
            check(boolean_count)

    def test_complete_producer_stage_rejects_requested_count_underreported_against_selectors(self) -> None:
        stage = _producer_stage_v2("producer-stage-underreported-test")
        transformed = json.loads(json.dumps(stage["functions"][0]))
        transformed.update({
            "name": "target",
            "tableIndex": 21,
            "disposition": "Transformed",
            "outcome": "ValidatedWithinScope",
            "appliedPasses": ["register-permutation"],
            "diagnostics": [],
        })
        transformed.pop("resourcePlan")
        stage.update({
            "status": "passed",
            "transformationStatus": "passed",
            "transformedFunctionCount": 1,
            "selectors": ["name=target", "table=symtab, index=21"],
            "functions": [transformed],
            "coverage": {
                "status": "complete",
                "requestedFunctionCount": 1,
                "attemptedFunctionCount": 1,
                "transformedFunctionCount": 1,
                "skippedFunctionCount": 0,
                "failedFunctionCount": 0,
                "passes": [{
                    "pass": "register-permutation",
                    "requestedFunctionCount": 1,
                    "attemptedFunctionCount": 1,
                    "appliedFunctionCount": 1,
                }],
            },
        })

        REHYDRATION_PRIVATE_CHECKER.check_producer_stage_v2_coverage(stage)
        stage["selectors"] = ["table=symtab, index=21", "table=symtab, index=23"]
        with self.assertRaisesRegex(SystemExit, "selector identities"):
            REHYDRATION_PRIVATE_CHECKER.check_producer_stage_v2_coverage(stage)

    def test_sanitized_real_sample_requires_source_and_raw_streams_to_be_removed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-sanitized-real-sample-") as directory:
            root = Path(directory)
            (root / "source-image.bin").write_bytes(b"raw-source")
            stream_paths = [
                root / name
                for name in (
                    "baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr",
                    "negative-command.stdout", "negative-command.stderr",
                )
            ]
            for path in stream_paths:
                path.write_bytes(b"")
            with self.assertRaisesRegex(SystemExit, "raw Source Image"):
                REHYDRATION_PRIVATE_CHECKER.validate_sanitized_real_sample_payloads(root)
            (root / "source-image.bin").unlink()
            stream_paths[2].write_bytes(b"raw target output")
            with self.assertRaisesRegex(SystemExit, "raw behavior stream"):
                REHYDRATION_PRIVATE_CHECKER.validate_sanitized_real_sample_payloads(root)
            stream_paths[2].write_bytes(b"")
            REHYDRATION_PRIVATE_CHECKER.validate_sanitized_real_sample_payloads(root)
            stream_paths[4].write_bytes(b"raw rejected-command diagnostic")
            with self.assertRaisesRegex(SystemExit, "raw behavior stream"):
                REHYDRATION_PRIVATE_CHECKER.validate_sanitized_real_sample_payloads(root)

    def test_sanitized_target_loader_binds_hashes_to_handoff_after_stream_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-sanitized-target-loader-") as directory:
            root = Path(directory)
            for name in ("target.stdout", "target.stderr"):
                (root / name).write_bytes(b"")
            native_hash = "d" * 64
            handoff_hash = "e" * 64
            stdout = b"TLS:43\n"
            handoff = {
                "schemaVersion": 3,
                "stage": "native-handoff",
                "status": "passed",
                "loaderId": "kernel.execveat-at-empty-path",
                "targetStatus": 0,
                "targetSignal": None,
                "stdoutBytes": len(stdout),
                "stderrBytes": 0,
            }
            _write_json(root / "target-loader.json", {
                "schemaVersion": 1,
                "stage": "target-loader",
                "status": "passed",
                "loaderId": "kernel.execveat-at-empty-path",
                "nativeImageSha256": native_hash,
                "evidenceSha256": handoff_hash,
                "targetStatus": 0,
                "targetSignal": None,
                "stdoutSha256": _sha(stdout),
                "stderrSha256": _sha(b""),
                "stdoutBytes": len(stdout),
                "stderrBytes": 0,
            })

            with self.assertRaisesRegex(SystemExit, "stdoutSha256 does not bind its retained stream"):
                REHYDRATION_PRIVATE_CHECKER.check_target_loader(
                    root, handoff, handoff_hash, native_hash,
                )
            target_loader = REHYDRATION_PRIVATE_CHECKER.check_target_loader(
                root, handoff, handoff_hash, native_hash, sanitized_streams=True,
            )
            self.assertEqual("passed", target_loader["status"])
            checker_tree = ast.parse(CHECKER.read_text(encoding="utf-8"))
            calls = [
                node for node in ast.walk(checker_tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "check_target_loader"
            ]
            self.assertEqual(1, len(calls))
            arguments = {keyword.arg: ast.unparse(keyword.value) for keyword in calls[0].keywords}
            self.assertEqual("args.sanitized_real_sample", arguments.get("sanitized_streams"))

    def test_native_handoff_records_target_signal_as_a_bound_process_outcome(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-handoff-target-signal-") as directory:
            root = Path(directory)
            for name in ("target.stdout", "target.stderr"):
                (root / name).write_bytes(b"")
            native_hash = "d" * 64
            rehydration_hash = "e" * 64
            _write_json(root / "rehydration.json", {
                "status": "passed",
                "preHandoffRecordSha256": rehydration_hash,
            })
            handoff = {
                "schemaVersion": 3,
                "stage": "native-handoff",
                "status": "passed",
                "helperStatus": "passed",
                "helperExitCode": 0,
                "nativeImageSha256": native_hash,
                "rehydrationRecordSha256": rehydration_hash,
                "loaderId": "kernel.execveat-at-empty-path",
                "memfdCreateInvoked": True,
                "memfdCreateErrno": 0,
                "memfdExecFlagRequested": True,
                "legacyMemfdFallback": False,
                "memfdNoexecScope": 0,
                "memfdCreated": True,
                "fchmodStatus": "passed",
                "fsyncStatus": "passed",
                "sealsSupported": True,
                "sealsApplied": True,
                "execveatInvoked": True,
                "execveatStatus": "passed",
                "execveatErrno": 0,
                "execveatFallbackInvoked": False,
                "execveatFallbackStatus": "not-run",
                "execveatFallbackErrno": None,
                "execveatFallbackPath": None,
                "targetStatus": None,
                "targetSignal": 11,
                "stdoutBytes": 0,
                "stderrBytes": 0,
                "stdoutTruncated": False,
                "stderrTruncated": False,
                "firstFailureStage": None,
                "diagnostic": "",
            }
            _write_json(root / "handoff.json", handoff)

            checked, checked_hash = REHYDRATION_PRIVATE_CHECKER.check_handoff(
                root,
                {"status": "passed", "preHandoffRecordSha256": rehydration_hash},
                native_hash,
                "glibc",
                False,
            )
            self.assertEqual(handoff, checked)
            self.assertEqual(native_hash, checked_hash)

            handoff["targetStatus"] = 139
            _write_json(root / "handoff.json", handoff)
            with self.assertRaisesRegex(SystemExit, "target outcome is malformed"):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(
                    root,
                    {"status": "passed", "preHandoffRecordSha256": rehydration_hash},
                    native_hash,
                    "glibc",
                    False,
                )
            handoff["targetStatus"] = None
            handoff["targetSignal"] = 255
            _write_json(root / "handoff.json", handoff)
            with self.assertRaisesRegex(SystemExit, "target outcome is malformed"):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(
                    root,
                    {"status": "passed", "preHandoffRecordSha256": rehydration_hash},
                    native_hash,
                    "glibc",
                    False,
                )

    def test_sanitized_signal_behavior_record_reconciles_exact_handoff_outcome(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-sanitized-target-signal-") as directory:
            root = Path(directory)
            for name in (
                "baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr",
                "negative-command.stdout", "negative-command.stderr",
            ):
                (root / name).write_bytes(b"")
            source_hash = "a" * 64
            native_hash = "d" * 64
            baseline_stdout = _sha(b"")
            baseline_stderr = _sha(b"")
            target_loader = {
                "status": "passed",
                "targetStatus": None,
                "targetSignal": 11,
                "stdoutSha256": baseline_stdout,
                "stderrSha256": baseline_stderr,
                "stdoutBytes": 0,
                "stderrBytes": 0,
                "nativeImageSha256": native_hash,
            }
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "helperStatus": None,
                "targetStatus": 0,
                "targetSignal": None,
                "effectiveStatus": 0,
                "modeSelection": ROOT_MODE_SELECTION,
                "stdoutSha256": baseline_stdout,
                "stderrSha256": baseline_stderr,
            })
            comparison = {
                "schemaVersion": 2,
                "unitId": "real-sample.htop",
                "oracleId": "fixture.process-outcome-oracle.v2",
                "sourceSha256": source_hash,
                "nativeImageSha256": native_hash,
                "baselineOutcome": {"exitStatus": 0, "signal": None},
                "targetOutcome": {"exitStatus": None, "signal": 11},
                "baselineStdoutSha256": baseline_stdout,
                "targetStdoutSha256": baseline_stdout,
                "baselineStderrSha256": baseline_stderr,
                "targetStderrSha256": baseline_stderr,
                "statusEqual": False,
                "stdoutEqual": True,
                "stderrEqual": True,
            }
            comparison_bytes = (json.dumps(comparison, sort_keys=True, separators=(",", ":")) + "\n").encode()
            (root / "behavior-comparison.json").write_bytes(comparison_bytes)
            oracle = {
                "schemaVersion": 2,
                "stage": "behavioral-oracle",
                "status": "failed",
                "oracleId": "fixture.process-outcome-oracle.v2",
                "sourceSha256": source_hash,
                "nativeImageSha256": native_hash,
                "comparisonSha256": _sha(comparison_bytes),
                "baselineOutcome": comparison["baselineOutcome"],
                "targetOutcome": comparison["targetOutcome"],
                "statusEqual": False,
                "stdoutEqual": True,
                "stderrEqual": True,
                "firstFailureStage": "behavioral-oracle",
            }
            _write_json(root / "behavioral-oracle.json", oracle)

            checked = REHYDRATION_PRIVATE_CHECKER.check_behavior(
                root,
                {"status": "passed", "unitId": "real-sample.htop"},
                target_loader,
                source_hash,
                native_hash,
                sanitized_streams=True,
            )
            self.assertEqual("failed", checked["status"])

            comparison["targetOutcome"] = {"exitStatus": 139, "signal": None}
            comparison_bytes = (json.dumps(comparison, sort_keys=True, separators=(",", ":")) + "\n").encode()
            (root / "behavior-comparison.json").write_bytes(comparison_bytes)
            oracle["comparisonSha256"] = _sha(comparison_bytes)
            oracle["targetOutcome"] = comparison["targetOutcome"]
            _write_json(root / "behavioral-oracle.json", oracle)
            with self.assertRaisesRegex(SystemExit, "signal-aware behavior comparison differs from retained process outcomes"):
                REHYDRATION_PRIVATE_CHECKER.check_behavior(
                    root,
                    {"status": "passed", "unitId": "real-sample.htop"},
                    target_loader,
                    source_hash,
                    native_hash,
                    sanitized_streams=True,
                )

    def test_signal_behavior_producer_retains_a_complete_reconciled_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-signal-behavior-producer-") as directory:
            root = Path(directory) / "real-sample.htop"
            root.mkdir()
            baseline_stdout_bytes = b"baseline output from the locked invocation\n"
            for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr"):
                (root / name).write_bytes(b"")
            (root / "baseline.stdout").write_bytes(baseline_stdout_bytes)
            source_hash = "a" * 64
            native_hash = "d" * 64
            empty_hash = _sha(b"")
            handoff = {
                "schemaVersion": 3,
                "stage": "native-handoff",
                "status": "passed",
                "nativeImageSha256": native_hash,
                "targetStatus": None,
                "targetSignal": 11,
                "stdoutBytes": 0,
                "stderrBytes": 0,
            }
            handoff_path = root / "handoff.json"
            _write_json(handoff_path, handoff)
            _write_json(root / "rehydration.json", {
                "unitId": "real-sample.htop",
                "sourceSha256": source_hash,
            })
            _write_json(root / "baseline-isolation.json", {
                "schemaVersion": 1,
                "targetStatus": 0,
                "targetSignal": None,
                "effectiveStatus": 0,
                "modeSelection": ROOT_MODE_SELECTION,
                "stdoutSha256": _sha(baseline_stdout_bytes),
                "stderrSha256": empty_hash,
            })
            _write_json(root / "target-loader.json", {
                "status": "passed",
                "nativeImageSha256": native_hash,
                "evidenceSha256": _sha(handoff_path.read_bytes()),
                "targetStatus": None,
                "targetSignal": 11,
                "stdoutSha256": empty_hash,
                "stderrSha256": empty_hash,
                "stdoutBytes": 0,
                "stderrBytes": 0,
            })

            oracle = SIGNAL_BEHAVIOR_MODULE.retain_signal_behavior(root, "real-sample.htop")

            self.assertEqual("failed", oracle["status"])
            self.assertEqual({"exitStatus": None, "signal": 11}, oracle["targetOutcome"])
            self.assertEqual("behavioral-oracle", oracle["firstFailureStage"])
            self.assertFalse(oracle["stdoutEqual"])
            self.assertEqual("1\n", (root / "behavior-check.status").read_text(encoding="utf-8"))
            self.assertEqual("", (root / "target.stdout").read_text(encoding="utf-8"))
            self.assertNotIn(baseline_stdout_bytes.decode().strip(), (root / "behavior-comparison.json").read_text(encoding="utf-8"))

            target_loader = json.loads((root / "target-loader.json").read_text(encoding="utf-8"))
            rehydration = json.loads((root / "rehydration.json").read_text(encoding="utf-8"))
            raw_checked = REHYDRATION_PRIVATE_CHECKER.check_behavior(
                root, rehydration, target_loader, source_hash, native_hash, sanitized_streams=False,
            )
            self.assertEqual("failed", raw_checked["status"])

            baseline_record = json.loads((root / "baseline-isolation.json").read_text(encoding="utf-8"))
            baseline_record["targetSignal"] = 11
            _write_json(root / "baseline-isolation.json", baseline_record)
            with self.assertRaisesRegex(SystemExit, "baseline-isolation target outcome is malformed"):
                REHYDRATION_PRIVATE_CHECKER.check_behavior(
                    root, rehydration, target_loader, source_hash, native_hash, sanitized_streams=False,
                )
            baseline_record["targetSignal"] = None
            _write_json(root / "baseline-isolation.json", baseline_record)

            target_loader["targetStatus"] = 0
            target_loader["targetSignal"] = None
            with self.assertRaisesRegex(SystemExit, "requires an observed signal outcome"):
                REHYDRATION_PRIVATE_CHECKER.check_behavior(
                    root, rehydration, target_loader, source_hash, native_hash, sanitized_streams=False,
                )
            target_loader["targetStatus"] = None
            target_loader["targetSignal"] = 11

            target_loader["targetSignal"] = 10
            _write_json(root / "target-loader.json", target_loader)
            with self.assertRaisesRegex(ValueError, "target-loader outcome differs from the native handoff"):
                SIGNAL_BEHAVIOR_MODULE.retain_signal_behavior(root, "real-sample.htop")

    def test_sanitized_behavior_rejects_baseline_claims_unbound_to_isolation_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-baseline-isolation-binding-") as directory:
            root = Path(directory)
            for name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr"):
                (root / name).write_bytes(b"")
            baseline_stdout = "b" * 64
            baseline_stderr = "c" * 64
            target_loader = {
                "status": "passed",
                "stdoutSha256": baseline_stdout,
                "stderrSha256": baseline_stderr,
            }
            comparison = {
                "schemaVersion": 1,
                "unitId": "real-sample.gnu-bash",
                "oracleId": "fixture.process-oracle.v1",
                "sourceSha256": "a" * 64,
                "nativeImageSha256": "d" * 64,
                "baselineStatus": 0,
                "targetStatus": 0,
                "baselineStdoutSha256": baseline_stdout,
                "targetStdoutSha256": baseline_stdout,
                "baselineStderrSha256": baseline_stderr,
                "targetStderrSha256": baseline_stderr,
                "statusEqual": True,
                "stdoutEqual": True,
                "stderrEqual": True,
            }
            comparison_path = root / "behavior-comparison.json"
            comparison_bytes = (json.dumps(comparison, sort_keys=True, separators=(",", ":")) + "\n").encode()
            comparison_path.write_bytes(comparison_bytes)
            (root / "baseline-isolation.json").write_text(json.dumps({
                "schemaVersion": 1,
                "helperStatus": None,
                "targetStatus": 7,
                "targetSignal": None,
                "effectiveStatus": 7,
                "modeSelection": ROOTLESS_MODE_SELECTION,
                "stdoutSha256": "e" * 64,
                "stderrSha256": baseline_stderr,
            }) + "\n", encoding="utf-8")
            (root / "behavioral-oracle.json").write_text(json.dumps({
                "schemaVersion": 1,
                "stage": "behavioral-oracle",
                "status": "passed",
                "oracleId": "fixture.process-oracle.v1",
                "sourceSha256": "a" * 64,
                "nativeImageSha256": "d" * 64,
                "comparisonSha256": _sha(comparison_bytes),
                "baselineStatus": 0,
                "targetStatus": 0,
                "stdoutEqual": True,
                "stderrEqual": True,
            }) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(SystemExit, "baseline-isolation"):
                REHYDRATION_PRIVATE_CHECKER.check_behavior(
                    root,
                    {"status": "passed"},
                    target_loader,
                    "a" * 64,
                    "d" * 64,
                    sanitized_streams=True,
                )

    def test_native_helper_uses_sealed_memfd_and_execveat(self) -> None:
        handoff = HANDOFF.read_text(encoding="utf-8")
        for marker in ("memfd_create", "F_ADD_SEALS", "fsync", "execveat", "AT_EMPTY_PATH"):
            self.assertIn(marker, handoff)

    def test_native_handoff_v2_binds_execveat_errno_for_retained_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-handoff-errno-") as directory:
            root = Path(directory)
            image_hash = "a" * 64
            rehydration_hash = "b" * 64
            rehydration = {
                "status": "passed",
                "preHandoffRecordSha256": rehydration_hash,
            }
            _write_json(root / "rehydration.json", rehydration)
            handoff = {
                "schemaVersion": 2,
                "stage": "native-handoff",
                "status": "failed",
                "helperStatus": "failed",
                "helperExitCode": 67,
                "nativeImageSha256": image_hash,
                "rehydrationRecordSha256": rehydration_hash,
                "loaderId": "kernel.execveat-at-empty-path",
                "memfdCreateInvoked": True,
                "memfdCreateErrno": 0,
                "memfdExecFlagRequested": True,
                "legacyMemfdFallback": False,
                "memfdNoexecScope": 1,
                "memfdCreated": True,
                "fchmodStatus": "passed",
                "fsyncStatus": "passed",
                "sealsSupported": True,
                "sealsApplied": True,
                "execveatInvoked": True,
                "execveatStatus": "failed",
                "execveatErrno": 13,
                "targetStatus": 127,
                "targetSignal": None,
                "stdoutBytes": 0,
                "stderrBytes": 0,
                "stdoutTruncated": False,
                "stderrTruncated": False,
                "firstFailureStage": "native-handoff",
                "diagnostic": "ExecveatFailed",
            }
            handoff_path = root / "handoff.json"
            _write_json(handoff_path, handoff)

            REHYDRATION_PRIVATE_CHECKER.check_handoff(
                root, rehydration, image_hash, "glibc", False,
            )

            handoff["execveatErrno"] = None
            _write_json(handoff_path, handoff)
            with self.assertRaisesRegex(SystemExit, "execveat failure lacks a retained errno"):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(
                    root, rehydration, image_hash, "glibc", False,
                )

    def test_native_handoff_v3_binds_proc_fd_fallback_after_empty_path_eacces(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-handoff-proc-fd-") as directory:
            root = Path(directory)
            image_hash = "a" * 64
            rehydration_hash = "b" * 64
            rehydration = {
                "status": "passed",
                "preHandoffRecordSha256": rehydration_hash,
            }
            _write_json(root / "rehydration.json", rehydration)
            (root / "target.stdout").write_bytes(b"TLS:43\n")
            (root / "target.stderr").write_bytes(b"")
            handoff = {
                "schemaVersion": 3,
                "stage": "native-handoff",
                "status": "passed",
                "helperStatus": "passed",
                "helperExitCode": 0,
                "nativeImageSha256": image_hash,
                "rehydrationRecordSha256": rehydration_hash,
                "loaderId": "kernel.execveat-at-empty-path-with-proc-self-fd-fallback",
                "memfdCreateInvoked": True,
                "memfdCreateErrno": 0,
                "memfdExecFlagRequested": True,
                "legacyMemfdFallback": False,
                "memfdNoexecScope": 0,
                "memfdCreated": True,
                "fchmodStatus": "passed",
                "fsyncStatus": "passed",
                "sealsSupported": True,
                "sealsApplied": True,
                "execveatInvoked": True,
                "execveatStatus": "failed",
                "execveatErrno": 13,
                "execveatFallbackInvoked": True,
                "execveatFallbackStatus": "passed",
                "execveatFallbackErrno": 0,
                "execveatFallbackPath": "/proc/self/fd/7",
                "targetStatus": 43,
                "targetSignal": None,
                "stdoutBytes": 7,
                "stderrBytes": 0,
                "stdoutTruncated": False,
                "stderrTruncated": False,
                "firstFailureStage": None,
                "diagnostic": "",
            }
            handoff_path = root / "handoff.json"
            _write_json(handoff_path, handoff)

            REHYDRATION_PRIVATE_CHECKER.check_handoff(
                root, rehydration, image_hash, "glibc", False,
            )

            handoff["execveatStatus"] = "passed"
            _write_json(handoff_path, handoff)
            with self.assertRaisesRegex(SystemExit, "primary execveat status differs from its errno"):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(
                    root, rehydration, image_hash, "glibc", False,
                )

            handoff["execveatStatus"] = "failed"
            handoff["execveatFallbackPath"] = "/tmp/unbound-image"
            _write_json(handoff_path, handoff)
            with self.assertRaisesRegex(SystemExit, "fallback path must identify the same proc fd"):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(
                    root, rehydration, image_hash, "glibc", False,
                )


class IndirectControlEvidenceTests(unittest.TestCase):
    @staticmethod
    def runtime_elf(
        *,
        interpreter: str | None = None,
        version_marker: bytes | None = None,
        version_string: bytes | None = None,
    ) -> bytes:
        image = bytearray(0x200)
        image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
        struct.pack_into("<HHIQQQIHHHHHH", image, 16, 3, 183, 1, 0, 64, 0, 0, 64, 56, 2 if interpreter else 1, 0, 0, 0)
        struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, 0, 0, len(image), len(image), 0x1000)
        if interpreter is not None:
            encoded = interpreter.encode("ascii") + b"\0"
            struct.pack_into("<IIQQQQQQ", image, 120, 3, 4, 0x180, 0, 0, len(encoded), len(encoded), 1)
            image[0x180 : 0x180 + len(encoded)] = encoded
        if version_marker is not None:
            image[0x100 : 0x100 + len(version_marker)] = version_marker
        if version_string is not None:
            image[0x140 : 0x140 + len(version_string)] = version_string
        return bytes(image)

    def write_bionic_runtime_environment(self, root: Path) -> None:
        manifest = json.loads((ROOT / "fixtures/manifest.json").read_text(encoding="utf-8"))
        host = next(item["host"] for item in manifest["cases"] if item["id"] == "c-termux-bionic-pie")
        package_bytes = (json.dumps(host["compilerPackages"], indent=2, sort_keys=True) + "\n").encode()
        image = host["image"]
        _write_json(root / "bionic-runtime-environment.json", {
            "schemaVersion": 1,
            "case": "c-termux-bionic-pie",
            "status": "validated",
            "execution": "native-arm64-bionic-container",
            "androidRuntime": False,
            "emulation": False,
            "image": image,
            "imageDigest": image.rsplit("@", 1)[-1],
            "termuxSourceCommit": host["sourceCommit"],
            "compilerPackage": host["compilerPackage"],
            "compilerPackages": host["compilerPackages"],
            "packageRepository": host["packageRepository"],
            "packageLockSha256": _sha(package_bytes),
            "linker": "/system/bin/linker64",
            "hostKernel": "6.8.0-test",
            "containerKernel": "6.8.0-test",
            "hostPageSize": 4096,
            "containerPageSize": 4096,
        })

    def write_runtime_identity(self, positive: Path, role: str, image_hash: str, *, runtime: str = "glibc", version_marker: bytes | None = None) -> dict[str, object]:
        identity_root = positive / "runtime-identity" / role
        identity_root.mkdir(parents=True)
        if runtime == "glibc":
            version_marker = b"release version 2.43." if version_marker is None else version_marker
            helper = self.runtime_elf(interpreter="/lib/ld-linux-aarch64.so.1")
            libc = self.runtime_elf(version_marker=version_marker)
            loader = self.runtime_elf()
            libc_path = "/usr/lib/aarch64-linux-gnu/libc.so.6"
            loader_path = "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
            loader_inode = 1003
            maps = (
                "0000000000100000-0000000000101000 r-xp 00000000 08:01 1001 /evidence/host-context-image-handoff\n"
                "0000000000150000-0000000000151000 rw-p 00000000 00:00 0 [heap]\n"
                f"0000000000200000-0000000000201000 r-xp 00000000 08:01 1002 {libc_path}\n"
                f"0000000000300000-0000000000301000 r-xp 00000000 08:01 {loader_inode} {loader_path}\n"
            ).encode("ascii")
            runtime_version = "2.43"
            version_source = "glibc-libc-release-version-marker"
        elif runtime == "musl":
            version_marker = b"Version %s\n" if version_marker is None else version_marker
            helper = self.runtime_elf(interpreter="/lib/ld-musl-aarch64.so.1")
            libc = self.runtime_elf(version_marker=version_marker, version_string=b"1.2.3\0")
            loader = libc
            libc_path = "/lib/aarch64-linux-musl/libc.so"
            loader_path = libc_path
            loader_inode = 1002
            maps = (
                "0000000000100000-0000000000101000 r-xp 00000000 08:01 1001 /evidence/host-context-image-handoff\n"
                "0000000000150000-0000000000151000 rw-p 00000000 00:00 0 [heap]\n"
                f"0000000000200000-0000000000201000 r-xp 00000000 08:01 {loader_inode} {loader_path}\n"
            ).encode("ascii")
            runtime_version = "1.2.3"
            version_source = "musl-reviewed-libc-sha256-pinned-version-marker"
        elif runtime == "bionic":
            helper = self.runtime_elf(interpreter="/system/bin/linker64")
            libc = self.runtime_elf()
            loader = self.runtime_elf()
            libc_path = "/system/lib64/libc.so"
            loader_path = "/system/bin/linker64"
            loader_inode = 1003
            maps = (
                "0000000000100000-0000000000101000 r-xp 00000000 08:01 1001 /evidence/host-context-image-handoff\n"
                "0000000000150000-0000000000151000 rw-p 00000000 00:00 0 [heap]\n"
                f"0000000000200000-0000000000201000 r-xp 00000000 08:01 1002 {libc_path}\n"
                f"0000000000300000-0000000000301000 r-xp 00000000 08:01 {loader_inode} {loader_path}\n"
            ).encode("ascii")
            runtime_version = None
            version_source = "bionic-semantic-version-not-claimed"
        else:
            raise ValueError("unsupported test runtime")
        loader_dev_inode = loader_inode
        for name, data in (("helper.elf", helper), ("libc.elf", libc), ("loader.elf", loader), ("maps.txt", maps)):
            (identity_root / name).write_bytes(data)
        def file_record(name: str, mapped_path: str, inode: int) -> dict[str, object]:
            data = (identity_root / name).read_bytes()
            return {
                "mappedPath": mapped_path,
                "deviceMajor": 8,
                "deviceMinor": 1,
                "inode": inode,
                "size": len(data),
                "sha256": _sha(data),
                "retainedPath": f"runtime-identity/{role}/{name}",
            }
        identity = {
            "schemaVersion": 2 if runtime == "bionic" else 1,
            "runtime": runtime,
            "architecture": "aarch64",
            "role": role,
            "processId": 5000 if role == "source" else 5001,
            "imageSha256": image_hash,
            "runtimeVersion": runtime_version,
            "runtimeVersionSource": version_source,
            **({
                "runtimeFingerprint": {
                    "kind": "mapped-libc-and-loader-sha256",
                    "libcSha256": _sha(libc),
                    "loaderSha256": _sha(loader),
                },
                "runtimeEnvironment": {"kernelRelease": "6.8.0-test", "pageSize": 4096},
            } if runtime == "bionic" else {}),
            "interpreter": {
                "declaredPath": (
                    "/lib/ld-linux-aarch64.so.1" if runtime == "glibc"
                    else "/lib/ld-musl-aarch64.so.1" if runtime == "musl"
                    else "/system/bin/linker64"
                ),
                "resolvedPath": loader_path,
                "deviceMajor": 8,
                "deviceMinor": 1,
                "inode": loader_dev_inode,
            },
            "maps": {
                "retainedPath": f"runtime-identity/{role}/maps.txt",
                "sha256": _sha(maps),
            },
            "helper": file_record("helper.elf", "/evidence/host-context-image-handoff", 1001),
            "libc": file_record("libc.elf", libc_path, 1002),
            "loader": file_record("loader.elf", loader_path, loader_dev_inode),
        }
        identity_path = identity_root / "identity.json"
        _write_json(identity_path, identity)
        return {
            "schemaVersion": 2 if runtime == "bionic" else 1,
            "path": f"runtime-identity/{role}/identity.json",
            "sha256": _sha(identity_path.read_bytes()),
        }

    def set_runtime_pt_load_layout(
        self,
        positive: Path,
        role: str,
        loads: tuple[tuple[int, int, int, int, int], ...],
        maps: tuple[tuple[int, int, int, str], ...],
        *,
        file_pages: int = 3,
    ) -> None:
        identity_path = positive / "runtime-identity" / role / "identity.json"
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        libc_record = identity["libc"]
        libc_path = positive / libc_record["retainedPath"]
        old_image = libc_path.read_bytes()
        page_size = os.sysconf("SC_PAGE_SIZE")
        image = bytearray(file_pages * page_size)
        image[: min(len(old_image), len(image))] = old_image[: min(len(old_image), len(image))]
        phoff = struct.unpack_from("<Q", image, 32)[0]
        phentsize = struct.unpack_from("<H", image, 54)[0]
        if phentsize != 56 or phoff + len(loads) * phentsize > len(image):
            raise AssertionError("synthetic runtime ELF has no bounded PT_LOAD header storage")
        struct.pack_into("<H", image, 56, len(loads))
        for index, (file_offset, virtual_address, file_size, memory_size, flags) in enumerate(loads):
            alignment = page_size if file_offset % page_size == virtual_address % page_size else 1
            struct.pack_into(
                "<IIQQQQQQ",
                image,
                phoff + index * phentsize,
                1,
                flags,
                file_offset,
                virtual_address,
                virtual_address,
                file_size,
                memory_size,
                alignment,
            )
        libc_path.write_bytes(image)
        libc_record["size"] = len(image)
        libc_record["sha256"] = _sha(image)

        if identity["runtime"] == "musl":
            loader_record = identity["loader"]
            loader_path = positive / loader_record["retainedPath"]
            loader_path.write_bytes(image)
            loader_record["size"] = len(image)
            loader_record["sha256"] = _sha(image)

        maps_path = positive / identity["maps"]["retainedPath"]
        retained_maps = maps_path.read_text(encoding="ascii").splitlines()
        mapped_path = libc_record["mappedPath"]
        major, minor, inode = libc_record["deviceMajor"], libc_record["deviceMinor"], libc_record["inode"]
        other_maps = []
        for line in retained_maps:
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[3:5] == [f"{major:02x}:{minor:02x}", str(inode)] and fields[5] == mapped_path:
                continue
            other_maps.append(line)
        retained_maps = other_maps
        for virtual_page, file_page, page_count, permissions in maps:
            map_start = 0x200000 + virtual_page * page_size
            map_end = map_start + page_count * page_size
            file_offset = file_page * page_size
            retained_maps.append(
                f"{map_start:016x}-{map_end:016x} {permissions} {file_offset:08x} "
                f"{major:02x}:{minor:02x} {inode} {mapped_path}"
            )
        retained_maps.sort(key=lambda line: int(line.split("-", 1)[0], 16))
        maps_bytes = ("\n".join(retained_maps) + "\n").encode("ascii")
        maps_path.write_bytes(maps_bytes)
        identity["maps"]["sha256"] = _sha(maps_bytes)
        _write_json(identity_path, identity)

    def refresh_runtime_identity(self, positive: Path, role: str) -> None:
        identity_path = positive / "runtime-identity" / role / "identity.json"
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        handoff_name = "source-handoff.json" if role == "source" else "handoff.json"
        handoff_path = positive / handoff_name
        handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
        image_name = "source-image.bin" if role == "source" else "native-image.bin"
        image_hash = _sha((positive / image_name).read_bytes())
        identity["imageSha256"] = image_hash
        handoff["nativeImageSha256"] = image_hash
        _write_json(identity_path, identity)
        handoff["runtimeIdentity"]["sha256"] = _sha(identity_path.read_bytes())
        _write_json(handoff_path, handoff)
        behavior_path = positive / "jump-table-behavior.json"
        if behavior_path.is_file():
            behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
            behavior["sourceHandoffSha256" if role == "source" else "targetHandoffSha256"] = _sha(handoff_path.read_bytes())
            _write_json(behavior_path, behavior)

    def reject_runtime_identity_mutation(
        self, mutate, *, role: str = "target", runtime: str = "glibc"
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="indirect-control-runtime-identity-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source, runtime=runtime)
            root = self.copy_evidence(source, Path(directory))
            unit = INDIRECT_UNIT if runtime == "glibc" else INDIRECT_UNIT.replace("glibc", runtime)
            positive = root / unit
            mutate(positive, role)
            self.refresh_runtime_identity(positive, role)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root, runtime=runtime)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertNotIn("SHA256SUMS", result.stderr)
            return result

    def create_evidence(self, root: Path, *, runtime: str = "glibc") -> None:
        unit = INDIRECT_UNIT if runtime == "glibc" else INDIRECT_UNIT.replace("glibc", runtime)
        positive = root / unit
        positive.mkdir(parents=True)
        if runtime == "bionic":
            self.write_bionic_runtime_environment(positive)
        source = _jump_table_elf(transformed=False)
        protected = b"protected operation image"
        native = _jump_table_elf(transformed=True)
        for name, data in (
            ("source-image.bin", source),
            ("protected-image.bin", protected),
            ("native-image.bin", native),
        ):
            (positive / name).write_bytes(data)
        source_hash = _sha(source)
        protected_hash = _sha(protected)
        native_hash = _sha(native)
        streams = {
            "baseline.stdout": b"",
            "baseline.stderr": b"",
            "target.stdout": b"",
            "target.stderr": b"",
        }
        for name, data in streams.items():
            (positive / name).write_bytes(data)
        source_handoff = {
            "schemaVersion": 1,
            "stage": "host-context-handoff",
            "status": "passed",
            "loaderId": "host-context.sealed-memfd.dlopen",
            "nativeImageSha256": source_hash,
            "entrySymbol": "urp_entry",
            "entryStatus": 91,
            "processStatus": 91,
            "releaseStatus": "passed",
            "releaseOrder": "entry-dispatch-before-release-image",
            "firstFailureStage": None,
        }
        source_handoff["runtimeIdentity"] = self.write_runtime_identity(positive, "source", source_hash, runtime=runtime)
        target_handoff = {**source_handoff, "nativeImageSha256": native_hash}
        target_handoff["runtimeIdentity"] = self.write_runtime_identity(positive, "target", native_hash, runtime=runtime)
        _write_json(positive / "source-handoff.json", source_handoff)
        _write_json(positive / "handoff.json", target_handoff)
        code_output_range = {
            "fileOffset": {"value": 0x600},
            "hasVirtualAddress": True,
            "size": 0x100,
            "virtualAddress": {"value": 0x3000},
        }
        table_output_range = {
            "fileOffset": {"value": 0x700},
            "hasVirtualAddress": True,
            "size": 16,
            "virtualAddress": {"value": 0x4000},
        }
        source_table_range = {
            "fileOffset": {"value": 0x400},
            "hasVirtualAddress": True,
            "virtualAddress": {"value": 0x2000},
            "size": 16,
        }
        edits = [
            {"offset": {"value": 0x700 + index * 4}, "bytes": base64.b64encode(target.to_bytes(4, "little", signed=True)).decode(), "kind": 8}
            for index, target in enumerate((0, 8, 16, 24))
        ]
        table_identity = "0x2000:4:0:3"
        target_bindings = [
            {
                "tableIdentity": {"kind": 5, "value": table_identity},
                "sourceTableRange": source_table_range,
                "entryIdentity": {"kind": 6, "value": f"{table_identity}:{index}"},
                "targetIdentity": {"kind": 1, "value": f"0x{target:X}"},
                "targetBaseIdentity": {"kind": 1, "value": "0x1028"},
                "entryIndex": index,
                "sourceEntryRange": {
                    "fileOffset": {"value": 0x400 + index * 4},
                    "virtualAddress": {"value": 0x2000 + index * 4},
                    "size": 4,
                },
                "outputEntryRange": {
                    "fileOffset": {"value": 0x700 + index * 4},
                    "virtualAddress": {"value": 0x4000 + index * 4},
                    "size": 4,
                },
                "sourceTargetAddress": {"value": target},
                "outputTargetAddress": {"value": 0x3028 + index * 8},
                "sourceTargetBaseAddress": {"value": 0x1028},
                "outputTargetBaseAddress": {"value": 0x3028},
                "entryWidth": 4,
                "isSigned": True,
                "scale": 1,
                "addend": 0,
                "sourceEncodedValue": index * 8,
                "outputEncodedValue": index * 8,
            }
            for index, target in enumerate((0x1028, 0x1030, 0x1038, 0x1040))
        ]
        source_table_producers = [
            {"instructionAddress": 0x1010, "kind": 1},
            {"instructionAddress": 0x1014, "kind": 2},
        ]
        table_clone = {
            "tableIdentity": {"kind": 5, "value": table_identity},
            "sourceTableRange": source_table_range,
            "requestedOutputRange": table_output_range,
            "outputRange": table_output_range,
            "permissions": 4,
            "ownership": 0,
            "rewritePolicy": 1,
            "tableReferenceProducers": source_table_producers,
            "ownerReferences": [],
            "ownerInventoryComplete": False,
        }
        layout = {
            "schemaVersion": 3,
            "sourceSha256": source_hash,
            "outputSha256": native_hash,
            "jumpTableEdits": edits,
            "jumpTableTargetBindings": target_bindings,
            "jumpTableClones": [table_clone],
            "addressMap": [
                {
                    "identity": "region:1",
                    "sourceIdentity": "region:1",
                    "sourceRange": {
                        "fileOffset": {"value": 0x200},
                        "hasVirtualAddress": True,
                        "size": 0x100,
                        "virtualAddress": {"value": 0x1000},
                    },
                    "outputRange": code_output_range,
                },
                {
                    "identity": table_identity,
                    "sourceIdentity": table_identity,
                    "sourceRange": source_table_range,
                    "outputRange": table_output_range,
                },
            ],
            "placements": [
                {
                    "identity": "region:1",
                    "sourceIdentity": "region:1",
                    "range": code_output_range,
                },
            ],
        }
        _write_json(
            positive / "rehydration.json",
            {
                "schemaVersion": 1,
                "stage": "rehydration",
                "status": "passed",
                "unitId": unit,
                "profile": "host-context-entry",
                "entrySymbol": "urp_entry",
                "sourceSha256": source_hash,
                "protectedImageSha256": protected_hash,
                "nativeImageSha256": native_hash,
                "nativeImageSize": len(native),
                "layoutEvidence": layout,
            },
        )
        target_addresses = [0x1028 + index * 8 for index in range(4)]
        symbols = [
            "Symbol table '.dynsym' contains 8 entries:",
            "   Num:    Value          Size Type    Bind   Vis      Ndx Name",
            "     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND ",
            f"     1: {target_addresses[1]:016x}     0 NOTYPE  GLOBAL DEFAULT    1 urp_jump_table_case1",
            "     2: 0000000000001000   124 FUNC    GLOBAL DEFAULT    1 urp_entry",
            f"     3: {target_addresses[2]:016x}     0 NOTYPE  GLOBAL DEFAULT    1 urp_jump_table_case2",
            "     4: 0000000000002000     0 NOTYPE  GLOBAL DEFAULT    2 urp_jump_table",
            f"     5: {target_addresses[3]:016x}     0 NOTYPE  GLOBAL DEFAULT    1 urp_jump_table_case3",
            f"     6: {target_addresses[0]:016x}     0 NOTYPE  GLOBAL DEFAULT    1 urp_jump_table_case0",
            "     7: 000000000000107c     4 FUNC    GLOBAL DEFAULT    1 urp_jump_table_outside_closure",
            "",
            "Symbol table '.symtab' contains 0 entries:",
        ]
        (positive / "source-readelf.txt").write_text("\n".join(symbols) + "\n", encoding="utf-8")
        case_results = [17, 103, -7, 91]
        trace = 0
        for result in case_results:
            trace = ((trace << 8) | (result & 0xff)) & 0xffffffff
        behavior = {
            "schemaVersion": 2,
            "unitId": unit,
            "selectedFunction": "dynsym:2",
            "sourceSha256": source_hash,
            "protectedSha256": protected_hash,
            "nativeSha256": native_hash,
            "sourceHandoffSha256": _sha((positive / "source-handoff.json").read_bytes()),
            "targetHandoffSha256": _sha((positive / "handoff.json").read_bytes()),
            "baselineStatus": 91,
            "transformedStatus": 91,
            "baselineEntryStatus": 91,
            "transformedEntryStatus": 91,
            "baselineStdoutSha256": _sha(streams["baseline.stdout"]),
            "baselineStderrSha256": _sha(streams["baseline.stderr"]),
            "transformedStdoutSha256": _sha(streams["target.stdout"]),
            "transformedStderrSha256": _sha(streams["target.stderr"]),
            "statusEqual": True,
            "stdoutEqual": True,
            "stderrEqual": True,
            "jumpTableEditCount": 4,
            "addressMapBindings": 2,
            "targetResolutionMode": "bounded-relative-table",
            "targetSelectionFacts": {
                "caseIndices": [0, 1, 2, 3],
                "caseResults": case_results,
                "caseTargetSymbols": [f"urp_jump_table_case{index}" for index in range(4)],
                "sourceTargetAddresses": target_addresses,
                "rewrittenTargetOffsets": [0, 8, 16, 24],
                "expectedTraceValue": f"0x{trace:08x}",
                "traceAcceptanceEntryStatus": 91,
                "observation": "urp_entry returns 91 only after the in-function 0,1,2,3 table walk matches all four exact result bytes",
            },
            "firstFailureStage": None,
        }
        _write_json(positive / "jump-table-behavior.json", behavior)
        _write_json(
            positive / "stage.json",
            {
                "schemaVersion": 1,
                "stage": "protected-image-producer",
                "status": "passed",
                "unitId": unit,
                "profile": "host-context-entry",
            },
        )
        _write_json(
            positive / "native-image.json",
            {
                "schemaVersion": 1,
                "stage": "native-image",
                "status": "passed",
                "unitId": unit,
                "artifactRole": "native-image",
                "profile": "host-context-entry",
                "entrySymbol": "urp_entry",
                "sourceSha256": source_hash,
                "nativeImageSha256": native_hash,
                "nativeImageSize": len(native),
            },
        )

        for negative_name, message in INDIRECT_NEGATIVES.items():
            negative = root / negative_name
            negative.mkdir(parents=True)
            if negative_name == "negative-external-table":
                input_bytes = None
                source_bytes = bytearray(_external_jump_table_elf())
            else:
                input_bytes = _jump_table_elf(transformed=False)
                source_bytes = bytearray(input_bytes)
            mutation = None
            mutation_kinds = {
                "negative-malformed-table": "out-of-closure-executable-target",
                "negative-out-of-range-target": "outside-executable-load-range",
            }
            if negative_name in mutation_kinds:
                encoded_value = 0x54 if negative_name == "negative-malformed-table" else 0x7FFFFFE0
                struct.pack_into("<i", source_bytes, 0x400, encoded_value)
                assert input_bytes is not None
                (negative / "input-image.bin").write_bytes(input_bytes)
                computed_target = 0x1028 + encoded_value
                mutation = {
                    "schemaVersion": 1,
                    "mutationKind": mutation_kinds[negative_name],
                    "inputSha256": _sha(input_bytes),
                    "sourceSha256": _sha(bytes(source_bytes)),
                    "tableSymbol": "urp_jump_table",
                    "tableAddress": 0x2000,
                    "tableFileOffset": 0x400,
                    "tableSize": 16,
                    "entryIndex": 0,
                    "entryAddress": 0x2000,
                    "entryFileOffset": 0x400,
                    "entryWidth": 4,
                    "isSigned": True,
                    "targetBaseSymbol": "urp_jump_table_case0",
                    "targetBaseAddress": 0x1028,
                    "originalEncodedValue": 0,
                    "mutatedEncodedValue": encoded_value,
                    "computedTargetAddress": computed_target,
                    "targetSymbol": "urp_jump_table_outside_closure"
                    if negative_name == "negative-malformed-table"
                    else None,
                }
                _write_json(negative / "mutation.json", mutation)
            negative_source = bytes(source_bytes)
            (negative / "source-image.bin").write_bytes(negative_source)
            if negative_name == "negative-external-table":
                inspection = subprocess.run(
                    [
                        sys.executable,
                        str(INDIRECT_CHECKER),
                        "--inspect-external-table",
                        str(negative / "source-image.bin"),
                        "--selected-function",
                        "dynsym:2",
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if inspection.returncode != 0:
                    raise AssertionError(inspection.stderr)
                (negative / "external-table-facts.json").write_text(inspection.stdout, encoding="utf-8")
            diagnostic = {
                "severity": "Error",
                "code": "IndirectTargetUnresolved",
                "message": message,
                "offset": 64,
            }
            negative_unit = f"{unit}.{negative_name}"
            stage = {
                "schemaVersion": 1,
                "stage": "protected-image-producer",
                "status": "failed",
                "unitId": negative_unit,
                "sourceSha256": _sha(negative_source),
                "publicationComplete": False,
                "transformationStatus": "failed",
                "firstFailureStage": "protected-image-producer",
                "diagnostics": [diagnostic],
            }
            _write_json(negative / "stage.json", stage)
            _write_json(
                negative / "producer.stdout",
                {"schemaVersion": 1, "success": False, "stage": stage, "diagnostics": [diagnostic]},
            )
            (negative / "producer.stderr").write_bytes(b"")
            (negative / "producer-exit-status.txt").write_text("4\n", encoding="ascii")
            selected_function = "dynsym:2"
            producer_assembly = ROOT / "src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll"
            argv = [
                "dotnet", str(producer_assembly), "protect-image", str(negative / "source-image.bin"),
                "--artifact", str(negative / "protected-image.bin"),
                "--role", str(negative / "protected-image.json"),
                "--manifest", str(negative / "producer-manifest.txt"),
                "--stage", str(negative / "stage.json"),
                "--unit", negative_unit,
                "--profile", "host-context-entry",
                "--producer-id", f"gcc-aarch64-jump-table-{negative_name}",
                "--rehydrator", "urprotect.rehydrator.v1",
                "--source-sha256", _sha(negative_source),
                "--function-id", selected_function,
                "--pass", "control-flow-flattening", "--json", "-",
            ]
            _write_json(
                negative / "producer-command.json",
                {
                    "schemaVersion": 1,
                    "workingDirectory": str(ROOT),
                    "sourceSha256": _sha(negative_source),
                    "selectedFunction": selected_function,
                    "unitId": negative_unit,
                    "argv": argv,
                },
            )
            result_record = {
                "schemaVersion": 1,
                "unitId": negative_unit,
                "status": "passed",
                "producerExitStatus": 4,
                "producerStdoutSha256": _sha((negative / "producer.stdout").read_bytes()),
                "producerStderrSha256": _sha(b""),
                "producerCommandSha256": _sha((negative / "producer-command.json").read_bytes()),
                "sourceSha256": _sha(negative_source),
                "protectedImagePublished": False,
                "nativeImagePublished": False,
                "loaderInvoked": False,
                "expectedDiagnosticFamily": "IndirectTargetUnresolved",
                "expectedDiagnosticMessage": message,
                "firstFailureStage": "protected-image-producer",
            }
            if mutation is not None:
                assert input_bytes is not None
                result_record["inputSourceSha256"] = _sha(input_bytes)
                result_record["mutationSha256"] = _sha((negative / "mutation.json").read_bytes())
            if negative_name == "negative-external-table":
                result_record["externalTableFactsSha256"] = _sha((negative / "external-table-facts.json").read_bytes())
            _write_json(negative / "negative-result.json", result_record)
        _refresh_indirect_manifest(root)

    def refresh_native_image_bindings(self, positive: Path) -> None:
        native_path = positive / "native-image.bin"
        native = native_path.read_bytes()
        native_hash = _sha(native)
        rehydration_path = positive / "rehydration.json"
        rehydration = json.loads(rehydration_path.read_text(encoding="utf-8"))
        rehydration["nativeImageSha256"] = native_hash
        rehydration["nativeImageSize"] = len(native)
        rehydration["layoutEvidence"]["outputSha256"] = native_hash
        _write_json(rehydration_path, rehydration)
        handoff_path = positive / "handoff.json"
        handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
        handoff["nativeImageSha256"] = native_hash
        _write_json(handoff_path, handoff)
        native_metadata_path = positive / "native-image.json"
        native_metadata = json.loads(native_metadata_path.read_text(encoding="utf-8"))
        native_metadata["nativeImageSha256"] = native_hash
        native_metadata["nativeImageSize"] = len(native)
        _write_json(native_metadata_path, native_metadata)
        behavior_path = positive / "jump-table-behavior.json"
        behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
        behavior["nativeSha256"] = native_hash
        behavior["targetHandoffSha256"] = _sha(handoff_path.read_bytes())
        _write_json(behavior_path, behavior)
        self.refresh_runtime_identity(positive, "target")

    def add_native_load_alias(
        self,
        positive: Path,
        virtual_address: int,
        file_offset: int,
        size: int,
        flags: int,
        *,
        partial: bool,
    ) -> None:
        if partial:
            virtual_address += size - 1
            file_offset += size - 1
            size = 1
        image_path = positive / "native-image.bin"
        image = bytearray(image_path.read_bytes())
        phoff = struct.unpack_from("<Q", image, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", image, 54)
        if phentsize != 56:
            raise AssertionError("unexpected synthetic ELF program-header size")
        previous_headers = bytes(image[phoff:phoff + phentsize * phnum])
        relocated_phoff = len(image)
        image.extend(previous_headers)
        image.extend(struct.pack(
            "<IIQQQQQQ", 1, flags, file_offset, virtual_address, virtual_address, size, size, 1
        ))
        struct.pack_into("<Q", image, 32, relocated_phoff)
        struct.pack_into("<H", image, 56, phnum + 1)
        image_path.write_bytes(image)

    def run_checker(
        self,
        root: Path,
        *,
        runtime: str = "glibc",
        require_runtime_identity: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(INDIRECT_CHECKER),
            str(root),
            "--tier",
            "pr",
            "--unit",
            INDIRECT_UNIT if runtime == "glibc" else INDIRECT_UNIT.replace("glibc", runtime),
            "--runtime",
            runtime,
        ]
        if require_runtime_identity:
            command.append("--require-runtime-identity")
        return subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def copy_evidence(self, source: Path, parent: Path) -> Path:
        copied = parent / "copy"
        shutil.copytree(source, copied)
        return copied

    def reject_refreshed_mutation(self, mutate) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="indirect-control-target-binding-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            mutate(positive)
            self.refresh_runtime_identity(positive, "source")
            self.refresh_runtime_identity(positive, "target")
            _refresh_indirect_manifest(root)
            return self.run_checker(root)

    def reject_refreshed_negative_mutation(
        self,
        negative_name: str,
        mutate,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="indirect-control-negative-tamper-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            mutate(root / negative_name)
            _refresh_indirect_manifest(root)
            return self.run_checker(root)

    def reject_refreshed_external_fact_mutation(self, mutate) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="indirect-control-external-owner-tamper-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            negative = root / "negative-external-table"
            facts_path = negative / "external-table-facts.json"
            facts = json.loads(facts_path.read_text(encoding="utf-8"))
            mutate(facts)
            _write_json(facts_path, facts)
            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["externalTableFactsSha256"] = _sha(facts_path.read_bytes())
            _write_json(result_path, result)
            _refresh_indirect_manifest(root)
            return self.run_checker(root)

    def _single_file_snapshot(self, root: Path, data: bytes, relative: str = "source-image.bin"):
        root.mkdir()
        (root / relative).write_bytes(data)
        (root / "SHA256SUMS").write_text(
            f"{_sha(data)}  {relative}\n", encoding="ascii"
        )
        return INDIRECT_PRIVATE_CHECKER.EvidenceRootSnapshot(root)

    def test_private_checker_count_bounds_accept_exact_empty_entries_and_reject_plus_one_before_file_open(self) -> None:
        open_calls: list[tuple[object, int]] = []
        original_open = os.open

        def tracked_open(path, flags, *args, **kwargs):
            open_calls.append((path, flags))
            return original_open(path, flags, *args, **kwargs)

        with tempfile.TemporaryDirectory(prefix="indirect-control-empty-count-bounds-") as directory:
            exact_root = Path(directory) / "exact"
            exact_root.mkdir()
            (exact_root / "empty-a").write_bytes(b"")
            (exact_root / "empty-b").write_bytes(b"")
            (exact_root / "one-dir").mkdir()
            with mock.patch.object(INDIRECT_PRIVATE_CHECKER.os, "open", side_effect=tracked_open):
                exact = INDIRECT_PRIVATE_CHECKER.EvidenceRootSnapshot(
                    exact_root, max_files=2, max_directories=2, max_total_bytes=0
                )
                exact.preflight()
            self.assertEqual({"empty-a", "empty-b"}, exact.file_paths)
            self.assertEqual({"one-dir"}, exact.directory_paths)
            self.assertTrue(all(flags & getattr(os, "O_DIRECTORY", 0) for _path, flags in open_calls))

            open_calls.clear()
            over_file_root = Path(directory) / "over-file"
            over_file_root.mkdir()
            for name in ("empty-a", "empty-b", "empty-c"):
                (over_file_root / name).write_bytes(b"")
            with mock.patch.object(INDIRECT_PRIVATE_CHECKER.os, "open", side_effect=tracked_open):
                over_files = INDIRECT_PRIVATE_CHECKER.EvidenceRootSnapshot(
                    over_file_root, max_files=2, max_directories=2, max_total_bytes=0
                )
                with self.assertRaisesRegex(SystemExit, "file-count bound"):
                    over_files.preflight()
            self.assertTrue(all(flags & getattr(os, "O_DIRECTORY", 0) for _path, flags in open_calls))
            self.assertEqual({}, over_files._bytes)

            open_calls.clear()
            over_directory_root = Path(directory) / "over-directory"
            over_directory_root.mkdir()
            for name in ("dir-a", "dir-b"):
                (over_directory_root / name).mkdir()
            with mock.patch.object(INDIRECT_PRIVATE_CHECKER.os, "open", side_effect=tracked_open):
                over_directories = INDIRECT_PRIVATE_CHECKER.EvidenceRootSnapshot(
                    over_directory_root, max_files=2, max_directories=2, max_total_bytes=0
                )
                with self.assertRaisesRegex(SystemExit, "directory-count bound"):
                    over_directories.preflight()
            self.assertTrue(all(flags & getattr(os, "O_DIRECTORY", 0) for _path, flags in open_calls))
            self.assertEqual({}, over_directories._bytes)

    def test_preloaded_range_module_with_foreign_origin_is_rejected_without_module_code_execution(self) -> None:
        helper_path = Path(INDIRECT_PRIVATE_CHECKER.__file__).resolve().with_name("evidence_load_range.py")
        module_name = INDIRECT_PRIVATE_CHECKER._range_helper_module_name(helper_path)
        with tempfile.TemporaryDirectory(prefix="indirect-control-foreign-module-") as directory:
            foreign_path = Path(directory) / "foreign.py"
            foreign_path.write_text("# foreign module origin\n", encoding="utf-8")
            code_runs: list[str] = []

            class ForeignModule(types.ModuleType):
                def __getattribute__(self, name: str):
                    if name not in {"__class__", "__dict__"}:
                        code_runs.append(name)
                    return super().__getattribute__(name)

            foreign = ForeignModule(module_name)
            types.ModuleType.__getattribute__(foreign, "__dict__")["__file__"] = str(foreign_path)
            previous = sys.modules.get(module_name)
            sys.modules[module_name] = foreign
            try:
                with mock.patch.object(
                    INDIRECT_PRIVATE_CHECKER,
                    "_read_sibling_helper_source",
                    side_effect=AssertionError("foreign module must be rejected before opening helper source"),
                ):
                    with self.assertRaisesRegex(ImportError, "is not checker-owned"):
                        INDIRECT_PRIVATE_CHECKER._load_sibling_evidence_range_helper()
            finally:
                if previous is None:
                    sys.modules.pop(module_name, None)
                else:
                    sys.modules[module_name] = previous
            self.assertEqual([], code_runs)

    def test_preloaded_range_module_with_matching_origin_and_digest_is_not_trusted(self) -> None:
        helper_path = Path(INDIRECT_PRIVATE_CHECKER.__file__).resolve().with_name("evidence_load_range.py")
        module_name = INDIRECT_PRIVATE_CHECKER._range_helper_module_name(helper_path)
        code_runs: list[str] = []

        class ForgedModule(types.ModuleType):
            def __getattribute__(self, name: str):
                if name not in {"__class__", "__dict__"}:
                    code_runs.append(name)
                return super().__getattribute__(name)

        forged = ForgedModule(module_name)
        namespace = types.ModuleType.__getattribute__(forged, "__dict__")
        namespace["__file__"] = str(helper_path)
        namespace[INDIRECT_PRIVATE_CHECKER._RANGE_MODULE_SOURCE_DIGEST] = (
            types.ModuleType.__getattribute__(INDIRECT_PRIVATE_CHECKER._RANGE_HELPER, "__dict__")[
                INDIRECT_PRIVATE_CHECKER._RANGE_MODULE_SOURCE_DIGEST
            ]
        )
        namespace["resolve_isolated_evidence_root"] = lambda *_args, **_kwargs: "forged"
        previous = sys.modules.get(module_name)
        sys.modules[module_name] = forged
        try:
            with mock.patch.object(
                INDIRECT_PRIVATE_CHECKER,
                "_read_sibling_helper_source",
                side_effect=AssertionError("unowned cache entry must be rejected before source reuse"),
            ):
                with self.assertRaisesRegex(ImportError, "is not checker-owned"):
                    INDIRECT_PRIVATE_CHECKER._load_sibling_evidence_range_helper()
        finally:
            if previous is None:
                sys.modules.pop(module_name, None)
            else:
                sys.modules[module_name] = previous
        self.assertEqual([], code_runs)

    def test_private_checker_file_and_aggregate_bounds_accept_exact_max_and_reject_plus_one_pre_read(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-bounded-read-") as directory:
            root = Path(directory) / "exact"
            data = b"x" * 16
            with (
                mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_IMAGE_BYTES", 16),
                mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_TOTAL_BYTES", 4096),
            ):
                exact = self._single_file_snapshot(root, data)
                exact.preflight()
                exact.verify_manifest()
                self.assertEqual(data, exact.read("source-image.bin"))
                actual_total = sum(path.stat().st_size for path in root.iterdir())

                with mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_TOTAL_BYTES", actual_total):
                    at_total_limit = INDIRECT_PRIVATE_CHECKER.EvidenceRootSnapshot(root)
                    at_total_limit.preflight()
                with mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_TOTAL_BYTES", actual_total - 1):
                    over_total = INDIRECT_PRIVATE_CHECKER.EvidenceRootSnapshot(root)
                    with mock.patch.object(over_total, "_open_relative", side_effect=AssertionError("file read before aggregate gate")):
                        with self.assertRaisesRegex(SystemExit, "aggregate byte limit"):
                            over_total.preflight()

            with tempfile.TemporaryDirectory(prefix="indirect-control-file-plus-one-") as nested:
                over_root = Path(nested) / "over"
                with (
                    mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_IMAGE_BYTES", 16),
                    mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_TOTAL_BYTES", 4096),
                ):
                    over_file = self._single_file_snapshot(over_root, b"x" * 17)
                    with mock.patch.object(over_file, "_open_relative", side_effect=AssertionError("file read before per-file gate")):
                        with self.assertRaisesRegex(SystemExit, "per-file byte limit"):
                            over_file.preflight()

    def test_private_checker_external_image_reader_observes_exact_limit_and_rejects_plus_one_before_read(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-external-bounded-read-") as directory:
            image = Path(directory) / "source.elf"
            image.write_bytes(b"x" * 16)
            with mock.patch.object(INDIRECT_PRIVATE_CHECKER, "MAX_EVIDENCE_IMAGE_BYTES", 16):
                self.assertEqual(b"x" * 16, INDIRECT_PRIVATE_CHECKER.read_bounded_external_file(image, 16, "test ELF"))
                image.write_bytes(b"x" * 17)
                with mock.patch.object(INDIRECT_PRIVATE_CHECKER.os, "read", side_effect=AssertionError("read before size gate")):
                    with self.assertRaisesRegex(SystemExit, "not a bounded regular file"):
                        INDIRECT_PRIVATE_CHECKER.read_bounded_external_file(image, 16, "test ELF")

    def test_private_checker_detects_truncation_and_growth_during_bounded_read(self) -> None:
        for mutation, diagnostic in (
            (lambda path: path.write_bytes(b"x"), "truncated while reading"),
            (lambda path: path.write_bytes(b"data-plus-growth"), "grew or changed while reading"),
        ):
            with self.subTest(diagnostic=diagnostic), tempfile.TemporaryDirectory(prefix="indirect-control-race-") as directory:
                root = Path(directory) / "evidence"
                snapshot = self._single_file_snapshot(root, b"data", relative="evidence.bin")
                snapshot.preflight()
                with self.assertRaisesRegex(SystemExit, diagnostic):
                    snapshot.read(
                        "evidence.bin",
                        after_initial_size_validation=lambda: mutation(root / "evidence.bin"),
                    )

    def test_private_checker_rejects_unlisted_special_files_before_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-special-file-") as directory:
            root = Path(directory) / "evidence"
            snapshot = self._single_file_snapshot(root, b"safe")
            os.mkfifo(root / "unlisted-fifo")
            with mock.patch.object(snapshot, "_open_relative", side_effect=AssertionError("opened special file")):
                with self.assertRaisesRegex(SystemExit, "non-regular evidence file"):
                    snapshot.preflight()

    def test_private_checker_rejects_final_symlink_replacement_without_reading_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-final-symlink-race-") as directory:
            parent = Path(directory)
            root = parent / "evidence"
            snapshot = self._single_file_snapshot(root, b"safe", relative="evidence.bin")
            outside = parent / "outside"
            outside.write_bytes(b"secret")
            snapshot.preflight()
            path = root / "evidence.bin"
            path.unlink()
            path.symlink_to(outside)
            expected_no_follow_error = (
                "indirect-control evidence file cannot be opened safely: evidence.bin: "
                f"{OSError(errno.ELOOP, os.strerror(errno.ELOOP), 'evidence.bin')}"
            )
            with mock.patch.object(
                INDIRECT_PRIVATE_CHECKER.os,
                "read",
                side_effect=AssertionError("read followed final symlink"),
            ) as checker_read:
                with self.assertRaises(SystemExit) as rejection:
                    snapshot.read("evidence.bin")

            # Replacing the leaf changes its parent directory timestamp, so the
            # checker may reject that changed root before the leaf O_NOFOLLOW
            # open. Otherwise only the exact ELOOP leaf-open diagnostic is valid.
            self.assertIn(
                str(rejection.exception),
                (
                    "indirect-control evidence root changed after bounded tree preflight",
                    expected_no_follow_error,
                ),
            )
            checker_read.assert_not_called()

    def test_private_checker_detects_final_symlink_replacement_after_same_handle_read(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-final-symlink-postread-") as directory:
            parent = Path(directory)
            root = parent / "evidence"
            snapshot = self._single_file_snapshot(root, b"safe", relative="evidence.bin")
            outside = parent / "outside"
            outside.write_bytes(b"secret")
            snapshot.preflight()
            path = root / "evidence.bin"

            def replace_after_open() -> None:
                path.unlink()
                path.symlink_to(outside)

            # Depending on filesystem timestamp granularity, unlinking the
            # open inode may either be detected by the same-handle metadata
            # check immediately or leave the original safe bytes readable.
            # It must never follow the replacement symlink, and the final tree
            # verification must reject the changed pathname in either case.
            try:
                data = snapshot.read("evidence.bin", after_initial_size_validation=replace_after_open)
            except SystemExit as error:
                self.assertIn("grew or changed while reading", str(error))
            else:
                self.assertEqual(b"safe", data)
            with self.assertRaises(SystemExit) as changed_tree:
                snapshot.verify_tree_unchanged()
            self.assertRegex(
                str(changed_tree.exception),
                r"(?:contains a symlink: evidence\.bin|root changed after bounded tree preflight|tree changed after bounded snapshot validation)",
            )

    def test_private_checker_fifo_replacement_after_preflight_does_not_block(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-fifo-race-") as directory:
            root = Path(directory) / "evidence"
            snapshot = self._single_file_snapshot(root, b"safe", relative="evidence.bin")
            snapshot.preflight()
            path = root / "evidence.bin"
            path.unlink()
            os.mkfifo(path)
            with self.assertRaisesRegex(SystemExit, "changed after bounded tree preflight"):
                snapshot.read("evidence.bin")

    def test_artifact_root_rejects_symlink_alias_and_nested_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-root-isolation-") as directory:
            parent = Path(directory)
            root = parent / "evidence"
            self.create_evidence(root)
            alias = parent / "evidence-alias"
            alias.symlink_to(root, target_is_directory=True)
            result = self.run_checker(alias)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("must be an isolated non-symlink directory", result.stderr.lower())

            (root / "unlisted-link").symlink_to(root, target_is_directory=True)
            result = self.run_checker(root)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("contains a symlink", result.stderr.lower())

    def test_live_entry_b_stub_must_target_the_mapped_output_function_not_dead_default(self) -> None:
        def retarget_entry_to_default(positive: Path) -> None:
            native_path = positive / "native-image.bin"
            image = bytearray(native_path.read_bytes())
            # B from source dynsym VA 0x1000 to retained emitted MOV W0,#-1; RET at 0x3040.
            struct.pack_into("<I", image, 0x200, 0x14000810)
            native_path.write_bytes(image)
            self.refresh_native_image_bindings(positive)

        result = self.reject_refreshed_mutation(retarget_entry_to_default)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("entry b target bypasses the exact mapped output function entry", result.stderr.lower())
        self.assertNotIn("sha256sum", result.stderr.lower())

    def test_partial_pt_load_intersections_reject_stub_code_and_clone_ranges(self) -> None:
        cases = (
            ("entry-stub", 0x1000, 0x200, 4, 5, "native image urp_entry entry b stub"),
            ("emitted-code", 0x3000, 0x600, 0x100, 5, "selected address-map complete native image output range"),
            ("table-clone", 0x4000, 0x700, 16, 4, "native image jump-table clone"),
        )
        for name, va, offset, size, flags, label in cases:
            with self.subTest(name=name):
                def add_partial(positive: Path) -> None:
                    self.add_native_load_alias(positive, va, offset, size, flags, partial=True)
                    self.refresh_native_image_bindings(positive)

                result = self.reject_refreshed_mutation(add_partial)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(label, result.stderr.lower())
                self.assertIn("partially intersects another pt_load memory interval", result.stderr.lower())
                self.assertNotIn("manifest digest mismatch", result.stderr.lower())

    def test_duplicate_fully_containing_pt_load_owners_reject_stub_code_and_clone(self) -> None:
        cases = (
            ("entry-stub", 0x1000, 0x200, 4, 5, "native image urp_entry entry b stub"),
            ("emitted-code", 0x3000, 0x600, 0x100, 5, "selected address-map complete native image output range"),
            ("table-clone", 0x4000, 0x700, 16, 4, "native image jump-table clone"),
        )
        for name, va, offset, size, flags, label in cases:
            with self.subTest(name=name):
                def add_duplicate_owner(positive: Path) -> None:
                    self.add_native_load_alias(positive, va, offset, size, flags, partial=False)
                    self.refresh_native_image_bindings(positive)

                result = self.reject_refreshed_mutation(add_duplicate_owner)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(label, result.stderr.lower())
                self.assertIn("exactly one fully containing file-backed pt_load owner", result.stderr.lower())
                self.assertNotIn("manifest digest mismatch", result.stderr.lower())

    def test_half_open_adjacent_load_ranges_remain_accepted(self) -> None:
        def add_adjacent_loads(positive: Path) -> None:
            for va, offset, flags in (
                (0x1004, 0x204, 5),
                (0x3100, 0x700, 5),
                (0x4010, 0x710, 4),
            ):
                self.add_native_load_alias(positive, va, offset, 1, flags, partial=False)
            self.refresh_native_image_bindings(positive)

        result = self.reject_refreshed_mutation(add_adjacent_loads)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_musl_lexical_version_parser_requires_one_unambiguous_elf_version_string(self) -> None:
        runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
        positive = self.runtime_elf(version_marker=b"Version %s\n", version_string=b"1.2.3\0")
        self.assertEqual("1.2.3", runtime_identity._version_from_bytes(positive, "musl"))

        missing_version = self.runtime_elf(version_marker=b"Version %s\n")
        conflicting_versions = bytearray(positive)
        conflicting_versions[0x160 : 0x166] = b"1.2.4\0"
        duplicate_version = bytearray(positive)
        duplicate_version[0x160 : 0x166] = b"1.2.3\0"
        duplicate_marker = bytearray(positive)
        duplicate_marker[0x180 : 0x18c] = b"Version %s\n\0"
        malformed_template = bytearray(positive)
        malformed_template[0x109] = ord("x")
        inline_numeric = self.runtime_elf(version_marker=b"Version 1.2.3")
        malformed_version = bytearray(positive)
        malformed_version[0x145] = ord("x")
        for name, candidate in (
            ("missing version", missing_version),
            ("conflicting versions", bytes(conflicting_versions)),
            ("duplicate version", bytes(duplicate_version)),
            ("duplicate marker", bytes(duplicate_marker)),
            ("malformed template", bytes(malformed_template)),
            ("inline numeric marker", inline_numeric),
            ("malformed version token", bytes(malformed_version)),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                runtime_identity._version_from_bytes(candidate, "musl")

    def test_musl_runtime_identity_is_independently_verified_from_native_mapped_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="musl-runtime-identity-verified-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            image_hash = "c" * 64
            carrier = self.write_runtime_identity(root, "target", image_hash, runtime="musl")
            handoff = {
                "schemaVersion": 1,
                "stage": "host-context-handoff",
                "status": "passed",
                "loaderId": "host-context.sealed-memfd.dlopen",
                "nativeImageSha256": image_hash,
                "entryStatus": 23,
                "processStatus": 23,
                "releaseStatus": "passed",
                "releaseOrder": "entry-dispatch-before-release-image",
                "rehydrationRecordSha256": "d" * 64,
                "runtimeIdentity": carrier,
            }
            runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
            self.assertEqual(
                "4fe353b2b485ffc2905b400ca8ab364b88d402ca11adec3553cb5f8928bb01b9",
                runtime_identity.MUSL_REVIEWED_LIBC_SHA256,
            )
            self.assertEqual(
                "musl-reviewed-libc-sha256-pinned-version-marker",
                runtime_identity.MUSL_RUNTIME_VERSION_SOURCE,
            )
            retained_libc = (root / "runtime-identity" / "target" / "libc.elf").read_bytes()
            with mock.patch.object(runtime_identity, "MUSL_REVIEWED_LIBC_SHA256", _sha(retained_libc)):
                identity = runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="musl", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )
            self.assertEqual(identity["runtime"], "musl")
            self.assertEqual(identity["runtimeVersion"], "1.2.3")
            self.assertEqual(identity["runtimeVersionSource"], runtime_identity.MUSL_RUNTIME_VERSION_SOURCE)
            with self.assertRaises(ValueError):
                REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="glibc", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )

    def test_musl_runtime_identity_rejects_synthetic_digest_and_forged_digest_metadata(self) -> None:
        runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
        reviewed_digest = runtime_identity.MUSL_REVIEWED_LIBC_SHA256
        with tempfile.TemporaryDirectory(prefix="musl-runtime-identity-unreviewed-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            image_hash = "e" * 64
            carrier = self.write_runtime_identity(root, "target", image_hash, runtime="musl")
            identity_path = root / "runtime-identity" / "target" / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            libc_path = root / identity["libc"]["retainedPath"]
            loader_path = root / identity["loader"]["retainedPath"]
            libc = bytearray(libc_path.read_bytes())
            malformed_alternative = b"1.2.3beta\0"
            libc[0x120 : 0x120 + len(malformed_alternative)] = malformed_alternative
            libc_bytes = bytes(libc)
            libc_path.write_bytes(libc_bytes)
            loader_path.write_bytes(libc_bytes)
            identity["libc"]["sha256"] = _sha(libc_bytes)
            identity["loader"]["sha256"] = _sha(libc_bytes)
            _write_json(identity_path, identity)
            carrier["sha256"] = _sha(identity_path.read_bytes())
            handoff = {
                "schemaVersion": 1,
                "stage": "host-context-handoff",
                "status": "passed",
                "loaderId": "host-context.sealed-memfd.dlopen",
                "nativeImageSha256": image_hash,
                "entryStatus": 23,
                "processStatus": 23,
                "releaseStatus": "passed",
                "releaseOrder": "entry-dispatch-before-release-image",
                "rehydrationRecordSha256": "d" * 64,
                "runtimeIdentity": carrier,
            }

            self.assertEqual("1.2.3", runtime_identity._version_from_bytes(libc_bytes, "musl"))
            self.assertNotEqual(reviewed_digest, _sha(libc_bytes))
            with self.assertRaisesRegex(ValueError, "exact reviewed libc SHA-256 pin"):
                runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="musl", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )

            # Refresh the JSON/carrier hash while forging only the declared libc digest.
            identity["libc"]["sha256"] = reviewed_digest
            identity["loader"]["sha256"] = reviewed_digest
            _write_json(identity_path, identity)
            handoff["runtimeIdentity"] = {
                "schemaVersion": 1,
                "path": carrier["path"],
                "sha256": _sha(identity_path.read_bytes()),
            }
            with self.assertRaisesRegex(ValueError, "retained ELF digest does not match its native identity"):
                runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="musl", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )

    def test_bionic_runtime_identity_uses_versioned_live_file_fingerprint_not_a_fake_release(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bionic-runtime-identity-verified-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            self.write_bionic_runtime_environment(root)
            image_hash = "9" * 64
            source_carrier = self.write_runtime_identity(root, "source", image_hash, runtime="bionic")
            target_carrier = self.write_runtime_identity(root, "target", image_hash, runtime="bionic")

            def make_handoff(carrier: dict[str, object]) -> dict[str, object]:
                return {
                    "schemaVersion": 1,
                    "stage": "host-context-handoff",
                    "status": "passed",
                    "loaderId": "host-context.sealed-memfd.dlopen",
                    "nativeImageSha256": image_hash,
                    "entryStatus": 23,
                    "processStatus": 23,
                    "releaseStatus": "passed",
                    "releaseOrder": "entry-dispatch-before-release-image",
                    "rehydrationRecordSha256": "f" * 64,
                    "runtimeIdentity": carrier,
                }

            runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
            source = runtime_identity.validate_handoff_runtime_identity(
                root, make_handoff(source_carrier), expected_runtime="bionic", expected_role="source",
                expected_image_sha256=image_hash, required=True,
            )
            target = runtime_identity.validate_handoff_runtime_identity(
                root, make_handoff(target_carrier), expected_runtime="bionic", expected_role="target",
                expected_image_sha256=image_hash, required=True,
            )
            self.assertEqual(2, source["schemaVersion"])
            self.assertIsNone(source["runtimeVersion"])
            self.assertEqual("/system/bin/linker64", source["interpreter"]["declaredPath"])
            self.assertEqual("/system/lib64/libc.so", source["libc"]["mappedPath"])
            self.assertEqual(
                runtime_identity.BIONIC_RUNTIME_FINGERPRINT_KIND,
                source["runtimeFingerprint"]["kind"],
            )
            runtime_identity.require_same_runtime_identity(source, target)

    def test_bionic_runtime_environment_must_match_the_exact_fixture_and_package_locks(self) -> None:
        runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
        with tempfile.TemporaryDirectory(prefix="bionic-runtime-environment-tampering-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            self.write_bionic_runtime_environment(root)
            environment_path = root / "bionic-runtime-environment.json"
            environment = json.loads(environment_path.read_text(encoding="utf-8"))
            environment["image"] = "termux/termux-docker:latest"
            _write_json(environment_path, environment)
            with self.assertRaisesRegex(ValueError, "differs from the pinned lock: image"):
                runtime_identity._validate_bionic_runtime_environment(root)

    def test_bionic_runtime_environment_rejects_non_integer_schema_and_page_sizes(self) -> None:
        runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
        with tempfile.TemporaryDirectory(prefix="bionic-runtime-integer-tampering-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            self.write_bionic_runtime_environment(root)
            environment_path = root / "bionic-runtime-environment.json"
            original = json.loads(environment_path.read_text(encoding="utf-8"))
            for field, value, message in (
                ("schemaVersion", True, "schemaVersion must be an exact integer"),
                ("hostPageSize", 4096.0, "hostPageSize must be an exact supported integer"),
                ("containerPageSize", True, "containerPageSize must be an exact supported integer"),
            ):
                with self.subTest(field=field, value=value):
                    mutated = dict(original)
                    mutated[field] = value
                    _write_json(environment_path, mutated)
                    with self.assertRaisesRegex(ValueError, message):
                        runtime_identity._validate_bionic_runtime_environment(root)

    def test_bionic_same_kernel_facts_are_related_to_per_handoff_observations_after_rehash(self) -> None:
        def mutate_environment(field: str, value: object, *, both: bool = False):
            def mutate(positive: Path, role: str) -> None:
                environment_path = positive / "bionic-runtime-environment.json"
                environment = json.loads(environment_path.read_text(encoding="utf-8"))
                environment[field] = value
                if both:
                    counterpart = "containerPageSize" if field == "hostPageSize" else "hostPageSize"
                    if field in {"hostPageSize", "containerPageSize"}:
                        environment[counterpart] = value
                    else:
                        counterpart = "containerKernel" if field == "hostKernel" else "hostKernel"
                        environment[counterpart] = value
                _write_json(environment_path, environment)
            return mutate

        cases = (
            ("hostPageSize", 16384, False, "page sizes disagree"),
            ("hostKernel", "6.8.1-test", False, "kernel releases disagree"),
            ("hostKernel", "kernel release with spaces", True, "bounded kernel release token"),
            ("hostPageSize", 16384, True, "per-handoff page size differs"),
            ("hostKernel", "6.8.1-test", True, "per-handoff kernel release differs"),
        )
        for field, value, both, message in cases:
            with self.subTest(field=field, value=value, both=both):
                result = self.reject_runtime_identity_mutation(
                    mutate_environment(field, value, both=both), runtime="bionic"
                )
                self.assertIn(message, result.stderr)

        def mutate_handoff_page_size(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            identity["runtimeEnvironment"]["pageSize"] = True
            _write_json(identity_path, identity)

        result = self.reject_runtime_identity_mutation(
            mutate_handoff_page_size, runtime="bionic"
        )
        self.assertIn("Bionic per-handoff page size is not a bounded integer", result.stderr)

        def mutate_handoff_kernel(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            identity["runtimeEnvironment"]["kernelRelease"] = "unbounded kernel report"
            _write_json(identity_path, identity)

        result = self.reject_runtime_identity_mutation(
            mutate_handoff_kernel, runtime="bionic"
        )
        self.assertIn("not a bounded kernel token", result.stderr)

    def test_bionic_runtime_identity_fails_closed_on_carrier_version_interpreter_and_fingerprint_tampering(self) -> None:
        runtime_identity = REHYDRATION_PRIVATE_CHECKER._RUNTIME_IDENTITY_HELPER
        with tempfile.TemporaryDirectory(prefix="bionic-runtime-identity-tampering-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            self.write_bionic_runtime_environment(root)
            image_hash = "8" * 64
            carrier = self.write_runtime_identity(root, "target", image_hash, runtime="bionic")
            handoff = {
                "schemaVersion": 1,
                "stage": "host-context-handoff",
                "status": "passed",
                "loaderId": "host-context.sealed-memfd.dlopen",
                "nativeImageSha256": image_hash,
                "entryStatus": 23,
                "processStatus": 23,
                "releaseStatus": "passed",
                "releaseOrder": "entry-dispatch-before-release-image",
                "rehydrationRecordSha256": "7" * 64,
                "runtimeIdentity": dict(carrier),
            }
            with self.assertRaisesRegex(ValueError, "carrier schemaVersion must be the exact integer 2"):
                handoff["runtimeIdentity"]["schemaVersion"] = 1
                runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="bionic", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )
            handoff["runtimeIdentity"]["schemaVersion"] = 2
            identity_path = root / carrier["path"]
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            identity["runtimeVersion"] = "1.0"
            _write_json(identity_path, identity)
            handoff["runtimeIdentity"]["sha256"] = _sha(identity_path.read_bytes())
            with self.assertRaisesRegex(ValueError, "must not invent a semantic runtime version"):
                runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="bionic", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )

            identity["runtimeVersion"] = None
            identity["runtimeFingerprint"]["libcSha256"] = "0" * 64
            _write_json(identity_path, identity)
            handoff["runtimeIdentity"]["sha256"] = _sha(identity_path.read_bytes())
            with self.assertRaisesRegex(ValueError, "fingerprint differs from retained mapped bytes"):
                runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="bionic", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )

            identity["runtimeFingerprint"]["libcSha256"] = _sha((root / identity["libc"]["retainedPath"]).read_bytes())
            helper_path = root / identity["helper"]["retainedPath"]
            helper_bytes = bytearray(helper_path.read_bytes())
            encoded = b"/system/bin/linker64\0"
            helper_bytes[0x180 : 0x180 + len(encoded)] = encoded
            helper_path.write_bytes(helper_bytes)
            identity["helper"]["sha256"] = _sha(helper_bytes)
            identity["interpreter"]["declaredPath"] = "/system/bin/not-linker64"
            _write_json(identity_path, identity)
            handoff["runtimeIdentity"]["sha256"] = _sha(identity_path.read_bytes())
            with self.assertRaisesRegex(ValueError, "PT_INTERP differs from the retained helper ELF"):
                runtime_identity.validate_handoff_runtime_identity(
                    root, handoff, expected_runtime="bionic", expected_role="target",
                    expected_image_sha256=image_hash, required=True,
                )

    def test_rehydration_handoff_checker_preserves_optional_glibc_and_required_native_identity_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-runtime-identity-gate-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            image_hash = "a" * 64
            carrier = self.write_runtime_identity(root, "target", image_hash)
            handoff = {
                "schemaVersion": 1,
                "stage": "host-context-handoff",
                "status": "passed",
                "loaderId": "host-context.sealed-memfd.dlopen",
                "nativeImageSha256": image_hash,
                "entryStatus": 23,
                "processStatus": 23,
                "releaseStatus": "passed",
                "releaseOrder": "entry-dispatch-before-release-image",
                "rehydrationRecordSha256": "b" * 64,
                "runtimeIdentity": carrier,
            }
            rehydration = {
                "status": "passed",
                "processStatus": 23,
                "preHandoffRecordSha256": "b" * 64,
            }
            _write_json(root / "handoff.json", handoff)
            REHYDRATION_PRIVATE_CHECKER.check_handoff(root, rehydration, image_hash, "glibc", True)
            REHYDRATION_PRIVATE_CHECKER.check_handoff(root, rehydration, image_hash, "glibc", False)
            handoff.pop("runtimeIdentity")
            _write_json(root / "handoff.json", handoff)
            with self.assertRaises(SystemExit):
                REHYDRATION_PRIVATE_CHECKER.check_handoff(root, rehydration, image_hash, "glibc", True)

    def test_measured_four_case_evidence_and_four_negatives_are_accepted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-valid-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            self.create_evidence(root)
            result = self.run_checker(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("all table cases", result.stdout)
            self.assertIn("four fail-closed negatives", result.stdout)

    def test_index_clobber_negative_uses_precise_table_base_alias_diagnostic(self) -> None:
        expected = "The bounded jump-table index aliases the table-base register."
        self.assertEqual(INDIRECT_NEGATIVES["negative-index-clobber"], expected)
        self.assertEqual(
            INDIRECT_PRIVATE_CHECKER.EXPECTED_NEGATIVES["negative-index-clobber"][0],
            expected,
        )
        runner = INDIRECT_RUNNER.read_text(encoding="utf-8")
        self.assertIn(f'  "{expected}" || exit 1', runner)

    def test_external_table_negative_uses_precise_indexed_load_base_diagnostic(self) -> None:
        expected = (
            "The indexed-load base is not preserved from one exact selected ADRP/ADD producer "
            "on the guarded path."
        )
        self.assertEqual(INDIRECT_NEGATIVES["negative-external-table"], expected)
        self.assertEqual(
            INDIRECT_PRIVATE_CHECKER.EXPECTED_NEGATIVES["negative-external-table"][0],
            expected,
        )
        runner = INDIRECT_RUNNER.read_text(encoding="utf-8")
        self.assertIn(f'  "{expected}" || exit 1', runner)

    def test_jump_table_checker_accepts_v4_compact_unwind_layout_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-layout-v4-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            self.create_evidence(root)
            positive = root / INDIRECT_UNIT
            rehydration_path = positive / "rehydration.json"
            rehydration = json.loads(rehydration_path.read_text(encoding="utf-8"))
            native = (positive / "native-image.bin").read_bytes()
            edit_bytes = native[0x20:0x28]
            rehydration["layoutEvidence"]["schemaVersion"] = 4
            rehydration["layoutEvidence"]["unwindEdits"] = [{
                "offset": {"value": 0x20},
                "kind": 7,
                "byteLength": len(edit_bytes),
                "bytesSha256": _sha(edit_bytes),
            }]
            _write_json(rehydration_path, rehydration)
            _refresh_indirect_manifest(root)

            result = self.run_checker(root)

            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("all table cases", result.stdout)

            rehydration["layoutEvidence"]["unwindEdits"][0]["bytesSha256"] = "0" * 64
            _write_json(rehydration_path, rehydration)
            _refresh_indirect_manifest(root)
            rejected = self.run_checker(root)
            self.assertNotEqual(0, rejected.returncode)
            self.assertIn("digest does not match retained Native Image bytes", rejected.stderr)

    def test_missing_or_downgraded_runtime_identity_is_rejected_after_manifest_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-runtime-identity-missing-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            handoff_path = positive / "handoff.json"
            handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
            handoff.pop("runtimeIdentity")
            _write_json(handoff_path, handoff)
            behavior_path = positive / "jump-table-behavior.json"
            behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
            behavior["targetHandoffSha256"] = _sha(handoff_path.read_bytes())
            source_handoff_path = positive / "source-handoff.json"
            source_handoff = json.loads(source_handoff_path.read_text(encoding="utf-8"))
            source_handoff.pop("runtimeIdentity")
            _write_json(source_handoff_path, source_handoff)
            behavior["sourceHandoffSha256"] = _sha(source_handoff_path.read_bytes())
            _write_json(behavior_path, behavior)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing its required native runtime identity", result.stderr)
            historical_glibc = self.run_checker(root, require_runtime_identity=False)
            self.assertEqual(historical_glibc.returncode, 0, historical_glibc.stderr)

    def test_native_runtime_identity_rejects_wrong_helper_interpreter_and_symlink_claim(self) -> None:
        def wrong_interpreter(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            helper_path = positive / identity["helper"]["retainedPath"]
            helper = bytearray(helper_path.read_bytes())
            encoded = b"/lib/ld-musl-aarch64.so.1\0"
            struct.pack_into("<Q", helper, 120 + 32, len(encoded))
            struct.pack_into("<Q", helper, 120 + 40, len(encoded))
            helper[0x180 : 0x180 + 32] = bytes(32)
            helper[0x180 : 0x180 + len(encoded)] = encoded
            helper_path.write_bytes(helper)
            identity["helper"]["sha256"] = _sha(bytes(helper))
            identity["interpreter"]["declaredPath"] = "/lib/ld-musl-aarch64.so.1"
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(wrong_interpreter)
        self.assertIn("wrong loader family", result.stderr)

        def symlink_alias_claim(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            identity["interpreter"]["resolvedPath"] = identity["interpreter"]["declaredPath"]
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(symlink_alias_claim)
        self.assertIn("does not identify the mapped loader path", result.stderr)

    def test_native_runtime_identity_rejects_maps_inode_and_range_mismatch(self) -> None:
        def wrong_inode(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            identity["helper"]["inode"] += 1
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(wrong_inode)
        self.assertIn("device/inode does not identify", result.stderr)

        def malformed_kernel_region_label(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            maps_path = positive / identity["maps"]["retainedPath"]
            maps = maps_path.read_bytes().replace(b"[heap]", b"[heap", 1)
            maps_path.write_bytes(maps)
            identity["maps"]["sha256"] = _sha(maps)
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(malformed_kernel_region_label)
        self.assertIn("canonical mapped path or kernel region label", result.stderr)

        def out_of_load_range(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            maps_path = positive / identity["maps"]["retainedPath"]
            page_size = os.sysconf("SC_PAGE_SIZE")
            lines = maps_path.read_text(encoding="ascii").splitlines()
            for index, line in enumerate(lines):
                fields = line.split(None, 5)
                if len(fields) == 6 and fields[5] == "/evidence/host-context-image-handoff":
                    start = int(fields[0].split("-", 1)[0], 16)
                    fields[0] = f"{start:016x}-{start + 2 * page_size:016x}"
                    lines[index] = " ".join(fields)
                    break
            else:
                raise AssertionError("synthetic helper maps row was not found")
            maps = ("\n".join(lines) + "\n").encode("ascii")
            maps_path.write_bytes(maps)
            identity["maps"]["sha256"] = _sha(maps)
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(out_of_load_range)
        self.assertIn("runtime helper executable map requires exactly one fully-containing PT_LOAD owner", result.stderr)

    def test_native_runtime_identity_rejects_refreshed_version_claim_and_runtime_byte_digest(self) -> None:
        def wrong_version(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            identity["runtimeVersion"] = "2.44"
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(wrong_version)
        self.assertIn("version differs from the retained mapped libc bytes", result.stderr)

        def runtime_bytes_changed_without_digest_refresh(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            libc_path = positive / identity["libc"]["retainedPath"]
            data = bytearray(libc_path.read_bytes())
            data[0x100] ^= 1
            libc_path.write_bytes(data)
        result = self.reject_runtime_identity_mutation(runtime_bytes_changed_without_digest_refresh)
        self.assertIn("retained ELF digest does not match", result.stderr)

    def test_native_runtime_identity_rejects_valid_per_process_runtime_version_divergence(self) -> None:
        def valid_but_different_target_version(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            libc_path = positive / identity["libc"]["retainedPath"]
            data = libc_path.read_bytes().replace(b"release version 2.43.", b"release version 2.44.", 1)
            libc_path.write_bytes(data)
            identity["libc"]["sha256"] = _sha(data)
            identity["runtimeVersion"] = "2.44"
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(valid_but_different_target_version)
        self.assertIn("different runtime families or versions", result.stderr)

    def test_native_runtime_identity_schema_versions_require_exact_integer_tokens(self) -> None:
        for location in ("carrier", "identity"):
            for invalid_version in (True, 1.0, "1"):
                with self.subTest(location=location, invalid_version=invalid_version):
                    def mutate(positive: Path, role: str, *, target: str = location, value=invalid_version) -> None:
                        identity_path = positive / "runtime-identity" / role / "identity.json"
                        identity = json.loads(identity_path.read_text(encoding="utf-8"))
                        if target == "identity":
                            identity["schemaVersion"] = value
                            _write_json(identity_path, identity)
                            return
                        handoff_name = "source-handoff.json" if role == "source" else "handoff.json"
                        handoff_path = positive / handoff_name
                        handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
                        handoff["runtimeIdentity"]["schemaVersion"] = value
                        _write_json(handoff_path, handoff)
                    result = self.reject_runtime_identity_mutation(mutate)
                    expected = (
                        "schemaVersion must be an exact integer"
                        if location == "identity"
                        else "schemaVersion must be the exact integer 1"
                    )
                    self.assertIn(expected, result.stderr)

    def test_native_runtime_identity_rejects_checksum_refreshed_duplicate_pt_load_owner(self) -> None:
        def duplicate_libc_load(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            libc_record = identity["libc"]
            libc_path = positive / libc_record["retainedPath"]
            libc = bytearray(libc_path.read_bytes())
            phoff = struct.unpack_from("<Q", libc, 32)[0]
            phentsize, phnum = struct.unpack_from("<HH", libc, 54)
            if phentsize != 56 or phnum != 1 or phoff + 2 * phentsize > len(libc):
                raise AssertionError("synthetic libc has no bounded spare program-header slot")
            libc[phoff + phentsize : phoff + 2 * phentsize] = libc[phoff : phoff + phentsize]
            struct.pack_into("<H", libc, 56, phnum + 1)
            libc_path.write_bytes(libc)
            libc_record["size"] = len(libc)
            libc_record["sha256"] = _sha(libc)
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(duplicate_libc_load)
        self.assertIn("exactly one fully-containing PT_LOAD owner", result.stderr)

    def test_native_runtime_identity_rejects_partial_pt_load_file_interval_intersection(self) -> None:
        def extend_libc_mapping(positive: Path, role: str) -> None:
            identity_path = positive / "runtime-identity" / role / "identity.json"
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            maps_path = positive / identity["maps"]["retainedPath"]
            page_size = os.sysconf("SC_PAGE_SIZE")
            mapped_path = identity["libc"]["mappedPath"]
            lines = maps_path.read_text(encoding="ascii").splitlines()
            for index, line in enumerate(lines):
                fields = line.split(None, 5)
                if len(fields) == 6 and fields[5] == mapped_path:
                    start = int(fields[0].split("-", 1)[0], 16)
                    fields[0] = f"{start:016x}-{start + 2 * page_size:016x}"
                    lines[index] = " ".join(fields)
                    break
            else:
                raise AssertionError("synthetic libc maps row was not found")
            maps = ("\n".join(lines) + "\n").encode("ascii")
            maps_path.write_bytes(maps)
            identity["maps"]["sha256"] = _sha(maps)
            _write_json(identity_path, identity)
        result = self.reject_runtime_identity_mutation(extend_libc_mapping)
        self.assertIn("runtime libc executable map requires exactly one fully-containing PT_LOAD owner", result.stderr)

    def test_native_runtime_identity_rejects_checksum_refreshed_pt_load_virtual_memory_aliases(self) -> None:
        page_size = os.sysconf("SC_PAGE_SIZE")
        primary = (0, 0, 2 * page_size, 2 * page_size, 5)
        cases = (
            (
                "independent review example",
                (primary, (2 * page_size, 0, page_size, page_size, 4)),
                ((0, 0, 1, "r-xp"),),
                "conflicting pt_load virtual-memory owner",
            ),
            (
                "full virtual-only overlap",
                (primary, (2 * page_size, 0, page_size, 2 * page_size, 4)),
                ((0, 0, 2, "r-xp"),),
                "conflicting pt_load virtual-memory owner",
            ),
            (
                "partial virtual-only overlap",
                (primary, (2 * page_size, page_size, page_size, page_size, 4)),
                ((0, 0, 2, "r-xp"),),
                "partially intersects a pt_load virtual-memory interval",
            ),
            (
                "zero-filesz BSS overlap",
                (primary, (2 * page_size, 0, 0, page_size, 4)),
                ((0, 0, 1, "r-xp"),),
                "conflicting pt_load virtual-memory owner",
            ),
            (
                "overflowing page-rounded memsz",
                (
                    primary,
                    (2 * page_size, (1 << 64) - page_size + 1, 0, page_size - 2, 4),
                ),
                ((0, 0, 1, "r-xp"),),
                "pt_load memory interval page rounding overflows",
            ),
        )
        for name, loads, maps, expected_message in cases:
            with self.subTest(name=name):
                def mutate(positive: Path, role: str, *, current_loads=loads, current_maps=maps) -> None:
                    self.set_runtime_pt_load_layout(positive, role, current_loads, current_maps)

                result = self.reject_runtime_identity_mutation(mutate)
                self.assertIn(expected_message, result.stderr.lower())
                self.assertNotIn("sha256sums", result.stderr.lower())
                self.assertNotIn("manifest digest mismatch", result.stderr.lower())
                self.assertNotIn("retained elf digest does not match", result.stderr.lower())

    def test_native_runtime_identity_accepts_adjacent_half_open_pt_load_pages(self) -> None:
        with tempfile.TemporaryDirectory(prefix="runtime-identity-adjacent-half-open-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            page_size = os.sysconf("SC_PAGE_SIZE")
            for role in ("source", "target"):
                self.set_runtime_pt_load_layout(
                    positive,
                    role,
                    (
                        (0, 0, page_size, page_size, 5),
                        (2 * page_size, page_size, page_size, page_size, 5),
                    ),
                    ((0, 0, 1, "r-xp"), (1, 2, 1, "r-xp")),
                )
                self.refresh_runtime_identity(positive, role)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root, runtime="glibc", require_runtime_identity=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_runtime_identity_accepts_rounded_file_page_alias_at_distinct_virtual_addresses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="runtime-identity-file-alias-distinct-va-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            page_size = os.sysconf("SC_PAGE_SIZE")
            half_page = page_size // 2
            for role in ("source", "target"):
                self.set_runtime_pt_load_layout(
                    positive,
                    role,
                    (
                        (0, 0, 2 * page_size + half_page, 2 * page_size + half_page, 5),
                        (
                            2 * page_size + half_page,
                            8 * page_size + half_page,
                            page_size + half_page,
                            page_size + half_page,
                            6,
                        ),
                    ),
                    ((0, 0, 3, "r-xp"), (8, 2, 2, "rw-p")),
                    file_pages=4,
                )
                self.refresh_runtime_identity(positive, role)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root, runtime="glibc", require_runtime_identity=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_runtime_identity_skips_wrong_va_permission_incompatible_full_file_candidate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="runtime-identity-file-alias-full-candidate-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            page_size = os.sysconf("SC_PAGE_SIZE")
            for role in ("source", "target"):
                # Four PT_LOAD headers would overlap this helper ELF's version marker at 0x100.
                # Place the synthetic table later in the first file page before writing the layout.
                identity_path = positive / "runtime-identity" / role / "identity.json"
                identity = json.loads(identity_path.read_text(encoding="utf-8"))
                libc_path = positive / identity["libc"]["retainedPath"]
                libc_image = bytearray(libc_path.read_bytes())
                struct.pack_into("<Q", libc_image, 32, 0x200)
                libc_path.write_bytes(libc_image)
                self.set_runtime_pt_load_layout(
                    positive,
                    role,
                    (
                        (0, 0, page_size, page_size, 5),
                        (page_size, 4 * page_size, page_size, page_size, 4),
                        (page_size, 8 * page_size, page_size, page_size, 4),
                        (page_size, 12 * page_size, page_size, page_size, 6),
                    ),
                    (
                        (0, 0, 1, "r-xp"),
                        (4, 1, 1, "r--p"),
                        (8, 1, 1, "r--p"),
                        (12, 1, 1, "rw-p"),
                    ),
                    file_pages=2,
                )
                self.refresh_runtime_identity(positive, role)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root, runtime="glibc", require_runtime_identity=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_runtime_identity_rejects_same_va_duplicate_full_file_candidates_after_bias(self) -> None:
        page_size = os.sysconf("SC_PAGE_SIZE")

        def duplicate_full_owners(positive: Path, role: str) -> None:
            self.set_runtime_pt_load_layout(
                positive,
                role,
                (
                    (0, 0, page_size, page_size, 5),
                    (page_size, 4 * page_size, page_size, page_size, 6),
                    (page_size, 4 * page_size, page_size, page_size, 6),
                ),
                ((0, 0, 1, "r-xp"), (4, 1, 1, "rw-p")),
                file_pages=2,
            )

        result = self.reject_runtime_identity_mutation(duplicate_full_owners)
        self.assertIn("multiple fully-containing pt_load owners", result.stderr.lower())
        self.assertNotIn("manifest digest mismatch", result.stderr.lower())

    def test_native_runtime_identity_still_rejects_pt_load_permission_excess(self) -> None:
        page_size = os.sysconf("SC_PAGE_SIZE")

        def writable_executable_alias(positive: Path, role: str) -> None:
            self.set_runtime_pt_load_layout(
                positive,
                role,
                ((0, 0, page_size, page_size, 5),),
                ((0, 0, 1, "rwxp"),),
            )

        result = self.reject_runtime_identity_mutation(writable_executable_alias)
        self.assertIn("runtime libc executable map intersects an incompatible PT_LOAD owner", result.stderr)
        self.assertNotIn("sha256sums", result.stderr.lower())

    def test_standalone_rehydration_checker_bounds_evidence_directories(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-directory-cap-") as directory:
            parent = Path(directory)
            self.create_evidence(parent)
            root = parent / INDIRECT_UNIT
            _refresh_indirect_manifest(root)
            maximum_directories = REHYDRATION_PRIVATE_CHECKER.MAX_DIRECTORIES
            existing_directories = 1 + sum(path.is_dir() for path in root.rglob("*"))
            if existing_directories >= maximum_directories:
                self.fail("synthetic evidence tree already exceeds the directory-limit fixture budget")
            for index in range(maximum_directories - existing_directories):
                (root / f"bounded-empty-{index:04d}").mkdir()
            command = [
                sys.executable,
                str(CHECKER),
                str(root),
                "--tier", "pr",
                "--runtime", "glibc",
                "--unit", INDIRECT_UNIT,
            ]
            exact_tree = REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root)
            exact_tree.preflight()
            self.assertEqual(maximum_directories, len(exact_tree.directories))
            at_limit = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertNotEqual(at_limit.returncode, 0)
            self.assertIn("missing or invalid rehydration evidence file: protected-image.json", at_limit.stderr)
            (root / "one-over-directory-bound").mkdir()
            over_limit = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertNotEqual(over_limit.returncode, 0, over_limit.stdout)
            self.assertIn("directory count exceeds its configured bound", over_limit.stderr)

    def test_standalone_rehydration_checker_rejects_directory_overflow_before_descent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-directory-pre-descent-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            exact_child_limit = REHYDRATION_PRIVATE_CHECKER.MAX_DIRECTORIES - 1
            for index in range(exact_child_limit):
                (root / f"dir-{index:04d}").mkdir()
            exact_tree = REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root)
            exact_tree.preflight()
            self.assertEqual(REHYDRATION_PRIVATE_CHECKER.MAX_DIRECTORIES, len(exact_tree.directories))

            (root / "overflow-dir").mkdir()
            original_open = os.open
            child_directory_opens = 0

            def count_child_directory_open(path, *args, **kwargs):
                nonlocal child_directory_opens
                if kwargs.get("dir_fd") is not None and isinstance(path, str):
                    child_directory_opens += 1
                    if child_directory_opens > exact_child_limit:
                        raise AssertionError("standalone evidence checker descended into an over-limit directory")
                return original_open(path, *args, **kwargs)

            with mock.patch.object(REHYDRATION_PRIVATE_CHECKER.os, "open", side_effect=count_child_directory_open):
                with self.assertRaisesRegex(SystemExit, "directory count exceeds its configured bound"):
                    REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root).preflight()
            self.assertEqual(exact_child_limit, child_directory_opens)

    def test_standalone_rehydration_tree_enforces_exact_entry_and_file_caps(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-reader-entry-cap-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            for index in range(REHYDRATION_PRIVATE_CHECKER.MAX_FILES):
                (root / f"payload-{index:04d}").touch()
            exact_files = REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root)
            exact_files.preflight()
            self.assertEqual(REHYDRATION_PRIVATE_CHECKER.MAX_FILES, len(exact_files.files))
            (root / "one-over-file-cap").touch()
            with self.assertRaisesRegex(SystemExit, "file count exceeds its configured bound"):
                REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root).preflight()

        with tempfile.TemporaryDirectory(prefix="rehydration-reader-file-cap-") as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            for index in range(REHYDRATION_PRIVATE_CHECKER.MAX_DIRECTORIES - 1):
                (root / f"dir-{index:04d}").mkdir()
            file_count = REHYDRATION_PRIVATE_CHECKER.MAX_ENTRIES - (REHYDRATION_PRIVATE_CHECKER.MAX_DIRECTORIES - 1)
            for index in range(file_count):
                (root / f"payload-{index:04d}").touch()
            exact_entries = REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root)
            exact_entries.preflight()
            self.assertEqual(REHYDRATION_PRIVATE_CHECKER.MAX_ENTRIES, len(exact_entries.files) + len(exact_entries.directories) - 1)
            (root / "one-over-entry-cap").touch()
            with self.assertRaisesRegex(SystemExit, "entry count exceeds its configured bound"):
                REHYDRATION_PRIVATE_CHECKER.BoundedEvidenceTree(root).preflight()

    def test_standalone_rehydration_checker_rejects_root_and_nested_symlink_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rehydration-reader-symlink-guards-") as directory:
            parent = Path(directory)
            self.create_evidence(parent)
            root = parent / INDIRECT_UNIT
            _refresh_indirect_manifest(root)
            command = [
                sys.executable,
                str(CHECKER),
                str(root),
                "--tier", "pr",
                "--runtime", "glibc",
                "--unit", INDIRECT_UNIT,
            ]
            alias_parent = parent / "evidence-alias-parent"
            alias_parent.symlink_to(parent, target_is_directory=True)
            parent_alias = alias_parent / INDIRECT_UNIT
            parent_alias_result = subprocess.run(
                [*command[:2], str(parent_alias), *command[3:]],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(parent_alias_result.returncode, 0)
            self.assertIn("must not contain symlink path components", parent_alias_result.stderr)

            root_alias_parent = parent / "evidence-root-alias"
            root_alias_parent.mkdir()
            alias = root_alias_parent / INDIRECT_UNIT
            alias.symlink_to(root, target_is_directory=True)
            root_alias = subprocess.run(
                [*command[:2], str(alias), *command[3:]],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(root_alias.returncode, 0)
            self.assertIn("must not contain symlink path components", root_alias.stderr)

            outside = parent / "outside"
            outside.mkdir()
            (root / "unlisted-symlink").symlink_to(outside, target_is_directory=True)
            nested_link = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertNotEqual(nested_link.returncode, 0)
            self.assertIn("tree contains a symlink", nested_link.stderr)

    def test_external_table_bhi_targeting_indexed_read_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-external-unsafe-bounds-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            negative = root / "negative-external-table"

            source_path = negative / "source-image.bin"
            source_bytes = bytearray(source_path.read_bytes())
            facts_path = negative / "external-table-facts.json"
            facts = json.loads(facts_path.read_text(encoding="utf-8"))
            function = facts["selectedFunction"]
            guard = facts["instructionBinding"]["guard"]
            indexed_read = facts["instructionBinding"]["indexedRead"]
            branch_address = guard["branchAddress"]
            unsafe_target = indexed_read["address"]
            branch_delta = unsafe_target - branch_address
            self.assertGreater(branch_delta, 0)
            self.assertEqual(branch_delta % 4, 0)
            branch_file_offset = function["fileOffset"] + branch_address - function["value"]
            original_word = struct.unpack_from("<I", source_bytes, branch_file_offset)[0]
            immediate = (branch_delta // 4) & 0x7FFFF
            mutated_word = (original_word & ~(0x7FFFF << 5)) | (immediate << 5)
            struct.pack_into("<I", source_bytes, branch_file_offset, mutated_word)
            self.assertEqual(original_word & 0xFF00001F, 0x54000008)
            self.assertEqual(mutated_word & 0xFF00001F, 0x54000008)
            decoded_immediate = (mutated_word >> 5) & 0x7FFFF
            if decoded_immediate & (1 << 18):
                decoded_immediate -= 1 << 19
            self.assertEqual(branch_address + decoded_immediate * 4, unsafe_target)
            self.assertNotEqual(original_word, mutated_word)
            source_path.write_bytes(source_bytes)

            # Refresh source-derived claims coherently so this negative reaches
            # the semantic B.HI destination guard, not an integrity/hash check.
            source_sha256 = _sha(source_bytes)
            facts["sourceSha256"] = source_sha256
            facts["instructionBinding"]["guard"]["defaultTarget"] = unsafe_target
            branch_row = next(
                row for row in facts["instructionBinding"]["instructions"]
                if row["address"] == branch_address
            )
            branch_row["word"] = f"0x{mutated_word:08x}"
            _write_json(facts_path, facts)

            command_path = negative / "producer-command.json"
            command = json.loads(command_path.read_text(encoding="utf-8"))
            command["sourceSha256"] = source_sha256
            command["argv"][21] = source_sha256
            _write_json(command_path, command)

            stage_path = negative / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["sourceSha256"] = source_sha256
            _write_json(stage_path, stage)
            producer_path = negative / "producer.stdout"
            producer = json.loads(producer_path.read_text(encoding="utf-8"))
            producer["stage"]["sourceSha256"] = source_sha256
            _write_json(producer_path, producer)

            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["sourceSha256"] = source_sha256
            result["producerCommandSha256"] = _sha(command_path.read_bytes())
            result["producerStdoutSha256"] = _sha(producer_path.read_bytes())
            result["externalTableFactsSha256"] = _sha(facts_path.read_bytes())
            _write_json(result_path, result)
            _refresh_indirect_manifest(root)

            rejected = self.run_checker(root)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(
                "external-table B.HI taken edge is unsafe: target is not the final bounded default-return block",
                rejected.stderr,
            )
            self.assertNotIn("SHA256SUMS hash mismatch", rejected.stderr)
            self.assertNotIn("sourceSha256", rejected.stderr)
            self.assertNotIn("producer output does not prove", rejected.stderr)

    def test_external_table_owner_and_instruction_links_reject_refreshed_claim_tampering(self) -> None:
        mutations = (
            ("dynsym identity", lambda facts: facts["importedTableSymbol"].__setitem__("symbolIndex", 2)),
            ("object binding", lambda facts: facts["importedTableSymbol"].__setitem__("binding", "WEAK")),
            ("object type", lambda facts: facts["importedTableSymbol"].__setitem__("type", "NOTYPE")),
            ("relocation symbol owner", lambda facts: facts["relocation"].__setitem__("symbolIndex", 2)),
            ("relocation class", lambda facts: facts["relocation"].__setitem__("type", 1026)),
            ("GOT mapping", lambda facts: facts["gotSlot"].__setitem__("virtualAddress", facts["gotSlot"]["virtualAddress"] + 8)),
            ("GOT instruction link", lambda facts: facts["instructionBinding"]["gotAddressProducer"].__setitem__("resolvedSlotAddress", 0x2408)),
            ("indexed-read base", lambda facts: facts["instructionBinding"]["indexedRead"].__setitem__("baseRegister", "x10")),
            ("BR target dataflow", lambda facts: facts["instructionBinding"]["indirectBranch"].__setitem__("targetRegister", "x2")),
        )
        for label, mutate in mutations:
            with self.subTest(label=label):
                result = self.reject_refreshed_external_fact_mutation(mutate)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("owner/link facts differ", result.stderr)
                self.assertNotIn("SHA256SUMS hash mismatch", result.stderr)

    def test_external_table_diagnostic_tampering_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-external-diagnostic-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            negative = root / "negative-external-table"
            producer_path = negative / "producer.stdout"
            producer = json.loads(producer_path.read_text(encoding="utf-8"))
            producer["diagnostics"][0]["message"] = "claimed external import failure"
            producer["stage"]["diagnostics"][0]["message"] = "claimed external import failure"
            _write_json(producer_path, producer)
            _write_json(negative / "stage.json", producer["stage"])
            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["producerStdoutSha256"] = _sha(producer_path.read_bytes())
            _write_json(result_path, result)
            _refresh_indirect_manifest(root)
            rejected = self.run_checker(root)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("stable diagnostic family and message", rejected.stderr)
            self.assertNotIn("SHA256SUMS hash mismatch", rejected.stderr)

    def test_external_table_failure_stage_tampering_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-external-stage-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            negative = root / "negative-external-table"
            producer_path = negative / "producer.stdout"
            producer = json.loads(producer_path.read_text(encoding="utf-8"))
            producer["stage"]["firstFailureStage"] = "rehydration"
            _write_json(producer_path, producer)
            _write_json(negative / "stage.json", producer["stage"])
            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["firstFailureStage"] = "rehydration"
            result["producerStdoutSha256"] = _sha(producer_path.read_bytes())
            _write_json(result_path, result)
            _refresh_indirect_manifest(root)
            rejected = self.run_checker(root)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("failed Protected Image producer stage", rejected.stderr)
            self.assertNotIn("SHA256SUMS hash mismatch", rejected.stderr)

    def test_forged_behavior_equality_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-equality-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            (positive / "target.stdout").write_bytes(b"different transformed stream\n")
            behavior_path = positive / "jump-table-behavior.json"
            behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
            behavior["transformedStdoutSha256"] = _sha((positive / "target.stdout").read_bytes())
            _write_json(behavior_path, behavior)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("stdoutEqual", result.stderr)

    def test_forged_stream_hash_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-stream-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            (root / INDIRECT_UNIT / "baseline.stderr").write_bytes(b"forged stderr")
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("baselineStderrSha256", result.stderr)

    def test_forged_target_selection_fact_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-target-selection-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            behavior_path = root / INDIRECT_UNIT / "jump-table-behavior.json"
            behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
            behavior["targetSelectionFacts"]["caseResults"][2] = 91
            _write_json(behavior_path, behavior)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("target-selection facts", result.stderr)

    def test_forged_source_table_edit_offsets_are_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-table-offsets-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            rehydration_path = root / INDIRECT_UNIT / "rehydration.json"
            rehydration = json.loads(rehydration_path.read_text(encoding="utf-8"))
            for index, edit in enumerate(rehydration["layoutEvidence"]["jumpTableEdits"]):
                edit["offset"]["value"] = 0x500 + index * 4
            _write_json(rehydration_path, rehydration)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not confined to the four entries in the distinct output clone", result.stderr)

    def test_forged_source_symbol_report_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-source-symbols-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            readelf_path = root / INDIRECT_UNIT / "source-readelf.txt"
            text = readelf_path.read_text(encoding="utf-8")
            readelf_path.write_text(text.replace("0000000000001028", "0000000000001088", 1), encoding="utf-8")
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match its ELF dynamic symbol entry", result.stderr)

    def test_forged_address_map_range_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-address-map-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            rehydration_path = root / INDIRECT_UNIT / "rehydration.json"
            rehydration = json.loads(rehydration_path.read_text(encoding="utf-8"))
            rehydration["layoutEvidence"]["addressMap"][0]["sourceRange"]["virtualAddress"]["value"] = 0x5000
            _write_json(rehydration_path, rehydration)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("source function and all target symbols are not bound by one unique address-map range", result.stderr)

    def test_layout_evidence_requires_schema_v3_clone_preserving_contract(self) -> None:
        def mutate(positive: Path) -> None:
            path = positive / "rehydration.json"
            evidence = json.loads(path.read_text(encoding="utf-8"))
            evidence["layoutEvidence"]["schemaVersion"] = 1
            evidence["layoutEvidence"].pop("jumpTableTargetBindings")
            _write_json(path, evidence)

        result = self.reject_refreshed_mutation(mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lacks the current schema v3 clone-preserving contract", result.stderr)

    def test_clone_policy_ranges_and_integer_tokens_reject_refreshed_tampering(self) -> None:
        mutations = {
            "missing clone": lambda layout: layout.__setitem__("jumpTableClones", []),
            "duplicate clone": lambda layout: layout["jumpTableClones"].append(layout["jumpTableClones"][0]),
            "clone file range": lambda layout: layout["jumpTableClones"][0]["outputRange"]["fileOffset"].__setitem__("value", 0x704),
            "clone VA": lambda layout: layout["jumpTableClones"][0]["outputRange"]["virtualAddress"].__setitem__("value", 0x4004),
            "source range": lambda layout: layout["jumpTableClones"][0]["sourceTableRange"].__setitem__("size", 12),
            "permissions": lambda layout: layout["jumpTableClones"][0].__setitem__("permissions", 5),
            "ownership": lambda layout: layout["jumpTableClones"][0].__setitem__("ownership", 2),
            "rewrite policy": lambda layout: layout["jumpTableClones"][0].__setitem__("rewritePolicy", 0),
            "owner inventory": lambda layout: layout["jumpTableClones"][0].__setitem__("ownerInventoryComplete", True),
            "producer address": lambda layout: layout["jumpTableClones"][0]["tableReferenceProducers"][0].__setitem__("instructionAddress", 0x100C),
            "output row": lambda layout: layout["jumpTableTargetBindings"][0]["outputEntryRange"]["fileOffset"].__setitem__("value", 0x704),
            "base identity": lambda layout: layout["jumpTableTargetBindings"][0]["targetBaseIdentity"].__setitem__("value", "0x1030"),
        }
        for key, value in (("schemaVersion", 2), ("schemaVersion", 3.0), ("schemaVersion", "3")):
            mutations[f"{key} {value!r}"] = lambda layout, v=value: layout.__setitem__("schemaVersion", v)
        for key in ("permissions", "ownership", "rewritePolicy"):
            for value in (True, 0.0, "0"):
                mutations[f"{key} {value!r}"] = lambda layout, k=key, v=value: layout["jumpTableClones"][0].__setitem__(k, v)
        for label, change in mutations.items():
            with self.subTest(label=label):
                def mutate(positive: Path) -> None:
                    path = positive / "rehydration.json"
                    record = json.loads(path.read_text(encoding="utf-8"))
                    change(record["layoutEvidence"])
                    _write_json(path, record)
                result = self.reject_refreshed_mutation(mutate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("checksum mismatch", result.stderr.lower())

    def test_native_original_clone_permissions_and_consumer_bytes_reject_refreshed_tampering(self) -> None:
        mutations = {
            "original table": (lambda image: struct.pack_into("<i", image, 0x400, 4), "changed the original"),
            "clone bytes": (lambda image: struct.pack_into("<i", image, 0x704, 12), "rewritten clone bytes"),
            "clone PT_LOAD permissions": (lambda image: struct.pack_into("<I", image, 64 + 3 * 56 + 4, 6), "PF_R-only"),
            "consumer retargeting": (lambda image: struct.pack_into("<I", image, 0x610, 0xF0FFFFE1), "dispatch chain"),
            "tagged ADDG instead of ADD": (lambda image: struct.pack_into("<I", image, 0x614, 0x91800021), "dispatch chain"),
        }
        for label, (change, message) in mutations.items():
            with self.subTest(label=label):
                def mutate(positive: Path) -> None:
                    native_path = positive / "native-image.bin"
                    image = bytearray(native_path.read_bytes())
                    change(image)
                    native_path.write_bytes(image)
                    native_hash = _sha(bytes(image))
                    handoff_path = positive / "handoff.json"
                    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
                    handoff["nativeImageSha256"] = native_hash
                    _write_json(handoff_path, handoff)
                    behavior_path = positive / "jump-table-behavior.json"
                    behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
                    behavior["nativeSha256"] = native_hash
                    behavior["targetHandoffSha256"] = _sha(handoff_path.read_bytes())
                    _write_json(behavior_path, behavior)
                    path = positive / "rehydration.json"
                    record = json.loads(path.read_text(encoding="utf-8"))
                    record["nativeImageSha256"] = native_hash
                    record["layoutEvidence"]["outputSha256"] = native_hash
                    _write_json(path, record)
                    self.refresh_native_image_bindings(positive)
                result = self.reject_refreshed_mutation(mutate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stderr)

    def test_forged_output_target_va_is_rejected_after_hash_refresh(self) -> None:
        def mutate(positive: Path) -> None:
            path = positive / "rehydration.json"
            evidence = json.loads(path.read_text(encoding="utf-8"))
            binding = evidence["layoutEvidence"]["jumpTableTargetBindings"][0]
            binding["outputTargetAddress"]["value"] += 4
            _write_json(path, evidence)

        result = self.reject_refreshed_mutation(mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the retained layout address-map decision", result.stderr)

    def test_forged_output_target_base_is_rejected_after_hash_refresh(self) -> None:
        def mutate(positive: Path) -> None:
            path = positive / "rehydration.json"
            evidence = json.loads(path.read_text(encoding="utf-8"))
            binding = evidence["layoutEvidence"]["jumpTableTargetBindings"][0]
            binding["outputTargetBaseAddress"]["value"] += 4
            _write_json(path, evidence)

        result = self.reject_refreshed_mutation(mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the retained layout address-map decision", result.stderr)

    def test_forged_target_binding_entry_index_or_offset_is_rejected_after_hash_refresh(self) -> None:
        mutations = (
            (
                "entry index",
                lambda binding: binding.__setitem__("entryIndex", 1),
                "missing, duplicate, or unknown jump-table entry bindings",
            ),
            (
                "source entry offset",
                lambda binding: binding["sourceEntryRange"]["fileOffset"].__setitem__("value", 0x404),
                "entry index/offset does not identify its source ELF table row",
            ),
            (
                "source entry VA",
                lambda binding: binding["sourceEntryRange"]["virtualAddress"].__setitem__("value", 0x2004),
                "entry index/offset does not identify its source ELF table row",
            ),
        )
        for label, mutate_binding, message in mutations:
            with self.subTest(label=label):
                def mutate(positive: Path) -> None:
                    path = positive / "rehydration.json"
                    evidence = json.loads(path.read_text(encoding="utf-8"))
                    mutate_binding(evidence["layoutEvidence"]["jumpTableTargetBindings"][0])
                    _write_json(path, evidence)

                result = self.reject_refreshed_mutation(mutate)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_forged_target_mapping_range_is_rejected_after_hash_refresh(self) -> None:
        def mutate(positive: Path) -> None:
            path = positive / "rehydration.json"
            evidence = json.loads(path.read_text(encoding="utf-8"))
            evidence["layoutEvidence"]["addressMap"][0]["outputRange"]["virtualAddress"]["value"] += 4
            _write_json(path, evidence)

        result = self.reject_refreshed_mutation(mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not have exactly one fully containing file-backed PT_LOAD owner", result.stderr)

    def test_missing_or_duplicate_target_binding_is_rejected_after_hash_refresh(self) -> None:
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                def mutate(positive: Path) -> None:
                    path = positive / "rehydration.json"
                    evidence = json.loads(path.read_text(encoding="utf-8"))
                    bindings = evidence["layoutEvidence"]["jumpTableTargetBindings"]
                    if duplicate:
                        bindings.append(dict(bindings[0]))
                    else:
                        bindings.pop(0)
                    _write_json(path, evidence)

                result = self.reject_refreshed_mutation(mutate)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("missing one unique output target binding", result.stderr)

    def test_forged_materialized_table_bytes_are_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-native-table-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            native_path = positive / "native-image.bin"
            native = bytearray(native_path.read_bytes())
            struct.pack_into("<i", native, 0x704, 12)
            native_path.write_bytes(native)
            native_hash = _sha(bytes(native))
            behavior_path = positive / "jump-table-behavior.json"
            behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
            behavior["nativeSha256"] = native_hash
            handoff_path = positive / "handoff.json"
            handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
            handoff["nativeImageSha256"] = native_hash
            _write_json(handoff_path, handoff)
            behavior["targetHandoffSha256"] = _sha(handoff_path.read_bytes())
            _write_json(behavior_path, behavior)
            rehydration_path = positive / "rehydration.json"
            rehydration = json.loads(rehydration_path.read_text(encoding="utf-8"))
            rehydration["nativeImageSha256"] = native_hash
            rehydration["layoutEvidence"]["outputSha256"] = native_hash
            _write_json(rehydration_path, rehydration)
            self.refresh_native_image_bindings(positive)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("rewritten clone bytes", result.stderr)

    def test_forged_handoff_status_is_rejected_after_all_hashes_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-status-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            positive = root / INDIRECT_UNIT
            behavior_path = positive / "jump-table-behavior.json"
            behavior = json.loads(behavior_path.read_text(encoding="utf-8"))
            for filename in ("source-handoff.json", "handoff.json"):
                path = positive / filename
                handoff = json.loads(path.read_text(encoding="utf-8"))
                handoff["entryStatus"] = 92
                handoff["processStatus"] = 92
                _write_json(path, handoff)
            behavior["sourceHandoffSha256"] = _sha((positive / "source-handoff.json").read_bytes())
            behavior["targetHandoffSha256"] = _sha((positive / "handoff.json").read_bytes())
            behavior["baselineStatus"] = 92
            behavior["transformedStatus"] = 92
            behavior["baselineEntryStatus"] = 92
            behavior["transformedEntryStatus"] = 92
            _write_json(behavior_path, behavior)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("complete-table execution oracle", result.stderr)

    def test_fake_negative_diagnostic_is_rejected_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-negative-diagnostic-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            negative = root / "negative-index-clobber"
            producer_path = negative / "producer.stdout"
            producer = json.loads(producer_path.read_text(encoding="utf-8"))
            producer["diagnostics"][0]["message"] = "fixture claims an unrelated error"
            producer["stage"]["diagnostics"][0]["message"] = "fixture claims an unrelated error"
            _write_json(producer_path, producer)
            _write_json(negative / "stage.json", producer["stage"])
            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["producerStdoutSha256"] = _sha(producer_path.read_bytes())
            _write_json(result_path, result)
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("stable diagnostic family and message", result.stderr)

    def test_forged_out_of_range_table_value_is_rejected_after_hash_refresh(self) -> None:
        def mutate(negative: Path) -> None:
            path = negative / "mutation.json"
            facts = json.loads(path.read_text(encoding="utf-8"))
            facts["mutatedEncodedValue"] = 0x7FFFFFDF
            _write_json(path, facts)

        result = self.reject_refreshed_negative_mutation("negative-out-of-range-target", mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mutation facts differ", result.stderr)

    def test_forged_out_of_range_target_claim_is_rejected_after_hash_refresh(self) -> None:
        def mutate(negative: Path) -> None:
            path = negative / "mutation.json"
            facts = json.loads(path.read_text(encoding="utf-8"))
            facts["computedTargetAddress"] = 0x1038
            _write_json(path, facts)

        result = self.reject_refreshed_negative_mutation("negative-out-of-range-target", mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mutation facts differ", result.stderr)

    def test_out_of_range_negative_requires_its_specific_producer_diagnostic(self) -> None:
        def mutate(negative: Path) -> None:
            for filename in ("producer.stdout", "stage.json"):
                path = negative / filename
                record = json.loads(path.read_text(encoding="utf-8"))
                stage = record["stage"] if filename == "producer.stdout" else record
                stage["diagnostics"][0]["message"] = INDIRECT_NEGATIVES["negative-malformed-table"]
                _write_json(path, record)
            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["producerStdoutSha256"] = _sha((negative / "producer.stdout").read_bytes())
            _write_json(result_path, result)

        result = self.reject_refreshed_negative_mutation("negative-out-of-range-target", mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("stable diagnostic family and message", result.stderr)

    def test_forged_out_of_range_first_failure_stage_is_rejected_after_checksum_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-negative-stage-") as directory:
            temp_root = Path(directory)
            source = temp_root / "synthetic-valid-evidence"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, temp_root)

            valid = self.run_checker(root)
            self.assertEqual(valid.returncode, 0, valid.stderr)

            negative = root / "negative-out-of-range-target"
            producer_path = negative / "producer.stdout"
            producer = json.loads(producer_path.read_text(encoding="utf-8"))
            producer["stage"]["firstFailureStage"] = "rehydration"
            _write_json(producer_path, producer)

            stage_path = negative / "stage.json"
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            stage["firstFailureStage"] = "rehydration"
            _write_json(stage_path, stage)

            result_path = negative / "negative-result.json"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            result["firstFailureStage"] = "rehydration"
            result["producerStdoutSha256"] = _sha(producer_path.read_bytes())
            _write_json(result_path, result)

            # Recompute the copied positive child's manifest and the outer
            # evidence manifest so rejection must come from the stage claim.
            _refresh_indirect_manifest(root / INDIRECT_UNIT)
            _refresh_indirect_manifest(root)
            tampered = self.run_checker(root)
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn(
                "producer output does not prove a failed Protected Image producer stage",
                tampered.stderr,
            )
            self.assertNotIn("SHA256SUMS hash mismatch", tampered.stderr)

    def test_forged_negative_publication_claim_is_rejected_after_hash_refresh(self) -> None:
        def mutate(negative: Path) -> None:
            path = negative / "negative-result.json"
            result = json.loads(path.read_text(encoding="utf-8"))
            result["protectedImagePublished"] = True
            _write_json(path, result)

        result = self.reject_refreshed_negative_mutation("negative-out-of-range-target", mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("negative-result.json claims", result.stderr)

    def test_published_native_image_is_rejected_after_manifest_refresh(self) -> None:
        def mutate(negative: Path) -> None:
            (negative / "native-image.bin").write_bytes(b"forged publication")

        result = self.reject_refreshed_negative_mutation("negative-out-of-range-target", mutate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("downstream image/loader artifact", result.stderr)

    def test_out_of_range_relative_table_mutator_records_actual_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-mutate-") as directory:
            root = Path(directory)
            original = root / "input.so"
            mutated = root / "source.so"
            report = root / "mutation.json"
            original.write_bytes(_jump_table_elf(transformed=False))
            result = subprocess.run(
                [
                    sys.executable, str(INDIRECT_MUTATOR),
                    "--input", str(original), "--output", str(mutated), "--report", str(report),
                    "--mode", "out-of-executable-range",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            facts = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(facts["mutatedEncodedValue"], 0x7FFFFFE0)
            self.assertEqual(facts["computedTargetAddress"], 0x1028 + 0x7FFFFFE0)
            self.assertEqual(facts["inputSha256"], _sha(original.read_bytes()))
            self.assertEqual(facts["sourceSha256"], _sha(mutated.read_bytes()))

    def test_required_negative_artifact_is_rejected_after_manifest_refresh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indirect-control-required-negative-") as directory:
            source = Path(directory) / "source"
            source.mkdir()
            self.create_evidence(source)
            root = self.copy_evidence(source, Path(directory))
            (root / "negative-index-clobber" / "producer.stderr").unlink()
            _refresh_indirect_manifest(root)
            result = self.run_checker(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("producer.stderr", result.stderr)


if __name__ == "__main__":
    unittest.main()
