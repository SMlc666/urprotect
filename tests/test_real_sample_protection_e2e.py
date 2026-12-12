"""Unit tests for normalized real-sample end-to-end outcomes."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/run-real-sample-protection-e2e.py"
sys.path.insert(0, str(ROOT / "scripts"))
import real_sample_schema as REAL_SAMPLE_SCHEMA  # noqa: E402
SPEC = importlib.util.spec_from_file_location("real_sample_protection_e2e", RUNNER)
assert SPEC is not None and SPEC.loader is not None
E2E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E2E)
GATE_SPEC = importlib.util.spec_from_file_location(
    "real_sample_evidence_gate", ROOT / "scripts/check-real-sample-evidence.py"
)
assert GATE_SPEC is not None and GATE_SPEC.loader is not None
GATE = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(GATE)

IDENTITY = {
    "table": "dynsym",
    "index": 2385,
    "name": "main",
    "address": "0x32b80",
    "size": 6268,
}
SOURCE_SHA256 = "a" * 64
CANDIDATE_SHA256 = "b" * 64
NODEJS_IDENTITY = {
    "table": "dynsym",
    "index": 6681,
    "name": "main",
    "address": "0x249a278",
    "size": 8,
}
NODEJS_SOURCE_SHA256 = "c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37"


def create_test_runtime_loader(runtime_root: Path, loader_path: str) -> str:
    loader_bytes = b"synthetic test runtime loader"
    loader = runtime_root / loader_path.lstrip("/")
    loader.parent.mkdir(parents=True, exist_ok=True)
    loader.write_bytes(loader_bytes)
    return hashlib.sha256(loader_bytes).hexdigest()


class RealSampleProtectionOutcomeTests(unittest.TestCase):
    def test_checker_supervision_failures_are_bounded_unavailable_outcomes(self) -> None:
        for supervisor_status in (124, 125, 127):
            with self.subTest(supervisor_status=supervisor_status):
                replay = E2E.make_replay_record(
                    "real-sample.independent-evidence-checker",
                    ["real-sample.independent-evidence-checker", "<EVIDENCE-ROOT>"],
                    supervisor_status,
                    hashlib.sha256(b"").hexdigest(),
                    hashlib.sha256(b"bounded supervisor failure").hexdigest(),
                )
                stage, failure = E2E.project_independent_checker_outcome(
                    protected_status=supervisor_status,
                    rehydration_status=0,
                    protected_diagnostic=None,
                    rehydration_diagnostic=None,
                    replay=replay,
                )

                self.assertEqual("environment-unavailable", stage["status"])
                self.assertEqual("unavailable", stage["checks"][0]["status"])
                self.assertEqual(supervisor_status, stage["checks"][0]["supervisorStatus"])
                self.assertEqual("IndependentCheckerUnavailable", failure["diagnostic"]["code"])
                self.assertEqual(supervisor_status, failure["replay"]["exitStatus"])
                self.assertEqual([], GATE.check_independent_evidence_stage(stage, failure))

                function = E2E.build_function_outcome(
                    IDENTITY,
                    SOURCE_SHA256,
                    candidate_sha256=CANDIDATE_SHA256,
                    phase1_transformed=True,
                    candidate_generated=True,
                    candidate_rejected=False,
                    end_to_end={"status": "environment-unavailable", "firstFailure": failure},
                )
                self.assertEqual("not-run", function["validationStatus"])
                self.assertEqual("independent-validation-unavailable", function["firstFailure"]["stage"])

    def test_runtime_loader_digest_follows_absolute_symlink_inside_closure(self) -> None:
        loader_bytes = b"registry-bound runtime loader bytes"
        with tempfile.TemporaryDirectory(prefix="real-sample-loader-closure-") as directory:
            root = Path(directory)
            loader = root / "lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
            loader.parent.mkdir(parents=True)
            loader.write_bytes(loader_bytes)
            alias = root / "lib64/ld-linux-aarch64.so.1"
            alias.parent.mkdir(parents=True)
            alias.symlink_to("/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1")
            relative_alias = root / "lib/ld-linux-aarch64.so.1"
            relative_alias.symlink_to("aarch64-linux-gnu/ld-linux-aarch64.so.1")

            self.assertEqual(
                hashlib.sha256(loader_bytes).hexdigest(),
                E2E._runtime_loader_sha256(root, "/lib64/ld-linux-aarch64.so.1"),
            )
            self.assertEqual(
                hashlib.sha256(loader_bytes).hexdigest(),
                E2E._runtime_loader_sha256(root, "/lib/ld-linux-aarch64.so.1"),
            )

    def test_runtime_loader_digest_rejects_missing_or_escaping_loader(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-loader-closure-") as directory:
            root = Path(directory)
            (root / "lib").mkdir()
            escaping_alias = root / "lib/ld-linux-aarch64.so.1"
            escaping_alias.symlink_to("/../../etc/passwd")

            with self.assertRaises(E2E.RowError):
                E2E._runtime_loader_sha256(root, "/lib/ld-linux-aarch64.so.1")
            with self.assertRaises(E2E.RowError):
                E2E._runtime_loader_sha256(root, "/lib/missing-loader.so")

    def test_handoff_process_diagnostic_projection_is_useful_and_contains_no_bindings(self) -> None:
        sanitized_stderr = (
            "<path>: <path>: version `GLIBC_2.38' not found (required by <path>\n"
        )
        record = {
            "schemaVersion": 1,
            "kind": "native-handoff-process-diagnostic",
            "producer": "rehydration-isolation-diagnostics.py",
            "commandId": "real-sample.native-image-handoff",
            "resultPath": "handoff-isolation.json",
            "resultSha256": "a" * 64,
            "outcome": "target-exit",
            "attempted": True,
            "readinessSeen": True,
            "modeSelection": {"mode": "root"},
            "exitStatus": 1,
            "isolationStdoutBytes": 0,
            "isolationStdoutSha256": hashlib.sha256(b"").hexdigest(),
            "sanitizedStdout": "",
            "sanitizedStdoutSha256": hashlib.sha256(b"").hexdigest(),
            "isolationStderrBytes": len(sanitized_stderr.encode()),
            "isolationStderrSha256": "b" * 64,
            "sanitizedStderr": sanitized_stderr,
            "sanitizedStderrSha256": hashlib.sha256(sanitized_stderr.encode()).hexdigest(),
            "summary": "isolated native-handoff command exited 1 after readiness: "
            "<path>: <path>: version `GLIBC_2.38' not found (required by <path>",
        }

        projection = REAL_SAMPLE_SCHEMA.project_handoff_process_diagnostic(
            record, expected_exit_status=1
        )

        self.assertEqual("<path>", projection["sanitizedStderr"].split(":", 1)[0])
        self.assertIn("GLIBC_2.38", projection["summary"])
        serialized = json.dumps(projection)
        self.assertNotIn("sha256", serialized.lower())
        self.assertNotIn("a" * 64, serialized)
        self.assertNotIn("b" * 64, serialized)
        self.assertNotIn("/tmp/", serialized)
        self.assertNotIn("nested-target-output", serialized)

    def test_handoff_process_diagnostic_is_projected_into_failure_report_not_target_streams(self) -> None:
        sanitized_stderr = "<path>: version `GLIBC_2.38' not found (required by <path>\n"
        record = {
            "schemaVersion": 1,
            "kind": "native-handoff-process-diagnostic",
            "producer": "rehydration-isolation-diagnostics.py",
            "commandId": "real-sample.native-image-handoff",
            "resultPath": "handoff-isolation.json",
            "resultSha256": "a" * 64,
            "outcome": "target-exit",
            "attempted": True,
            "readinessSeen": True,
            "modeSelection": {"mode": "root"},
            "exitStatus": 1,
            "isolationStdoutBytes": 0,
            "isolationStdoutSha256": hashlib.sha256(b"").hexdigest(),
            "sanitizedStdout": "",
            "sanitizedStdoutSha256": hashlib.sha256(b"").hexdigest(),
            "isolationStderrBytes": len(sanitized_stderr.encode()),
            "isolationStderrSha256": "b" * 64,
            "sanitizedStderr": sanitized_stderr,
            "sanitizedStderrSha256": hashlib.sha256(sanitized_stderr.encode()).hexdigest(),
            "summary": "isolated native-handoff command exited 1 after readiness: "
            "<path>: version `GLIBC_2.38' not found (required by <path>",
        }
        command = {
            "commandId": "real-sample.native-image-handoff",
            "exitStatus": 1,
        }
        first_failure = {
            "stage": "baseline-target-behavior",
            "diagnostic": {"code": "BehaviorValidationFailed", "message": "The handoff failed."},
            "replay": command,
        }

        with tempfile.TemporaryDirectory(prefix="real-sample-process-diagnostic-") as directory:
            unit_root = Path(directory)
            (unit_root / "handoff-process-diagnostic.json").write_text(json.dumps(record), encoding="utf-8")
            (unit_root / "target.stderr").write_text("nested-target-output must stay private", encoding="utf-8")

            E2E._attach_handoff_process_diagnostic(first_failure, unit_root, command)

        projection = first_failure["processDiagnostic"]
        self.assertIn("GLIBC_2.38", projection["sanitizedStderr"])
        self.assertNotIn("nested-target-output", json.dumps(projection))
        self.assertNotIn("sha256", json.dumps(projection).lower())

    def test_handoff_process_diagnostic_projection_rejects_raw_path_token_and_digest(self) -> None:
        sanitized_stderr = "safe loader error"
        record = {
            "schemaVersion": 1,
            "kind": "native-handoff-process-diagnostic",
            "producer": "rehydration-isolation-diagnostics.py",
            "commandId": "real-sample.native-image-handoff",
            "resultPath": "handoff-isolation.json",
            "resultSha256": "a" * 64,
            "outcome": "target-exit",
            "attempted": True,
            "readinessSeen": True,
            "modeSelection": {"mode": "root"},
            "exitStatus": 1,
            "isolationStdoutBytes": 0,
            "isolationStdoutSha256": hashlib.sha256(b"").hexdigest(),
            "sanitizedStdout": "",
            "sanitizedStdoutSha256": hashlib.sha256(b"").hexdigest(),
            "isolationStderrBytes": len(sanitized_stderr.encode()),
            "isolationStderrSha256": "b" * 64,
            "sanitizedStderr": sanitized_stderr,
            "sanitizedStderrSha256": hashlib.sha256(sanitized_stderr.encode()).hexdigest(),
            "summary": "isolated native-handoff command exited 1 after readiness: safe loader error",
        }
        for unsafe in (
            "/tmp/private/sample",
            "__URP_ISOLATION_READY__:" + "c" * 64 + "__",
            "d" * 64,
        ):
            with self.subTest(unsafe=unsafe[:32]):
                changed = dict(record)
                changed["sanitizedStderr"] = unsafe
                changed["summary"] = (
                    f"isolated native-handoff command exited 1 after readiness: {unsafe}"
                )[:240]
                with self.assertRaises(ValueError):
                    REAL_SAMPLE_SCHEMA.project_handoff_process_diagnostic(
                        changed, expected_exit_status=1
                    )

    def test_terminal_rejection_is_successful_row_evidence_production(self) -> None:
        result = {
            "projectId": "gnu-bash",
            "tier": "pr",
            "status": "rejected",
            "endToEnd": {
                "status": "rejected",
                "firstFailure": {"stage": "candidate", "diagnostic": {"code": "PassUnsupported"}},
            },
        }

        with patch.object(E2E, "parse_args", return_value=argparse.Namespace()), patch.object(
            E2E, "run_row", return_value=result
        ):
            self.assertEqual(0, E2E.main())

    def test_row_without_terminal_record_remains_a_process_failure(self) -> None:
        with patch.object(E2E, "parse_args", return_value=argparse.Namespace()), patch.object(
            E2E, "run_row", side_effect=E2E.RowError("row did not produce a terminal report")
        ):
            self.assertEqual(1, E2E.main())

    def test_gnu_readelf_version_annotation_matches_raw_symbol_name_by_exact_identity(self) -> None:
        readelf_identity = {
            "table": "dynsym",
            "index": 107,
            "name": "lua_pushfstring@@LUA_5.4",
            "address": "0x9d34",
            "size": 208,
        }
        string_table_identity = {
            **readelf_identity,
            "name": "lua_pushfstring",
        }

        self.assertTrue(E2E._selected_identity_matches_exact_elf(readelf_identity, string_table_identity))
        for field, value in (("index", 108), ("address", "0x9d38"), ("size", 212), ("table", "symtab")):
            changed = dict(string_table_identity)
            changed[field] = value
            self.assertFalse(E2E._selected_identity_matches_exact_elf(readelf_identity, changed), field)
        changed_name = dict(string_table_identity)
        changed_name["name"] = "lua_pushfstring_other"
        self.assertFalse(E2E._selected_identity_matches_exact_elf(readelf_identity, changed_name))
        malformed_annotation = {**readelf_identity, "name": "lua_pushfstring@@"}
        self.assertFalse(E2E._selected_identity_matches_exact_elf(malformed_annotation, string_table_identity))

    def test_candidate_failure_projection_preserves_product_classification_and_diagnostic(self) -> None:
        function = {
            "outcome": "PassUnsupported",
            "diagnostics": [{
                "severity": "Error",
                "code": "ProtectionUnsupportedInstruction",
                "message": "The selected function has no return instruction in its bounded CFG.",
            }],
        }

        self.assertEqual(
            {
                "classification": "PassUnsupported",
                "diagnostic": {
                    "code": "ProtectionUnsupportedInstruction",
                    "message": "The selected function has no return instruction in its bounded CFG.",
                },
            },
            E2E._normalized_producer_outcome(function),
        )

    def test_semantic_plan_malformed_unwind_failure_is_projected_from_unique_report_error(self) -> None:
        function = {
            "selected": True,
            "transformed": True,
            "diagnostics": [],
        }
        producer_report = {
            "success": False,
            "firstFailureStage": "SemanticPlan",
            "output": {"published": False},
            "diagnostics": [
                {
                    "severity": "Warning",
                    "code": "UnwindMetadataUnsupported",
                    "message": "CFI opcode 0x2D is preserved as opaque data.",
                    "offset": 20016982,
                },
                {
                    "severity": "Error",
                    "code": "UnwindMetadataMalformed",
                    "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
                    "offset": 20016920,
                },
            ],
        }
        expected = {
            "classification": "InvalidInput",
            "diagnostic": {
                "code": "UnwindMetadataMalformed",
                "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
                "offset": 20016920,
            },
        }

        self.assertEqual(expected, E2E._normalized_producer_outcome(function, producer_report))

        ambiguous_reports = (
            {**producer_report, "diagnostics": producer_report["diagnostics"] + [producer_report["diagnostics"][1]]},
            {**producer_report, "firstFailureStage": "CandidateGeneration"},
            {**producer_report, "output": {"published": True}},
            {**producer_report, "diagnostics": [*producer_report["diagnostics"], None]},
            {
                **producer_report,
                "diagnostics": [
                    {
                        "severity": "Error",
                        "code": "UnwindMetadataMalformed",
                        "message": "Unsafe path /private/input.elf",
                        "offset": 20016920,
                    },
                ],
            },
        )
        for report in ambiguous_reports:
            with self.subTest(report=report):
                self.assertEqual(E2E.UNKNOWN_PRODUCER_OUTCOME, E2E._normalized_producer_outcome(function, report))
        self.assertEqual(
            E2E.UNKNOWN_PRODUCER_OUTCOME,
            E2E._normalized_producer_outcome({**function, "transformed": False}, producer_report),
        )

    def test_semantic_plan_projection_requires_one_homogeneous_validated_owner_failure(self) -> None:
        function = {
            "selected": True,
            "transformed": True,
            "diagnostics": [],
        }
        message = "The selected-function GLOB_DAT data reference lacks a matching validated dynamic-symbol import owner."
        producer_report = {
            "success": False,
            "firstFailureStage": "SemanticPlan",
            "output": {"published": False},
            "diagnostics": [
                {"severity": "Error", "code": "IndirectTargetUnresolved", "message": message, "offset": 786304},
                {"severity": "Error", "code": "IndirectTargetUnresolved", "message": message, "offset": 786160},
            ],
        }

        self.assertEqual(
            {
                "classification": "CandidateNeedsValidation",
                "diagnostic": {"code": "IndirectTargetUnresolved", "message": message},
            },
            E2E._normalized_producer_outcome(function, producer_report),
        )

        mixed_errors = {
            **producer_report,
            "diagnostics": [
                *producer_report["diagnostics"],
                {
                    "severity": "Error",
                    "code": "SemanticPlanMalformed",
                    "message": "The selected-function ADRP/LDR chain reaches unsupported relocation owner type 1027.",
                    "offset": 786312,
                },
            ],
        }
        duplicate_offsets = {
            **producer_report,
            "diagnostics": [
                producer_report["diagnostics"][0],
                {**producer_report["diagnostics"][1], "offset": 786304},
            ],
        }
        malformed_offset = {
            **producer_report,
            "diagnostics": [
                *producer_report["diagnostics"],
                {"severity": "Error", "code": "IndirectTargetUnresolved", "message": message, "offset": True},
            ],
        }
        for report in (mixed_errors, duplicate_offsets, malformed_offset):
            with self.subTest(report=report):
                self.assertEqual(
                    E2E.UNKNOWN_PRODUCER_OUTCOME,
                    E2E._normalized_producer_outcome(function, report),
                )

    def test_indirect_target_diagnostic_projection_keeps_specific_code_offset_and_summary(self) -> None:
        register_states = (
            "x1=Unknown:0:0:0,x9=InvalidOwner:0:0:0,x10=Constant:0:0:0,x11=Constant:0:0:0",
            "x1=Constant:0:0:0,x20=Constant:0:0:0",
            "x3=StackAddress:0:0:-248,x8=StackAddress:0:0:-288,x9=InvalidOwner:0:0:0,"
            "x10=ElfAddress:0:3A1000:0,x11=Constant:0:0:0,x12=Constant:0:0:0,"
            "x13=StackAddress:0:0:-64,x29=StackAddress:0:0:-208,x31=StackAddress:0:0:-288",
            "x1=Constant:0:0:0,x20=Constant:0:0:0",
        )
        target_registers = ("X3", "X3", "X2", "X3")
        offsets = (4740, 92644, 2599656, 262292)
        for target, registers, offset in zip(target_registers, register_states, offsets, strict=True):
            with self.subTest(target=target, offset=offset):
                producer_message = (
                    f"BLR {target} target provenance is missing or conflicts across control-flow paths, "
                    "register writes, stack slots, or AAPCS call clobbers; "
                    f"incoming registers: {registers}; guards: ."
                )
                self.assertGreater(len(producer_message), 0)
                outcome = E2E._normalized_producer_outcome({
                    "outcome": "CandidateNeedsValidation",
                    "diagnostics": [{
                        "severity": "Error",
                        "code": "IndirectTargetUnresolved",
                        "message": producer_message,
                        "offset": offset,
                    }],
                })

                self.assertEqual({
                    "classification": "CandidateNeedsValidation",
                    "diagnostic": {
                        "code": "IndirectTargetUnresolved",
                        "message": (
                            f"BLR {target} target provenance is missing or conflicts across control-flow paths, "
                            "register writes, stack slots, or AAPCS call clobbers"
                        ),
                        "offset": offset,
                    },
                }, outcome)
                self.assertNotIn("=", outcome["diagnostic"]["message"])
                self.assertNotIn("/", outcome["diagnostic"]["message"])

    def test_closed_entry_indirect_target_diagnostic_is_projected_and_ambiguous_reports_stay_unknown(self) -> None:
        identity = {
            "table": "dynsym",
            "index": 27,
            "name": "_ZN5aria210OutputFile6printfEPKcz",
            "address": "0x1200",
            "size": 176,
        }
        producer_message = (
            "BLR target provenance requires a source-digest-bound closed-entry inventory covering "
            "incoming direct-control-flow and exception/unwind landing-pad transfers for the selected "
            "extent; current symbol/FDE and relocation evidence does not establish that inventory."
        )
        function = {
            "table": identity["table"],
            "tableIndex": identity["index"],
            "name": identity["name"],
            "address": int(identity["address"], 16),
            "size": identity["size"],
            "selected": True,
            "transformed": False,
            "outcome": "CandidateNeedsValidation",
            "diagnostics": [{
                "severity": "Error",
                "code": "IndirectTargetUnresolved",
                "message": producer_message,
                "offset": 4740,
            }],
        }
        producer_report = {
            "success": False,
            "firstFailureStage": "SemanticPlan",
            "output": {"published": False},
            "functions": [function],
            "diagnostics": [dict(function["diagnostics"][0])],
        }
        matching_functions = [
            item for item in producer_report["functions"]
            if isinstance(item, dict) and E2E._identity_in_report(item, identity)
        ]
        expected = {
            "classification": "CandidateNeedsValidation",
            "diagnostic": {
                "code": "IndirectTargetUnresolved",
                "message": (
                    "BLR target provenance requires a source-bound closed-entry inventory "
                    "for direct-control-flow, exception, and unwind transfers."
                ),
                "offset": 4740,
            },
        }

        self.assertEqual(1, len(matching_functions))
        self.assertEqual(expected, E2E._normalized_producer_outcome(matching_functions[0], producer_report))

        ambiguous_functions = (
            {**function, "diagnostics": [*function["diagnostics"], dict(function["diagnostics"][0])]},
            {**function, "outcome": "PassUnsupported"},
            {**function, "selected": False},
            {**function, "transformed": True},
            {**function, "diagnostics": [{**function["diagnostics"][0], "offset": True}]},
            {
                **function,
                "diagnostics": [{
                    **function["diagnostics"][0],
                    "message": producer_message + " /tmp/private",
                }],
            },
        )
        for changed in ambiguous_functions:
            with self.subTest(function=changed):
                self.assertEqual(
                    E2E.UNKNOWN_PRODUCER_OUTCOME,
                    E2E._normalized_producer_outcome(changed, producer_report),
                )

        ambiguous_reports = (
            {**producer_report, "firstFailureStage": "CandidateGeneration"},
            {**producer_report, "output": {"published": True}},
            {
                **producer_report,
                "diagnostics": [
                    *producer_report["diagnostics"],
                    dict(producer_report["diagnostics"][0]),
                ],
            },
            {
                **producer_report,
                "diagnostics": [{**producer_report["diagnostics"][0], "code": "SemanticPlanMalformed"}],
            },
        )
        for changed in ambiguous_reports:
            with self.subTest(producer_report=changed):
                self.assertEqual(
                    E2E.UNKNOWN_PRODUCER_OUTCOME,
                    E2E._normalized_producer_outcome(function, changed),
                )

    def test_malformed_or_unsafe_producer_diagnostics_remain_generic_unknown(self) -> None:
        unsafe_message = "raw producer path /tmp/private/target with digest " + ("a" * 64)
        malformed_functions = (
            None,
            {"outcome": "PassUnsupported", "diagnostics": []},
            {"outcome": "UnknownClassification", "diagnostics": [{
                "severity": "Error", "code": "ProtectionUnsupportedInstruction", "message": "unsafe"
            }]},
            {"outcome": "PassUnsupported", "diagnostics": [{
                "severity": "Error", "code": "Unsafe/Code", "message": "unsafe"
            }]},
            {"outcome": "PassUnsupported", "diagnostics": [{
                "severity": "Error", "code": "ProtectionUnsupportedInstruction", "message": unsafe_message
            }]},
            {"outcome": "PassUnsupported", "diagnostics": [{
                "severity": "Error", "code": "ProtectionUnsupportedInstruction",
                "message": "A safe-looking diagnostic.", "offset": True,
            }]},
            {"outcome": "PassUnsupported", "diagnostics": [
                {"severity": "Error", "code": "ProtectionUnsupportedInstruction", "message": "First diagnostic."},
                {"severity": "Error", "code": "AddressUnmapped", "message": "Second diagnostic."},
            ]},
            {"outcome": "PassUnsupported", "diagnostics": [
                {"severity": "Error", "code": "ProtectionUnsupportedInstruction", "message": "Valid error."},
                None,
            ]},
            {"outcome": "PassUnsupported", "diagnostics": [
                {"severity": "Error", "code": "ProtectionUnsupportedInstruction", "message": "Valid error."},
                {"severity": "Warning"},
            ]},
            {"outcome": "PassUnsupported", "diagnostics": [
                {"severity": "Error", "code": "ProtectionUnsupportedInstruction", "message": "Valid error."},
                {"severity": ["Warning"], "code": "AddressUnmapped", "message": "Malformed severity."},
            ]},
            {"outcome": "PassUnsupported", "diagnostics": [{
                "severity": "Error", "code": "IndirectTargetUnresolved",
                "message": "BLR X3 target provenance is missing; incoming registers: /unsafe",
            }]},
        )
        expected = {
            "classification": "Unknown",
            "diagnostic": {
                "code": "ProducerOutcomeUnavailable",
                "message": "No sanitized producer classification was retained.",
            },
        }

        for case_index, function in enumerate(malformed_functions):
            with self.subTest(case_index=case_index):
                outcome = E2E._normalized_producer_outcome(function)
                self.assertEqual(expected, outcome)
                serialized = json.dumps(outcome)
                self.assertNotIn("/tmp", serialized)
                self.assertNotIn("a" * 64, serialized)

    def test_producer_report_reader_rejects_malformed_oversized_and_symlinked_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-producer-report-") as directory:
            root = Path(directory)
            malformed = root / "malformed.json"
            malformed.write_text("{broken", encoding="utf-8")
            duplicate_keys = root / "duplicate-keys.json"
            duplicate_keys.write_text(
                '{"success": false, "functions": [], "functions": '
                '[{"outcome": "PassUnsupported", "diagnostics": []}]}',
                encoding="utf-8",
            )
            duplicate_nested_keys = root / "duplicate-nested-keys.json"
            duplicate_nested_keys.write_text(
                '{"functions": [{"outcome": "PassUnsupported", '
                '"outcome": "ValidatedWithinScope", "diagnostics": []}]}',
                encoding="utf-8",
            )
            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (E2E.MAX_PRODUCER_REPORT_BYTES + 1))
            target = root / "target.json"
            target.write_text(json.dumps({"functions": [{"outcome": "PassUnsupported"}]}), encoding="utf-8")
            symlink = root / "symlink.json"
            symlink.symlink_to(target)

            self.assertEqual({}, E2E._load_producer_report(malformed))
            self.assertEqual({}, E2E._load_producer_report(duplicate_keys))
            self.assertEqual({}, E2E._load_producer_report(duplicate_nested_keys))
            duplicate_report = E2E._load_producer_report(duplicate_keys)
            duplicate_functions = duplicate_report.get("functions")
            duplicate_function = (
                duplicate_functions[0]
                if isinstance(duplicate_functions, list) and len(duplicate_functions) == 1
                else None
            )
            self.assertEqual(
                E2E.UNKNOWN_PRODUCER_OUTCOME,
                E2E._normalized_producer_outcome(duplicate_function),
            )
            self.assertEqual({}, E2E._load_producer_report(oversized))
            self.assertEqual({}, E2E._load_producer_report(symlink))
            self.assertEqual({}, E2E._load_producer_report(root / "missing.json"))

    def test_classified_candidate_failures_are_retained_for_every_previously_aborting_row(self) -> None:
        project_ids = ("git", "gnu-tar", "htop", "aria2", "cpio", "iproute2")
        producer_outcomes = {
            "aria2": ("CandidateNeedsValidation", "IndirectTargetUnresolved", 4740,
                      "BLR X3 target provenance is missing or conflicts across control-flow paths, "
                      "register writes, stack slots, or AAPCS call clobbers; incoming registers: "
                      "x1=Unknown:0:0:0,x9=InvalidOwner:0:0:0,x10=Constant:0:0:0,x11=Constant:0:0:0; guards: ."),
            "cpio": ("CandidateNeedsValidation", "IndirectTargetUnresolved", 92644,
                     "BLR X3 target provenance is missing or conflicts across control-flow paths, "
                     "register writes, stack slots, or AAPCS call clobbers; incoming registers: "
                     "x1=Constant:0:0:0,x20=Constant:0:0:0; guards: ."),
            "git": ("CandidateNeedsValidation", "IndirectTargetUnresolved", 2599656,
                    "BLR X2 target provenance is missing or conflicts across control-flow paths, "
                    "register writes, stack slots, or AAPCS call clobbers; incoming registers: "
                    "x3=StackAddress:0:0:-248,x8=StackAddress:0:0:-288,x9=InvalidOwner:0:0:0,"
                    "x10=ElfAddress:0:3A1000:0,x11=Constant:0:0:0,x12=Constant:0:0:0,"
                    "x13=StackAddress:0:0:-64,x29=StackAddress:0:0:-208,x31=StackAddress:0:0:-288; guards: ."),
            "gnu-tar": ("CandidateNeedsValidation", "IndirectTargetUnresolved", 262292,
                        "BLR X3 target provenance is missing or conflicts across control-flow paths, "
                        "register writes, stack slots, or AAPCS call clobbers; incoming registers: "
                        "x1=Constant:0:0:0,x20=Constant:0:0:0; guards: ."),
            "htop": ("PassUnsupported", "AddressUnmapped", 69008,
                     "Function 'main' has a branch target outside its symbol range."),
            "iproute2": ("PassUnsupported", "ProtectionUnsupportedInstruction", 60868,
                         "The selected function contains a call, indirect branch, or PC-relative "
                         "instruction outside the initial rewrite subset."),
        }
        manifest_path = ROOT / "fixtures/real-samples/manifest.json"
        policy_path = ROOT / "fixtures/real-samples/protection-policy.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="real-sample-unclassified-candidates-") as directory:
            root = Path(directory)
            repo_root = root / "repo"
            repo_root.mkdir()

            def write_producer_report(argv, *, stdout_path, stderr_path, **_kwargs):
                stdout_path.write_bytes(b"")
                stderr_path.write_bytes(b"")
                classification, code, offset, message = producer_outcomes[project_id]
                producer_report = {
                    "success": False,
                    "functions": [{
                        "table": identity["table"],
                        "tableIndex": identity["index"],
                        "name": identity["name"],
                        "address": int(identity["address"], 16),
                        "size": identity["size"],
                        "transformed": False,
                        "outcome": classification,
                        "diagnostics": [{
                            "severity": "Error",
                            "code": code,
                            "message": message,
                            "offset": offset,
                        }],
                    }],
                }
                report_path = Path(argv[argv.index("--json") + 1])
                report_path.write_text(json.dumps(producer_report), encoding="utf-8")
                return 4

            for project_id in project_ids:
                with self.subTest(project_id=project_id):
                    project = next(item for item in manifest["corpus"]["projects"] if item["projectId"] == project_id)
                    project_policy = policy["projects"][project_id]
                    identity = project_policy["selectorReview"][0]["identity"]
                    selector = project_policy["selectors"][0]
                    source_sha256 = project_policy["sourceSha256"]
                    row_root = root / project_id
                    sample_root = row_root / "artifacts/real-samples/pr" / project_id
                    protection_root = sample_root / "function-protection"
                    protection_root.mkdir(parents=True)
                    input_path = row_root / project_id
                    input_path.write_bytes(f"locked {project_id} input placeholder".encode())
                    (sample_root / "runtime-closure.json").write_text(json.dumps({
                        "schemaVersion": 1,
                        "projectId": project_id,
                        "runtime": "glibc",
                        "loader": project["target"]["loader"],
                        "status": "assembled",
                    }), encoding="utf-8")
                    (protection_root / "inventory.json").write_text(json.dumps({
                        "status": "complete",
                        "sourceSha256": source_sha256,
                    }), encoding="utf-8")
                    (protection_root / "report.json").write_text(json.dumps({
                        "schemaVersion": 1,
                        "projectId": project_id,
                        "tier": "pr",
                        "sourceSha256": source_sha256,
                        "selection": {
                            "resolutions": [{"selector": selector, "matches": [identity]}],
                        },
                    }), encoding="utf-8")
                    original_file_sha256 = E2E.file_sha256

                    def file_sha256(path: Path, **kwargs) -> str:
                        if path == input_path:
                            return source_sha256
                        return original_file_sha256(path, **kwargs)

                    arguments = argparse.Namespace(
                        repo_root=repo_root,
                        sample_root=sample_root,
                        input=input_path,
                        runtime_root=row_root / "runtime",
                        protected_root=repo_root / f".artifacts/protected-image/pr/glibc/real-sample.{project_id}",
                        project_id=project_id,
                        tier="pr",
                        manifest=manifest_path,
                        protection_policy=policy_path,
                    )
                    loader_sha256 = create_test_runtime_loader(
                        arguments.runtime_root,
                        project["target"]["loader"],
                    )
                    with patch.object(E2E, "file_sha256", side_effect=file_sha256), patch.object(
                        E2E, "elf_function", return_value=(identity, b"locked function bytes")
                    ), patch.object(E2E, "_bounded_process", side_effect=write_producer_report):
                        result = E2E.run_row(arguments)

                    written = json.loads((protection_root / "report.json").read_text(encoding="utf-8"))
                    self.assertEqual("rejected", result["status"])
                    self.assertEqual("completed", written["candidateRunStatus"])
                    self.assertEqual([identity], [item["identity"] for item in written["functions"]])
                    function = written["functions"][0]
                    self.assertTrue(function["attempted"])
                    self.assertFalse(function["candidateGenerated"])
                    self.assertEqual("not-run", function["validationStatus"])
                    self.assertEqual("candidate-generation", function["firstFailure"]["stage"])
                    self.assertEqual(function["firstFailure"]["diagnostic"], written["endToEnd"]["firstFailure"]["diagnostic"])
                    classification, code, offset, message = producer_outcomes[project_id]
                    self.assertEqual(classification, written["endToEnd"]["producerOutcome"]["classification"])
                    self.assertEqual(code, written["endToEnd"]["producerOutcome"]["diagnostic"]["code"])
                    self.assertEqual(offset, written["endToEnd"]["producerOutcome"]["diagnostic"]["offset"])
                    self.assertEqual(
                        message.split(";", 1)[0],
                        written["endToEnd"]["producerOutcome"]["diagnostic"]["message"],
                    )
                    self.assertNotIn(
                        "incoming registers",
                        written["endToEnd"]["producerOutcome"]["diagnostic"]["message"],
                    )
                    self.assertEqual(identity, function["identity"])
                    self.assertEqual(loader_sha256, written["endToEnd"]["runtimeIdentity"]["loaderSha256"])
                    self.assertTrue((protection_root / "checksums.json").is_file())

    def test_lua_versioned_selector_preserves_raw_producer_outcome_and_policy_identity(self) -> None:
        project_id = "lua"
        manifest_path = ROOT / "fixtures/real-samples/manifest.json"
        policy_path = ROOT / "fixtures/real-samples/protection-policy.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        project = next(item for item in manifest["corpus"]["projects"] if item["projectId"] == project_id)
        project_policy = policy["projects"][project_id]
        identity = project_policy["selectorReview"][0]["identity"]
        source_sha256 = project_policy["sourceSha256"]
        selector = "dynsym:107"
        self.assertEqual("lua_pushfstring@@LUA_5.4", identity["name"])

        with tempfile.TemporaryDirectory(prefix="real-sample-lua-e2e-") as directory:
            root = Path(directory)
            repo_root = root / "repo"
            repo_root.mkdir()
            sample_root = root / "artifacts/real-samples/pr/lua"
            protection_root = sample_root / "function-protection"
            protection_root.mkdir(parents=True)
            input_path = root / "lua"
            input_path.write_bytes(b"locked Lua input placeholder")
            (sample_root / "runtime-closure.json").write_text(json.dumps({
                "schemaVersion": 1,
                "projectId": project_id,
                "runtime": "glibc",
                "loader": project["target"]["loader"],
                "status": "assembled",
            }), encoding="utf-8")
            (protection_root / "inventory.json").write_text(json.dumps({
                "status": "complete",
                "sourceSha256": source_sha256,
            }), encoding="utf-8")
            (protection_root / "report.json").write_text(json.dumps({
                "schemaVersion": 1,
                "projectId": project_id,
                "tier": "pr",
                "sourceSha256": source_sha256,
                "selection": {
                    "resolutions": [{"selector": selector, "matches": [identity]}],
                },
            }), encoding="utf-8")

            raw_identity = {**identity, "name": "lua_pushfstring"}
            original_file_sha256 = E2E.file_sha256

            def file_sha256(path: Path, **kwargs) -> str:
                if path == input_path:
                    return source_sha256
                return original_file_sha256(path, **kwargs)

            def write_lua_producer_report(argv, *, stdout_path, stderr_path, **_kwargs):
                stdout_path.write_bytes(b"")
                stderr_path.write_bytes(b"")
                producer_report = {
                    "success": False,
                    "functions": [{
                        "table": "dynsym",
                        "tableIndex": 107,
                        "name": "lua_pushfstring",
                        "address": int(identity["address"], 16),
                        "size": identity["size"],
                        "transformed": False,
                        "outcome": "PassUnsupported",
                        "diagnostics": [{
                            "severity": "Error",
                            "code": "ProtectionUnsupportedInstruction",
                            "message": (
                                "The selected function contains a call, indirect branch, or PC-relative "
                                "instruction outside the initial rewrite subset."
                            ),
                            "offset": 40256,
                        }],
                    }],
                }
                report_path = Path(argv[argv.index("--json") + 1])
                report_path.write_text(json.dumps(producer_report), encoding="utf-8")
                return 4

            arguments = argparse.Namespace(
                repo_root=repo_root,
                sample_root=sample_root,
                input=input_path,
                runtime_root=root / "runtime",
                protected_root=repo_root / ".artifacts/protected-image/pr/glibc/real-sample.lua",
                project_id=project_id,
                tier="pr",
                manifest=manifest_path,
                protection_policy=policy_path,
            )
            loader_sha256 = create_test_runtime_loader(
                arguments.runtime_root,
                project["target"]["loader"],
            )
            with patch.object(E2E, "file_sha256", side_effect=file_sha256), patch.object(
                E2E, "elf_function", return_value=(raw_identity, b"locked Lua function bytes")
            ), patch.object(E2E, "_bounded_process", side_effect=write_lua_producer_report):
                result = E2E.run_row(arguments)

            written = json.loads((protection_root / "report.json").read_text(encoding="utf-8"))
            function = written["functions"][0]
            self.assertEqual("rejected", result["endToEnd"]["status"])
            self.assertEqual(identity, result["endToEnd"]["selectorIdentity"])
            self.assertEqual("completed", written["candidateRunStatus"])
            self.assertEqual(identity, function["identity"])
            self.assertTrue(function["attempted"])
            self.assertEqual("candidate-generation", function["firstFailure"]["stage"])
            self.assertEqual("PassUnsupported", written["endToEnd"]["producerOutcome"]["classification"])
            self.assertEqual(
                "ProtectionUnsupportedInstruction",
                written["endToEnd"]["producerOutcome"]["diagnostic"]["code"],
            )
            self.assertEqual(40256, written["endToEnd"]["producerOutcome"]["diagnostic"]["offset"])
            self.assertEqual(loader_sha256, written["endToEnd"]["runtimeIdentity"]["loaderSha256"])
            self.assertTrue((protection_root / "checksums.json").is_file())

    def test_nodejs_bionic_candidate_failure_is_retained_without_runtime_borrowing(self) -> None:
        manifest_path = ROOT / "fixtures/real-samples/manifest.json"
        policy_path = ROOT / "fixtures/real-samples/protection-policy.json"
        bionic_lock_path = ROOT / "fixtures/real-samples/bionic-node-runtime-lock.json"
        lock_sha256 = hashlib.sha256(bionic_lock_path.read_bytes()).hexdigest()
        project = next(
            item for item in json.loads(manifest_path.read_text(encoding="utf-8"))["corpus"]["projects"]
            if item["projectId"] == "nodejs"
        )
        self.assertEqual("bionic", project["target"]["runtime"])

        with tempfile.TemporaryDirectory(prefix="real-sample-nodejs-e2e-") as directory:
            root = Path(directory)
            repo_root = root / "repo"
            repo_root.mkdir()
            sample_root = root / "artifacts/real-samples/pr/nodejs"
            protection_root = sample_root / "function-protection"
            protection_root.mkdir(parents=True)
            input_path = root / "node"
            input_path.write_bytes(b"locked Node input placeholder")
            noisy_producer_stdout = (
                b"Warning UnwindMetadataUnsupported: preserved opaque CFI at offset 20016982\n" * 30000
            )
            self.assertGreater(len(noisy_producer_stdout), E2E.MAX_COMMAND_OUTPUT_BYTES)
            report = {
                "schemaVersion": 1,
                "projectId": "nodejs",
                "tier": "pr",
                "sourceSha256": NODEJS_SOURCE_SHA256,
                "selection": {
                    "resolutions": [{"selector": "dynsym:6681", "matches": [NODEJS_IDENTITY]}],
                },
            }
            (protection_root / "inventory.json").write_text(
                json.dumps({"status": "complete", "sourceSha256": NODEJS_SOURCE_SHA256}), encoding="utf-8"
            )
            (protection_root / "report.json").write_text(json.dumps(report), encoding="utf-8")
            closure = {
                "schemaVersion": 1,
                "projectId": "nodejs",
                "runtime": "bionic",
                "loader": "/system/bin/linker64",
                "status": "assembled",
                "lockSha256": lock_sha256,
                "image": "termux/termux-docker@sha256:e19ea56dd687563849826cbda57da714ae23277ee463e21f39917dbc0a59bab4",
                "imageId": "sha256:4afeef45d346a5e377724efede889c9ccad1046a71e097037494d16f15467c2e",
                "sourceArtifactSha256": NODEJS_SOURCE_SHA256,
            }
            closure_path = sample_root / "runtime-closure.json"
            closure_path.write_text(json.dumps(closure), encoding="utf-8")
            original_file_sha256 = E2E.file_sha256

            def file_sha256(path: Path, **kwargs) -> str:
                if path == input_path:
                    return NODEJS_SOURCE_SHA256
                return original_file_sha256(path, **kwargs)

            def reject_exact_candidate(argv, *, cwd, stdout_path, stderr_path, **kwargs):
                product_path = Path(argv[argv.index("--json") + 1])
                product_path.write_text(json.dumps({
                    "success": False,
                    "firstFailureStage": "SemanticPlan",
                    "output": {"published": False},
                    "diagnostics": [{
                        "severity": "Error",
                        "code": "UnwindMetadataMalformed",
                        "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
                    "offset": 20016920,
                    }],
                    "functions": [{
                        "table": "dynsym",
                        "tableIndex": 6681,
                        "name": "main",
                        "address": 0x249A278,
                        "size": 8,
                        "selected": True,
                        "transformed": True,
                        "diagnostics": [],
                    }],
                }), encoding="utf-8")
                stdout_path.write_bytes(noisy_producer_stdout)
                stderr_path.write_bytes(b"The .eh_frame_hdr contains bytes outside its declared FDE table.\n")
                return 4

            arguments = argparse.Namespace(
                repo_root=repo_root,
                sample_root=sample_root,
                input=input_path,
                runtime_root=root / "runtime",
                protected_root=repo_root / ".artifacts/protected-image/pr/bionic/real-sample.nodejs",
                project_id="nodejs",
                tier="pr",
                manifest=manifest_path,
                protection_policy=policy_path,
            )
            with patch.object(E2E, "file_sha256", side_effect=file_sha256), patch.object(
                E2E, "elf_function", return_value=(NODEJS_IDENTITY, b"locked function bytes")
            ), patch.object(E2E, "_bounded_process", side_effect=reject_exact_candidate) as process, patch.object(
                E2E, "_safe_remove_protected_root"
            ):
                result = E2E.run_row(arguments)

            self.assertEqual("rejected", result["status"])
            self.assertEqual(NODEJS_IDENTITY, result["function"]["identity"])
            self.assertEqual("not-run", result["function"]["validationStatus"])
            self.assertEqual("bionic", result["endToEnd"]["runtimeIdentity"]["runtime"])
            self.assertEqual(lock_sha256, result["endToEnd"]["runtimeIdentity"]["lockSha256"])
            self.assertEqual("/system/bin/linker64", result["endToEnd"]["runtimeIdentity"]["loaderPath"])
            self.assertEqual(
                {
                    "classification": "InvalidInput",
                    "diagnostic": {
                        "code": "UnwindMetadataMalformed",
                        "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
                        "offset": 20016920,
                    },
                },
                result["endToEnd"]["producerOutcome"],
            )
            self.assertEqual("failed", result["endToEnd"]["stages"][1]["status"])
            self.assertFalse(result["function"]["candidateGenerated"])
            self.assertIsNone(result.get("candidateSha256"))
            self.assertEqual("CandidateUnavailable", result["endToEnd"]["firstFailure"]["diagnostic"]["code"])
            self.assertEqual(4, result["endToEnd"]["firstFailure"]["replay"]["exitStatus"])
            self.assertEqual(
                hashlib.sha256(b"The .eh_frame_hdr contains bytes outside its declared FDE table.\n").hexdigest(),
                result["endToEnd"]["firstFailure"]["replay"]["stderrSha256"],
            )
            self.assertTrue(all(stage["status"] == "not-run" for stage in result["endToEnd"]["stages"][2:]))
            self.assertEqual(1, process.call_count)
            self.assertIn("--function-id", process.call_args.args[0])
            self.assertEqual("dynsym:6681", process.call_args.args[0][process.call_args.args[0].index("--function-id") + 1])
            self.assertEqual(
                E2E.MAX_PRODUCER_PROCESS_OUTPUT_BYTES,
                process.call_args.kwargs["max_output_bytes"],
            )
            self.assertEqual(
                hashlib.sha256(noisy_producer_stdout).hexdigest(),
                result["endToEnd"]["firstFailure"]["replay"]["stdoutSha256"],
            )
            written = json.loads((protection_root / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(result["endToEnd"], written["endToEnd"])

    def test_row_runner_uses_the_locked_selector_without_a_bash_symbol_guard(self) -> None:
        source = RUNNER.read_text(encoding="utf-8")

        self.assertIn("def resolve_selected_row_policy(", source)
        self.assertIn("len(selectors) != 1", source)
        self.assertNotIn('selector != "dynsym:2385"', source)

    def test_selected_glibc_rows_are_admitted_without_qualifying_bionic_or_musl(self) -> None:
        manifest = json.loads((ROOT / "fixtures/real-samples/manifest.json").read_text(encoding="utf-8"))
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        project_by_id = {item["projectId"]: item for item in manifest["corpus"]["projects"]}

        runtime, selector, _policy_row = E2E.resolve_selected_row_policy(
            "perl", project_by_id["perl"], policy
        )
        self.assertEqual(("glibc", "dynsym:289"), (runtime, selector))

        runtime, selector, _policy_row = E2E.resolve_selected_row_policy(
            "nodejs", project_by_id["nodejs"], policy
        )
        self.assertEqual(("bionic", "dynsym:6681"), (runtime, selector))

        with self.assertRaisesRegex(E2E.RowError, "measured-ineligible"):
            E2E.resolve_selected_row_policy("alpine-7zip", project_by_id["alpine-7zip"], policy)

    def test_selected_musl_row_requires_and_accepts_its_exact_runtime_lock(self) -> None:
        project = {
            "target": {"runtime": "musl"},
            "provenance": {
                "artifactPath": "usr/sbin/dropbear",
                "archiveSha256": "a" * 64,
            },
        }
        policy = {
            "pilotCandidates": {
                "alpine-dropbear": {
                    "memberPath": "usr/sbin/dropbear",
                    "runtime": "musl",
                    "passes": ["control-flow-flattening"],
                },
            },
            "projects": {
                "alpine-dropbear": {
                    "memberPath": "usr/sbin/dropbear",
                    "archiveSha256": "a" * 64,
                    "runtime": "musl",
                    "passes": ["control-flow-flattening"],
                    "selectors": ["dynsym:151"],
                    "selectorReview": [{
                        "selector": "dynsym:151",
                        "identity": {
                            "table": "dynsym",
                            "index": 151,
                            "name": "sha256_init",
                            "address": "0x2169c",
                            "size": 124,
                        },
                        "reason": "The locked artifact defines this exact SSH digest initialization function.",
                    }],
                },
            },
        }

        runtime, selector, _row = E2E.resolve_selected_row_policy("alpine-dropbear", project, policy)
        self.assertEqual(("musl", "dynsym:151"), (runtime, selector))

        policy["pilotCandidates"]["alpine-dropbear"]["runtime"] = "glibc"
        with self.assertRaisesRegex(E2E.RowError, "locked project/runtime policy"):
            E2E.resolve_selected_row_policy("alpine-dropbear", project, policy)

    def test_gnu_bash_test_binop_probe_is_used_for_baseline_and_target_behavior(self) -> None:
        policy = json.loads(
            (ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8")
        )
        baseline = ["/bin/bash", "--version"]

        self.assertEqual(
            ["/bin/bash", "-c", "test 7 -gt 4"],
            E2E.select_behavior_argv("gnu-bash", "dynsym:260", policy["projects"]["gnu-bash"], baseline),
        )
        self.assertEqual(
            baseline,
            E2E.select_behavior_argv("gnu-bash", "dynsym:2385", policy["projects"]["gnu-bash"], baseline),
        )

    def test_slice6_selected_behavior_probes_match_manifest_and_runtime_closure_commands(self) -> None:
        manifest = json.loads((ROOT / "fixtures/real-samples/manifest.json").read_text(encoding="utf-8"))
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        closures = json.loads((ROOT / "fixtures/real-samples/runtime-closures.json").read_text(encoding="utf-8"))
        projects = {row["projectId"]: row for row in manifest["corpus"]["projects"]}
        expected = {
            "bind9": ["/usr/bin/dig", "-v"],
            "iproute2": ["/sbin/ip", "-V"],
            "ffmpeg": ["/usr/bin/ffmpeg", "-version"],
        }

        for project_id, argv in expected.items():
            with self.subTest(project_id=project_id):
                project = projects[project_id]
                policy_row = policy["projects"][project_id]
                closure_argv = closures["projects"][project_id]["baseline"]["command"]
                self.assertEqual(argv, closure_argv)
                self.assertEqual(argv, project["executionPolicy"]["baseline"]["command"])
                self.assertFalse(
                    REAL_SAMPLE_SCHEMA.effective_execution_policy(project, "pr")["baseline"]["applicable"]
                )
                self.assertEqual(
                    ["pr", "nightly", "release"],
                    policy_row["selectedFunctionBehaviorProbe"]["tiers"],
                )
                self.assertEqual(
                    argv,
                    E2E.select_behavior_argv(
                        project_id,
                        policy_row["selectors"][0],
                        policy_row,
                        project["executionPolicy"]["baseline"]["command"],
                        tier="pr",
                    ),
                )

    def test_selected_function_behavior_probe_rejects_unlocked_tier_or_argv(self) -> None:
        policy_row = {
            "selectedFunctionBehaviorProbe": {
                "tiers": ["pr"],
                "argv": ["/usr/bin/dig", "-v"],
                "purpose": "locked test probe",
            },
        }

        with self.assertRaisesRegex(E2E.RowError, "not locked for tier"):
            E2E.select_behavior_argv(
                "bind9", "dynsym:372", policy_row, ["/usr/bin/dig", "-v"], tier="nightly"
            )
        with self.assertRaisesRegex(E2E.RowError, "does not match the manifest and runtime-closure lock"):
            E2E.select_behavior_argv(
                "bind9", "dynsym:372", policy_row, ["/usr/bin/dig", "--version"], tier="pr"
            )

    def test_row_runner_binds_rehydration_to_the_exact_protected_unit_root(self) -> None:
        source = RUNNER.read_text(encoding="utf-8")
        rehydration = (ROOT / "scripts/run-rehydration-e2e.sh").read_text(encoding="utf-8")

        self.assertIn('runner_env["PROTECTED_IMAGE_ARTIFACT_ROOT"] = str(unit_root)', source)
        self.assertNotIn('runner_env["PROTECTED_IMAGE_ARTIFACT_ROOT"] = str(protected_parent)', source)
        self.assertIn('artifact_root="${PROTECTED_IMAGE_ARTIFACT_ROOT:-', rehydration)
        self.assertIn('PROTECTED_IMAGE_ARTIFACT_ROOT="$producer_parent"', rehydration)

    @staticmethod
    def write_minimal_aarch64_elf(path: Path, function_bytes: bytes) -> None:
        if len(function_bytes) != 4:
            raise ValueError("synthetic function must have four bytes")
        data = bytearray(512)
        ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
        struct.pack_into(
            "<16sHHIQQQIHHHHHH", data, 0,
            ident, 3, 183, 1, 0, 0, 192, 0, 64, 0, 0, 64, 5, 4,
        )
        data[64:68] = function_bytes
        data[68:74] = b"\0main\0"
        struct.pack_into("<IBBHQQ", data, 104, 1, 0x12, 0, 1, 0x1000, 4)
        names = b"\0.text\0.dynstr\0.dynsym\0.shstrtab\0"
        data[128 : 128 + len(names)] = names
        section_headers = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (1, 1, 6, 0x1000, 64, 4, 0, 0, 4, 0),
            (7, 3, 0, 0, 68, 6, 0, 0, 1, 0),
            (15, 11, 0, 0, 80, 48, 2, 1, 8, 24),
            (23, 3, 0, 0, 128, len(names), 0, 0, 1, 0),
        ]
        for index, values in enumerate(section_headers):
            struct.pack_into("<IIQQQQIIQQ", data, 192 + index * 64, *values)
        path.write_bytes(data)

    def test_bounded_process_allows_candidate_files_larger_than_output_limit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-bounded-process-") as directory:
            root = Path(directory)
            candidate = root / "candidate.elf"
            stdout_path = root / "stdout.txt"
            stderr_path = root / "stderr.txt"

            status = E2E._bounded_process(
                [
                    sys.executable,
                    "-c",
                    "from pathlib import Path; import sys; Path(sys.argv[1]).write_bytes(b'x' * (2 * 1024 * 1024)); print('ok')",
                    str(candidate),
                ],
                cwd=root,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                timeout_seconds=10,
            )

            self.assertEqual(0, status)
            self.assertEqual(2 * 1024 * 1024, candidate.stat().st_size)
            self.assertEqual("ok\n", stdout_path.read_text(encoding="utf-8"))

    def test_bounded_process_terminates_and_caps_excessive_command_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-bounded-process-") as directory:
            root = Path(directory)
            stdout_path = root / "stdout.txt"
            stderr_path = root / "stderr.txt"

            status = E2E._bounded_process(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * (2 * 1024 * 1024))"],
                cwd=root,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                timeout_seconds=10,
            )

            self.assertEqual(125, status)
            self.assertLessEqual(stdout_path.stat().st_size, E2E.MAX_COMMAND_OUTPUT_BYTES)
            self.assertIn(b"output-limit-exceeded", stdout_path.read_bytes())

    def test_bounded_process_allows_report_sized_candidate_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-producer-output-") as directory:
            root = Path(directory)
            stdout_path = root / "stdout.txt"
            stderr_path = root / "stderr.txt"

            status = E2E._bounded_process(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.buffer.write(b'x' * int(sys.argv[1])); sys.exit(4)",
                    str(E2E.MAX_COMMAND_OUTPUT_BYTES + 4096),
                ],
                cwd=root,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                timeout_seconds=10,
                max_output_bytes=E2E.MAX_PRODUCER_PROCESS_OUTPUT_BYTES,
            )

            self.assertEqual(4, status)
            self.assertEqual(E2E.MAX_COMMAND_OUTPUT_BYTES + 4096, stdout_path.stat().st_size)
            self.assertNotIn(b"output-limit-exceeded", stdout_path.read_bytes())

    def test_bounded_process_still_terminates_above_producer_report_bound(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-producer-output-limit-") as directory:
            root = Path(directory)
            stdout_path = root / "stdout.txt"
            stderr_path = root / "stderr.txt"

            status = E2E._bounded_process(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.buffer.write(b'x' * int(sys.argv[1]))",
                    str(E2E.MAX_PRODUCER_PROCESS_OUTPUT_BYTES + 4096),
                ],
                cwd=root,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                timeout_seconds=10,
                max_output_bytes=E2E.MAX_PRODUCER_PROCESS_OUTPUT_BYTES,
            )

            self.assertEqual(125, status)
            self.assertLessEqual(stdout_path.stat().st_size, E2E.MAX_PRODUCER_PROCESS_OUTPUT_BYTES)
            self.assertIn(b"output-limit-exceeded", stdout_path.read_bytes())

    def test_bounded_elf_symbol_reader_extracts_exact_aarch64_function_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-elf-reader-") as directory:
            original = Path(directory) / "original.elf"
            candidate = Path(directory) / "candidate.elf"
            self.write_minimal_aarch64_elf(original, b"\x01\x02\x03\x04")
            self.write_minimal_aarch64_elf(candidate, b"\x05\x06\x07\x08")

            identity, original_bytes = E2E.elf_function(original, "dynsym", index=1)
            candidate_identity, candidate_bytes = E2E.elf_function(candidate, "dynsym", name="main")

        self.assertEqual(
            {"table": "dynsym", "index": 1, "name": "main", "address": "0x1000", "size": 4},
            identity,
        )
        self.assertEqual(identity["name"], candidate_identity["name"])
        self.assertNotEqual(original_bytes, candidate_bytes)

    def test_empty_command_capture_hashes_as_empty_stream_but_is_not_a_valid_elf(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-empty-capture-") as directory:
            empty_log = Path(directory) / "protect.stdout"
            empty_log.write_bytes(b"")

            self.assertEqual(hashlib.sha256(b"").hexdigest(), E2E._hash_log(empty_log))
            with self.assertRaisesRegex(E2E.RowError, "bounded regular file"):
                E2E.file_sha256(empty_log)

    def test_successful_validation_is_credited_only_after_all_stages_pass(self) -> None:
        outcome = E2E.build_function_outcome(
            IDENTITY,
            SOURCE_SHA256,
            candidate_sha256=CANDIDATE_SHA256,
            phase1_transformed=True,
            candidate_generated=True,
            candidate_rejected=False,
            end_to_end={"status": "passed", "firstFailure": None},
        )

        self.assertEqual("passed", outcome["validationStatus"])
        self.assertIsNone(outcome["firstFailure"])

    def test_missing_candidate_retains_candidate_generation_failure_without_credit(self) -> None:
        failure = {
            "stage": "candidate",
            "diagnostic": {"code": "CandidateUnavailable", "message": "Candidate was not published."},
        }
        outcome = E2E.build_function_outcome(
            IDENTITY,
            SOURCE_SHA256,
            candidate_sha256=None,
            phase1_transformed=False,
            candidate_generated=False,
            candidate_rejected=False,
            end_to_end={"status": "rejected", "firstFailure": failure},
        )

        self.assertEqual("not-run", outcome["validationStatus"])
        self.assertEqual("candidate-generation", outcome["firstFailure"]["stage"])
        self.assertEqual(failure["diagnostic"], outcome["firstFailure"]["diagnostic"])

    def test_published_but_rejected_candidate_is_not_independently_validated(self) -> None:
        failure = {
            "stage": "candidate",
            "diagnostic": {"code": "CandidateRejected", "message": "Candidate was rejected."},
        }
        outcome = E2E.build_function_outcome(
            IDENTITY,
            SOURCE_SHA256,
            candidate_sha256=CANDIDATE_SHA256,
            phase1_transformed=False,
            candidate_generated=True,
            candidate_rejected=True,
            end_to_end={"status": "rejected", "firstFailure": failure},
        )

        self.assertEqual("not-run", outcome["validationStatus"])
        self.assertTrue(outcome["rejected"])
        self.assertEqual("candidate-rejection", outcome["firstFailure"]["stage"])

    def test_later_chain_failure_is_retained_as_validation_failure(self) -> None:
        failure = {
            "stage": "baseline-target-behavior",
            "diagnostic": {"code": "BehaviorMismatch", "message": "Baseline and target behavior differed."},
        }
        outcome = E2E.build_function_outcome(
            IDENTITY,
            SOURCE_SHA256,
            candidate_sha256=CANDIDATE_SHA256,
            phase1_transformed=True,
            candidate_generated=True,
            candidate_rejected=False,
            end_to_end={"status": "rejected", "firstFailure": failure},
        )

        self.assertEqual("failed", outcome["validationStatus"])
        self.assertEqual("independent-validation", outcome["firstFailure"]["stage"])
        self.assertEqual(failure["diagnostic"], outcome["firstFailure"]["diagnostic"])

    def test_row_failure_diagnostic_keeps_safe_reason_and_hides_unsafe_text(self) -> None:
        safe = E2E.RowError("locked symbol inventory does not bind the acquired input")
        unsafe = E2E.RowError("failed while reading /tmp/private/sample.bin")

        self.assertEqual(
            "locked symbol inventory does not bind the acquired input",
            E2E.safe_failure_message(safe),
        )
        self.assertEqual("row validation failed (RowError)", E2E.safe_failure_message(unsafe))

    def test_oversized_rehydration_record_rejection_projects_to_its_own_failed_stage(self) -> None:
        reason = {
            "code": "EvidenceRecordOverBound",
            "message": "The retained rehydration record exceeds the independent checker byte bound.",
        }
        replay = E2E.make_replay_record(
            "real-sample.independent-evidence-checker",
            ["real-sample.independent-evidence-checker", "<EVIDENCE-ROOT>"],
            1,
            hashlib.sha256(b"").hexdigest(),
            hashlib.sha256(b"rejected").hexdigest(),
        )

        stage, failure = E2E.project_independent_checker_outcome(
            protected_status=0,
            rehydration_status=1,
            protected_diagnostic=None,
            rehydration_diagnostic=reason,
            replay=replay,
        )

        self.assertEqual("independent-retained-evidence-checks", stage["name"])
        self.assertEqual("failed", stage["status"])
        self.assertEqual(
            [
                {"id": "protected-image-evidence", "status": "passed"},
                {"id": "rehydration-evidence", "status": "failed", "diagnostic": reason},
            ],
            stage["checks"],
        )
        self.assertEqual(stage["name"], failure["stage"])
        self.assertEqual(reason, failure["diagnostic"])
        self.assertEqual(replay, failure["replay"])
        self.assertEqual([], GATE.check_independent_evidence_stage(stage, failure))
        self.assertTrue(GATE.check_independent_evidence_stage(
            {**stage, "checks": stage["checks"][:-1]}, failure
        ))

    def test_checker_rejection_reason_is_projected_without_raw_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="real-sample-checker-diagnostic-") as directory:
            stderr = Path(directory) / "checker.stderr"
            stderr.write_text(
                "rehydration evidence file exceeds its per-file byte bound: rehydration.json\n",
                encoding="utf-8",
            )
            diagnostic = E2E._independent_checker_diagnostic("rehydration-evidence", stderr)
            self.assertEqual("EvidenceRecordOverBound", diagnostic["code"])
            self.assertIn("per-file byte bound", diagnostic["message"])

            stderr.write_text("/tmp/private token=" + "a" * 64 + " nested target output\n", encoding="utf-8")
            unsafe = E2E._independent_checker_diagnostic("rehydration-evidence", stderr)
            self.assertEqual("IndependentCheckerRejected", unsafe["code"])
            self.assertNotIn("/tmp", json.dumps(unsafe))
            self.assertNotIn("token", json.dumps(unsafe))
            self.assertNotIn("a" * 64, json.dumps(unsafe))

    def test_replay_record_rejects_path_leaks(self) -> None:
        with self.assertRaisesRegex(ValueError, "sanitized"):
            E2E.make_replay_record(
                "urprotect.protect",
                ["urprotect", "protect", "/tmp/private/input"],
                1,
                "c" * 64,
                "d" * 64,
            )


if __name__ == "__main__":
    unittest.main()
