#!/usr/bin/env python3
"""Metadata-only contract tests for real-sample function-protection evidence."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts/check-real-sample-evidence.py"
SPEC = importlib.util.spec_from_file_location("real_sample_evidence_gate", CHECKER)
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
INVENTORY_SCRIPT = ROOT / "scripts/real_sample_symbol_inventory.py"
INVENTORY_SPEC = importlib.util.spec_from_file_location("real_sample_symbol_inventory", INVENTORY_SCRIPT)
assert INVENTORY_SPEC is not None and INVENTORY_SPEC.loader is not None
INVENTORY = importlib.util.module_from_spec(INVENTORY_SPEC)
INVENTORY_SPEC.loader.exec_module(INVENTORY)
RENDER_SCRIPT = ROOT / "scripts/render-real-sample-report.py"
RENDER_SPEC = importlib.util.spec_from_file_location("render_real_sample_report", RENDER_SCRIPT)
assert RENDER_SPEC is not None and RENDER_SPEC.loader is not None
RENDER = importlib.util.module_from_spec(RENDER_SPEC)
RENDER_SPEC.loader.exec_module(RENDER)
POLICY_VALIDATOR_SCRIPT = ROOT / "scripts/validate-protection-policy.py"
POLICY_VALIDATOR_SPEC = importlib.util.spec_from_file_location("validate_protection_policy", POLICY_VALIDATOR_SCRIPT)
assert POLICY_VALIDATOR_SPEC is not None and POLICY_VALIDATOR_SPEC.loader is not None
POLICY_VALIDATOR = importlib.util.module_from_spec(POLICY_VALIDATOR_SPEC)
POLICY_VALIDATOR_SPEC.loader.exec_module(POLICY_VALIDATOR)

PROJECT_ID = "gnu-bash"
IDENTITY_KEY = "gnu-bash"
MEMBER_PATH = "bin/bash"
RUNTIME = "glibc"
ARCHIVE_SHA256 = "a" * 64
ARCHIVE_URL = "https://samples.invalid/gnu-bash.tar.xz"
ARCHIVE_VERSION = "1.0"
SOURCE_SHA256 = "b" * 64
PRODUCT_SHA256 = "c" * 64
RUNTIME_CLOSURE_SHA256 = "d" * 64
PROTECTED_IMAGE_SHA256 = "e" * 64
NATIVE_IMAGE_SHA256 = "f" * 64
STDOUT_SHA256 = "1" * 64
STDERR_SHA256 = "2" * 64
FUNCTION_IDENTITY = {
    "table": "dynsym",
    "index": 17,
    "name": "sample_function",
    "address": "0x1040",
    "size": 96,
}
NODEJS_IDENTITY = {
    "table": "dynsym",
    "index": 6681,
    "name": "main",
    "address": "0x249a278",
    "size": 8,
}


def end_to_end_record(case: str, *, supervisor_status: int = 124) -> dict:
    stages = [
        {"name": "original-input", "status": "passed", "sourceSha256": SOURCE_SHA256},
        {"name": "candidate", "status": "passed", "candidateSha256": PRODUCT_SHA256},
        {"name": "protected-image", "status": "passed", "protectedImageSha256": PROTECTED_IMAGE_SHA256},
        {"name": "rehydrated-native-image", "status": "passed", "nativeImageSha256": NATIVE_IMAGE_SHA256},
        {
            "name": "baseline-target-behavior",
            "status": "passed",
            "baselineStatus": 0,
            "targetStatus": 0,
            "baselineSignal": None,
            "targetSignal": None,
            "baselineStdoutSha256": STDOUT_SHA256,
            "targetStdoutSha256": STDOUT_SHA256,
            "baselineStderrSha256": STDERR_SHA256,
            "targetStderrSha256": STDERR_SHA256,
            "stdoutEqual": True,
            "stderrEqual": True,
        },
        {
            "name": "byte-dependent-source-checks",
            "status": "passed",
            "performedBeforeCleanup": True,
            "sourceSha256": SOURCE_SHA256,
            "candidateSha256": PRODUCT_SHA256,
            "selectorIdentity": FUNCTION_IDENTITY,
            "checks": [
                {"id": "source-symbol-identity", "status": "passed"},
                {"id": "candidate-function-bytes", "status": "passed"},
                {"id": "protected-image-source-binding", "status": "passed"},
                {"id": "native-image-source-binding", "status": "passed"},
            ],
        },
        {
            "name": "independent-retained-evidence-checks",
            "status": "passed",
            "checks": [
                {"id": "protected-image-evidence", "status": "passed"},
                {"id": "rehydration-evidence", "status": "passed"},
            ],
        },
    ]
    first_failure = None
    status = "passed"
    replay = {
        "commandId": "urprotect.protect",
        "argvTemplate": [
            "urprotect", "protect", "<SOURCE>", "--output", "<CANDIDATE>",
            "--function-id", "dynsym:17", "--pass", "control-flow-flattening",
        ],
        "exitStatus": 1,
        "stdoutSha256": "4" * 64,
        "stderrSha256": "5" * 64,
    }
    if case == "no-candidate":
        status = "rejected"
        first_failure = {
            "stage": "candidate",
            "diagnostic": {"code": "CandidateUnavailable", "message": "producer did not publish a candidate"},
            "replay": replay,
        }
        stages[1] = {"name": "candidate", "status": "failed"}
        for index in range(2, len(stages)):
            stages[index] = {"name": stages[index]["name"], "status": "not-run"}
    elif case == "candidate-rejected":
        status = "rejected"
        first_failure = {
            "stage": "candidate",
            "diagnostic": {"code": "CandidateRejected", "message": "producer rejected the generated candidate"},
            "replay": replay,
        }
        stages[1] = {"name": "candidate", "status": "failed", "candidateSha256": PRODUCT_SHA256}
        for index in range(2, len(stages)):
            stages[index] = {"name": stages[index]["name"], "status": "not-run"}
    elif case == "validation-failure":
        status = "rejected"
        first_failure = {
            "stage": "byte-dependent-source-checks",
            "diagnostic": {"code": "ValidationFailed", "message": "independent check rejected the product"},
            "replay": {**replay, "commandId": "real-sample.source-byte-checker"},
        }
        stages[5]["status"] = "failed"
        stages[5]["checks"][1]["status"] = "failed"
        stages[6] = {"name": stages[6]["name"], "status": "not-run"}
    elif case == "independent-checker-rejection":
        status = "rejected"
        reason = {
            "code": "EvidenceRecordOverBound",
            "message": "The retained rehydration.json exceeds the independent checker per-file byte bound.",
        }
        first_failure = {
            "stage": "independent-retained-evidence-checks",
            "diagnostic": reason,
            "replay": {**replay, "commandId": "real-sample.independent-evidence-checker"},
        }
        stages[6] = {
            "name": "independent-retained-evidence-checks",
            "status": "failed",
            "checks": [
                {"id": "protected-image-evidence", "status": "passed"},
                {"id": "rehydration-evidence", "status": "failed", "diagnostic": reason},
            ],
        }
    elif case == "checker-unavailable":
        status = "environment-unavailable"
        reason = {
            "code": "IndependentCheckerUnavailable",
            "message": "The independent rehydration evidence checker did not complete under the bounded runner.",
        }
        first_failure = {
            "stage": "independent-retained-evidence-checks",
            "diagnostic": reason,
            "replay": {
                **replay,
                "commandId": "real-sample.independent-evidence-checker",
                "exitStatus": supervisor_status,
            },
        }
        stages[6] = {
            "name": "independent-retained-evidence-checks",
            "status": "environment-unavailable",
            "checks": [
                {"id": "protected-image-evidence", "status": "passed"},
                {
                    "id": "rehydration-evidence",
                    "status": "unavailable",
                    "supervisorStatus": supervisor_status,
                    "diagnostic": reason,
                },
            ],
        }
    return {
        "schemaVersion": 1,
        "projectId": PROJECT_ID,
        "tier": "pr",
        "status": status,
        "sourceSha256": SOURCE_SHA256,
        "selectorIdentity": FUNCTION_IDENTITY,
        "candidateSha256": None if case == "no-candidate" else PRODUCT_SHA256,
        "protectedImageSha256": None if case in {"no-candidate", "candidate-rejected"} else PROTECTED_IMAGE_SHA256,
        "nativeImageSha256": None if case in {"no-candidate", "candidate-rejected"} else NATIVE_IMAGE_SHA256,
        "runtimeIdentity": {
            "runtime": RUNTIME,
            "closureSha256": RUNTIME_CLOSURE_SHA256,
            "loaderPath": "/lib/ld-linux-aarch64.so.1",
            "loaderSha256": "3" * 64,
        },
        "firstFailure": first_failure,
        "stages": stages,
        **({
            "producerOutcome": {
                "classification": "PassUnsupported",
                "diagnostic": {
                    "code": "ProtectionUnsupportedInstruction",
                    "message": "The selected function has no return instruction in its bounded CFG.",
                },
            }
        } if first_failure is not None and first_failure.get("stage") == "candidate" else {}),
    }


def diagnostic(stage: str, code: str, message: str) -> dict:
    return {"stage": stage, "diagnostic": {"code": code, "message": message}}


def counts_for(functions: list[dict]) -> dict[str, int]:
    return {
        "eligible": sum(item["eligible"] for item in functions),
        "attempted": sum(item["attempted"] for item in functions),
        "candidateGenerated": sum(item["candidateGenerated"] for item in functions),
        "rejected": sum(item["rejected"] for item in functions),
        "validatedPassed": sum(item["validationStatus"] == "passed" for item in functions),
        "validatedFailed": sum(item["validationStatus"] == "failed" for item in functions),
        "skipped": sum(item["skipped"] for item in functions),
        "actuallyTransformed": sum(
            item["phase1Transformed"] and item["validationStatus"] == "passed"
            for item in functions
        ),
    }


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def close_root(root: Path) -> None:
    members = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name != "checksums.json"
    }
    payload = {"schemaVersion": 1, "files": members}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    payload["rootSha256"] = hashlib.sha256(encoded).hexdigest()
    write_json(root / "checksums.json", payload)


def make_case(root: Path, case: str, *, supervisor_status: int = 124) -> tuple[list[str], dict]:
    selector = "dynsym:17"
    selectors = [selector]
    matches = [FUNCTION_IDENTITY]
    selection_status = "selected"
    selection_failure = None
    functions: list[dict] = []

    if case == "missing-selector":
        selection_status = "missing-selector"
        matches = []
        selection_failure = diagnostic(
            "selector-resolution", "FunctionNotFound", "selector did not match a unique STT_FUNC symbol"
        )
    elif case == "ambiguous-selector":
        selector = "name:sample_function"
        selectors = [selector]
        selection_status = "ambiguous-selector"
        matches = [FUNCTION_IDENTITY, {**FUNCTION_IDENTITY, "index": 18, "address": "0x10a0"}]
        selection_failure = diagnostic(
            "selector-resolution", "FunctionSelectorAmbiguous", "selector matches multiple symbol identities"
        )
    else:
        candidate_generated = case != "no-candidate"
        rejected = case == "candidate-rejected"
        validation_status = (
            "failed" if case in {"validation-failure", "independent-checker-rejection"}
            else "passed" if case in {"alias-selector", "transformed-success"}
            else "not-run"
        )
        phase1_transformed = case in {
            "validation-failure", "independent-checker-rejection", "checker-unavailable",
            "alias-selector", "transformed-success"
        }
        if case == "no-candidate":
            first_failure = diagnostic(
                "candidate-generation", "CandidateUnavailable", "producer did not publish a candidate"
            )
        elif case == "candidate-rejected":
            first_failure = diagnostic(
                "candidate-rejection", "CandidateRejected", "producer rejected the generated candidate"
            )
        elif case == "validation-failure":
            first_failure = diagnostic(
                "independent-validation", "ValidationFailed", "independent check rejected the product"
            )
        elif case == "independent-checker-rejection":
            first_failure = diagnostic(
                "independent-validation",
                "EvidenceRecordOverBound",
                "The retained rehydration.json exceeds the independent checker per-file byte bound.",
            )
        elif case == "checker-unavailable":
            first_failure = diagnostic(
                "independent-validation-unavailable",
                "IndependentCheckerUnavailable",
                "The independent rehydration evidence checker did not complete under the bounded runner.",
            )
        else:
            first_failure = None
        functions = [{
            "identity": FUNCTION_IDENTITY,
            "eligible": True,
            "attempted": True,
            "candidateGenerated": candidate_generated,
            "rejected": rejected,
            "validationStatus": validation_status,
            "sourceSha256": SOURCE_SHA256,
            "productSha256": PRODUCT_SHA256 if candidate_generated else None,
            "phase1Transformed": phase1_transformed,
            "skipped": False,
            "firstFailure": first_failure,
        }]

    inventory_symbols = [FUNCTION_IDENTITY]
    if case == "missing-selector":
        inventory_symbols = [{**FUNCTION_IDENTITY, "index": 18, "address": "0x10a0"}]
    elif case == "ambiguous-selector":
        inventory_symbols = matches
    write_json(root / "inventory.json", {
        "schemaVersion": 1,
        "producer": "run-real-sample-matrix.sh",
        "projectId": PROJECT_ID,
        "memberPath": MEMBER_PATH,
        "archiveUrl": ARCHIVE_URL,
        "archiveVersion": ARCHIVE_VERSION,
        "archiveSha256": ARCHIVE_SHA256,
        "runtime": RUNTIME,
        "sourceSha256": SOURCE_SHA256,
        "status": "complete",
        "outputLimitBytes": INVENTORY.MAX_SYMBOL_INVENTORY_OUTPUT_BYTES,
        "timeoutSeconds": INVENTORY.DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS,
        "maxFunctionRecords": INVENTORY.MAX_SYMBOL_INVENTORY_RECORDS,
        "selectableFunctionCount": len(inventory_symbols),
        "symbols": inventory_symbols,
    })

    if case == "alias-selector":
        selectors = ["name:sample_function", "dynsym:17"]
        matches = [FUNCTION_IDENTITY]
        second_resolution = {"selector": selectors[1], "matches": [FUNCTION_IDENTITY]}
        resolutions = [
            {"selector": selectors[0], "matches": [FUNCTION_IDENTITY]},
            second_resolution,
        ]
    else:
        resolutions = [{"selector": selectors[0], "matches": matches}]

    report = {
        "schemaVersion": 1,
        "producer": "run-real-sample-matrix.sh",
        "tier": "pr",
        "projectId": PROJECT_ID,
        "identityKey": IDENTITY_KEY,
        "memberPath": MEMBER_PATH,
        "archiveUrl": ARCHIVE_URL,
        "archiveVersion": ARCHIVE_VERSION,
        "archiveSha256": ARCHIVE_SHA256,
        "runtime": RUNTIME,
        "runtimeClosureSha256": RUNTIME_CLOSURE_SHA256,
        "sourceSha256": SOURCE_SHA256,
        "passes": ["control-flow-flattening"],
        "candidateRunStatus": "completed",
        "selection": {
            "status": selection_status,
            "requestedSelectors": selectors,
            "requestedSelectorCount": len(selectors),
            "uniqueRequestedFunctionCount": len({
                (identity["table"], identity["index"])
                for resolution in resolutions
                if len(resolution["matches"]) == 1
                for identity in resolution["matches"]
            }),
            "resolutions": resolutions,
            "firstFailure": selection_failure,
        },
        "functions": functions,
        "counts": counts_for(functions),
    }
    if functions:
        report["endToEnd"] = end_to_end_record(case, supervisor_status=supervisor_status)
    write_json(root / "report.json", report)

    if functions:
        product_present = functions[0]["candidateGenerated"]
        product_report = {
            "schemaVersion": 1,
            "projectId": PROJECT_ID,
            "inputSha256": SOURCE_SHA256,
            "outputSha256": PRODUCT_SHA256 if product_present else None,
            "functions": [{
                "identity": FUNCTION_IDENTITY,
                "transformed": functions[0]["phase1Transformed"],
                "eligible": functions[0]["eligible"],
                "attempted": functions[0]["attempted"],
                "candidateGenerated": functions[0]["candidateGenerated"],
                "rejected": functions[0]["rejected"],
                "skipped": functions[0]["skipped"],
            }],
        }
        write_json(root / "product-report.json", product_report)
        if functions[0]["validationStatus"] in {"passed", "failed"}:
            validation = {
                "schemaVersion": 1,
                "projectId": PROJECT_ID,
                "functions": [{
                    "identity": FUNCTION_IDENTITY,
                    "status": functions[0]["validationStatus"],
                    "sourceSha256": SOURCE_SHA256,
                    "productSha256": PRODUCT_SHA256,
                    "checks": [{
                        "id": "static-layout",
                        "status": "failed" if functions[0]["validationStatus"] == "failed" else "passed",
                    }],
                    "firstFailure": functions[0]["firstFailure"] if functions[0]["validationStatus"] == "failed" else None,
                }],
            }
            write_json(root / "validation.json", validation)

    close_root(root)
    return selectors, report


class RealSampleProtectionEvidenceTests(unittest.TestCase):
    def check_case(self, case: str, *, supervisor_status: int = 124) -> tuple[list[str], dict, Path]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "function-protection"
        root.mkdir()
        selectors, report = make_case(root, case, supervisor_status=supervisor_status)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=selectors,
        )
        return errors, report, root

    def test_missing_selector_has_a_terminal_first_failure(self) -> None:
        errors, report, _ = self.check_case("missing-selector")
        self.assertEqual([], errors)
        self.assertEqual("missing-selector", report["selection"]["status"])
        self.assertEqual("FunctionNotFound", report["selection"]["firstFailure"]["diagnostic"]["code"])
        self.assertEqual({
            "eligible": 0,
            "attempted": 0,
            "candidateGenerated": 0,
            "rejected": 0,
            "validatedPassed": 0,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 0,
        }, report["counts"])

    def test_ambiguous_selector_has_a_terminal_first_failure(self) -> None:
        errors, report, _ = self.check_case("ambiguous-selector")
        self.assertEqual([], errors)
        self.assertEqual("ambiguous-selector", report["selection"]["status"])
        self.assertEqual("FunctionSelectorAmbiguous", report["selection"]["firstFailure"]["diagnostic"]["code"])
        self.assertEqual([], report["functions"])
        self.assertEqual({
            "eligible": 0,
            "attempted": 0,
            "candidateGenerated": 0,
            "rejected": 0,
            "validatedPassed": 0,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 0,
        }, report["counts"])

    def test_selector_aliases_reconcile_to_one_function_identity(self) -> None:
        errors, report, _ = self.check_case("alias-selector")
        self.assertEqual([], errors)
        self.assertEqual(2, len(report["selection"]["resolutions"]))
        self.assertEqual(1, len(report["functions"]))
        self.assertEqual(1, report["counts"]["eligible"])
        self.assertEqual({
            "eligible": 1,
            "attempted": 1,
            "candidateGenerated": 1,
            "rejected": 0,
            "validatedPassed": 1,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 1,
        }, report["counts"])

    def test_no_candidate_retains_first_failure_and_all_counts(self) -> None:
        errors, report, _ = self.check_case("no-candidate")
        self.assertEqual([], errors)
        self.assertEqual("candidate-generation", report["functions"][0]["firstFailure"]["stage"])
        self.assertEqual(1, report["counts"]["attempted"])
        self.assertEqual(0, report["counts"]["candidateGenerated"])
        self.assertEqual({
            "eligible": 1,
            "attempted": 1,
            "candidateGenerated": 0,
            "rejected": 0,
            "validatedPassed": 0,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 0,
        }, report["counts"])

    def test_candidate_rejection_retains_source_and_product_hashes(self) -> None:
        errors, report, _ = self.check_case("candidate-rejected")
        self.assertEqual([], errors)
        function = report["functions"][0]
        self.assertEqual(SOURCE_SHA256, function["sourceSha256"])
        self.assertEqual(PRODUCT_SHA256, function["productSha256"])
        self.assertEqual("candidate-rejection", function["firstFailure"]["stage"])
        self.assertEqual({
            "eligible": 1,
            "attempted": 1,
            "candidateGenerated": 1,
            "rejected": 1,
            "validatedPassed": 0,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 0,
        }, report["counts"])

    def test_validation_failure_retains_exact_hashes_and_first_failure(self) -> None:
        errors, report, _ = self.check_case("validation-failure")
        self.assertEqual([], errors)
        function = report["functions"][0]
        self.assertEqual("failed", function["validationStatus"])
        self.assertEqual("independent-validation", function["firstFailure"]["stage"])
        self.assertEqual(1, report["counts"]["validatedFailed"])
        self.assertEqual(0, report["counts"]["actuallyTransformed"])
        self.assertEqual({
            "eligible": 1,
            "attempted": 1,
            "candidateGenerated": 1,
            "rejected": 0,
            "validatedPassed": 0,
            "validatedFailed": 1,
            "skipped": 0,
            "actuallyTransformed": 0,
        }, report["counts"])

    def test_independent_checker_rejection_has_a_failed_checker_and_matching_reason(self) -> None:
        errors, report, _ = self.check_case("independent-checker-rejection")
        self.assertEqual([], errors)
        function = report["functions"][0]
        self.assertEqual("failed", function["validationStatus"])
        self.assertEqual("independent-validation", function["firstFailure"]["stage"])
        end_to_end = report["endToEnd"]
        self.assertEqual("independent-retained-evidence-checks", end_to_end["firstFailure"]["stage"])
        self.assertEqual("EvidenceRecordOverBound", end_to_end["firstFailure"]["diagnostic"]["code"])
        checker_stage = end_to_end["stages"][-1]
        self.assertEqual("failed", checker_stage["status"])
        failed_check = checker_stage["checks"][1]
        self.assertEqual("failed", failed_check["status"])
        self.assertEqual(end_to_end["firstFailure"]["diagnostic"], failed_check["diagnostic"])

    def test_checker_supervision_failure_is_unavailable_and_does_not_count_as_rejection(self) -> None:
        for supervisor_status in (124, 125, 127):
            with self.subTest(supervisor_status=supervisor_status):
                errors, report, _ = self.check_case(
                    "checker-unavailable",
                    supervisor_status=supervisor_status,
                )
                self.assertEqual([], errors)
                function = report["functions"][0]
                self.assertEqual("not-run", function["validationStatus"])
                self.assertFalse(function["rejected"])
                self.assertEqual(0, report["counts"]["validatedFailed"])
                self.assertEqual("environment-unavailable", report["endToEnd"]["status"])
                checker_stage = report["endToEnd"]["stages"][-1]
                self.assertEqual("environment-unavailable", checker_stage["status"])
                unavailable_check = checker_stage["checks"][1]
                self.assertEqual("unavailable", unavailable_check["status"])
                self.assertEqual(supervisor_status, unavailable_check["supervisorStatus"])
                self.assertEqual(
                    supervisor_status,
                    report["endToEnd"]["firstFailure"]["replay"]["exitStatus"],
                )

                invalid_status = dict(checker_stage)
                invalid_status["checks"] = [dict(item) for item in checker_stage["checks"]]
                invalid_status["checks"][1]["supervisorStatus"] = 1
                gate_errors = GATE.check_independent_evidence_stage(
                    invalid_status,
                    report["endToEnd"]["firstFailure"],
                )
                self.assertTrue(any("supervisor status" in error for error in gate_errors), gate_errors)

    def test_transformed_success_requires_independent_validation(self) -> None:
        errors, report, _ = self.check_case("transformed-success")
        self.assertEqual([], errors)
        self.assertEqual(1, report["counts"]["validatedPassed"])
        self.assertEqual(1, report["counts"]["actuallyTransformed"])
        self.assertEqual({
            "eligible": 1,
            "attempted": 1,
            "candidateGenerated": 1,
            "rejected": 0,
            "validatedPassed": 1,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 1,
        }, report["counts"])

    def test_candidate_validation_without_the_full_end_to_end_chain_is_rejected(self) -> None:
        errors, report, root = self.check_case("transformed-success")
        self.assertEqual("passed", report["functions"][0]["validationStatus"])
        del report["endToEnd"]
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(
            any("end-to-end" in message for message in errors),
            f"producer-only success must not earn validated credit: {errors}",
        )

    def test_end_to_end_success_requires_source_checks_before_cleanup(self) -> None:
        errors, report, root = self.check_case("transformed-success")
        self.assertEqual([], errors)
        report["endToEnd"]["stages"][5]["performedBeforeCleanup"] = False
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("before cleanup" in message for message in errors), errors)

    def test_rejected_row_may_record_an_unobserved_loader_identity(self) -> None:
        errors, report, root = self.check_case("candidate-rejected")
        self.assertEqual([], errors)
        report["endToEnd"]["runtimeIdentity"]["loaderSha256"] = None
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertEqual([], errors)

    def test_rejected_end_to_end_outcome_requires_replayable_sanitized_diagnostic(self) -> None:
        errors, report, root = self.check_case("candidate-rejected")
        self.assertEqual([], errors)
        report["endToEnd"]["firstFailure"]["replay"]["argvTemplate"][2] = "/tmp/private/source.elf"
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("replay" in message and "sanitized" in message for message in errors), errors)

    def test_bionic_candidate_failure_binds_the_reviewed_lock_loader_and_exact_producer_offset(self) -> None:
        record = end_to_end_record("no-candidate")
        record["firstFailure"]["replay"]["exitStatus"] = 4
        lock_path = ROOT / "fixtures/real-samples/bionic-node-runtime-lock.json"
        lock_sha256 = hashlib.sha256(lock_path.read_bytes()).hexdigest()
        record.update({
            "projectId": "nodejs",
            "sourceSha256": "c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37",
            "selectorIdentity": NODEJS_IDENTITY,
            "runtimeIdentity": {
                "runtime": "bionic",
                "closureSha256": RUNTIME_CLOSURE_SHA256,
                "loaderPath": "/system/bin/linker64",
                "loaderSha256": None,
                "lockSha256": lock_sha256,
            },
            "producerOutcome": {
                "classification": "InvalidInput",
                "diagnostic": {
                    "code": "UnwindMetadataMalformed",
                    "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
                    "offset": 20016920,
                },
            },
        })
        record["stages"][0]["sourceSha256"] = record["sourceSha256"]
        function = {
            "identity": NODEJS_IDENTITY,
            "candidateGenerated": False,
            "productSha256": None,
            "firstFailure": {
                "diagnostic": record["firstFailure"]["diagnostic"],
            },
        }

        self.assertEqual("CandidateUnavailable", record["firstFailure"]["diagnostic"]["code"])
        self.assertEqual(4, record["firstFailure"]["replay"]["exitStatus"])
        self.assertEqual("5" * 64, record["firstFailure"]["replay"]["stderrSha256"])
        self.assertFalse(function["candidateGenerated"])
        self.assertIsNone(record.get("candidateSha256"))

        errors = GATE.check_real_sample_protection_end_to_end(
            record,
            expected_project_id="nodejs",
            expected_tier="pr",
            expected_runtime="bionic",
            expected_source_sha256=record["sourceSha256"],
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_runtime_lock_sha256=lock_sha256,
            expected_runtime_loader_path="/system/bin/linker64",
            function=function,
        )
        self.assertEqual([], errors)

        record["producerOutcome"] = {
            "classification": "InvalidInput",
            "diagnostic": {
                "code": "UnwindMetadataMalformed",
                "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
                "offset": 19702912,
            },
        }
        errors = GATE.check_real_sample_protection_end_to_end(
            record,
            expected_project_id="nodejs",
            expected_tier="pr",
            expected_runtime="bionic",
            expected_source_sha256=record["sourceSha256"],
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_runtime_lock_sha256=lock_sha256,
            expected_runtime_loader_path="/system/bin/linker64",
            function=function,
        )
        self.assertTrue(any("Bionic Node.js candidate failure" in error for error in errors), errors)

        record["runtimeIdentity"]["lockSha256"] = "f" * 64
        errors = GATE.check_real_sample_protection_end_to_end(
            record,
            expected_project_id="nodejs",
            expected_tier="pr",
            expected_runtime="bionic",
            expected_source_sha256=record["sourceSha256"],
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_runtime_lock_sha256=lock_sha256,
            expected_runtime_loader_path="/system/bin/linker64",
            function=function,
        )
        self.assertTrue(any("Bionic lock" in error for error in errors), errors)

    def test_candidate_rejection_requires_preserved_producer_cause(self) -> None:
        errors, report, root = self.check_case("candidate-rejected")
        self.assertEqual([], errors)
        report["endToEnd"].pop("producerOutcome")
        write_json(root / "report.json", report)
        close_root(root)

        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )

        self.assertTrue(any("producer outcome" in error for error in errors), errors)

    def test_unclassified_candidate_failure_is_an_explicit_terminal_unknown(self) -> None:
        errors, report, root = self.check_case("no-candidate")
        self.assertEqual([], errors)
        report["endToEnd"]["producerOutcome"] = {
            "classification": "Unknown",
            "diagnostic": {
                "code": "ProducerOutcomeUnavailable",
                "message": "No sanitized producer classification was retained.",
            },
        }
        write_json(root / "report.json", report)
        close_root(root)

        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )

        self.assertEqual([], errors)

    def test_indirect_target_unresolved_producer_summary_passes_without_raw_register_details(self) -> None:
        errors, report, root = self.check_case("no-candidate")
        self.assertEqual([], errors)
        report["endToEnd"]["producerOutcome"] = {
            "classification": "CandidateNeedsValidation",
            "diagnostic": {
                "code": "IndirectTargetUnresolved",
                "message": (
                    "BLR X3 target provenance is missing or conflicts across control-flow paths, "
                    "register writes, stack slots, or AAPCS call clobbers"
                ),
                "offset": 92644,
            },
        }
        write_json(root / "report.json", report)
        close_root(root)

        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )

        self.assertEqual([], errors)

    def test_closed_entry_indirect_target_summary_passes_the_sanitized_checker_contract(self) -> None:
        errors, report, root = self.check_case("no-candidate")
        self.assertEqual([], errors)
        report["endToEnd"]["producerOutcome"] = {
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
        write_json(root / "report.json", report)
        close_root(root)

        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )

        self.assertEqual([], errors)

        report["endToEnd"]["producerOutcome"]["diagnostic"]["message"] = (
            "BLR target provenance requires a source-digest-bound closed-entry inventory covering "
            "incoming direct-control-flow and exception/unwind landing-pad transfers for the selected "
            "extent; current symbol/FDE and relocation evidence does not establish that inventory."
        )
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )

        self.assertTrue(any("producer outcome diagnostic message is not sanitized" in error for error in errors), errors)

    def test_candidate_rejection_cannot_relabel_the_generic_stage_failure_as_producer_cause(self) -> None:
        errors, report, root = self.check_case("no-candidate")
        self.assertEqual([], errors)
        report["endToEnd"]["producerOutcome"]["diagnostic"] = {
            "code": "CandidateUnavailable",
            "message": "Selected function producer did not publish a candidate.",
        }
        write_json(root / "report.json", report)
        close_root(root)

        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )

        self.assertTrue(any("product-specific" in error for error in errors), errors)

    def test_end_to_end_first_failure_diagnostic_matches_function_outcome(self) -> None:
        errors, report, root = self.check_case("candidate-rejected")
        self.assertEqual([], errors)
        report["endToEnd"]["firstFailure"]["diagnostic"]["code"] = "DifferentFailure"
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("first-failure diagnostic" in message for message in errors), errors)

    def test_counts_are_recomputed_from_function_records(self) -> None:
        errors, report, root = self.check_case("transformed-success")
        self.assertEqual([], errors)
        report["counts"]["actuallyTransformed"] = 0
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("counts" in error for error in errors), errors)

    def test_checksum_refreshed_semantic_tamper_is_rejected(self) -> None:
        errors, report, root = self.check_case("transformed-success")
        self.assertEqual([], errors)
        report["functions"][0]["sourceSha256"] = "e" * 64
        write_json(root / "report.json", report)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("source" in error.lower() for error in errors), errors)

    def test_checksum_refreshed_product_hash_tamper_is_rejected(self) -> None:
        errors, _, root = self.check_case("transformed-success")
        self.assertEqual([], errors)
        product = json.loads((root / "product-report.json").read_text(encoding="utf-8"))
        product["outputSha256"] = "d" * 64
        write_json(root / "product-report.json", product)
        close_root(root)
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("product report output hash" in error for error in errors), errors)

    def test_root_inventory_must_be_closed(self) -> None:
        errors, _, root = self.check_case("transformed-success")
        self.assertEqual([], errors)
        (root / "unlisted.txt").write_text("extra evidence\n", encoding="utf-8")
        errors = GATE.check_function_protection_report(
            root,
            expected_project_id=PROJECT_ID,
            expected_identity_key=IDENTITY_KEY,
            expected_member_path=MEMBER_PATH,
            expected_archive_url=ARCHIVE_URL,
            expected_archive_version=ARCHIVE_VERSION,
            expected_archive_sha256=ARCHIVE_SHA256,
            expected_runtime=RUNTIME,
            expected_source_sha256=SOURCE_SHA256,
            expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
            expected_passes=["control-flow-flattening"],
            policy_selectors=["dynsym:17"],
        )
        self.assertTrue(any("closed" in error.lower() or "inventory" in error.lower() for error in errors), errors)

    def test_automatic_and_all_functions_selectors_are_refused(self) -> None:
        for selector in ("automatic", "auto", "all", "all-functions", "*"):
            with self.subTest(selector=selector):
                self.assertTrue(GATE.validate_protection_selectors([selector]))

    def test_locked_policy_preserves_existing_selectors_and_records_the_glibc_and_musl_tranches(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        POLICY_VALIDATOR.validate(policy)
        manifest = json.loads((ROOT / "fixtures/real-samples/manifest.json").read_text(encoding="utf-8"))
        glibc_ids = {
            row["projectId"]
            for row in manifest["corpus"]["projects"]
            if row["target"]["runtime"] == "glibc"
        }
        self.assertEqual(
            {row["projectId"] for row in manifest["corpus"]["projects"]},
            set(policy["projects"]),
        )
        musl_ids = {
            row["projectId"]
            for row in manifest["corpus"]["projects"]
            if row["target"]["runtime"] == "musl"
        }
        self.assertEqual(21, len(musl_ids))
        self.assertEqual(2, sum(policy["projects"][project_id]["selectionStatus"] == "selected" for project_id in musl_ids))
        self.assertEqual(19, sum(policy["projects"][project_id]["selectionStatus"] == "ineligible" for project_id in musl_ids))
        self.assertEqual(
            31,
            sum(
                policy["projects"][project_id]["selectionStatus"] == "selected"
                for project_id in glibc_ids
            ),
        )
        self.assertEqual(
            47,
            sum(
                policy["projects"][project_id]["selectionStatus"] == "ineligible"
                for project_id in glibc_ids
            ),
        )
        self.assertEqual("dynsym:260", policy["projects"]["gnu-bash"]["selectors"][0])
        bash_amendment = policy["projects"]["gnu-bash"]["selectorAmendment"]
        self.assertEqual("dynsym:2385", bash_amendment["previousSelector"])
        self.assertEqual(
            {
                "classification": "PassUnsupported",
                "diagnostic": {
                    "code": "ProtectionUnsupportedInstruction",
                    "message": "The selected function has no return instruction in its bounded CFG.",
                },
            },
            bash_amendment["previousOutcome"],
        )
        self.assertEqual("dynsym:260", bash_amendment["investigationSelector"])
        self.assertEqual("test_binop", bash_amendment["investigationIdentity"]["name"])
        self.assertEqual("0x86810", bash_amendment["investigationIdentity"]["address"])
        self.assertEqual(256, bash_amendment["investigationIdentity"]["size"])
        self.assertEqual(
            {
                "name": "test-binop-numeric-greater-than",
                "argv": ["/bin/bash", "-c", "test 7 -gt 4"],
                "purpose": "Exercise the selected Bash test_binop implementation in baseline and transformed runs.",
            },
            bash_amendment["behaviorProbe"],
        )
        self.assertEqual("dynsym:140", policy["projects"]["caddy"]["selectors"][0])
        self.assertEqual("dynsym:6681", policy["projects"]["nodejs"]["selectors"][0])
        self.assertEqual("ineligible", policy["projects"]["alpine-7zip"]["selectionStatus"])
        self.assertEqual("dynsym:247", policy["projects"]["alpine-fsarchiver"]["selectors"][0])
        self.assertEqual("dynsym:151", policy["projects"]["alpine-dropbear"]["selectors"][0])

    def test_protection_policy_tracks_all_glibc_musl_and_bionic_rows(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        manifest = json.loads((ROOT / "fixtures/real-samples/manifest.json").read_text(encoding="utf-8"))
        expected = {row["projectId"] for row in manifest["corpus"]["projects"]}
        glibc_ids = {row["projectId"] for row in manifest["corpus"]["projects"] if row["target"]["runtime"] == "glibc"}
        musl_ids = {row["projectId"] for row in manifest["corpus"]["projects"] if row["target"]["runtime"] == "musl"}
        self.assertEqual(78, len(glibc_ids))
        self.assertEqual(21, len(musl_ids))
        self.assertEqual(100, len(expected))
        self.assertEqual(expected, set(policy["pilotCandidates"]))
        self.assertEqual(expected, set(policy["projects"]))
        self.assertEqual(
            {
                "selector": "dynsym:6681",
                "identity": {
                    "table": "dynsym",
                    "index": 6681,
                    "name": "main",
                    "address": "0x249a278",
                    "size": 8,
                },
                "reason": (
                    "Re-derived from the locked Node.js 26.14.0 ELF; this selector update does not "
                    "qualify the Bionic lock or transformation."
                ),
            },
            policy["projects"]["nodejs"]["selectorReview"][0],
        )

    def test_bionic_selected_policy_requires_a_reviewed_selector_identity(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        policy["projects"]["nodejs"].pop("selectorReview")

        with self.assertRaisesRegex(SystemExit, "every selected tranche selector requires one reviewed identity"):
            POLICY_VALIDATOR.validate(policy)

    def test_policy_validator_help_describes_reviewed_selector_requirement(self) -> None:
        result = subprocess.run(
            [sys.executable, str(POLICY_VALIDATOR_SCRIPT), "--help"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        help_text = " ".join(result.stdout.split())
        self.assertIn(
            "Each selected glibc, musl, or Bionic selector requires one reviewed identity.",
            help_text,
        )

    def test_policy_selector_review_identity_is_bound_to_its_exact_selector(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        policy["projects"]["gnu-bash"]["selectorReview"] = [{
            "selector": "dynsym:260",
            "identity": {
                "table": "dynsym",
                "index": 260,
                "name": "test_binop",
                "address": "0x86810",
                "size": 256,
            },
            "reason": "Retain the reviewed Slice 2 Bash probe selector.",
        }]
        policy["projects"]["gnu-bash"]["selectorReview"][0]["identity"]["index"] = 261
        with self.assertRaisesRegex(SystemExit, "review identity"):
            POLICY_VALIDATOR.validate(policy)

    def test_policy_allows_symbol_names_containing_the_all_substring(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        POLICY_VALIDATOR.validate(policy)

    def test_protection_policy_accepts_an_exact_empty_inventory_for_ineligible_row(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        alpine = policy["projects"]["alpine-7zip"]
        alpine["reason"] = "The locked member has no defined, sized function symbols."
        alpine["ineligibleInventory"] = {"selectableFunctionCount": 0, "symbols": []}
        POLICY_VALIDATOR.validate(policy)

    def test_selected_musl_row_requires_review_identity_to_match_its_exact_selector(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        row = policy["projects"]["alpine-7zip"]
        row.pop("reason")
        row.pop("ineligibleInventory")
        row["selectionStatus"] = "selected"
        row["selectors"] = ["dynsym:131"]
        row["selectorReview"] = [{
            "selector": "dynsym:131",
            "identity": {
                "table": "dynsym",
                "index": 132,
                "name": "_init",
                "address": "0x5998",
                "size": 4,
            },
            "reason": "Test-only incorrect musl selector identity.",
        }]

        with self.assertRaisesRegex(SystemExit, "review identity does not match its exact selector"):
            POLICY_VALIDATOR.validate(policy)

    def test_project_policy_rejects_automatic_and_all_functions_selection(self) -> None:
        base = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        for selector in ("automatic", "auto", "all", "all-functions", "*"):
            with self.subTest(selector=selector):
                policy = json.loads(json.dumps(base))
                policy["projects"]["gnu-bash"]["selectors"] = [selector]
                with self.assertRaises(SystemExit):
                    POLICY_VALIDATOR.validate(policy)

    def test_bash_slice2_selector_amendment_cannot_rewrite_the_frozen_main_outcome(self) -> None:
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        policy["projects"]["gnu-bash"]["selectorAmendment"]["previousSelector"] = "dynsym:260"

        with self.assertRaisesRegex(SystemExit, "Slice 1 selector amendment history"):
            POLICY_VALIDATOR.validate(policy)

    def test_bounded_inventory_reconciles_name_and_table_identity_aliases(self) -> None:
        output = """\
Symbol table '.dynsym' contains 3 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000001040    96 FUNC    GLOBAL DEFAULT   12 sample_function
     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND imported_function
Symbol table '.symtab' contains 2 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000002000    40 FUNC    LOCAL  DEFAULT   14 another_function
"""
        symbols = INVENTORY.parse_symbol_inventory(output)
        selectors = ["name:sample_function", "dynsym:1"]
        result = INVENTORY.resolve_protection_selectors(selectors, symbols)
        self.assertEqual("selected", result["status"])
        self.assertEqual(2, len(result["resolutions"]))
        self.assertEqual(1, result["uniqueRequestedFunctionCount"])

    def test_bounded_inventory_accepts_hex_sized_non_function_rows(self) -> None:
        output = """\
Symbol table '.dynsym' contains 2 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000001040 0x1f320 OBJECT  GLOBAL DEFAULT   25 redisCommandTable
Symbol table '.symtab' contains 1 entry:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000 0x10 FUNC    GLOBAL DEFAULT   12 sample_function
"""
        symbols = INVENTORY.parse_symbol_inventory(output)
        self.assertEqual(
            [{
                "table": "symtab",
                "index": 0,
                "name": "sample_function",
                "address": "0x0",
                "size": 16,
            }],
            symbols,
        )

    def test_bounded_inventory_accepts_singular_empty_dynamic_symbol_table(self) -> None:
        output = """\
Symbol table '.dynsym' contains 1 entry:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  GLOBAL DEFAULT  UND
"""
        self.assertEqual([], INVENTORY.parse_symbol_inventory(output))

    def test_bounded_inventory_reports_missing_and_ambiguous_names(self) -> None:
        output = """\
Symbol table '.dynsym' contains 2 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000001040    96 FUNC    GLOBAL DEFAULT   12 sample_function
Symbol table '.symtab' contains 2 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000001040    96 FUNC    LOCAL  DEFAULT   12 sample_function
"""
        symbols = INVENTORY.parse_symbol_inventory(output)
        self.assertEqual(
            "ambiguous-selector",
            INVENTORY.resolve_protection_selectors(["name:sample_function"], symbols)["status"],
        )
        self.assertEqual(
            "missing-selector",
            INVENTORY.resolve_protection_selectors(["dynsym:99"], symbols)["status"],
        )

    def test_bounded_inventory_fails_closed_when_symbol_count_exceeds_limit(self) -> None:
        output = """\
Symbol table '.dynsym' contains 3 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000001040    96 FUNC    GLOBAL DEFAULT   12 first_function
     2: 00000000000010a0    96 FUNC    GLOBAL DEFAULT   12 second_function
"""
        with self.assertRaises(INVENTORY.SymbolInventoryError) as caught:
            INVENTORY.parse_symbol_inventory(output, max_symbols=1)
        self.assertEqual("symbol-count-limit", caught.exception.code)

    def test_bounded_inventory_stops_readelf_output_at_limit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "readelf-stub"
            executable.write_text(
                "#!/usr/bin/env python3\nimport sys\nsys.stdout.write('x' * 4096)\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            sample = root / "sample.elf"
            sample.write_bytes(b"metadata-only test input")
            with self.assertRaises(INVENTORY.SymbolInventoryError) as caught:
                INVENTORY.collect_symbol_inventory(
                    sample,
                    readelf=str(executable),
                    output_limit_bytes=128,
                    timeout_seconds=2,
                )
            self.assertEqual("output-limit", caught.exception.code)

    def test_inventory_writer_keeps_selection_blocked_without_a_reviewed_selector(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "sample.elf"
            sample.write_bytes(b"metadata-only input bytes")
            source_sha256 = hashlib.sha256(sample.read_bytes()).hexdigest()
            manifest_path = root / "manifest.json"
            write_json(manifest_path, {
                "corpus": {"projects": [{
                    "projectId": PROJECT_ID,
                    "identityKey": "GNU Bash",
                    "provenance": {
                        "artifactPath": MEMBER_PATH,
                        "archiveSha256": ARCHIVE_SHA256,
                        "archiveUrl": ARCHIVE_URL,
                        "version": ARCHIVE_VERSION,
                    },
                    "target": {"runtime": RUNTIME},
                }]},
            })
            policy_path = root / "protection-policy.json"
            write_json(policy_path, {
                "pilotCandidates": {PROJECT_ID: {
                    "memberPath": MEMBER_PATH,
                    "runtime": RUNTIME,
                    "passes": ["control-flow-flattening"],
                }},
                "projects": {},
            })
            readelf = root / "readelf-stub"
            readelf.write_text(
                "#!/usr/bin/env python3\n"
                "print(\"Symbol table '.dynsym' contains 2 entries:\")\n"
                "print('   Num:    Value          Size Type    Bind   Vis      Ndx Name')\n"
                "print('     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND')\n"
                "print('     1: 0000000000001040    96 FUNC    GLOBAL DEFAULT   12 sample_function')\n",
                encoding="utf-8",
            )
            readelf.chmod(0o755)
            evidence_root = root / "function-protection"
            written = INVENTORY.write_project_evidence(
                input_path=sample,
                manifest_path=manifest_path,
                policy_path=policy_path,
                output_root=evidence_root,
                project_id=PROJECT_ID,
                member_path=MEMBER_PATH,
                archive_sha256=ARCHIVE_SHA256,
                source_sha256=source_sha256,
                runtime=RUNTIME,
                tier="pr",
                runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
                readelf=str(readelf),
                output_limit_bytes=4096,
            )
            self.assertTrue(written)
            inventory = json.loads((evidence_root / "inventory.json").read_text(encoding="utf-8"))
            report = json.loads((evidence_root / "report.json").read_text(encoding="utf-8"))
            self.assertEqual("complete", inventory["status"])
            self.assertEqual("blocked", report["selection"]["status"])
            self.assertEqual("SelectorNotFrozen", report["selection"]["firstFailure"]["diagnostic"]["code"])
            self.assertEqual(0, report["counts"]["actuallyTransformed"])
            close_root(evidence_root)
            errors = GATE.check_function_protection_report(
                evidence_root,
                expected_project_id=PROJECT_ID,
                expected_identity_key="GNU Bash",
                expected_member_path=MEMBER_PATH,
                expected_archive_url=ARCHIVE_URL,
                expected_archive_version=ARCHIVE_VERSION,
                expected_archive_sha256=ARCHIVE_SHA256,
                expected_runtime=RUNTIME,
                expected_source_sha256=source_sha256,
                expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
                expected_passes=["control-flow-flattening"],
                policy_selectors=[],
            )
            self.assertEqual([], errors)

    def test_inventory_writer_reconciles_measured_ineligibility_without_a_substitute(self) -> None:
        measured_symbols = [
            {"table": "dynsym", "index": 131, "name": "_init", "address": "0x5998", "size": 4},
            {"table": "dynsym", "index": 132, "name": "_fini", "address": "0x14fbc0", "size": 4},
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "sample.elf"
            sample.write_bytes(b"metadata-only input bytes")
            source_sha256 = hashlib.sha256(sample.read_bytes()).hexdigest()
            manifest_path = root / "manifest.json"
            write_json(manifest_path, {
                "corpus": {"projects": [{
                    "projectId": PROJECT_ID,
                    "identityKey": IDENTITY_KEY,
                    "provenance": {
                        "artifactPath": MEMBER_PATH,
                        "archiveSha256": ARCHIVE_SHA256,
                        "archiveUrl": ARCHIVE_URL,
                        "version": ARCHIVE_VERSION,
                    },
                    "target": {"runtime": RUNTIME},
                }]},
            })
            reason = "Only startup and termination functions were measured."
            policy_path = root / "protection-policy.json"
            write_json(policy_path, {
                "pilotCandidates": {PROJECT_ID: {
                    "memberPath": MEMBER_PATH,
                    "runtime": RUNTIME,
                    "passes": ["control-flow-flattening"],
                }},
                "projects": {PROJECT_ID: {
                    "selectionStatus": "ineligible",
                    "selectors": [],
                    "passes": ["control-flow-flattening"],
                    "runtime": RUNTIME,
                    "memberPath": MEMBER_PATH,
                    "archiveSha256": ARCHIVE_SHA256,
                    "sourceSha256": source_sha256,
                    "reason": reason,
                    "ineligibleInventory": {
                        "selectableFunctionCount": len(measured_symbols),
                        "symbols": measured_symbols,
                    },
                }},
            })
            readelf = root / "readelf-stub"
            readelf.write_text(
                "#!/usr/bin/env python3\n"
                "print(\"Symbol table '.dynsym' contains 133 entries:\")\n"
                "print('   Num:    Value          Size Type    Bind   Vis      Ndx Name')\n"
                "print('     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND')\n"
                "for index in range(1, 131): print(f' {index:5d}: 0000000000000000     0 NOTYPE  GLOBAL DEFAULT  UND')\n"
                "print('   131: 0000000000005998     4 FUNC    GLOBAL DEFAULT    1 _init')\n"
                "print('   132: 000000000014fbc0     4 FUNC    GLOBAL DEFAULT    1 _fini')\n",
                encoding="utf-8",
            )
            readelf.chmod(0o755)
            evidence_root = root / "function-protection"
            self.assertTrue(INVENTORY.write_project_evidence(
                input_path=sample,
                manifest_path=manifest_path,
                policy_path=policy_path,
                output_root=evidence_root,
                project_id=PROJECT_ID,
                member_path=MEMBER_PATH,
                archive_sha256=ARCHIVE_SHA256,
                source_sha256=source_sha256,
                runtime=RUNTIME,
                tier="pr",
                runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
                readelf=str(readelf),
            ))
            report = json.loads((evidence_root / "report.json").read_text(encoding="utf-8"))
            self.assertEqual("ineligible", report["selection"]["status"])
            self.assertEqual([], report["selection"]["resolutions"])
            self.assertEqual("MeasuredIneligibility", report["selection"]["firstFailure"]["diagnostic"]["code"])
            self.assertEqual(0, report["selection"]["requestedSelectorCount"])
            self.assertEqual([], report["functions"])
            self.assertEqual(0, report["counts"]["eligible"])
            self.assertEqual(0, report["counts"]["attempted"])
            self.assertEqual(0, report["counts"]["candidateGenerated"])
            close_root(evidence_root)
            check_arguments = {
                "expected_project_id": PROJECT_ID,
                "expected_identity_key": IDENTITY_KEY,
                "expected_member_path": MEMBER_PATH,
                "expected_archive_url": ARCHIVE_URL,
                "expected_archive_version": ARCHIVE_VERSION,
                "expected_archive_sha256": ARCHIVE_SHA256,
                "expected_runtime": RUNTIME,
                "expected_source_sha256": source_sha256,
                "expected_runtime_closure_sha256": RUNTIME_CLOSURE_SHA256,
                "expected_passes": ["control-flow-flattening"],
                "policy_selectors": [],
                "policy_selection_status": "ineligible",
                "measured_ineligible_symbols": measured_symbols,
                "measured_ineligibility_reason": reason,
            }
            errors = GATE.check_function_protection_report(evidence_root, **check_arguments)
            self.assertEqual([], errors)

            # An attacker can refresh the checksum closure after dropping the
            # observed symbols. The policy lock must still reject that record.
            inventory_path = evidence_root / "inventory.json"
            incomplete_inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
            incomplete_inventory.update({
                "status": "ineligible",
                "selectableFunctionCount": 0,
                "symbols": [],
            })
            write_json(inventory_path, incomplete_inventory)
            close_root(evidence_root)
            tampered_errors = GATE.check_function_protection_report(evidence_root, **check_arguments)
            self.assertTrue(
                any("measured-ineligible symbol inventory must be complete" in error for error in tampered_errors),
                tampered_errors,
            )

    def test_inventory_writer_locks_unique_selector_without_starting_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "sample.elf"
            sample.write_bytes(b"metadata-only input bytes")
            source_sha256 = hashlib.sha256(sample.read_bytes()).hexdigest()
            manifest_path = root / "manifest.json"
            write_json(manifest_path, {
                "corpus": {"projects": [{
                    "projectId": PROJECT_ID,
                    "identityKey": IDENTITY_KEY,
                    "provenance": {
                        "artifactPath": MEMBER_PATH,
                        "archiveSha256": ARCHIVE_SHA256,
                        "archiveUrl": ARCHIVE_URL,
                        "version": ARCHIVE_VERSION,
                    },
                    "target": {"runtime": RUNTIME},
                }]},
            })
            policy_path = root / "protection-policy.json"
            write_json(policy_path, {
                "pilotCandidates": {PROJECT_ID: {
                    "memberPath": MEMBER_PATH,
                    "runtime": RUNTIME,
                    "passes": ["control-flow-flattening"],
                }},
                "projects": {PROJECT_ID: {
                    "selectors": ["dynsym:1"],
                    "passes": ["control-flow-flattening"],
                    "runtime": RUNTIME,
                    "memberPath": MEMBER_PATH,
                    "archiveSha256": ARCHIVE_SHA256,
                    "sourceSha256": source_sha256,
                }},
            })
            readelf = root / "readelf-stub"
            readelf.write_text(
                "#!/usr/bin/env python3\n"
                "print(\"Symbol table '.dynsym' contains 2 entries:\")\n"
                "print('   Num:    Value          Size Type    Bind   Vis      Ndx Name')\n"
                "print('     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND')\n"
                "print('     1: 0000000000001040    96 FUNC    GLOBAL DEFAULT    1 sample_function')\n",
                encoding="utf-8",
            )
            readelf.chmod(0o755)
            evidence_root = root / "function-protection"
            self.assertTrue(INVENTORY.write_project_evidence(
                input_path=sample,
                manifest_path=manifest_path,
                policy_path=policy_path,
                output_root=evidence_root,
                project_id=PROJECT_ID,
                member_path=MEMBER_PATH,
                archive_sha256=ARCHIVE_SHA256,
                source_sha256=source_sha256,
                runtime=RUNTIME,
                tier="pr",
                runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
                readelf=str(readelf),
            ))
            report = json.loads((evidence_root / "report.json").read_text(encoding="utf-8"))
            self.assertEqual("selected", report["selection"]["status"])
            self.assertEqual(FUNCTION_IDENTITY["name"], report["selection"]["resolutions"][0]["matches"][0]["name"])
            self.assertEqual([], report["functions"])
            self.assertEqual("not-started", report["candidateRunStatus"])
            close_root(evidence_root)
            errors = GATE.check_function_protection_report(
                evidence_root,
                expected_project_id=PROJECT_ID,
                expected_identity_key=IDENTITY_KEY,
                expected_member_path=MEMBER_PATH,
                expected_archive_url=ARCHIVE_URL,
                expected_archive_version=ARCHIVE_VERSION,
                expected_archive_sha256=ARCHIVE_SHA256,
                expected_runtime=RUNTIME,
                expected_source_sha256=source_sha256,
                expected_runtime_closure_sha256=RUNTIME_CLOSURE_SHA256,
                expected_passes=["control-flow-flattening"],
                policy_selectors=["dynsym:1"],
            )
            self.assertEqual([], errors)

    def test_unavailable_source_gets_a_terminal_blocked_record_for_each_tracked_row(self) -> None:
        manifest = json.loads((ROOT / "fixtures/real-samples/manifest.json").read_text(encoding="utf-8"))
        policy = json.loads((ROOT / "fixtures/real-samples/protection-policy.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            artifact_root = Path(directory)
            for project_id in policy["pilotCandidates"]:
                sample_root = artifact_root / project_id
                sample_root.mkdir()
                write_json(sample_root / "runtime-closure.json", {
                    "schemaVersion": 1,
                    "projectId": project_id,
                    "status": "environment-unavailable",
                })
                write_json(sample_root / "result.json", {
                    "schemaVersion": 2,
                    "projectId": project_id,
                    "artifactSha256": None,
                    "firstFailureLayer": "acquisition",
                })
            summary = RENDER.finalize_function_protection_roots(
                manifest["corpus"]["projects"], artifact_root, policy, "pr"
            )
            self.assertEqual(3, summary["schemaVersion"])
            self.assertEqual(len(policy["pilotCandidates"]), summary["trackedProjectCount"])
            self.assertEqual(78, summary["glibcProjectCount"])
            self.assertEqual(21, summary["muslProjectCount"])
            self.assertEqual(1, summary["bionicProjectCount"])
            self.assertNotIn("pilotProjectCount", summary)
            self.assertEqual(len(policy["pilotCandidates"]), summary["observedProjectCount"])
            project_by_id = {item["projectId"]: item for item in manifest["corpus"]["projects"]}
            for project_id in policy["pilotCandidates"]:
                project = project_by_id[project_id]
                provenance = project["provenance"]
                protection_root = artifact_root / project_id / "function-protection"
                report = json.loads((protection_root / "report.json").read_text(encoding="utf-8"))
                self.assertEqual("blocked", report["selection"]["status"])
                self.assertEqual("SourceUnavailable", report["selection"]["firstFailure"]["diagnostic"]["code"])
                self.assertEqual({field: 0 for field in GATE.PROTECTION_COUNT_FIELDS}, report["counts"])
                errors = GATE.check_function_protection_report(
                    protection_root,
                    expected_project_id=project_id,
                    expected_identity_key=project["identityKey"],
                    expected_member_path=provenance["artifactPath"],
                    expected_archive_url=provenance["archiveUrl"],
                    expected_archive_version=provenance["version"],
                    expected_archive_sha256=provenance["archiveSha256"],
                    expected_runtime=project["target"]["runtime"],
                    expected_source_sha256=None,
                    expected_runtime_closure_sha256=hashlib.sha256(
                        (artifact_root / project_id / "runtime-closure.json").read_bytes()
                    ).hexdigest(),
                    expected_passes=policy["pilotCandidates"][project_id]["passes"],
                    policy_selectors=policy["projects"][project_id]["selectors"],
                    policy_selection_status=policy["projects"][project_id].get("selectionStatus", "selected"),
                    measured_ineligible_symbols=policy["projects"][project_id].get("ineligibleInventory", {}).get("symbols", []),
                    measured_ineligibility_reason=policy["projects"][project_id].get("reason"),
                )
                self.assertEqual([], errors)


if __name__ == "__main__":
    unittest.main()
