#!/usr/bin/env python3
"""Gate registry-linked, non-empty real-sample CI evidence.

The gate is intentionally stricter than a directory-exists check: every locked
project and every declared layer needs a result classification, the result must
match the registry expectation, and no raw downloaded archive/binary may live
under the upload root.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from real_sample_schema import (
    BIONIC_NODE_RUNPATH,
    FIRST_FAILURE_LAYERS,
    effective_execution_policy,
    first_failure_layer,
    diagnostic_code,
    observed_features,
    project_handoff_process_diagnostic,
    validate_handoff_process_diagnostic_projection,
    ISOLATION_ENVIRONMENT_STATUS,
    ISOLATION_TIMEOUT_STATUS,
    LAYERS,
    RESULTS,
    RUNTIME_EXECUTION_LAYERS,
    RUNNER_PREFLIGHT_ENVIRONMENT_OUTCOME,
    RUNNER_PREFLIGHT_OUTCOMES,
    STATIC_RESULTS,
    TIERS,
    required_execution_policy_errors,
    validate_bionic_node_result,
    validate_isolation_result,
    validate_runner_preflight,
)
from real_sample_measurement_budgets import (
    RATIFIED_PER_ROW_RUNTIME_MS,
    RATIFIED_PER_ROW_SANITIZED_BYTES,
    RATIFIED_PER_TIER_UPLOAD_BYTES,
)
from real_sample_symbol_inventory import (
    DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS,
    MAX_SYMBOL_INVENTORY_OUTPUT_BYTES,
    MAX_SYMBOL_INVENTORY_RECORDS,
    TABLE_INDEX_SELECTOR as PROTECTION_SELECTOR_ID,
    validate_protection_selectors,
)
REQUIRED_FILES = (
    "source.txt",
    "hashes.txt",
    "environment.txt",
    "elf-fingerprint.json",
    "fingerprint-comparison.json",
    "readelf.txt",
    "urprotect-report.json",
    "runtime-closure.json",
    "execution.json",
    "outer-pack.json",
    "result.json",
)
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_ROW_EVIDENCE_ENTRIES = 100_000
RESERVED_HELPER_STATUSES = {ISOLATION_TIMEOUT_STATUS, ISOLATION_ENVIRONMENT_STATUS}
SANITIZATION_MARKER = "evidence-sanitized.txt"
FORBIDDEN_SUFFIXES = {
    ".deb",
    ".apk",
    ".bin",
    ".elf",
    ".so",
    ".tar",
    ".gz",
    ".zip",
    ".xz",
}


class EvidenceError(Exception):
    pass


def read_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"could not read {label} {path}: {error}") from error


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, nargs="?", default=Path("fixtures/real-samples/manifest.json"))
    parser.add_argument("--tier", required=True, choices=("pr", "nightly", "release"))
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--candidates", type=Path)
    parser.add_argument("--runtime-closures", type=Path)
    parser.add_argument(
        "--dispositions",
        type=Path,
        help="reviewed feature dispositions; defaults beside the manifest",
    )
    parser.add_argument(
        "--protection-policy",
        type=Path,
        default=Path("fixtures/real-samples/protection-policy.json"),
    )
    return parser.parse_args()


PROTECTION_COUNT_FIELDS = (
    "eligible",
    "attempted",
    "candidateGenerated",
    "rejected",
    "validatedPassed",
    "validatedFailed",
    "skipped",
    "actuallyTransformed",
)
PROTECTION_ADDRESS = re.compile(r"^0x[0-9a-fA-F]+$")
PROTECTION_DIAGNOSTIC_CODE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
REAL_SAMPLE_SAFE_DIAGNOSTIC = re.compile(r"^[A-Za-z0-9 .,;:()_'_-]{1,256}$")
CHECKER_SUPERVISOR_FAILURE_STATUSES = frozenset({124, 125, 127})
INDEPENDENT_CHECKER_UNAVAILABLE_CODE = "IndependentCheckerUnavailable"
REAL_SAMPLE_PRODUCER_CLASSIFICATIONS = frozenset({
    "Unknown",
    "InvalidInput",
    "ProvenUnsafe",
    "PassUnsupported",
    "CandidateNeedsValidation",
    "ValidationFailed",
    "ValidatedWithinScope",
})
UNKNOWN_REAL_SAMPLE_PRODUCER_OUTCOME = {
    "classification": "Unknown",
    "diagnostic": {
        "code": "ProducerOutcomeUnavailable",
        "message": "No sanitized producer classification was retained.",
    },
}
NODEJS_BIONIC_CANDIDATE_FAILURE = {
    "classification": "InvalidInput",
    "diagnostic": {
        "code": "UnwindMetadataMalformed",
        "message": "The .eh_frame_hdr contains bytes outside its declared FDE table.",
        "offset": 20016920,
    },
}
REAL_SAMPLE_REPLAY_COMMANDS = frozenset({
    "urprotect.protect",
    "urprotect.protect-image",
    "urprotect.rehydrate-image",
    "real-sample.baseline-isolation",
    "real-sample.native-image-handoff",
    "real-sample.source-byte-checker",
    "real-sample.independent-evidence-checker",
})
REAL_SAMPLE_E2E_STAGES = (
    "original-input",
    "candidate",
    "protected-image",
    "rehydrated-native-image",
    "baseline-target-behavior",
    "byte-dependent-source-checks",
    "independent-retained-evidence-checks",
)
REAL_SAMPLE_E2E_SOURCE_CHECKS = (
    "source-symbol-identity",
    "candidate-function-bytes",
    "protected-image-source-binding",
    "native-image-source-binding",
)


def _protection_identity(value: Any, label: str) -> tuple[tuple[str, int] | None, list[str]]:
    errors: list[str] = []
    if not isinstance(value, dict):
        return None, [f"{label} must be an object"]
    if set(value) != {"table", "index", "name", "address", "size"}:
        errors.append(f"{label} must contain exactly table, index, name, address, and size")
    table = value.get("table")
    index = value.get("index")
    name = value.get("name")
    address = value.get("address")
    size = value.get("size")
    if table not in {"symtab", "dynsym"}:
        errors.append(f"{label}.table must be symtab or dynsym")
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        errors.append(f"{label}.index must be a non-negative integer")
    if not isinstance(name, str) or not name or len(name.encode("utf-8", errors="replace")) > 1024:
        errors.append(f"{label}.name must be a non-empty bounded string")
    if not isinstance(address, str) or not PROTECTION_ADDRESS.fullmatch(address):
        errors.append(f"{label}.address must be a hexadecimal address string")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        errors.append(f"{label}.size must be a positive integer")
    if errors or not isinstance(table, str) or not isinstance(index, int):
        return None, errors
    return (table, index), errors


def _protection_failure(value: Any, label: str, expected_stage: str | None = None) -> tuple[dict[str, Any] | None, list[str]]:
    if value is None:
        if expected_stage is None:
            return None, []
        return None, [f"{label} is required for {expected_stage}"]
    errors: list[str] = []
    if not isinstance(value, dict):
        return None, [f"{label} must be an object"]
    stage = value.get("stage")
    diagnostic = value.get("diagnostic")
    if not isinstance(stage, str) or not stage or (expected_stage is not None and stage != expected_stage):
        errors.append(f"{label}.stage must be {expected_stage!r}" if expected_stage else f"{label}.stage must be a non-empty string")
    if not isinstance(diagnostic, dict):
        errors.append(f"{label}.diagnostic must be an object")
        return value, errors
    code = diagnostic.get("code")
    message = diagnostic.get("message")
    if not isinstance(code, str) or not PROTECTION_DIAGNOSTIC_CODE.fullmatch(code):
        errors.append(f"{label}.diagnostic.code must be a stable diagnostic identifier")
    if (
        not isinstance(message, str)
        or not message.strip()
        or len(message.encode("utf-8", errors="replace")) > 4096
        or any(ord(char) < 0x20 and char not in "\t" for char in message)
    ):
        errors.append(f"{label}.diagnostic.message must be a non-empty bounded diagnostic")
    return value, errors


def check_independent_evidence_stage(
    stage: Any,
    first_failure: Any,
    label: str = "independent retained-evidence checks",
) -> list[str]:
    """Validate checker outcomes and bind any rejection reason to firstFailure."""
    errors: list[str] = []
    if not isinstance(stage, dict):
        return [f"{label} stage must be an object"]
    if stage.get("name") != "independent-retained-evidence-checks":
        errors.append(f"{label} stage identity is unsupported")
    stage_status = stage.get("status")
    if stage_status not in {"passed", "failed", "environment-unavailable"}:
        errors.append(f"{label} stage status is unsupported")
    checks = stage.get("checks")
    if not isinstance(checks, list) or len(checks) != 2:
        return errors + [f"{label} must retain both independent checker outcomes"]

    expected_ids = ("protected-image-evidence", "rehydration-evidence")
    failed_diagnostics: list[dict[str, str]] = []
    unavailable_checks: list[dict[str, Any]] = []
    for check, expected_id in zip(checks, expected_ids, strict=True):
        if not isinstance(check, dict) or check.get("id") != expected_id:
            errors.append(f"{label} checker order or identity is unsupported")
            continue
        check_status = check.get("status")
        if check_status not in {"passed", "failed", "unavailable"}:
            errors.append(f"{label} {expected_id} status is unsupported")
            continue
        diagnostic = check.get("diagnostic")
        if check_status == "passed":
            if set(check) != {"id", "status"}:
                errors.append(f"{label} passing {expected_id} contains rejection details")
            continue
        if check_status == "unavailable":
            if set(check) != {"id", "status", "supervisorStatus", "diagnostic"}:
                errors.append(f"{label} unavailable {expected_id} must retain its supervisor status and diagnostic")
                continue
            supervisor_status = check.get("supervisorStatus")
            if (
                not isinstance(supervisor_status, int)
                or isinstance(supervisor_status, bool)
                or supervisor_status not in CHECKER_SUPERVISOR_FAILURE_STATUSES
            ):
                errors.append(f"{label} unavailable {expected_id} has an unsupported supervisor status")
            if (
                not isinstance(diagnostic, dict)
                or set(diagnostic) != {"code", "message"}
                or diagnostic.get("code") != INDEPENDENT_CHECKER_UNAVAILABLE_CODE
                or not isinstance(diagnostic.get("message"), str)
                or not REAL_SAMPLE_SAFE_DIAGNOSTIC.fullmatch(diagnostic.get("message", ""))
            ):
                errors.append(f"{label} unavailable {expected_id} diagnostic is malformed")
            else:
                unavailable_checks.append(check)
            continue
        if set(check) != {"id", "status", "diagnostic"}:
            errors.append(f"{label} failing {expected_id} must retain a diagnostic")
            continue
        if not isinstance(diagnostic, dict) or set(diagnostic) != {"code", "message"}:
            errors.append(f"{label} failing {expected_id} diagnostic is malformed")
            continue
        code = diagnostic.get("code")
        message = diagnostic.get("message")
        if not isinstance(code, str) or not PROTECTION_DIAGNOSTIC_CODE.fullmatch(code):
            errors.append(f"{label} failing {expected_id} code is invalid")
        if not isinstance(message, str) or not REAL_SAMPLE_SAFE_DIAGNOSTIC.fullmatch(message):
            errors.append(f"{label} failing {expected_id} message is not sanitized")
        else:
            failed_diagnostics.append(diagnostic)

    if stage_status == "failed":
        if not failed_diagnostics:
            errors.append(f"{label} failed without a failed checker diagnostic")
        if (
            not isinstance(first_failure, dict)
            or first_failure.get("stage") != "independent-retained-evidence-checks"
            or first_failure.get("diagnostic") != (failed_diagnostics[0] if failed_diagnostics else None)
        ):
            errors.append(f"{label} rejection reason does not match its first failed checker")
    elif stage_status == "environment-unavailable":
        if failed_diagnostics:
            errors.append(f"{label} is unavailable while a checker recorded a completed rejection")
        if not unavailable_checks:
            errors.append(f"{label} is unavailable without a bounded checker supervisor failure")
        first_unavailable = unavailable_checks[0] if unavailable_checks else None
        if (
            not isinstance(first_failure, dict)
            or first_failure.get("stage") != "independent-retained-evidence-checks"
            or first_failure.get("diagnostic") != (
                first_unavailable.get("diagnostic") if first_unavailable is not None else None
            )
            or not isinstance(first_failure.get("replay"), dict)
            or first_failure["replay"].get("exitStatus") != (
                first_unavailable.get("supervisorStatus") if first_unavailable is not None else None
            )
        ):
            errors.append(f"{label} unavailable reason does not match its first bounded checker failure")
    else:
        if failed_diagnostics or unavailable_checks:
            errors.append(f"{label} passed while a checker did not pass")
        if isinstance(first_failure, dict) and first_failure.get("stage") == "independent-retained-evidence-checks":
            errors.append(f"{label} passed while firstFailure names the checker stage")
    return errors


def _check_real_sample_replay(value: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, dict) or set(value) != {
        "commandId", "argvTemplate", "exitStatus", "stdoutSha256", "stderrSha256"
    }:
        return [f"{label} replay must be a complete sanitized command record"]
    if value.get("commandId") not in REAL_SAMPLE_REPLAY_COMMANDS:
        errors.append(f"{label} replay commandId is unsupported")
    argv = value.get("argvTemplate")
    if not isinstance(argv, list) or not argv or len(argv) > 32:
        errors.append(f"{label} replay argvTemplate is outside its bound")
    else:
        for argument in argv:
            if (
                not isinstance(argument, str)
                or not argument
                or len(argument.encode("utf-8", errors="replace")) > 256
                or any(ord(char) < 0x20 or ord(char) == 0x7F for char in argument)
                or "/" in argument
                or "\\" in argument
            ):
                errors.append(f"{label} replay argvTemplate is not sanitized")
                break
    exit_status = value.get("exitStatus")
    if not isinstance(exit_status, int) or isinstance(exit_status, bool) or not 0 <= exit_status <= 255:
        errors.append(f"{label} replay exitStatus must be an integer from 0 through 255")
    for field in ("stdoutSha256", "stderrSha256"):
        digest_value = value.get(field)
        if not isinstance(digest_value, str) or not SHA256.fullmatch(digest_value):
            errors.append(f"{label} replay {field} must be a SHA-256 digest")
    return errors


def check_real_sample_protection_end_to_end(
    value: Any,
    *,
    expected_project_id: str,
    expected_tier: str,
    expected_runtime: str,
    expected_source_sha256: str,
    expected_runtime_closure_sha256: str,
    expected_runtime_lock_sha256: str | None = None,
    expected_runtime_loader_path: str | None = None,
    function: dict[str, Any],
) -> list[str]:
    """Validate one selected function's retained end-to-end result projection."""
    errors: list[str] = []
    label = "function-protection end-to-end"
    if not isinstance(value, dict):
        return [f"{label} evidence must be an object"]
    if value.get("schemaVersion") != 1:
        errors.append(f"{label} schemaVersion is unsupported")
    if value.get("projectId") != expected_project_id or value.get("tier") != expected_tier:
        errors.append(f"{label} project/tier identity does not match the sample row")
    if value.get("sourceSha256") != expected_source_sha256:
        errors.append(f"{label} source SHA-256 does not match the locked input")
    if value.get("selectorIdentity") != function.get("identity"):
        errors.append(f"{label} selector identity does not match the unique selected function")

    status = value.get("status")
    if status not in {"passed", "rejected", "environment-unavailable"}:
        errors.append(f"{label} status is unsupported")
    runtime_identity = value.get("runtimeIdentity")
    if not isinstance(runtime_identity, dict):
        errors.append(f"{label} runtime identity must be an object")
        runtime_identity = {}
    if runtime_identity.get("runtime") != expected_runtime:
        errors.append(f"{label} runtime identity differs from the declared runtime")
    if runtime_identity.get("closureSha256") != expected_runtime_closure_sha256:
        errors.append(f"{label} runtime closure hash differs from the measured closure")
    loader_path = runtime_identity.get("loaderPath")
    if not isinstance(loader_path, str) or not loader_path.startswith("/") or "\x00" in loader_path:
        errors.append(f"{label} runtime loader path is missing or invalid")
    if expected_runtime == "bionic":
        if expected_runtime_lock_sha256 is None or expected_runtime_loader_path is None:
            errors.append(f"{label} Bionic validation lacks the reviewed lock and loader identity")
        else:
            if runtime_identity.get("lockSha256") != expected_runtime_lock_sha256:
                errors.append(f"{label} Bionic lock digest differs from the reviewed runtime lock")
            if loader_path != expected_runtime_loader_path:
                errors.append(f"{label} Bionic loader path differs from the reviewed runtime lock")
    elif "lockSha256" in runtime_identity:
        errors.append(f"{label} non-Bionic row must not contain a Bionic lock identity")
    loader_hash = runtime_identity.get("loaderSha256")
    if loader_hash is None:
        if status == "passed":
            errors.append(f"{label} passed without a measured runtime loader SHA-256")
    elif not isinstance(loader_hash, str) or not SHA256.fullmatch(loader_hash):
        errors.append(f"{label} runtime loader SHA-256 is invalid")

    stages = value.get("stages")
    if not isinstance(stages, list) or len(stages) != len(REAL_SAMPLE_E2E_STAGES):
        errors.append(f"{label} must retain every ordered end-to-end stage")
        stages = []
    stage_values: dict[str, dict[str, Any]] = {}
    for index, expected_name in enumerate(REAL_SAMPLE_E2E_STAGES):
        if index >= len(stages) or not isinstance(stages[index], dict):
            continue
        stage = stages[index]
        if stage.get("name") != expected_name:
            errors.append(f"{label} stage {index} does not match the required order")
        if stage.get("name") in stage_values:
            errors.append(f"{label} contains a duplicate stage")
        stage_values[expected_name] = stage
        if stage.get("status") not in {"passed", "failed", "environment-unavailable", "not-run"}:
            errors.append(f"{label} stage {expected_name} has an unsupported status")

    failure = value.get("firstFailure")
    first_failure_stage: str | None = None
    failure_indexes = [
        index for index, stage_name in enumerate(REAL_SAMPLE_E2E_STAGES)
        if stage_values.get(stage_name, {}).get("status") in {"failed", "environment-unavailable"}
    ]
    if status == "passed":
        if failure is not None:
            errors.append(f"{label} passed but retains a first failure")
        if any(stage_values.get(name, {}).get("status") != "passed" for name in REAL_SAMPLE_E2E_STAGES):
            errors.append(f"{label} passed without every stage passing")
        if failure_indexes:
            errors.append(f"{label} passed while a stage records a failure")
    else:
        if not failure_indexes:
            errors.append(f"{label} rejection or environment failure lacks a failed first stage")
        else:
            first_index = failure_indexes[0]
            first_failure_stage = REAL_SAMPLE_E2E_STAGES[first_index]
            if len(failure_indexes) != 1:
                errors.append(f"{label} must stop at its first failed stage")
            for index, stage_name in enumerate(REAL_SAMPLE_E2E_STAGES):
                expected_stage_status = "passed" if index < first_index else (
                    "environment-unavailable" if index == first_index and status == "environment-unavailable" else
                    "failed" if index == first_index else "not-run"
                )
                if stage_values.get(stage_name, {}).get("status") != expected_stage_status:
                    errors.append(f"{label} stage {stage_name} does not match first-failure order")
        parsed_failure, failure_errors = _protection_failure(failure, f"{label} firstFailure", first_failure_stage)
        errors.extend(failure_errors)
        if parsed_failure is not None:
            allowed_failure_fields = {"stage", "diagnostic", "replay"}
            if "processDiagnostic" in parsed_failure:
                allowed_failure_fields.add("processDiagnostic")
            if "_environmentUnavailable" in parsed_failure:
                # Older retained reports include this internal resolution bit.
                # Keep replay compatible while constraining it to a boolean.
                allowed_failure_fields.add("_environmentUnavailable")
                if not isinstance(parsed_failure.get("_environmentUnavailable"), bool):
                    errors.append(f"{label} firstFailure environment marker must be boolean")
            if set(parsed_failure) != allowed_failure_fields:
                errors.append(f"{label} firstFailure has unsupported fields")
            diagnostic = parsed_failure.get("diagnostic")
            if isinstance(diagnostic, dict):
                message = diagnostic.get("message")
                if not isinstance(message, str) or not REAL_SAMPLE_SAFE_DIAGNOSTIC.fullmatch(message):
                    errors.append(f"{label} first-failure diagnostic is not sanitized")
                errors.extend(_check_real_sample_replay(parsed_failure.get("replay"), label))
                process_diagnostic = parsed_failure.get("processDiagnostic")
                if process_diagnostic is not None:
                    errors.extend(validate_handoff_process_diagnostic_projection(process_diagnostic))
                    replay = parsed_failure.get("replay")
                    if (
                        first_failure_stage != "baseline-target-behavior"
                        or not isinstance(replay, dict)
                        or replay.get("commandId") != "real-sample.native-image-handoff"
                    ):
                        errors.append(f"{label} process diagnostic is not attached to a native handoff failure")
                    elif isinstance(process_diagnostic, dict) and replay.get("exitStatus") != process_diagnostic.get("exitStatus"):
                        errors.append(f"{label} process diagnostic exit status differs from its replay")
                function_failure = function.get("firstFailure")
                if (
                    not isinstance(function_failure, dict)
                    or function_failure.get("diagnostic") != diagnostic
                ):
                    errors.append(f"{label} first-failure diagnostic differs from the function outcome")

    independent_checks_stage = stage_values.get("independent-retained-evidence-checks", {})
    if independent_checks_stage.get("status") in {"passed", "failed", "environment-unavailable"}:
        errors.extend(check_independent_evidence_stage(
            independent_checks_stage,
            failure if isinstance(failure, dict) else None,
            label,
        ))
    elif "checks" in independent_checks_stage:
        errors.append(f"{label} unrun independent checker stage contains outcomes")

    producer_outcome = value.get("producerOutcome")
    requires_producer_outcome = status == "rejected" and first_failure_stage == "candidate"
    if requires_producer_outcome and not isinstance(producer_outcome, dict):
        errors.append(f"{label} candidate rejection requires a preserved producer outcome")
    if producer_outcome is not None:
        if not isinstance(producer_outcome, dict) or set(producer_outcome) != {"classification", "diagnostic"}:
            errors.append(f"{label} producer outcome must contain only classification and diagnostic")
        else:
            classification = producer_outcome.get("classification")
            if (
                not isinstance(classification, str)
                or classification not in REAL_SAMPLE_PRODUCER_CLASSIFICATIONS
            ):
                errors.append(f"{label} producer outcome classification is unsupported")
            diagnostic = producer_outcome.get("diagnostic")
            if not isinstance(diagnostic, dict) or set(diagnostic) not in (
                {"code", "message"}, {"code", "message", "offset"}
            ):
                errors.append(f"{label} producer outcome diagnostic has unsupported fields")
            else:
                code = diagnostic.get("code")
                message = diagnostic.get("message")
                if not isinstance(code, str) or not PROTECTION_DIAGNOSTIC_CODE.fullmatch(code):
                    errors.append(f"{label} producer outcome diagnostic code is invalid")
                elif code in {"CandidateUnavailable", "CandidateRejected"}:
                    errors.append(f"{label} producer outcome must preserve a product-specific diagnostic")
                if not isinstance(message, str) or not REAL_SAMPLE_SAFE_DIAGNOSTIC.fullmatch(message):
                    errors.append(f"{label} producer outcome diagnostic message is not sanitized")
                if "offset" in diagnostic:
                    offset = diagnostic.get("offset")
                    if (
                        not isinstance(offset, int)
                        or isinstance(offset, bool)
                        or offset < 0
                        or offset > 0xFFFFFFFFFFFFFFFF
                    ):
                        errors.append(f"{label} producer outcome diagnostic offset is invalid")
                if classification == "Unknown":
                    if producer_outcome != UNKNOWN_REAL_SAMPLE_PRODUCER_OUTCOME:
                        errors.append(f"{label} unknown producer outcome must use the explicit unavailable diagnostic")
                elif code == UNKNOWN_REAL_SAMPLE_PRODUCER_OUTCOME["diagnostic"]["code"]:
                    errors.append(f"{label} unavailable producer diagnostic requires classification Unknown")

    if expected_project_id == "nodejs" and status == "rejected" and first_failure_stage == "candidate":
        if producer_outcome != NODEJS_BIONIC_CANDIDATE_FAILURE:
            errors.append(
                f"{label} Bionic Node.js candidate failure differs from the reviewed producer outcome"
            )

    source_stage = stage_values.get("original-input", {})
    if source_stage.get("status") == "passed" and source_stage.get("sourceSha256") != expected_source_sha256:
        errors.append(f"{label} original input stage does not bind the locked source")
    candidate_hash = value.get("candidateSha256")
    if function.get("candidateGenerated") is True:
        if not isinstance(candidate_hash, str) or not SHA256.fullmatch(candidate_hash):
            errors.append(f"{label} generated candidate lacks a valid SHA-256")
        if candidate_hash != function.get("productSha256"):
            errors.append(f"{label} candidate digest differs from the function product digest")
    elif candidate_hash is not None:
        errors.append(f"{label} claims a candidate digest without a generated candidate")
    candidate_stage = stage_values.get("candidate", {})
    if candidate_stage.get("status") == "passed" and candidate_stage.get("candidateSha256") != candidate_hash:
        errors.append(f"{label} candidate stage digest differs from the candidate outcome")
    elif candidate_stage.get("status") == "failed" and candidate_hash is not None and candidate_stage.get("candidateSha256") != candidate_hash:
        errors.append(f"{label} rejected candidate stage digest differs from the candidate outcome")

    for stage_name, field in (
        ("protected-image", "protectedImageSha256"),
        ("rehydrated-native-image", "nativeImageSha256"),
    ):
        digest_value = value.get(field)
        stage = stage_values.get(stage_name, {})
        stage_digest_field = field
        if stage.get("status") == "passed":
            if not isinstance(digest_value, str) or not SHA256.fullmatch(digest_value):
                errors.append(f"{label} {field} is required for a passed stage")
            if stage.get(stage_digest_field) != digest_value:
                errors.append(f"{label} {stage_name} digest differs from the retained stage")
        elif digest_value is not None and (not isinstance(digest_value, str) or not SHA256.fullmatch(digest_value)):
            errors.append(f"{label} {field} is not a valid SHA-256")

    behavior = stage_values.get("baseline-target-behavior", {})
    if behavior.get("status") == "passed":
        for field in ("baselineStatus", "targetStatus"):
            number = behavior.get(field)
            if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number <= 255:
                errors.append(f"{label} behavior {field} must be an exit status from 0 through 255")
        for field in ("baselineSignal", "targetSignal"):
            number = behavior.get(field)
            if number is not None and (not isinstance(number, int) or isinstance(number, bool) or number <= 0):
                errors.append(f"{label} behavior {field} must be null or a positive signal number")
        for field in ("baselineStdoutSha256", "targetStdoutSha256", "baselineStderrSha256", "targetStderrSha256"):
            digest_value = behavior.get(field)
            if not isinstance(digest_value, str) or not SHA256.fullmatch(digest_value):
                errors.append(f"{label} behavior {field} must be a SHA-256 digest")
        if behavior.get("baselineStatus") != behavior.get("targetStatus"):
            errors.append(f"{label} baseline and target statuses differ")
        if behavior.get("baselineSignal") != behavior.get("targetSignal"):
            errors.append(f"{label} baseline and target signals differ")
        if behavior.get("stdoutEqual") is not True or behavior.get("stderrEqual") is not True:
            errors.append(f"{label} baseline and target streams are not equal")
        if behavior.get("baselineStdoutSha256") != behavior.get("targetStdoutSha256"):
            errors.append(f"{label} baseline and target stdout hashes differ")
        if behavior.get("baselineStderrSha256") != behavior.get("targetStderrSha256"):
            errors.append(f"{label} baseline and target stderr hashes differ")

    source_checks = stage_values.get("byte-dependent-source-checks", {})
    if source_checks.get("status") in {"passed", "failed"}:
        if source_checks.get("performedBeforeCleanup") is not True:
            errors.append(f"{label} byte-dependent source checks must run before cleanup")
        if source_checks.get("sourceSha256") != expected_source_sha256:
            errors.append(f"{label} byte-dependent checks do not bind the locked source")
        if source_checks.get("candidateSha256") != candidate_hash:
            errors.append(f"{label} byte-dependent checks do not bind the candidate")
        if source_checks.get("selectorIdentity") != function.get("identity"):
            errors.append(f"{label} byte-dependent checks do not bind the selected function")
        checks = source_checks.get("checks")
        if not isinstance(checks, list) or not checks:
            errors.append(f"{label} byte-dependent source checks are missing")
        else:
            by_id: dict[str, dict[str, Any]] = {}
            for check in checks:
                if not isinstance(check, dict) or not isinstance(check.get("id"), str):
                    errors.append(f"{label} byte-dependent check is malformed")
                    continue
                if check["id"] in by_id:
                    errors.append(f"{label} contains duplicate byte-dependent checks")
                by_id[check["id"]] = check
                if check.get("status") not in {"passed", "failed"}:
                    errors.append(f"{label} byte-dependent check status is unsupported")
            if set(by_id) != set(REAL_SAMPLE_E2E_SOURCE_CHECKS):
                errors.append(f"{label} byte-dependent source checks do not cover the required byte checks")
            check_statuses = [check.get("status") for check in by_id.values()]
            if source_checks.get("status") == "passed" and any(item != "passed" for item in check_statuses):
                errors.append(f"{label} passed byte-dependent checks contain a failure")
            if source_checks.get("status") == "failed" and "failed" not in check_statuses:
                errors.append(f"{label} failed byte-dependent checks have no failed check")

    function_validation = function.get("validationStatus")
    if status == "passed" and function_validation != "passed":
        errors.append(f"{label} success does not match a passed function validation record")
    if status != "passed" and function_validation == "passed":
        errors.append(f"{label} rejection cannot earn validated function credit")
    if status == "passed" and (function.get("rejected") is True or function.get("phase1Transformed") is not True):
        errors.append(f"{label} success must bind an unrejected transformed function")
    return errors


def _protection_root_files(root: Path) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    checksum_path = root / "checksums.json"
    try:
        require_non_empty(checksum_path, "function-protection/checksums.json")
        checksums = read_json(checksum_path, "function-protection/checksums.json")
    except EvidenceError as error:
        return {}, [str(error)]
    if not isinstance(checksums, dict) or checksums.get("schemaVersion") != 1:
        return {}, ["function-protection/checksums.json schemaVersion must be 1"]
    members = checksums.get("files")
    if not isinstance(members, dict):
        return {}, ["function-protection/checksums.json files must be an object"]
    for relative, digest in members.items():
        if (
            not isinstance(relative, str)
            or not relative
            or relative.startswith("/")
            or "\\" in relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
        ):
            errors.append("function-protection checksum inventory contains an unsafe path")
            continue
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            errors.append(f"function-protection checksum for {relative!r} is not SHA-256")
    expected_root_payload = {"schemaVersion": 1, "files": members}
    expected_root = hashlib.sha256(
        json.dumps(expected_root_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if checksums.get("rootSha256") != expected_root:
        errors.append("function-protection checksum rootSha256 does not match its inventory")

    actual: dict[str, str] = {}
    try:
        paths = list(root.rglob("*"))
    except OSError as error:
        return {}, errors + [f"cannot enumerate function-protection evidence root: {error}"]
    for path in paths:
        if path.is_symlink():
            errors.append(f"function-protection evidence contains a symlink: {path.relative_to(root)}")
            continue
        if not path.is_file() or path == checksum_path:
            continue
        relative = path.relative_to(root).as_posix()
        try:
            stat_result = path.stat()
            if stat_result.st_size <= 0 or stat_result.st_size > 16 * 1024 * 1024:
                errors.append(f"function-protection evidence file has an invalid size: {relative}")
                continue
            data = path.read_bytes()
        except OSError as error:
            errors.append(f"cannot read function-protection evidence file {relative}: {error}")
            continue
        if b"\0" in data[:4096]:
            errors.append(f"function-protection evidence file is binary: {relative}")
        actual[relative] = hashlib.sha256(data).hexdigest()
    if set(actual) != set(members):
        errors.append("function-protection checksum inventory is not closed over retained files")
    for relative in set(actual) & set(members):
        if actual[relative] != members[relative]:
            errors.append(f"function-protection checksum differs for {relative}")
    return actual, errors


def check_function_protection_report(
    root: Path,
    *,
    expected_project_id: str,
    expected_identity_key: str,
    expected_member_path: str,
    expected_archive_url: str,
    expected_archive_version: str,
    expected_archive_sha256: str,
    expected_runtime: str,
    expected_source_sha256: str | None,
    expected_runtime_closure_sha256: str,
    expected_passes: list[str],
    policy_selectors: list[str],
    expected_runtime_lock_sha256: str | None = None,
    expected_runtime_loader_path: str | None = None,
    policy_selection_status: str = "selected",
    measured_ineligible_symbols: list[dict[str, Any]] | None = None,
    measured_ineligibility_reason: str | None = None,
) -> list[str]:
    """Check one sanitized per-input protection report and its closed evidence root."""
    errors: list[str] = []
    if root.is_symlink() or not root.is_dir():
        return ["function-protection evidence root is missing, unsafe, or a symlink"]
    _actual_files, root_errors = _protection_root_files(root)
    errors.extend(root_errors)
    try:
        require_non_empty(root / "report.json", "function-protection/report.json")
        report = read_json(root / "report.json", "function-protection/report.json")
    except EvidenceError as error:
        return errors + [str(error)]
    if not isinstance(report, dict):
        return errors + ["function-protection report root must be an object"]
    if report.get("schemaVersion") != 1 or report.get("producer") not in {
        "run-real-sample-matrix.sh",
        "render-real-sample-report.py",
    }:
        errors.append("function-protection report schemaVersion/producer is unsupported")
    expected_bindings = {
        "projectId": expected_project_id,
        "identityKey": expected_identity_key,
        "memberPath": expected_member_path,
        "archiveUrl": expected_archive_url,
        "archiveVersion": expected_archive_version,
        "archiveSha256": expected_archive_sha256,
        "runtime": expected_runtime,
        "sourceSha256": expected_source_sha256,
        "runtimeClosureSha256": expected_runtime_closure_sha256,
    }
    for field, expected_value in expected_bindings.items():
        if report.get(field) != expected_value:
            errors.append(f"function-protection report {field} does not match its locked input/closure")
    for field in ("archiveSha256", "runtimeClosureSha256"):
        if not isinstance(report.get(field), str) or not SHA256.fullmatch(report[field]):
            errors.append(f"function-protection report {field} must be a SHA-256 digest")
    if expected_source_sha256 is None:
        if report.get("sourceSha256") is not None:
            errors.append("function-protection report sourceSha256 must be null when no member ELF was acquired")
    elif report.get("sourceSha256") != expected_source_sha256 or not SHA256.fullmatch(str(report.get("sourceSha256", ""))):
        errors.append("function-protection report sourceSha256 does not match the locked member ELF")
    if not isinstance(report.get("tier"), str) or report["tier"] not in TIERS:
        errors.append("function-protection report tier is unsupported")
    if report.get("passes") != expected_passes:
        errors.append("function-protection ordered passes do not match the pilot policy")
    candidate_run_status = report.get("candidateRunStatus")
    if candidate_run_status not in {"not-started", "completed"}:
        errors.append("function-protection candidateRunStatus is unsupported")

    inventory: dict[str, Any] = {}
    inventory_path = root / "inventory.json"
    try:
        require_non_empty(inventory_path, "function-protection/inventory.json")
        value = read_json(inventory_path, "function-protection/inventory.json")
        if isinstance(value, dict):
            inventory = value
        else:
            errors.append("function-protection inventory root must be an object")
    except EvidenceError as error:
        errors.append(str(error))
    inventory_status = inventory.get("status")
    if (
        inventory.get("schemaVersion") != 1
        or inventory.get("producer") != report.get("producer")
        or inventory.get("projectId") != expected_project_id
        or inventory.get("memberPath") != expected_member_path
        or inventory.get("archiveUrl") != expected_archive_url
        or inventory.get("archiveVersion") != expected_archive_version
        or inventory.get("archiveSha256") != expected_archive_sha256
        or inventory.get("runtime") != expected_runtime
        or inventory.get("sourceSha256") != expected_source_sha256
    ):
        errors.append("function-protection symbol inventory does not bind the locked input")
    if inventory_status not in {"complete", "ineligible", "blocked"}:
        errors.append("function-protection symbol inventory status is unsupported")
    for field, maximum in (
        ("outputLimitBytes", MAX_SYMBOL_INVENTORY_OUTPUT_BYTES),
        ("timeoutSeconds", DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS),
        ("maxFunctionRecords", MAX_SYMBOL_INVENTORY_RECORDS),
    ):
        value = inventory.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0 or value > maximum:
            errors.append(f"function-protection inventory {field} exceeds the reviewed bound")
    if expected_source_sha256 is None and inventory_status != "blocked":
        errors.append("function-protection inventory must be blocked when the member ELF is unavailable")
    inventory_symbols = inventory.get("symbols")
    if not isinstance(inventory_symbols, list):
        errors.append("function-protection inventory symbols must be an array")
        inventory_symbols = []
    if inventory_status == "complete" and inventory.get("selectableFunctionCount") != len(inventory_symbols):
        errors.append("function-protection inventory function count does not match retained symbols")
    if inventory_status == "complete":
        count = inventory.get("selectableFunctionCount")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0 or count > MAX_SYMBOL_INVENTORY_RECORDS:
            errors.append("function-protection inventory function count exceeds the reviewed bound")
    if inventory_status == "ineligible" and (inventory_symbols or inventory.get("selectableFunctionCount") != 0):
        errors.append("function-protection ineligible inventory must contain zero selectable symbols")
    inventory_by_key: dict[tuple[str, int], dict[str, Any]] = {}
    for index, identity in enumerate(inventory_symbols):
        key, identity_errors = _protection_identity(identity, f"inventory symbols[{index}]")
        errors.extend(identity_errors)
        if key is None:
            continue
        if key in inventory_by_key:
            errors.append("function-protection inventory contains duplicate table/index identities")
        inventory_by_key[key] = identity
    if inventory_status == "blocked":
        if inventory_symbols:
            errors.append("blocked symbol inventory must not publish a partial symbol list")
        if inventory.get("selectableFunctionCount") != 0:
            errors.append("blocked symbol inventory must report zero retained symbols")
        failure = inventory.get("failure")
        if (
            not isinstance(failure, dict)
            or not isinstance(failure.get("code"), str)
            or not PROTECTION_DIAGNOSTIC_CODE.fullmatch(failure.get("code", ""))
            or not isinstance(failure.get("message"), str)
            or not failure.get("message", "").strip()
        ):
            errors.append("blocked symbol inventory must retain a stable failure diagnostic")
    if expected_source_sha256 is None and inventory_symbols:
        errors.append("unavailable source input must not publish a symbol inventory")

    selector_errors = validate_protection_selectors(policy_selectors) if policy_selectors else []
    errors.extend(selector_errors)
    selection = report.get("selection")
    if not isinstance(selection, dict):
        errors.append("function-protection report selection must be an object")
        selection = {}
    requested = selection.get("requestedSelectors")
    resolutions = selection.get("resolutions")
    if requested != policy_selectors:
        errors.append("function-protection requested selectors do not match the reviewed policy")
    if selection.get("requestedSelectorCount") != len(policy_selectors):
        errors.append("function-protection requestedSelectorCount does not match policy selectors")
    if not isinstance(resolutions, list):
        errors.append("function-protection selector resolutions must be an array")
        resolutions = []
    if expected_source_sha256 is not None and inventory_status != "blocked" and len(resolutions) != len(policy_selectors):
        errors.append("function-protection selector resolutions do not cover every policy selector")
    if expected_source_sha256 is not None and inventory_status == "blocked" and resolutions:
        errors.append("blocked symbol inventory must not claim selector resolutions")
    if expected_source_sha256 is None and resolutions:
        errors.append("function-protection unavailable input must not claim selector resolutions")

    resolved: dict[tuple[str, int], dict[str, Any]] = {}
    resolution_errors: list[tuple[int, str]] = []
    for index, selector in enumerate(policy_selectors):
        if index >= len(resolutions) or not isinstance(resolutions[index], dict):
            continue
        resolution = resolutions[index]
        if resolution.get("selector") != selector:
            errors.append(f"function-protection selector resolution {index} does not match policy order")
        matches = resolution.get("matches")
        if not isinstance(matches, list):
            errors.append(f"function-protection selector resolution {index} matches must be an array")
            continue
        parsed_matches: list[tuple[tuple[str, int], dict[str, Any]]] = []
        for match_index, identity in enumerate(matches):
            key, identity_errors = _protection_identity(identity, f"selector resolution {index} match {match_index}")
            errors.extend(identity_errors)
            if key is None:
                continue
            if selector.startswith("name:") and identity.get("name") != selector[5:]:
                errors.append(f"selector resolution {index} name does not match its symbol identity")
            if PROTECTION_SELECTOR_ID.fullmatch(selector):
                table, raw_index = selector.split(":", 1)
                if key != (table, int(raw_index)):
                    errors.append(f"selector resolution {index} identity does not match its table/index selector")
            parsed_matches.append((key, identity))
        expected_matches: list[dict[str, Any]] = []
        if inventory_status == "complete":
            if selector.startswith("name:"):
                expected_matches = [item for item in inventory_symbols if item.get("name") == selector[5:]]
            elif PROTECTION_SELECTOR_ID.fullmatch(selector):
                table, raw_index = selector.split(":", 1)
                match = inventory_by_key.get((table, int(raw_index)))
                if match is not None:
                    expected_matches = [match]
        if [item for _, item in parsed_matches] != expected_matches:
            errors.append(f"function-protection selector resolution {index} differs from bounded symbol inventory")
        match_keys = [key for key, _ in parsed_matches]
        if len(match_keys) != len(set(match_keys)):
            errors.append(f"function-protection selector resolution {index} duplicates an identity")
        if len(parsed_matches) != 1:
            resolution_errors.append((index, "missing" if not parsed_matches else "ambiguous"))
        else:
            key, identity = parsed_matches[0]
            prior = resolved.get(key)
            if prior is not None and prior != identity:
                errors.append("function-protection selector aliases disagree on symbol identity")
            resolved[key] = identity

    selection_status = selection.get("status")
    first_selection_failure = selection.get("firstFailure")
    expected_resolution_error = resolution_errors[0][1] if resolution_errors else None
    if expected_source_sha256 is None:
        if inventory_status != "blocked" or inventory_symbols:
            errors.append("unavailable source input must retain a blocked empty symbol inventory")
        if selection_status != "blocked":
            errors.append("unavailable source input must have a blocked terminal selection state")
        _, failure_errors = _protection_failure(first_selection_failure, "selection firstFailure", "source-acquisition")
        errors.extend(failure_errors)
        if isinstance(first_selection_failure, dict) and first_selection_failure.get("diagnostic", {}).get("code") != "SourceUnavailable":
            errors.append("unavailable source input must use the SourceUnavailable diagnostic")
        if resolutions:
            errors.append("unavailable source input must not claim selector resolutions")
    elif policy_selection_status == "ineligible":
        if inventory_status != "complete":
            errors.append("measured-ineligible symbol inventory must be complete")
        if policy_selectors:
            errors.append("measured-ineligible policy row must not request selectors")
        if inventory_status == "complete" and inventory_symbols != (measured_ineligible_symbols or []):
            errors.append("measured-ineligible symbol inventory differs from the locked ineligibility evidence")
        if selection_status != "ineligible":
            errors.append("measured-ineligible policy row must be terminally classified ineligible")
        _, failure_errors = _protection_failure(first_selection_failure, "selection firstFailure", "policy-ineligibility")
        errors.extend(failure_errors)
        if isinstance(first_selection_failure, dict):
            diagnostic = first_selection_failure.get("diagnostic", {})
            if diagnostic.get("code") != "MeasuredIneligibility" or diagnostic.get("message") != measured_ineligibility_reason:
                errors.append("measured-ineligible diagnostic does not match the reviewed reason")
        if resolutions:
            errors.append("measured-ineligible policy row must not invent selector resolutions")
    elif policy_selectors and inventory_status == "blocked":
        if selection_status != "blocked":
            errors.append("unavailable symbol inventory must leave selector state blocked")
        _, failure_errors = _protection_failure(first_selection_failure, "selection firstFailure", "symbol-inventory")
        errors.extend(failure_errors)
        if resolutions:
            errors.append("blocked symbol inventory must not claim selector resolutions")
    elif expected_resolution_error == "missing":
        if selection_status != "missing-selector":
            errors.append("function-protection missing selector must be terminally classified")
        _, failure_errors = _protection_failure(first_selection_failure, "selection firstFailure", "selector-resolution")
        errors.extend(failure_errors)
        if isinstance(first_selection_failure, dict) and first_selection_failure.get("diagnostic", {}).get("code") != "FunctionNotFound":
            errors.append("function-protection missing selector diagnostic must be FunctionNotFound")
    elif expected_resolution_error == "ambiguous":
        if selection_status != "ambiguous-selector":
            errors.append("function-protection ambiguous selector must be terminally classified")
        _, failure_errors = _protection_failure(first_selection_failure, "selection firstFailure", "selector-resolution")
        errors.extend(failure_errors)
        if isinstance(first_selection_failure, dict) and first_selection_failure.get("diagnostic", {}).get("code") != "FunctionSelectorAmbiguous":
            errors.append("function-protection ambiguous selector diagnostic must be FunctionSelectorAmbiguous")
    elif policy_selectors:
        if selection_status != "selected":
            errors.append("function-protection selectors that resolve uniquely must be classified selected")
        if first_selection_failure is not None:
            errors.append("selected function-protection row must not retain a selection failure")
    else:
        expected_no_selector_status = (
            "blocked" if inventory_status == "blocked" or inventory_symbols else "ineligible"
        )
        if selection_status != expected_no_selector_status:
            errors.append("function-protection row without reviewed selectors must be blocked or ineligible")
        _, failure_errors = _protection_failure(first_selection_failure, "selection firstFailure")
        errors.extend(failure_errors)
        if resolutions:
            errors.append("blocked/ineligible selection must not invent selector resolutions")

    unique_requested = len(resolved) if not resolution_errors else 0
    if selection.get("uniqueRequestedFunctionCount") != unique_requested:
        errors.append("function-protection uniqueRequestedFunctionCount does not match reconciled identities")

    functions = report.get("functions")
    if not isinstance(functions, list):
        errors.append("function-protection report functions must be an array")
        functions = []
    if resolution_errors or not policy_selectors:
        if functions:
            errors.append("unresolved or blocked selectors must not produce function outcome records")
    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append("function-protection report counts must be an object")
        counts = {}

    function_keys: set[tuple[str, int]] = set()
    function_values: dict[tuple[str, int], dict[str, Any]] = {}
    for index, function in enumerate(functions):
        label = f"function-protection functions[{index}]"
        if not isinstance(function, dict):
            errors.append(f"{label} must be an object")
            continue
        key, identity_errors = _protection_identity(function.get("identity"), f"{label}.identity")
        errors.extend(identity_errors)
        if key is None:
            continue
        if key in function_keys:
            errors.append("function-protection report contains duplicate function identities")
        function_keys.add(key)
        function_values[key] = function
        if key not in resolved or function.get("identity") != resolved.get(key):
            errors.append(f"{label} identity does not reconcile to a unique requested selector")
        for field in ("eligible", "attempted", "candidateGenerated", "rejected", "phase1Transformed", "skipped"):
            if not isinstance(function.get(field), bool):
                errors.append(f"{label}.{field} must be boolean")
        if function.get("skipped") is True and function.get("attempted") is True:
            errors.append(f"{label} cannot be both skipped and attempted")
        if function.get("attempted") is True and function.get("eligible") is not True:
            errors.append(f"{label} cannot be attempted when it is not eligible")
        if function.get("candidateGenerated") is True and function.get("attempted") is not True:
            errors.append(f"{label} cannot generate a candidate without an attempt")
        if function.get("rejected") is True and function.get("candidateGenerated") is not True:
            errors.append(f"{label} cannot reject an outcome without a generated candidate")
        if function.get("rejected") is True and function.get("validationStatus") in {"passed", "failed"}:
            errors.append(f"{label} cannot be rejected before and independently validated")
        validation_status = function.get("validationStatus")
        if validation_status not in {"not-run", "passed", "failed"}:
            errors.append(f"{label}.validationStatus is unsupported")
        source_hash = function.get("sourceSha256")
        if source_hash != expected_source_sha256 or not isinstance(source_hash, str) or not SHA256.fullmatch(source_hash):
            errors.append(f"{label}.sourceSha256 does not match the locked source input")
        product_hash = function.get("productSha256")
        if function.get("candidateGenerated") is True:
            if not isinstance(product_hash, str) or not SHA256.fullmatch(product_hash):
                errors.append(f"{label}.productSha256 is required for a generated candidate")
        elif product_hash is not None:
            errors.append(f"{label}.productSha256 must be absent when no candidate was generated")
        if validation_status in {"passed", "failed"} and function.get("candidateGenerated") is not True:
            errors.append(f"{label} cannot be independently validated without a generated candidate")
        if function.get("phase1Transformed") is True and function.get("candidateGenerated") is not True:
            errors.append(f"{label} Phase 1 transformation requires a generated candidate")

        first_failure = function.get("firstFailure")
        if function.get("skipped") is True or function.get("attempted") is not True:
            _, failure_errors = _protection_failure(first_failure, f"{label}.firstFailure", "eligibility")
            errors.extend(failure_errors)
        elif function.get("candidateGenerated") is not True:
            _, failure_errors = _protection_failure(first_failure, f"{label}.firstFailure", "candidate-generation")
            errors.extend(failure_errors)
        elif function.get("rejected") is True:
            _, failure_errors = _protection_failure(first_failure, f"{label}.firstFailure", "candidate-rejection")
            errors.extend(failure_errors)
        elif validation_status == "failed":
            _, failure_errors = _protection_failure(first_failure, f"{label}.firstFailure", "independent-validation")
            errors.extend(failure_errors)
        elif validation_status == "passed":
            if first_failure is not None:
                errors.append(f"{label} passed validation but retains a first failure")
        elif validation_status == "not-run":
            _, failure_errors = _protection_failure(
                first_failure,
                f"{label}.firstFailure",
                "independent-validation-unavailable",
            )
            errors.extend(failure_errors)
            if (
                function.get("rejected") is not False
                or not isinstance(first_failure, dict)
                or not isinstance(first_failure.get("diagnostic"), dict)
                or first_failure["diagnostic"].get("code") != INDEPENDENT_CHECKER_UNAVAILABLE_CODE
            ):
                errors.append(f"{label} unvalidated candidate lacks a bounded checker-unavailable outcome")
        else:
            errors.append(f"{label} candidate outcome is non-terminal")

    if (
        policy_selectors
        and not resolution_errors
        and candidate_run_status == "completed"
        and function_keys != set(resolved)
    ):
        errors.append("function-protection outcome records do not cover the unique selector identities")
    if candidate_run_status == "not-started" and functions:
        errors.append("function-protection not-started report must not contain candidate outcome records")
    if selection_status == "selected" and not functions and candidate_run_status != "not-started":
        errors.append("selected function-protection row without outcomes must be marked not-started")
    if functions and candidate_run_status != "completed":
        errors.append("function-protection outcome records require candidateRunStatus=completed")

    computed_counts = {
        "eligible": sum(value.get("eligible") is True for value in function_values.values()),
        "attempted": sum(value.get("attempted") is True for value in function_values.values()),
        "candidateGenerated": sum(value.get("candidateGenerated") is True for value in function_values.values()),
        "rejected": sum(value.get("rejected") is True for value in function_values.values()),
        "validatedPassed": sum(value.get("validationStatus") == "passed" for value in function_values.values()),
        "validatedFailed": sum(value.get("validationStatus") == "failed" for value in function_values.values()),
        "skipped": sum(value.get("skipped") is True for value in function_values.values()),
        "actuallyTransformed": sum(
            value.get("phase1Transformed") is True
            and value.get("validationStatus") == "passed"
            and value.get("candidateGenerated") is True
            for value in function_values.values()
        ),
    }
    for field in PROTECTION_COUNT_FIELDS:
        value = counts.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value != computed_counts[field]:
            errors.append(f"function-protection counts.{field} does not match unique function records")
    if set(counts) != set(PROTECTION_COUNT_FIELDS):
        errors.append("function-protection counts must contain exactly the required per-input counters")

    product_path = root / "product-report.json"
    validation_path = root / "validation.json"
    product_report: dict[str, Any] | None = None
    if functions:
        try:
            require_non_empty(product_path, "function-protection/product-report.json")
            value = read_json(product_path, "function-protection/product-report.json")
            if isinstance(value, dict):
                product_report = value
            else:
                errors.append("function-protection product report root must be an object")
        except EvidenceError as error:
            errors.append(str(error))
    elif product_path.exists():
        errors.append("function-protection product report must not exist when no unique function was selected")

    if product_report is not None:
        if product_report.get("schemaVersion") != 1 or product_report.get("projectId") != expected_project_id:
            errors.append("function-protection product report schema/project binding is invalid")
        if product_report.get("inputSha256") != expected_source_sha256:
            errors.append("function-protection product report input hash differs from source")
        product_functions = product_report.get("functions")
        if not isinstance(product_functions, list):
            errors.append("function-protection product report functions must be an array")
            product_functions = []
        product_by_key: dict[tuple[str, int], dict[str, Any]] = {}
        for index, item in enumerate(product_functions):
            if not isinstance(item, dict):
                errors.append(f"function-protection product report functions[{index}] must be an object")
                continue
            key, identity_errors = _protection_identity(item.get("identity"), f"product report functions[{index}].identity")
            errors.extend(identity_errors)
            if key is None or key in product_by_key:
                if key is not None:
                    errors.append("function-protection product report contains duplicate identities")
                continue
            product_by_key[key] = item
        if set(product_by_key) != function_keys:
            errors.append("function-protection product report identities do not match per-function records")
        candidate_hashes = {value.get("productSha256") for value in function_values.values() if value.get("candidateGenerated") is True}
        expected_product_hash = next(iter(candidate_hashes)) if len(candidate_hashes) == 1 else None
        if len(candidate_hashes) > 1:
            errors.append("one product report cannot bind multiple product hashes")
        if product_report.get("outputSha256") != expected_product_hash:
            errors.append("function-protection product report output hash differs from function records")
        for key, function in function_values.items():
            product_function = product_by_key.get(key)
            if product_function is None:
                continue
            if product_function.get("transformed") is not function.get("phase1Transformed"):
                errors.append("function-protection Phase 1 transformed state differs from product report")
            for field in ("eligible", "attempted", "candidateGenerated", "rejected", "skipped"):
                if product_function.get(field) is not function.get(field):
                    errors.append(f"function-protection {field} differs from Phase 1 product record")

    validation_functions: dict[tuple[str, int], dict[str, Any]] = {}
    needs_validation = any(value.get("validationStatus") in {"passed", "failed"} for value in function_values.values())
    if needs_validation:
        try:
            require_non_empty(validation_path, "function-protection/validation.json")
            validation_report = read_json(validation_path, "function-protection/validation.json")
        except EvidenceError as error:
            errors.append(str(error))
            validation_report = {}
        if not isinstance(validation_report, dict) or validation_report.get("schemaVersion") != 1 or validation_report.get("projectId") != expected_project_id:
            errors.append("function-protection validation report schema/project binding is invalid")
            validation_report = {}
        validation_records = validation_report.get("functions", [])
        if not isinstance(validation_records, list):
            errors.append("function-protection validation report functions must be an array")
            validation_records = []
        for index, item in enumerate(validation_records):
            if not isinstance(item, dict):
                errors.append(f"function-protection validation functions[{index}] must be an object")
                continue
            key, identity_errors = _protection_identity(item.get("identity"), f"validation functions[{index}].identity")
            errors.extend(identity_errors)
            if key is None or key in validation_functions:
                if key is not None:
                    errors.append("function-protection validation report contains duplicate identities")
                continue
            validation_functions[key] = item
        expected_validation_keys = {
            key for key, function in function_values.items()
            if function.get("validationStatus") in {"passed", "failed"}
        }
        if set(validation_functions) != expected_validation_keys:
            errors.append("function-protection validation identities do not match validated function records")
        for key in expected_validation_keys:
            function = function_values[key]
            validation = validation_functions.get(key)
            if validation is None:
                continue
            if validation.get("status") != function.get("validationStatus"):
                errors.append("function-protection validation outcome differs from the per-function record")
            if validation.get("sourceSha256") != expected_source_sha256 or validation.get("sourceSha256") != function.get("sourceSha256"):
                errors.append("function-protection validation source hash differs from the locked input")
            if validation.get("productSha256") != function.get("productSha256"):
                errors.append("function-protection validation product hash differs from the candidate")
            checks = validation.get("checks")
            if not isinstance(checks, list) or not checks:
                errors.append("function-protection validation must retain exact checks")
            else:
                statuses = []
                for check_index, check in enumerate(checks):
                    if not isinstance(check, dict) or not isinstance(check.get("id"), str) or not check["id"].strip():
                        errors.append(f"function-protection validation check {check_index} is malformed")
                        continue
                    if check.get("status") not in {"passed", "failed"}:
                        errors.append(f"function-protection validation check {check_index} status is unsupported")
                    statuses.append(check.get("status"))
                if function.get("validationStatus") == "passed" and any(status != "passed" for status in statuses):
                    errors.append("passed function-protection validation contains a failed check")
                if function.get("validationStatus") == "failed" and "failed" not in statuses:
                    errors.append("failed function-protection validation has no failed check")
            if function.get("validationStatus") == "failed" and validation.get("firstFailure") != function.get("firstFailure"):
                errors.append("function-protection first failure differs from validation diagnostics")
            if function.get("validationStatus") == "passed" and validation.get("firstFailure") is not None:
                errors.append("passed function-protection validation must not retain a failure diagnostic")
    elif validation_path.exists():
        errors.append("function-protection validation report exists without a validation outcome")

    end_to_end = report.get("endToEnd")
    if functions:
        if len(function_values) != 1:
            errors.append("function-protection end-to-end evidence requires exactly one uniquely selected function")
        elif expected_source_sha256 is None:
            errors.append("function-protection end-to-end evidence requires the locked source bytes")
        else:
            function = next(iter(function_values.values()))
            errors.extend(
                check_real_sample_protection_end_to_end(
                    end_to_end,
                    expected_project_id=expected_project_id,
                    expected_tier=str(report.get("tier", "")),
                    expected_runtime=expected_runtime,
                    expected_source_sha256=expected_source_sha256,
                    expected_runtime_closure_sha256=expected_runtime_closure_sha256,
                    expected_runtime_lock_sha256=expected_runtime_lock_sha256,
                    expected_runtime_loader_path=expected_runtime_loader_path,
                    function=function,
                )
            )
    elif end_to_end is not None:
        errors.append("function-protection end-to-end evidence cannot exist without a unique function outcome")

    return errors


def require_non_empty(path: Path, label: str) -> None:
    try:
        stat_result = path.lstat()
    except FileNotFoundError as error:
        raise EvidenceError(f"{label} is missing: {path}") from error
    except OSError as error:
        raise EvidenceError(f"{label} is unreadable: {path}: {error}") from error
    if path.is_symlink():
        raise EvidenceError(f"{label} is a symlink: {path}")
    if not path.is_file() or stat_result.st_size <= 0:
        raise EvidenceError(f"{label} is missing, non-regular, or empty: {path}")
    if stat_result.st_size > 16 * 1024 * 1024:
        raise EvidenceError(f"{label} exceeds the retained evidence size limit: {path}")


def ensure_tree_is_text(root: Path) -> None:
    if root.is_symlink():
        raise EvidenceError(f"artifact root is a symlink: {root}")
    for path in root.rglob("*"):
        if path.is_symlink():
            raise EvidenceError(f"artifact tree contains a symlink: {path}")
        if not path.is_file():
            continue
        # The runner legitimately retains text logs named `source.archive` and
        # an extracted-file audit named `sample-artifact.elf.txt`; reject raw
        # binaries by content and known package/archive suffixes only.
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            raise EvidenceError(f"raw sample/archive-like artifact is present: {path}")
        try:
            data = path.read_bytes()
        except OSError as error:
            raise EvidenceError(f"cannot read artifact {path}: {error}") from error
        if b"\x00" in data[:4096]:
            raise EvidenceError(f"artifact appears to be a raw binary: {path}")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as error:
            raise EvidenceError(f"artifact is not retained text evidence: {path}: {error}") from error


def check_sanitization_postcondition(root: Path) -> None:
    marker = root / SANITIZATION_MARKER
    require_non_empty(marker, SANITIZATION_MARKER)
    try:
        marker_value = marker.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as error:
        raise EvidenceError(f"{SANITIZATION_MARKER} is unreadable: {error}") from error
    if marker_value != "evidence-sanitized=true":
        raise EvidenceError(f"{SANITIZATION_MARKER} must contain evidence-sanitized=true")

    raw_tokens = [
        value
        for value in (
            os.environ.get("RUNNER_TEMP"),
            os.environ.get("TEMP_ROOT"),
            os.environ.get("PACKAGE_CACHE_ROOT"),
        )
        if isinstance(value, str) and value
    ]
    raw_pattern = re.compile(
        r"(?:RUNNER_TEMP|TEMP_ROOT|PACKAGE_CACHE|package[-_]cache|temp[-_]root|temp_root|"
        r"urprotect-real-samples-|urprotect-bionic-node\.|/runner(?:/|[-_])|/home/runner/)",
        re.IGNORECASE,
    )
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            raise EvidenceError(f"retained evidence text is unreadable: {path}: {error}") from error
        if any(token in text for token in raw_tokens) or raw_pattern.search(text):
            raise EvidenceError(f"retained evidence contains a raw runner temporary/package-cache path: {path}")


def run_validator(
    manifest: Path,
    candidates: Path | None,
    runtime_closures: Path | None,
) -> None:
    validator = Path(__file__).resolve().with_name("validate-real-samples.py")
    command = [sys.executable, str(validator), str(manifest)]
    if candidates is not None:
        command.extend(("--candidates", str(candidates)))
    try:
        completed = subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f"could not run registry validator: {error}") from error
    if completed.returncode != 0:
        details = (completed.stderr or completed.stdout).strip()
        raise EvidenceError(f"registry validation failed: {details}")
    if runtime_closures is not None:
        closure_validator = Path(__file__).resolve().with_name("validate-runtime-closures.py")
        try:
            closure_result = subprocess.run(
                [sys.executable, str(closure_validator), str(runtime_closures), str(manifest)],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise EvidenceError(f"could not run runtime closure validator: {error}") from error
        if closure_result.returncode != 0:
            details = (closure_result.stderr or closure_result.stdout).strip()
            raise EvidenceError(f"runtime closure validation failed: {details}")


def run_protection_policy_validator(policy_path: Path) -> dict[str, Any]:
    validator = Path(__file__).resolve().with_name("validate-protection-policy.py")
    try:
        completed = subprocess.run(
            [sys.executable, str(validator), str(policy_path)],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f"could not run protection policy validator: {error}") from error
    if completed.returncode != 0:
        details = (completed.stderr or completed.stdout).strip()
        raise EvidenceError(f"protection policy validation failed: {details}")
    return read_json(policy_path, "protection policy")


def manifest_projects(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    corpus = manifest.get("corpus")
    if not isinstance(corpus, dict) or not isinstance(corpus.get("projects"), list):
        raise EvidenceError("manifest corpus.projects must be an array")
    projects = [project for project in corpus["projects"] if isinstance(project, dict)]
    required = corpus.get("requiredProjectCount")
    if not isinstance(required, int) or required <= 0:
        raise EvidenceError("manifest requiredProjectCount must be a positive integer")
    if len(projects) != required:
        raise EvidenceError(f"manifest must contain exactly {required} projects, found {len(projects)}")
    return projects


def layer_expectations(
    project: dict[str, Any],
    closures: dict[str, Any] | None = None,
    tier: str = "pr",
) -> dict[str, str]:
    policy = effective_execution_policy(project, tier)
    if not policy:
        raise EvidenceError(f"{project.get('projectId', '<unknown>')} has no executionPolicy")
    result: dict[str, str] = {}
    for layer in LAYERS:
        value = policy.get(layer)
        allowed_results = STATIC_RESULTS if layer == "static" else RESULTS
        if not isinstance(value, dict) or value.get("expectedResult") not in allowed_results:
            raise EvidenceError(f"{project.get('projectId', '<unknown>')} has no valid {layer} policy")
        result[layer] = value["expectedResult"]
    # Runtime closure validation is a separate gate. It supplies acquisition
    # and dependency facts, but it never rewrites a registry expectation. This
    # preserves explicit environment-unavailable boundaries such as bionic
    # while preventing a generic closure default from promoting them.
    return result


def effective_closure_policy(
    project: dict[str, Any], closures: dict[str, Any] | None
) -> dict[str, Any]:
    if not isinstance(closures, dict):
        return {}
    projects = closures.get("projects")
    if not isinstance(projects, dict):
        return {}
    project_id = project.get("projectId")
    override = projects.get(project_id)
    if isinstance(override, dict):
        return override
    default = projects.get("*")
    return default if isinstance(default, dict) else {}


def declared_artifact_path(project: dict[str, Any]) -> str | None:
    provenance = project.get("provenance")
    artifact_path = provenance.get("artifactPath") if isinstance(provenance, dict) else None
    if not isinstance(artifact_path, str) or not artifact_path or "\x00" in artifact_path:
        return None
    return "/" + artifact_path.lstrip("/")


def _command_value(value: Any, label: str) -> tuple[list[str] | None, list[str]]:
    if (
        not isinstance(value, list)
        or not value
        or any(
            not isinstance(item, str)
            or not item
            or any(character in item for character in ("\x00", "\n", "\r"))
            for item in value
        )
    ):
        return None, [f"{label} must be a non-empty control-free string array"]
    return value, []


def effective_baseline_command(
    project: dict[str, Any], closures: dict[str, Any] | None
) -> tuple[list[str] | None, list[str]]:
    project_id = str(project.get("projectId", "<unknown>"))
    artifact_path = declared_artifact_path(project)
    if artifact_path is None:
        return None, [f"{project_id}: provenance.artifactPath is missing or invalid"]
    if project_id == "nodejs":
        lock_path = Path(__file__).resolve().parents[1] / "fixtures/real-samples/bionic-node-runtime-lock.json"
        try:
            lock_document = read_json(lock_path, "reviewed bionic Node.js runtime lock")
            from bionic_node_lock import validate_lock_document
            lock_errors = validate_lock_document(lock_document)
        except (EvidenceError, OSError, UnicodeError, ImportError) as error:
            return None, [f"nodejs: could not load locked execution argv: {error}"]
        if lock_errors:
            return None, ["nodejs: bionic runtime lock is invalid: " + "; ".join(lock_errors)]
        command, errors = _command_value(
            lock_document.get("execution", {}).get("argv"),
            "nodejs: locked execution.argv",
        )
        if command is not None and command[0] != artifact_path:
            errors.append("nodejs: locked execution.argv must launch the declared artifactPath")
        return command, errors

    execution_policy = project.get("executionPolicy")
    manifest_baseline = execution_policy.get("baseline") if isinstance(execution_policy, dict) else None
    manifest_baseline = manifest_baseline if isinstance(manifest_baseline, dict) else {}
    closure_baseline = effective_closure_policy(project, closures).get("baseline")
    closure_baseline = closure_baseline if isinstance(closure_baseline, dict) else {}

    # The closure can intentionally override a registry argv; otherwise the
    # registry command is authoritative. The version-only recipe is permitted
    # only when the effective policy explicitly declares it.
    if "command" in closure_baseline:
        command, errors = _command_value(closure_baseline.get("command"), f"{project_id}: closure baseline command")
    elif "command" in manifest_baseline:
        command, errors = _command_value(manifest_baseline.get("command"), f"{project_id}: registry baseline command")
    else:
        invocation = closure_baseline.get("invocation", manifest_baseline.get("invocation"))
        if invocation != "declared-artifact-version":
            return None, [f"{project_id}: no declared baseline command or validated artifact-version invocation"]
        command, errors = [artifact_path, "--version"], []

    if command is not None and command[0] != artifact_path:
        errors.append(f"{project_id}: effective baseline command must launch provenance.artifactPath")
    return command, errors


def effective_outer_mode(project: dict[str, Any], closures: dict[str, Any] | None) -> str | None:
    execution_policy = project.get("executionPolicy")
    registry_outer = execution_policy.get("outerWrapper") if isinstance(execution_policy, dict) else None
    registry_outer = registry_outer if isinstance(registry_outer, dict) else {}
    closure_outer = effective_closure_policy(project, closures).get("outerWrapper")
    closure_outer = closure_outer if isinstance(closure_outer, dict) else {}
    mode = closure_outer.get("mode", registry_outer.get("mode", "outer-execveat"))
    return mode if isinstance(mode, str) and mode else None


def check_fingerprint_shape(fingerprint: dict[str, Any], project_id: str) -> list[str]:
    """Validate the normalized schema without interpreting feature support."""
    errors: list[str] = []
    if fingerprint.get("schemaVersion") != 2:
        return errors
    if "error" in fingerprint:
        unknown = fingerprint.get("unknownFields")
        if not isinstance(unknown, list) or not unknown:
            errors.append(f"{project_id}: failed fingerprint must declare unknownFields")
        return errors
    if fingerprint.get("featureSchemaVersion") != 2:
        errors.append(f"{project_id}: schema-2 fingerprint must declare featureSchemaVersion=2")
    for key in (
        "producer",
        "runtime",
        "loader",
        "dependencies",
        "relocations",
        "symbolVersions",
        "tls",
        "gnuProperty",
        "hardening",
        "unknownFields",
        "inspection",
    ):
        if key not in fingerprint:
            errors.append(f"{project_id}: fingerprint is missing normalized field {key}")
    for key in ("dependencies", "relocations", "symbolVersions", "tls", "gnuProperty", "hardening", "inspection"):
        if key in fingerprint and not isinstance(fingerprint[key], dict):
            errors.append(f"{project_id}: fingerprint.{key} must be an object")
    unknown = fingerprint.get("unknownFields")
    if not isinstance(unknown, list) or len(unknown) > 256 or not all(isinstance(value, str) for value in unknown):
        errors.append(f"{project_id}: fingerprint.unknownFields must be a bounded string array")
    inspection = fingerprint.get("inspection")
    if isinstance(inspection, dict) and inspection.get("bounded") is not True:
        errors.append(f"{project_id}: fingerprint inspection must assert bounded=true")
    return errors


def parse_key_value_file(path: Path, label: str) -> dict[str, str]:
    require_non_empty(path, label)
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise EvidenceError(f"{label} is unreadable: {error}") from error
    for line in lines:
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if not key or key in values:
            raise EvidenceError(f"{label} contains a duplicate or invalid key: {key!r}")
        values[key] = value.strip()
    return values


def require_hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA256.fullmatch(value) is None:
        raise EvidenceError(f"{label} must be a non-empty lowercase SHA-256 digest")
    return value


def require_evidence_file(
    sample_root: Path,
    relative: Any,
    label: str,
    *,
    allow_empty: bool,
) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise EvidenceError(f"{label} must be a safe relative evidence path")
    path = sample_root / relative
    try:
        path.relative_to(sample_root)
    except ValueError as error:
        raise EvidenceError(f"{label} escapes the sample evidence directory") from error
    require_non_empty(path, label) if not allow_empty else require_regular_text(path, label)
    return path


def require_regular_text(path: Path, label: str) -> None:
    try:
        stat_result = path.lstat()
    except (FileNotFoundError, OSError) as error:
        raise EvidenceError(f"{label} is missing or unreadable: {path}") from error
    if path.is_symlink() or not path.is_file() or stat_result.st_size > 16 * 1024 * 1024:
        raise EvidenceError(f"{label} is not a bounded regular evidence file: {path}")


def _optional_status(value: Any) -> int | None:
    if value in (None, "", "null") or isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value <= 255:
        return value
    return None


def _check_optional_status(
    entry: dict[str, Any],
    sample_root: Path,
    project_id: str,
    layer: str,
    field: str,
    path_field: str,
) -> list[str]:
    errors: list[str] = []
    value = entry.get(field)
    if value is None:
        return errors
    status = _optional_status(value)
    if status is None:
        errors.append(f"{project_id}/{layer}: {field} must be an integer from 0 through 255")
        return errors
    path_value = entry.get(path_field)
    try:
        path = require_evidence_file(
            sample_root,
            path_value,
            f"{project_id}/{layer}/{path_field}",
            allow_empty=False,
        )
        if path.read_text(encoding="utf-8").strip() != str(status):
            errors.append(f"{project_id}/{layer}: {path_field} does not match {field}")
    except (EvidenceError, OSError, UnicodeError) as error:
        errors.append(str(error))
    return errors


def _read_helper_result(
    sample_root: Path,
    entry: dict[str, Any],
    project_id: str,
    layer: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    path_value = entry.get("helperResultPath")
    try:
        path = require_evidence_file(
            sample_root,
            path_value,
            f"{project_id}/{layer}/helperResultPath",
            allow_empty=False,
        )
        value = read_json(path, f"{project_id}/{layer}/helper result")
    except (EvidenceError, OSError, UnicodeError) as error:
        return None, [str(error)]
    if not isinstance(value, dict):
        return None, [f"{project_id}/{layer}: helper result must be an object"]
    errors.extend(
        f"{project_id}/{layer}: {message}"
        for message in validate_isolation_result(value)
    )
    return value, errors


def _read_preflight_result(
    sample_root: Path,
    entry: dict[str, Any],
    project_id: str,
    layer: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    path_value = entry.get("preflightResultPath")
    try:
        path = require_evidence_file(
            sample_root,
            path_value,
            f"{project_id}/{layer}/preflightResultPath",
            allow_empty=False,
        )
        value = read_json(path, f"{project_id}/{layer} preflight result")
    except (EvidenceError, OSError, UnicodeError) as error:
        return None, [str(error)]
    if not isinstance(value, dict):
        return None, [f"{project_id}/{layer}: preflight result must be an object"]
    errors.extend(
        f"{project_id}/{layer}: {message}"
        for message in validate_runner_preflight(value)
    )
    return value, errors


def _is_generated_status_marker(path: Path) -> bool:
    """Return whether a log filename is a runner-generated status marker."""
    return path.name.endswith(".status") or path.name.endswith(".helper-status")


def _check_bionic_setup_marker(
    sample_root: Path,
    project_id: str,
    marker: Path,
    relative: str,
) -> list[str]:
    """Bind the setup marker to the host-produced bionic summary.

    ``container-setup.status`` is not a baseline/outer target status, so it is
    intentionally not represented by one of the per-layer ``*Path`` fields.
    The bionic runner's summary and producer identity are its execution
    evidence owner instead.
    """
    label = f"{project_id}/bionic/{relative}"
    errors: list[str] = []
    if project_id != "nodejs":
        return [f"{label}: marker has no matching execution record reference"]
    if marker.is_symlink() or not marker.is_file():
        return [f"{label}: status marker must be a regular evidence file"]
    try:
        summary = read_json(sample_root / "logs" / "bionic-node-result.json", f"{project_id} bionic result")
    except EvidenceError as error:
        return [f"{label}: marker has no matching bionic producer evidence: {error}"]
    if not isinstance(summary, dict):
        return [f"{label}: marker has no matching bionic producer evidence"]
    statuses = summary.get("containerStatuses")
    setup_status = statuses.get("setup") if isinstance(statuses, dict) else None
    if summary.get("producer") != "run-bionic-node-sample.sh":
        errors.append(f"{label}: marker has no matching bionic producer evidence")
    if isinstance(setup_status, bool) or not isinstance(setup_status, int) or not 0 <= setup_status <= 255:
        errors.append(f"{label}: marker has no matching recorded setup status")
    else:
        try:
            marker_value = marker.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError) as error:
            errors.append(f"{label}: setup status evidence is unreadable: {error}")
        else:
            if marker_value != str(setup_status):
                errors.append(f"{label}: setup status evidence does not match bionic producer evidence")
    return errors


def check_execution_markers(
    sample_root: Path,
    execution: dict[str, Any] | None,
    project_id: str,
) -> list[str]:
    """Reject every generated status marker without an evidence owner."""
    errors: list[str] = []
    referenced_paths: set[str] = set()
    for layer, log_layer in (("baseline", "baseline"), ("outerWrapper", "outer")):
        entry = execution.get(layer) if isinstance(execution, dict) else None
        entry = entry if isinstance(entry, dict) else None
        marker_specs = [
            ("status", "statusPath", "status"),
            ("helper-status", "helperStatusPath", "helperStatus"),
        ]
        if layer == "outerWrapper":
            marker_specs.append(("outer-pack.status", "packStatusPath", "packStatus"))
        for suffix, path_field, value_field in marker_specs:
            relative = "logs/outer-pack.status" if suffix == "outer-pack.status" else f"logs/{log_layer}.{suffix}"
            marker = sample_root / relative
            if not marker.exists() and not marker.is_symlink():
                continue
            label = f"{project_id}/{layer}/{relative}"
            referenced = entry is not None and entry.get(path_field) == relative
            if referenced:
                referenced_paths.add(relative)
            if marker.is_symlink() or not marker.is_file():
                errors.append(f"{label}: status marker must be a regular evidence file")
                continue
            if not referenced:
                errors.append(f"{label}: marker has no matching execution record reference")
                continue
            value = entry.get(value_field)
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
                errors.append(f"{label}: marker has no matching recorded status")
            if suffix == "status" and (
                entry.get("attempted") is not True
                or entry.get("targetStatus") != value
            ):
                errors.append(f"{label}: target marker has no matching attempted target execution")
            if suffix == "outer-pack.status":
                try:
                    pack_report = read_json(sample_root / "outer-pack.json", f"{project_id}/outer-pack.json")
                except EvidenceError as error:
                    errors.append(f"{label}: pack status marker cannot be bound to outer-pack.json: {error}")
                else:
                    if not isinstance(pack_report, dict):
                        errors.append(f"{label}: outer-pack.json must be an object")
                    elif pack_report.get("cliExitCode") != value:
                        errors.append(f"{label}: pack status marker does not match outer-pack.json cliExitCode")
            if suffix == "helper-status" and (
                not isinstance(entry.get("attempted"), bool)
                or not isinstance(entry.get("helperResultPath"), str)
                or entry.get("helperResultPath") != f"logs/{log_layer}.helper.json"
            ):
                errors.append(f"{label}: helper marker has no matching helper execution evidence")

    logs = sample_root / "logs"
    if not logs.is_dir() or logs.is_symlink():
        return errors
    for marker in sorted(logs.rglob("*")):
        if not _is_generated_status_marker(marker):
            continue
        try:
            relative = marker.relative_to(sample_root).as_posix()
        except ValueError:
            errors.append(f"{project_id}: generated status marker escapes the sample evidence directory")
            continue
        if relative in referenced_paths:
            continue
        if relative == "logs/container-setup.status":
            errors.extend(_check_bionic_setup_marker(sample_root, project_id, marker, relative))
        else:
            errors.append(f"{project_id}/execution/{relative}: marker has no matching execution record reference")
    return errors


def _is_bionic_product_preflight_without_pack(
    sample_root: Path,
    project_id: str,
    layer: str,
    entry: dict[str, Any],
    preflight_result: dict[str, Any] | None,
    actual: str,
) -> bool:
    """Recognize a bionic product preflight that never invoked the packer.

    A bionic runner can stop before the managed pack command is invoked.  In
    that case the execution layer deliberately has no wrapper/pack status; the
    authoritative distinction is the structured outer-pack report.  Keep this
    exception narrow so a successful report or an attempted pack failure still
    has to retain the normal status evidence.
    """
    if (
        project_id != "nodejs"
        or layer != "outerWrapper"
        or actual != "unexpected-rejection"
        or preflight_result is None
        or preflight_result.get("outcome") != "preflight-product-failure"
        or entry.get("attempted") is not False
        or entry.get("status") is not None
        or entry.get("targetStatus") is not None
        or entry.get("packStatus") is not None
    ):
        return False
    try:
        report = read_json(sample_root / "outer-pack.json", f"{project_id}/outer-pack.json")
    except (EvidenceError, OSError, UnicodeError):
        return False
    if not isinstance(report, dict):
        return False
    invocation = report.get("packInvocation")
    output = report.get("output")
    return (
        report.get("success") is False
        and report.get("cliExitCode") is None
        and isinstance(invocation, dict)
        and invocation.get("attempted") is False
        and isinstance(output, dict)
        and output.get("published") is False
    )


def check_execution_layer(
    sample_root: Path,
    execution: dict[str, Any],
    project_id: str,
    layer: str,
    expected: str,
    actual: str,
    *,
    expected_command: list[str] | None = None,
    expected_mode: str | None = None,
    bionic_policy: dict[str, Any] | None = None,
) -> list[str]:
    errors: list[str] = []
    entry = execution.get(layer)
    if not isinstance(entry, dict):
        return [f"{project_id}: execution.{layer} is missing"]
    if entry.get("result") != actual:
        errors.append(f"{project_id}/{layer}: execution result does not match result.json")
    if expected == "not-applicable":
        if entry.get("expectedResult") != expected:
            errors.append(f"{project_id}/{layer}: execution expectedResult does not preserve not-applicable")
        if (
            entry.get("applicable") is not False
            or entry.get("attempted") is not False
            or not isinstance(entry.get("reason"), str)
            or not entry["reason"].strip()
        ):
            errors.append(f"{project_id}/{layer}: execution record must preserve the not-applicable boundary")
        if entry.get("status") is not None or entry.get("targetStatus") is not None:
            errors.append(f"{project_id}/{layer}: not-applicable execution cannot retain a process status")
        if entry.get("helperStatus") is not None:
            errors.append(f"{project_id}/{layer}: not-applicable execution cannot retain helper status")
        if entry.get("helperResultPath") is not None or entry.get("preflightResultPath") is not None:
            errors.append(f"{project_id}/{layer}: not-applicable execution cannot retain execution evidence")
        if entry.get("outcome") != "not-applicable":
            errors.append(f"{project_id}/{layer}: not-applicable execution must declare outcome=not-applicable")
        return errors
    if entry.get("applicable") is not True:
        errors.append(f"{project_id}/{layer}: execution record must declare applicable=true")
    if entry.get("expectedResult") != expected:
        errors.append(f"{project_id}/{layer}: execution expectedResult does not match the registry/closure")
    if project_id == "nodejs" and expected != "not-applicable":
        if bionic_policy is None:
            errors.append(f"{project_id}/{layer}: locked bionic execution policy is unavailable")
        else:
            expected_fields = {
                "timeoutSeconds": bionic_policy.get("timeoutSeconds"),
                "outputLimitBytes": bionic_policy.get("outputBytes"),
                "memoryBytes": bionic_policy.get("memoryBytes"),
                "processLimit": bionic_policy.get("processLimit"),
                "lockSha256": bionic_policy.get("lockSha256"),
                "pathMode": bionic_policy.get("outerMode"),
                "pathPolicy": bionic_policy.get("pathPolicy"),
                "runpath": bionic_policy.get("runpath"),
            }
            for field, locked_value in expected_fields.items():
                if entry.get(field) != locked_value:
                    errors.append(f"{project_id}/{layer}: execution {field} does not match the reviewed bionic lock")
            if "containerStatus" not in entry or "dockerStatus" not in entry:
                errors.append(f"{project_id}/{layer}: execution must retain containerStatus and dockerStatus fields")
            container_status = entry.get("containerStatus")
            if container_status is not None and (
                isinstance(container_status, bool) or not isinstance(container_status, int) or not 0 <= container_status <= 255
            ):
                errors.append(f"{project_id}/{layer}: containerStatus must be null or an integer from 0 through 255")
            if entry.get("protocolAuthority") not in {"host-generated-after-docker-inspect", "host-generated-runner-preflight"}:
                errors.append(f"{project_id}/{layer}: protocolAuthority must identify host-generated evidence")

    attempted = entry.get("attempted")
    if not isinstance(attempted, bool):
        errors.append(f"{project_id}/{layer}: execution record must declare attempted=true or false")
        attempted = False

    helper_path_present = entry.get("helperResultPath") is not None
    preflight_path_present = entry.get("preflightResultPath") is not None
    if helper_path_present and preflight_path_present:
        errors.append(f"{project_id}/{layer}: execution cannot retain both helper and preflight evidence")
    elif not helper_path_present and not preflight_path_present:
        errors.append(f"{project_id}/{layer}: execution must retain helper or runner-preflight evidence")

    helper_result: dict[str, Any] | None = None
    preflight_result: dict[str, Any] | None = None
    if helper_path_present:
        helper_result, helper_result_errors = _read_helper_result(sample_root, entry, project_id, layer)
        errors.extend(helper_result_errors)
        if helper_result is not None and helper_result.get("producer") == "run-isolated-real-sample.py":
            mode_selection = helper_result.get("modeSelection")
            if not isinstance(mode_selection, dict) or mode_selection.get("requestedMode") != "root":
                errors.append(f"{project_id}/{layer}: real-sample isolation must request frozen root mode")
            elif helper_result.get("attempted") is True and mode_selection.get("mode") != "root":
                errors.append(f"{project_id}/{layer}: attempted real-sample isolation must record root mode")
    elif preflight_path_present:
        preflight_result, preflight_errors = _read_preflight_result(sample_root, entry, project_id, layer)
        errors.extend(preflight_errors)

    if preflight_result is not None:
        helper_attempted = False
        helper_status = None
        target_status = None
        preflight_outcome = preflight_result.get("outcome")
        if preflight_result.get("layer") != layer:
            errors.append(f"{project_id}/{layer}: runner preflight layer does not match execution layer")
        if entry.get("outcome") != preflight_outcome:
            errors.append(f"{project_id}/{layer}: execution outcome does not match runner preflight result")
        if entry.get("reason") != preflight_result.get("reason"):
            errors.append(f"{project_id}/{layer}: execution reason does not match runner preflight result")
        if entry.get("attempted") is not False:
            errors.append(f"{project_id}/{layer}: runner preflight must declare attempted=false")
        if entry.get("helperStatus") is not None or entry.get("targetStatus") is not None:
            errors.append(f"{project_id}/{layer}: runner preflight must retain null helper and target statuses")
    elif helper_result is not None:
        helper_attempted = helper_result.get("attempted")
        helper_status = helper_result.get("helperStatus")
        target_status = helper_result.get("targetStatus")
        if entry.get("outcome") != helper_result.get("outcome"):
            errors.append(f"{project_id}/{layer}: execution outcome does not match helper result")
        if project_id == "nodejs" and helper_result.get("producer") == "run-bionic-node-sample.sh":
            for field in (
                "containerStatus", "dockerStatus", "cleanupContainerStatus", "timeoutSeconds", "outputLimitBytes", "outputBytes",
                "memoryBytes", "processLimit", "lockSha256", "pathMode", "pathPolicy", "runpath", "protocolAuthority",
                "cleanupAuthority", "runpathVerified", "allNamedContainersReaped",
            ):
                if entry.get(field) != helper_result.get(field):
                    errors.append(f"{project_id}/{layer}: execution {field} does not match host-generated bionic protocol")
            if bionic_policy is not None and helper_result.get("lockSha256") != bionic_policy.get("lockSha256"):
                errors.append(f"{project_id}/{layer}: helper lockSha256 does not match the reviewed runtime lock")
            if actual == "accepted-and-runs":
                expected_container_status = entry.get("expectedStatus")
                if (
                    helper_result.get("containerStatus") != expected_container_status
                    or helper_result.get("dockerStatus") != expected_container_status
                    or helper_result.get("targetStatus") != expected_container_status
                ):
                    errors.append(f"{project_id}/{layer}: accepted bionic execution requires matching target, Docker, and container statuses")
    else:
        helper_attempted = None
        helper_status = None
        target_status = None

    command = entry.get("resolvedCommand")
    if command is None:
        errors.append(f"{project_id}/{layer}: applicable execution must retain resolvedCommand")
    elif (
        not isinstance(command, list)
        or not command
        or any(not isinstance(value, str) or not value for value in command)
    ):
        errors.append(f"{project_id}/{layer}: resolvedCommand must be a non-empty string array")
    if isinstance(command, list) and command:
        if layer == "baseline":
            if command[0] != execution.get("artifactPath"):
                errors.append(f"{project_id}/baseline: resolvedCommand must launch the declared artifactPath")
            if expected_command is not None and command != expected_command:
                errors.append(f"{project_id}/baseline: resolvedCommand does not match the effective declared argv")
        elif layer == "outerWrapper":
            if command[0] != "/usr/local/bin/urprotect-packed":
                errors.append(f"{project_id}/outerWrapper: resolvedCommand must launch the packed wrapper")
            if expected_command is not None:
                expected_outer_command = ["/usr/local/bin/urprotect-packed", *expected_command[1:]]
                if command != expected_outer_command:
                    errors.append(f"{project_id}/outerWrapper: resolvedCommand must match baseline argv with only the executable replaced")
    invocation_source = entry.get("invocationSource")
    if invocation_source not in {"declared", "validated-wildcard", "runner-derived-wrapper", "runner-preflight", "not-applicable"}:
        errors.append(f"{project_id}/{layer}: invocationSource is missing or unsupported")
    if layer == "outerWrapper":
        if invocation_source != "runner-derived-wrapper" and not (
            invocation_source == "runner-preflight" and entry.get("preflightResultPath") is not None
        ):
            errors.append(f"{project_id}/outerWrapper: invocationSource must identify the runner-derived wrapper recipe or an explicit runner preflight")
        if expected_mode is not None and entry.get("mode") != expected_mode:
            errors.append(f"{project_id}/outerWrapper: execution mode does not match the resolved registry/closure policy")
    expected_status = entry.get("expectedStatus")
    if (
        isinstance(expected_status, bool)
        or not isinstance(expected_status, int)
        or not 0 <= expected_status <= 255
        or expected_status in RESERVED_HELPER_STATUSES
    ):
        errors.append(f"{project_id}/{layer}: expectedStatus must be a non-reserved status from 0 through 255")
    status = entry.get("status")
    target_status_field = entry.get("targetStatus")
    if target_status_field != status:
        errors.append(f"{project_id}/{layer}: targetStatus must match execution status")
    if status is not None and (
        isinstance(status, bool) or not isinstance(status, int) or not 0 <= status <= 255
    ):
        errors.append(f"{project_id}/{layer}: execution target status must be null or an integer from 0 through 255")
    if attempted is False and status is not None:
        errors.append(f"{project_id}/{layer}: execution status must be null when no process was attempted")
    if attempted is True and status is None and helper_status is None:
        errors.append(f"{project_id}/{layer}: attempted execution must retain a target or helper status")
    if target_status != status:
        errors.append(f"{project_id}/{layer}: execution status does not match helper/preflight targetStatus")
    if helper_attempted != attempted:
        errors.append(f"{project_id}/{layer}: execution attempted does not match helper/preflight result")
    if helper_status != entry.get("helperStatus"):
        errors.append(f"{project_id}/{layer}: execution helperStatus does not match helper/preflight result")
    if helper_status is None and entry.get("helperStatusPath") is not None:
        errors.append(f"{project_id}/{layer}: helperStatusPath must be null when helper status is absent")
    retained_stream_bytes = 0
    for stream in ("stdoutPath", "stderrPath"):
        try:
            stream_path = require_evidence_file(
                sample_root,
                entry.get(stream),
                f"{project_id}/{layer}/{stream}",
                allow_empty=True,
            )
            retained_stream_bytes += stream_path.stat().st_size
        except (EvidenceError, OSError, UnicodeError) as error:
            errors.append(str(error))
    if (
        project_id == "nodejs"
        and helper_result is not None
        and helper_result.get("producer") == "run-bionic-node-sample.sh"
        and helper_result.get("outputBytes") != retained_stream_bytes
    ):
        errors.append(f"{project_id}/{layer}: bionic outputBytes does not match host-captured target streams")
    status_path = entry.get("statusPath")
    if isinstance(status, int):
        try:
            stream_path = require_evidence_file(
                sample_root,
                status_path,
                f"{project_id}/{layer}/statusPath",
                allow_empty=False,
            )
            if stream_path.read_text(encoding="utf-8").strip() != str(status):
                errors.append(f"{project_id}/{layer}: status evidence does not match execution.json")
        except (EvidenceError, OSError, UnicodeError) as error:
            errors.append(str(error))
    elif status_path is not None:
        errors.append(f"{project_id}/{layer}: statusPath must be null when target status is absent")

    errors.extend(_check_optional_status(entry, sample_root, project_id, layer, "helperStatus", "helperStatusPath"))
    errors.extend(_check_optional_status(entry, sample_root, project_id, layer, "packStatus", "packStatusPath"))
    if expected == "accepted-and-runs" and attempted and isinstance(status, int) and status != expected_status:
        errors.append(f"{project_id}/{layer}: observed status does not match expectedStatus")
    if actual == "environment-unavailable":
        if preflight_result is not None:
            if preflight_result.get("outcome") != RUNNER_PREFLIGHT_ENVIRONMENT_OUTCOME:
                errors.append(
                    f"{project_id}/{layer}: environment-unavailable requires "
                    f"{RUNNER_PREFLIGHT_ENVIRONMENT_OUTCOME}"
                )
        elif helper_status != ISOLATION_ENVIRONMENT_STATUS:
            errors.append(
                f"{project_id}/{layer}: helper environment-unavailable must retain helper status "
                f"{ISOLATION_ENVIRONMENT_STATUS}"
            )
        bionic_inspection_failure = (
            project_id == "nodejs"
            and helper_result is not None
            and helper_result.get("producer") == "run-bionic-node-sample.sh"
            and helper_result.get("outcome") == "helper-environment"
            and helper_status == ISOLATION_ENVIRONMENT_STATUS
            and target_status is None
        )
        if target_status is not None:
            errors.append(f"{project_id}/{layer}: environment-unavailable cannot retain a target status")
        if attempted and not bionic_inspection_failure:
            errors.append(f"{project_id}/{layer}: environment-unavailable attempt must be a verified bionic Docker inspection failure")
    if preflight_result is not None and actual == "accepted-and-runs":
        errors.append(f"{project_id}/{layer}: accepted-and-runs requires an actual helper result, not runner preflight")
    if preflight_result is not None and actual != "accepted-and-runs":
        if preflight_result.get("outcome") not in RUNNER_PREFLIGHT_OUTCOMES:
            errors.append(f"{project_id}/{layer}: unsupported runner preflight outcome")
        elif preflight_result.get("outcome") == RUNNER_PREFLIGHT_ENVIRONMENT_OUTCOME and actual != "environment-unavailable":
            errors.append(f"{project_id}/{layer}: environment preflight must produce environment-unavailable")
        elif preflight_result.get("outcome") == "preflight-product-failure" and actual == "environment-unavailable":
            errors.append(f"{project_id}/{layer}: product preflight must not be classified environment-unavailable")
        elif preflight_result.get("outcome") == "preflight-runtime-failure" and actual != "runtime-failure":
            errors.append(f"{project_id}/{layer}: runtime preflight must be classified runtime-failure")
    if target_status in RESERVED_HELPER_STATUSES and actual != "runtime-failure":
        errors.append(f"{project_id}/{layer}: target status {target_status} must remain runtime-failure")
    if helper_status == ISOLATION_TIMEOUT_STATUS and actual != "runtime-failure":
        errors.append(f"{project_id}/{layer}: helper timeout must remain runtime-failure")
    if project_id == "nodejs" and helper_status == 126 and actual != "runtime-failure":
        errors.append(f"{project_id}/{layer}: bionic output-limit failure must remain runtime-failure")
    if helper_status == ISOLATION_ENVIRONMENT_STATUS and actual == "accepted-and-runs":
        errors.append(f"{project_id}/{layer}: helper environment outcome cannot be accepted-and-runs")
    if actual == "unexpected-rejection" and layer == "outerWrapper" and not attempted:
        if _optional_status(entry.get("packStatus")) is None and not _is_bionic_product_preflight_without_pack(
            sample_root,
            project_id,
            layer,
            entry,
            preflight_result,
            actual,
        ):
            errors.append(f"{project_id}/outerWrapper: pack failure must retain packStatus without a wrapper status")
    return errors


def check_bionic_node_summary(
    sample_root: Path,
    result: dict[str, Any],
    expected_lock_sha256: str,
    expected_runpath: str,
    expected_image: str,
    expected_image_id: str,
    expected_loader: str,
) -> list[str]:
    errors: list[str] = []
    try:
        path = require_evidence_file(
            sample_root,
            "logs/bionic-node-result.json",
            "nodejs/bionic host-generated result",
            allow_empty=False,
        )
        summary = read_json(path, "nodejs bionic host-generated result")
    except (EvidenceError, OSError, UnicodeError) as error:
        return [str(error)]
    errors.extend(validate_bionic_node_result(
        summary,
        expected_lock_sha256=expected_lock_sha256,
        expected_runpath=expected_runpath,
        expected_image=expected_image,
        expected_image_id=expected_image_id,
        expected_loader=expected_loader,
    ))
    try:
        lock_path = Path(__file__).resolve().parents[1] / "fixtures/real-samples/bionic-node-runtime-lock.json"
        lock_document = read_json(lock_path, "reviewed bionic Node.js runtime lock")
        if summary.get("sourceArchiveSha256") != lock_document.get("sourceArchiveLock", {}).get("sha256"):
            errors.append("nodejs: bionic result sourceArchiveSha256 differs from the reviewed source lock")
        if summary.get("artifactPath") != lock_document.get("execution", {}).get("artifactPath"):
            errors.append("nodejs: bionic result artifactPath differs from the reviewed runtime lock")
        if summary.get("sourceArtifactSha256") != result.get("artifactSha256"):
            errors.append("nodejs: bionic result sourceArtifactSha256 differs from result.json")
    except (EvidenceError, OSError, UnicodeError) as error:
        errors.append(f"nodejs: could not verify bionic source/target identity: {error}")
    result_layers = result.get("layers", {})
    for layer, key in (("baseline", "baseline"), ("outer", "outerWrapper")):
        item = summary.get(layer) if isinstance(summary, dict) else None
        layer_result = result_layers.get(key) if isinstance(result_layers, dict) else None
        if not isinstance(item, dict) or not isinstance(layer_result, dict):
            errors.append(f"nodejs: bionic {layer} summary/result layer is missing")
        elif item.get("actual") != layer_result.get("actual"):
            errors.append(f"nodejs: bionic {layer} host result does not match result.json")
    try:
        execution = read_json(sample_root / "execution.json", "nodejs execution evidence")
        closure = read_json(sample_root / "runtime-closure.json", "nodejs runtime closure")
    except EvidenceError as error:
        return errors + [str(error)]
    if not isinstance(execution, dict) or not isinstance(closure, dict):
        errors.append("nodejs: execution and runtime-closure evidence must be objects")
    elif isinstance(summary, dict):
        statuses = summary.get("containerStatuses")
        closure_statuses = closure.get("containerStatuses")
        for field in (
            "runpath",
            "pathMode",
            "pathPolicy",
            "timeoutSeconds",
            "outputLimitBytes",
            "memoryBytes",
            "processLimit",
            "lockSha256",
            "image",
            "imageId",
            "loader",
            "containerStatuses",
            "cleanupContainerStatuses",
            "containerStatus",
            "runpathVerified",
            "behaviorEquivalent",
            "protocolAuthority",
            "cleanupAuthority",
            "temporaryImageCleanup",
            "cleanupStatus",
            "workRootRetained",
        ):
            if closure.get(field) != summary.get(field):
                errors.append(f"nodejs: runtime closure {field} does not match the host summary")
        if closure.get("executionStatus") != summary.get("status"):
            errors.append("nodejs: runtime closure executionStatus does not match host summary status")
        if closure.get("containerCleanup") != summary.get("containerCleanup"):
            errors.append("nodejs: runtime closure cleanup authority/result does not match the host summary")
        runtime_hash = summary.get("runtimeArtifactSha256")
        if closure.get("runtimeArtifactSha256") != runtime_hash or result.get("runtimeArtifactSha256") != runtime_hash:
            errors.append("nodejs: runtime artifact hash does not match summary, runtime closure, and result")
        expected_closure_status = "assembled" if isinstance(runtime_hash, str) and runtime_hash else "environment-unavailable"
        if closure.get("status") != expected_closure_status:
            errors.append("nodejs: runtime closure status contains a stale or inconsistent assembly marker")
        if not isinstance(statuses, dict) or closure_statuses != statuses:
            errors.append("nodejs: runtime closure must retain the exact summary container statuses")
        else:
            setup_status = statuses.get("setup")
            setup_path = sample_root / "logs" / "container-setup.status"
            if isinstance(setup_status, int):
                try:
                    if setup_path.read_text(encoding="utf-8").strip() != str(setup_status):
                        errors.append("nodejs: setup status evidence does not match summary containerStatuses")
                except (OSError, UnicodeError) as error:
                    errors.append(f"nodejs: setup status evidence is missing or unreadable: {error}")
            elif setup_path.exists():
                errors.append("nodejs: setup status file is a stale positive marker without a summary status")
        for layer, key in (("baseline", "baseline"), ("outer", "outerWrapper")):
            item = summary.get(layer)
            entry = execution.get(key)
            if not isinstance(item, dict) or not isinstance(entry, dict):
                errors.append(f"nodejs: {layer} summary/execution evidence is missing")
                continue
            if entry.get("result") != item.get("actual"):
                errors.append(f"nodejs: {layer} execution result does not match bionic summary")
            for field in (
                "containerStatus", "dockerStatus", "cleanupContainerStatus", "runpathVerified", "protocolAuthority",
                "cleanupAuthority", "allNamedContainersReaped",
            ):
                if entry.get(field) != item.get(field):
                    errors.append(f"nodejs: {layer} execution {field} does not match bionic summary")
            protocol = item.get("protocol")
            if not isinstance(protocol, dict):
                errors.append(f"nodejs: {layer} summary is missing its host protocol")
            else:
                for field in (
                    "containerStatus", "dockerStatus", "cleanupContainerStatus", "runpathVerified", "protocolAuthority",
                    "cleanupAuthority", "allNamedContainersReaped",
                ):
                    if protocol.get(field) != entry.get(field):
                        errors.append(f"nodejs: {layer} protocol {field} does not match execution evidence")
        try:
            behavior_marker = (sample_root / "logs" / "behavior-equivalent").read_text(encoding="utf-8").strip()
            if behavior_marker != str(summary.get("behaviorEquivalent")).lower():
                errors.append("nodejs: behavior-equivalence marker does not match the host summary")
        except (OSError, UnicodeError) as error:
            errors.append(f"nodejs: behavior-equivalence marker is missing or unreadable: {error}")
    if isinstance(summary, dict) and summary.get("status") == "passed":
        if summary.get("runpathVerified") is not True:
            errors.append("nodejs: accepted bionic result lacks verified DT_RUNPATH evidence")
        if summary.get("containerStatus") != summary.get("expectedStatus"):
            errors.append("nodejs: accepted bionic result has a nonzero/mismatched outer containerStatus")
    output_limit = summary.get("outputLimitBytes") if isinstance(summary, dict) else None
    if isinstance(output_limit, int):
        retained = 0
        for relative in (
            "logs/container-setup.log",
            "logs/baseline.stdout",
            "logs/baseline.stderr",
            "logs/outer.stdout",
            "logs/outer.stderr",
        ):
            candidate = sample_root / relative
            if candidate.is_file() and not candidate.is_symlink():
                retained += candidate.stat().st_size
        if retained > output_limit:
            errors.append("nodejs: retained Termux container logs exceed the locked output limit")
        if isinstance(summary.get("outputBytes"), int) and summary["outputBytes"] < retained:
            errors.append("nodejs: host outputBytes is smaller than retained container logs")
    return errors


def check_outer_equivalence(
    sample_root: Path,
    project_id: str,
    execution: dict[str, Any],
    expected: str,
    actual: str,
) -> list[str]:
    """Verify the retained outer oracle, independently of policy matching."""
    if expected != "accepted-and-runs" or actual != "accepted-and-runs":
        return []
    errors: list[str] = []
    baseline = execution.get("baseline")
    outer = execution.get("outerWrapper")
    if not isinstance(baseline, dict) or not isinstance(outer, dict):
        return [f"{project_id}: accepted outer execution requires baseline and outer execution records"]
    if baseline.get("attempted") is not True or outer.get("attempted") is not True:
        errors.append(f"{project_id}: accepted outer execution requires both processes to be attempted")
    if baseline.get("status") != outer.get("status"):
        errors.append(f"{project_id}: baseline and outer exit statuses differ")
    for stream in ("stdoutPath", "stderrPath"):
        try:
            baseline_path = require_evidence_file(
                sample_root,
                baseline.get(stream),
                f"{project_id}/baseline/{stream}",
                allow_empty=True,
            )
            outer_path = require_evidence_file(
                sample_root,
                outer.get(stream),
                f"{project_id}/outerWrapper/{stream}",
                allow_empty=True,
            )
            if baseline_path.read_bytes() != outer_path.read_bytes():
                errors.append(f"{project_id}: baseline and outer {stream.removesuffix('Path')} differ")
        except (EvidenceError, OSError) as error:
            errors.append(str(error))
    for key in ("signal", "signalName", "terminationSignal", "termination"):
        if key in baseline or key in outer:
            if baseline.get(key) != outer.get(key):
                errors.append(f"{project_id}: baseline and outer {key} differ")
    return errors


def check_product_report(
    sample_root: Path,
    project_id: str,
    source_hash: str,
    cli_success: bool | None,
) -> list[str]:
    errors: list[str] = []
    try:
        report = read_json(sample_root / "urprotect-report.json", f"{project_id}/urprotect-report.json")
    except EvidenceError as error:
        return [str(error)]
    if not isinstance(report, dict) or not report:
        return [f"{project_id}: UrProtect report must be a structured non-empty product report"]
    if not isinstance(report.get("schemaVersion"), int) or not isinstance(report.get("success"), bool):
        errors.append(f"{project_id}: UrProtect report is synthetic or missing schemaVersion/success")
    if not isinstance(cli_success, bool):
        errors.append(f"{project_id}: result must retain the actual UrProtect CLI success state")
    elif isinstance(report.get("success"), bool) and report["success"] != cli_success:
        errors.append(f"{project_id}: UrProtect report success does not match the actual CLI result")
    if not isinstance(report.get("toolVersion"), str) or not report["toolVersion"].strip():
        errors.append(f"{project_id}: UrProtect report is missing toolVersion")
    input_report = report.get("input")
    if not isinstance(input_report, dict):
        errors.append(f"{project_id}: UrProtect report is missing its input record")
    elif source_hash and input_report.get("sha256") != source_hash:
        errors.append(f"{project_id}: UrProtect input hash does not match source artifact hash")
    elif not source_hash and input_report.get("sha256") not in (None, ""):
        errors.append(f"{project_id}: failure report must not invent an input hash")
    if not isinstance(report.get("summary"), dict):
        errors.append(f"{project_id}: UrProtect report is missing its summary record")
    if not isinstance(report.get("diagnostics"), list):
        errors.append(f"{project_id}: UrProtect report diagnostics must be an array")
    return errors


def check_pack_report(
    sample_root: Path,
    project_id: str,
    expected: str,
    actual: str,
    execution: dict[str, Any] | None,
) -> list[str]:
    errors: list[str] = []
    try:
        report = read_json(sample_root / "outer-pack.json", f"{project_id}/outer-pack.json")
    except EvidenceError as error:
        return [str(error)]
    if expected == "not-applicable":
        if not isinstance(report, dict) or report.get("status") != "not-applicable" or not isinstance(report.get("reason"), str):
            errors.append(f"{project_id}: outer pack report must preserve the not-applicable boundary")
        return errors
    if not isinstance(report, dict) or not report:
        return [f"{project_id}: outer pack report must be a structured non-empty pack report"]
    is_bionic = project_id == "nodejs"
    success = report.get("success")
    if not isinstance(report.get("schemaVersion"), int) or not isinstance(success, bool):
        errors.append(f"{project_id}: outer pack report is synthetic or missing schemaVersion/success")
    payload = report.get("payload")
    if not isinstance(report.get("output"), dict) or (not is_bionic or success is True) and not isinstance(payload, dict):
        errors.append(f"{project_id}: outer pack report is missing payload/output records")
    if not isinstance(report.get("diagnostics"), list):
        errors.append(f"{project_id}: outer pack report diagnostics must be an array")
    if is_bionic and success is False:
        diagnostics = report.get("diagnostics")
        if not isinstance(diagnostics, list) or not diagnostics:
            errors.append(f"{project_id}: failed outer pack report must retain failure diagnostics")
        elif any(
            not isinstance(item, dict)
            or not isinstance(item.get("code"), str)
            or not item.get("code", "").strip()
            or not isinstance(item.get("message"), str)
            or not item.get("message", "").strip()
            for item in diagnostics
        ):
            errors.append(f"{project_id}: failed outer pack diagnostics must contain code and message")
        category = report.get("category")
        if (
            not isinstance(category, str)
            or not category.strip()
            or len(category) > 128
            or any(ord(character) < 0x20 or ord(character) == 0x7F for character in category)
        ):
            errors.append(f"{project_id}: failed outer pack report category must be a bounded control-free string")
        if "cliExitCode" not in report:
            errors.append(f"{project_id}: failed outer pack report must retain cliExitCode")
    output_published = report.get("output", {}).get("published") if isinstance(report.get("output"), dict) else None
    if not isinstance(output_published, bool):
        errors.append(f"{project_id}: outer pack report output.published must be boolean")
    elif output_published != report.get("success"):
        errors.append(f"{project_id}: outer pack publication status must match pack success")
    cli_status = report.get("cliExitCode")
    if is_bionic and success is False:
        if cli_status is not None and (
            isinstance(cli_status, bool) or not isinstance(cli_status, int) or not 0 <= cli_status <= 255
        ):
            errors.append(f"{project_id}: outer pack cliExitCode must be null or an integer from 0 through 255")
        if isinstance(cli_status, int) and cli_status == 0:
            errors.append(f"{project_id}: failed outer pack cliExitCode must be nonzero")
    elif cli_status is None:
        if success is True:
            errors.append(f"{project_id}: successful outer pack cliExitCode must be an integer from 0 through 255")
    elif isinstance(cli_status, bool) or not isinstance(cli_status, int) or not 0 <= cli_status <= 255:
        errors.append(f"{project_id}: outer pack cliExitCode must be an integer from 0 through 255")
    elif ((success and cli_status != 0) or (not success and cli_status == 0)):
        errors.append(f"{project_id}: outer pack cliExitCode is inconsistent with pack success")
    outer_execution = execution.get("outerWrapper") if isinstance(execution, dict) else None
    if project_id == "nodejs":
        try:
            lock_path = Path(__file__).resolve().parents[1] / "fixtures/real-samples/bionic-node-runtime-lock.json"
            lock_document = read_json(lock_path, "reviewed bionic Node.js runtime lock")
            from bionic_node_lock import lock_file_sha256
            expected_lock_sha = lock_file_sha256(lock_path)
            expected_runpath = lock_document.get("execution", {}).get("runpath")
            expected_image = lock_document.get("baseImage", {}).get("requestedRef")
            expected_image_id = lock_document.get("baseImage", {}).get("id")
            expected_loader = lock_document.get("execution", {}).get("loader")
        except (EvidenceError, OSError, UnicodeError, ImportError) as error:
            errors.append(f"{project_id}: could not load bionic path/lock contract: {error}")
            expected_lock_sha = None
            expected_runpath = None
            expected_image = None
            expected_image_id = None
            expected_loader = None
        pack_invocation = report.get("packInvocation")
        pack_was_attempted = isinstance(outer_execution, dict) and outer_execution.get("packStatus") is not None
        if not isinstance(pack_invocation, dict) or not isinstance(pack_invocation.get("attempted"), bool):
            errors.append(f"{project_id}: pack report must retain packInvocation.attempted")
        elif pack_invocation.get("attempted") is not pack_was_attempted:
            errors.append(f"{project_id}: packInvocation.attempted does not match retained pack status")
        if report.get("executionMode") != "outer-path-preserving":
            errors.append(f"{project_id}: pack report executionMode must be outer-path-preserving")
        if report.get("pathPolicy") != "absolute-dt-runpath-preserved" or report.get("runpath") != expected_runpath:
            errors.append(f"{project_id}: pack report does not retain the reviewed absolute RUNPATH policy")
        if report.get("lockSha256") != expected_lock_sha:
            errors.append(f"{project_id}: pack report lockSha256 differs from the reviewed runtime lock")
        for field, expected_identity in (
            ("image", expected_image),
            ("imageId", expected_image_id),
            ("loader", expected_loader),
        ):
            if expected_identity is not None and report.get(field) != expected_identity:
                errors.append(f"{project_id}: pack report {field} does not match the reviewed bionic runtime lock")
        invocation_attempted = isinstance(pack_invocation, dict) and pack_invocation.get("attempted") is True
        if invocation_attempted and (
            pack_invocation.get("dispatchProfile") != "outer-execveat"
            or pack_invocation.get("pathPreserving") is not True
            or pack_invocation.get("executionMode") != "outer-path-preserving"
        ):
            errors.append(f"{project_id}: attempted pack invocation must identify the path-preserving mode and outer-execveat dispatch profile")
        if success is True:
            if not isinstance(payload, dict) or payload.get("profile") != "outer-execveat":
                errors.append(f"{project_id}: successful packed dispatch must retain profile=outer-execveat")
        elif success is False and invocation_attempted and (
            not isinstance(cli_status, int) or isinstance(cli_status, bool) or cli_status == 0
        ):
            errors.append(f"{project_id}: attempted failed pack must retain a nonzero cliExitCode")
        elif success is False and not invocation_attempted and cli_status is not None:
            errors.append(f"{project_id}: preflight pack failure must not claim a pack cliExitCode")
    if isinstance(outer_execution, dict):
        pack_status = outer_execution.get("packStatus")
        if pack_status is not None and not isinstance(cli_status, int):
            errors.append(f"{project_id}: outer pack status requires matching cliExitCode in the pack report")
        if isinstance(pack_status, int) and isinstance(cli_status, int) and pack_status != cli_status:
            errors.append(f"{project_id}: outer pack status does not match outer execution evidence")
        attempted = outer_execution.get("attempted")
        if report.get("success") is False and attempted is True:
            errors.append(f"{project_id}: failed outer pack must not claim wrapper execution")
        if report.get("success") is True and actual == "accepted-and-runs" and attempted is not True:
            errors.append(f"{project_id}: accepted outer execution requires the published wrapper to run")
    if actual == "accepted-and-runs" and (
        report.get("success") is not True or output_published is not True
    ):
        errors.append(f"{project_id}: accepted outer execution requires a successful published pack report")
    return errors

def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _count_sanitized_regular_file_bytes(roots: tuple[Path, ...]) -> int:
    total = 0
    entries_seen = 0
    for root in roots:
        absolute_root = Path(os.path.abspath(root))
        if root.is_symlink() or not root.is_dir() or Path(os.path.realpath(root)) != absolute_root:
            raise EvidenceError("measurement evidence root is missing or unsafe")
        pending = [root]
        while pending:
            directory = pending.pop()
            try:
                with os.scandir(directory) as stream:
                    entries = list(stream)
            except OSError as error:
                raise EvidenceError("measurement evidence cannot be enumerated safely") from error
            for entry in entries:
                entries_seen += 1
                if entries_seen > MAX_ROW_EVIDENCE_ENTRIES:
                    raise EvidenceError("measurement evidence exceeds its entry-count bound")
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as error:
                    raise EvidenceError("measurement evidence changed during enumeration") from error
                if stat.S_ISLNK(metadata.st_mode):
                    raise EvidenceError("measurement evidence contains a symlink")
                if stat.S_ISDIR(metadata.st_mode):
                    pending.append(Path(entry.path))
                    continue
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_size < 0:
                    raise EvidenceError("measurement evidence contains a non-regular file")
                total += metadata.st_size
    return total


def _read_measurement(path: Path) -> dict[str, Any]:
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size <= 0 or before.st_size > 1024 * 1024:
            raise EvidenceError("e2e-measurement.json is missing, unsafe, or over-bound")
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino, opened.st_size) != (before.st_dev, before.st_ino, before.st_size):
                raise EvidenceError("e2e-measurement.json changed while opening")
            data = bytearray()
            while len(data) <= 1024 * 1024:
                chunk = os.read(descriptor, min(65536, 1024 * 1024 + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > 1024 * 1024:
                raise EvidenceError("e2e-measurement.json exceeds its read bound")
        finally:
            os.close(descriptor)
        value = json.loads(data.decode("utf-8"))
    except EvidenceError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise EvidenceError("e2e-measurement.json is missing or malformed") from error
    if not isinstance(value, dict):
        raise EvidenceError("e2e-measurement.json root must be an object")
    return value


def _read_optional_measurement_input(path: Path, label: str) -> dict[str, Any] | None:
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise EvidenceError(f"{label} is unavailable") from error
    if not stat.S_ISREG(before.st_mode) or before.st_size > 16 * 1024 * 1024:
        raise EvidenceError(f"{label} is unsafe or exceeds its read bound")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise EvidenceError(f"{label} changed while opening")
            if not stat.S_ISREG(opened.st_mode) or opened.st_size > 16 * 1024 * 1024:
                raise EvidenceError(f"{label} exceeds its read bound")
            data = bytearray()
            while len(data) <= 16 * 1024 * 1024:
                chunk = os.read(descriptor, min(65536, 16 * 1024 * 1024 + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > 16 * 1024 * 1024:
                raise EvidenceError(f"{label} exceeds its read bound")
        finally:
            os.close(descriptor)
        value = json.loads(data.decode("utf-8"))
    except EvidenceError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"{label} is malformed") from error
    if not isinstance(value, dict):
        raise EvidenceError(f"{label} root must be an object")
    return value


def check_real_sample_measurement(
    sample_root: Path,
    protected_root: Path,
    *,
    expected_project_id: str,
    expected_tier: str,
    expected_runtime: str,
    expected_source_sha256: str | None,
) -> list[str]:
    label = f"{expected_project_id}: end-to-end measurement"
    errors: list[str] = []
    measurement_path = sample_root / "e2e-measurement.json"
    try:
        measurement = _read_measurement(measurement_path)
        protected_present = protected_root.exists()
        if protected_root.is_symlink():
            raise EvidenceError("Protected Image evidence root is a symlink")
        expected_unit = f"real-sample.{expected_project_id}"
        if (
            expected_runtime not in {"glibc", "musl", "bionic"}
            or sample_root.name != expected_project_id
            or protected_root.name != expected_unit
            or protected_root.parent.name != expected_runtime
            or protected_root.parent.parent.name != expected_tier
        ):
            errors.append(f"{label} Protected Image path does not match the selected row")
        if protected_present and not protected_root.is_dir():
            errors.append(f"{label} Protected Image root is not a directory")
        if not protected_present and measurement.get("protectedImageRootPresent") is not False:
            errors.append(f"{label} Protected Image root presence does not match its measurement")
        if protected_present and measurement.get("protectedImageRootPresent") is not True:
            errors.append(f"{label} Protected Image root presence does not match its measurement")
        for marker_name in ("e2e-row-start-ns.txt", "e2e-row-end-ns.txt"):
            marker_path = sample_root / marker_name
            if marker_path.exists() or marker_path.is_symlink():
                errors.append(f"{label} row marker {marker_name} remains after finalization")
        if measurement.get("schemaVersion") != 2:
            errors.append(f"{label} schemaVersion must be 2")
        if measurement.get("tier") != expected_tier or measurement.get("projectId") != expected_project_id:
            errors.append(f"{label} tier/project identity does not match the locked row")
        if measurement.get("runtime") != expected_runtime:
            errors.append(f"{label} runtime does not match the declared row")
        if measurement.get("sourceSha256") != expected_source_sha256:
            errors.append(f"{label} source digest does not match the locked member ELF")
        if expected_source_sha256 is not None and not SHA256.fullmatch(expected_source_sha256):
            errors.append(f"{label} expected source digest is invalid")
        row_disposition = measurement.get("rowDisposition")
        if row_disposition not in {
            "passed", "rejected", "environment-unavailable", "ineligible", "incomplete"
        }:
            errors.append(f"{label} rowDisposition is unsupported")
        elif expected_runtime in {"glibc", "musl", "bionic"} and row_disposition == "environment-unavailable":
            errors.append(f"{label} {expected_runtime} tranche row must not be environment-unavailable")
        report = _read_optional_measurement_input(
            sample_root / "function-protection" / "report.json", "function-protection report"
        )
        result = _read_optional_measurement_input(sample_root / "result.json", "real-sample result")
        closure = _read_optional_measurement_input(sample_root / "runtime-closure.json", "runtime closure")
        if report is not None:
            if report.get("projectId") != expected_project_id or report.get("tier") != expected_tier:
                errors.append(f"{label} function-protection report identity does not match the row")
            report_source_sha256 = report.get("sourceSha256")
            if report_source_sha256 is not None and report_source_sha256 != expected_source_sha256:
                errors.append(f"{label} function-protection source digest does not match the measurement")
        if result is not None and (
            result.get("projectId") != expected_project_id or result.get("tier") != expected_tier
        ):
            errors.append(f"{label} real-sample result identity does not match the row")
        if closure is not None and closure.get("runtime") != expected_runtime:
            errors.append(f"{label} runtime closure does not match the declared row")
        expected_disposition = "incomplete"
        if report is not None:
            end_to_end = report.get("endToEnd")
            selection = report.get("selection")
            if isinstance(end_to_end, dict):
                expected_disposition = end_to_end.get("status", "incomplete")
            elif isinstance(selection, dict) and selection.get("status") == "ineligible":
                expected_disposition = "ineligible"
        if expected_disposition == "incomplete" and result is not None:
            layers = result.get("layers")
            if isinstance(layers, dict) and any(
                isinstance(layer, dict) and layer.get("actual") == "environment-unavailable"
                for layer in layers.values()
            ):
                expected_disposition = "environment-unavailable"
        if row_disposition != expected_disposition:
            errors.append(f"{label} rowDisposition does not match retained row evidence")
        elapsed = measurement.get("elapsedMilliseconds")
        if not isinstance(elapsed, int) or isinstance(elapsed, bool) or elapsed < 0:
            errors.append(f"{label} elapsedMilliseconds must be a nonnegative integer")
        start_ns = measurement.get("startMonotonicNanoseconds")
        end_ns = measurement.get("endMonotonicNanoseconds")
        if (
            not isinstance(start_ns, int)
            or isinstance(start_ns, bool)
            or start_ns <= 0
            or not isinstance(end_ns, int)
            or isinstance(end_ns, bool)
            or end_ns <= 0
        ):
            errors.append(f"{label} monotonic interval endpoints must be positive integers")
        elif end_ns < start_ns:
            errors.append(f"{label} monotonic interval end precedes its start")
        elif isinstance(elapsed, int) and not isinstance(elapsed, bool) and elapsed >= 0:
            interval_ns = end_ns - start_ns
            observed_elapsed = interval_ns // 1_000_000
            if elapsed != observed_elapsed:
                errors.append(f"{label} elapsedMilliseconds does not match retained monotonic interval")
            runtime_budget_ns = RATIFIED_PER_ROW_RUNTIME_MS * 1_000_000
            if interval_ns > runtime_budget_ns:
                errors.append(
                    f"{label} {interval_ns} ns exceeds ratified {RATIFIED_PER_ROW_RUNTIME_MS} ms row runtime budget "
                    f"({runtime_budget_ns} ns)"
                )
        byte_count = measurement.get("sanitizedEvidenceBytes")
        if (
            not isinstance(byte_count, int)
            or isinstance(byte_count, bool)
            or byte_count <= 0
        ):
            errors.append(f"{label} sanitizedEvidenceBytes must be a positive integer")
        elif byte_count > RATIFIED_PER_ROW_SANITIZED_BYTES:
            errors.append(
                f"{label} {byte_count} bytes exceeds ratified {RATIFIED_PER_ROW_SANITIZED_BYTES}-byte row evidence budget"
            )
        expected_roots = [f"real-samples/{expected_tier}/{expected_project_id}"]
        roots = [sample_root]
        if protected_present:
            expected_roots.append(f"protected-image/{expected_tier}/{expected_runtime}/{expected_unit}")
            roots.append(protected_root)
        if measurement.get("evidenceRoots") != expected_roots:
            errors.append(f"{label} evidenceRoots do not match the retained evidence trees")
        if measurement.get("includesMeasurementFile") is not True:
            errors.append(f"{label} byte total must include e2e-measurement.json")
        observed_bytes = _count_sanitized_regular_file_bytes(tuple(roots))
        if byte_count != observed_bytes:
            errors.append(f"{label} sanitized evidence byte total differs from retained regular files")
    except EvidenceError as error:
        errors.append(f"{label}: {error}")
    return errors


def check_uploaded_payload_budget(artifact_root: Path) -> list[str]:
    """Independently total the visible files selected by the artifact upload."""
    label = "sanitized tier upload evidence"
    artifact_root = Path(os.path.abspath(artifact_root))
    if artifact_root.is_symlink() or Path(os.path.realpath(artifact_root)) != artifact_root:
        return [f"{label}: artifact upload root is missing or has a symlinked path"]
    if not artifact_root.is_dir():
        return [f"{label}: artifact upload root is missing or is not a directory"]
    total = 0
    visited = 0
    for relative_root in ("real-samples", "protected-image"):
        root = artifact_root / relative_root
        if not root.exists() and not root.is_symlink():
            continue
        if root.is_symlink() or not root.is_dir() or Path(os.path.realpath(root)) != root:
            return [f"{label}: upload tree contains an unsafe {relative_root} root"]
        pending = [root]
        while pending:
            directory = pending.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError:
                return [f"{label}: upload tree could not be enumerated"]
            for entry in entries:
                # actions/upload-artifact excludes hidden entries by default,
                # including all descendants of hidden directories.
                if entry.name.startswith("."):
                    continue
                visited += 1
                if visited > 1_000_000:
                    return [f"{label}: upload tree exceeds its entry bound"]
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError:
                    return [f"{label}: upload tree changed during enumeration"]
                if stat.S_ISLNK(metadata.st_mode):
                    return [f"{label}: upload tree contains a symlink"]
                if stat.S_ISDIR(metadata.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(metadata.st_mode) and metadata.st_size >= 0:
                    total += metadata.st_size
                else:
                    return [f"{label}: upload tree contains an invalid file entry"]
    if total > RATIFIED_PER_TIER_UPLOAD_BYTES:
        return [
            f"{label} {total} bytes exceeds ratified {RATIFIED_PER_TIER_UPLOAD_BYTES}-byte tier upload budget"
        ]
    return []


def _check_runtime_tranche_environment(
    project_id: str,
    runtime: Any,
    result: dict[str, Any] | None,
    closure: dict[str, Any] | None,
) -> list[str]:
    """Keep environment-unavailable outcomes from counting as tranche row passes."""
    if runtime not in {"glibc", "musl", "bionic"}:
        return []
    errors: list[str] = []
    if isinstance(closure, dict) and closure.get("status") == "environment-unavailable":
        errors.append(f"{project_id}: {runtime} tranche runtime closure must not be environment-unavailable")
    layers = result.get("layers") if isinstance(result, dict) else None
    if isinstance(layers, dict):
        for layer_name, layer in layers.items():
            if isinstance(layer, dict) and layer.get("actual") == "environment-unavailable":
                errors.append(f"{project_id}: {runtime} tranche {layer_name} layer must not be environment-unavailable")
    return errors


def check_glibc_tranche_environment(
    project_id: str,
    runtime: Any,
    result: dict[str, Any] | None,
    closure: dict[str, Any] | None,
) -> list[str]:
    if runtime != "glibc":
        return []
    return _check_runtime_tranche_environment(project_id, runtime, result, closure)


def check_musl_tranche_environment(
    project_id: str,
    runtime: Any,
    result: dict[str, Any] | None,
    closure: dict[str, Any] | None,
) -> list[str]:
    if runtime != "musl":
        return []
    return _check_runtime_tranche_environment(project_id, runtime, result, closure)


def check_bionic_tranche_environment(
    project_id: str,
    runtime: Any,
    result: dict[str, Any] | None,
    closure: dict[str, Any] | None,
) -> list[str]:
    if runtime != "bionic":
        return []
    return _check_runtime_tranche_environment(project_id, runtime, result, closure)


def _check_tranche_selector_review_identities(
    project_id: str,
    policy_row: dict[str, Any],
    inventory: dict[str, Any] | None,
) -> list[str]:
    """Bind every reviewed tranche selector identity to its measured symbol."""
    if inventory is None or inventory.get("status") != "complete":
        return []
    selectors = policy_row.get("selectors")
    reviews = policy_row.get("selectorReview")
    symbols = inventory.get("symbols")
    if not isinstance(selectors, list) or not isinstance(reviews, list) or len(reviews) != len(selectors):
        return [f"{project_id}: reviewed selector identities do not cover the selected policy"]
    if not isinstance(symbols, list):
        return [f"{project_id}: reviewed selector identities have no measured symbol inventory"]

    errors: list[str] = []
    for index, (selector, review) in enumerate(zip(selectors, reviews)):
        label = f"{project_id}: selectorReview[{index}]"
        if not isinstance(selector, str) or not isinstance(review, dict):
            errors.append(f"{label} cannot be reconciled with the measured inventory")
            continue
        if review.get("selector") != selector:
            errors.append(f"{label} selector does not match its policy selector")
            continue
        if PROTECTION_SELECTOR_ID.fullmatch(selector):
            table, raw_index = selector.split(":", 1)
            matches = [
                symbol
                for symbol in symbols
                if isinstance(symbol, dict)
                and symbol.get("table") == table
                and symbol.get("index") == int(raw_index)
            ]
        elif selector.startswith("name:"):
            exact_name = selector[5:]
            matches = [
                symbol
                for symbol in symbols
                if isinstance(symbol, dict) and symbol.get("name") == exact_name
            ]
        else:
            matches = []
        if len(matches) != 1:
            errors.append(f"{label} selector does not resolve uniquely in the measured inventory")
        elif review.get("identity") != matches[0]:
            errors.append(f"{label} reviewed selector identity differs from measured inventory")
    return errors


def _check_runtime_tranche_function_report(
    project_id: str,
    tranche_runtime: str,
    policy_row: dict[str, Any] | None,
    inventory: dict[str, Any] | None,
    report: dict[str, Any] | None,
) -> list[str]:
    """Require completed inventory and terminal function outcomes for one runtime tranche."""
    label = f"{tranche_runtime} tranche"
    errors: list[str] = []
    if not isinstance(policy_row, dict):
        return [f"{project_id}: {label} policy row is missing"]
    disposition = policy_row.get("selectionStatus", "selected")
    inventory_status = inventory.get("status") if isinstance(inventory, dict) else None
    selection = report.get("selection") if isinstance(report, dict) else None
    selection_status = selection.get("status") if isinstance(selection, dict) else None
    functions = report.get("functions") if isinstance(report, dict) else None
    candidate_run_status = report.get("candidateRunStatus") if isinstance(report, dict) else None
    if disposition == "selected":
        if inventory_status != "complete":
            errors.append(f"{project_id}: selected {tranche_runtime} inventory must be complete")
        if selection_status != "selected":
            errors.append(f"{project_id}: selected {tranche_runtime} selector must resolve uniquely")
        selectors = policy_row.get("selectors")
        if not isinstance(selectors, list) or not selectors:
            errors.append(f"{project_id}: selected {tranche_runtime} row has no locked selector")
        if candidate_run_status != "completed":
            errors.append(f"{project_id}: selected {tranche_runtime} function outcomes must be completed")
        if not isinstance(functions, list) or not functions:
            errors.append(f"{project_id}: selected {tranche_runtime} row has no terminal function outcome")
        elif isinstance(selectors, list) and len(functions) != len(selectors):
            errors.append(f"{project_id}: selected {tranche_runtime} function outcomes do not cover every selector")
        if not isinstance(report.get("endToEnd") if isinstance(report, dict) else None, dict):
            errors.append(f"{project_id}: selected {tranche_runtime} row has no terminal end-to-end outcome")
    elif disposition == "ineligible":
        if inventory_status == "blocked" or inventory_status is None:
            errors.append(f"{project_id}: ineligible {tranche_runtime} inventory must not be blocked")
        if inventory_status != "complete":
            errors.append(f"{project_id}: ineligible {tranche_runtime} inventory must be complete")
        if selection_status != "ineligible":
            errors.append(f"{project_id}: ineligible {tranche_runtime} row must retain its measured disposition")
        if candidate_run_status != "not-started" or functions != []:
            errors.append(f"{project_id}: ineligible {tranche_runtime} row must not invent function outcomes")
    else:
        errors.append(f"{project_id}: {label} selection disposition is unsupported")
    if disposition == "selected":
        errors.extend(_check_tranche_selector_review_identities(project_id, policy_row, inventory))
    return errors


def check_glibc_tranche_function_report(
    project_id: str,
    policy_row: dict[str, Any] | None,
    inventory: dict[str, Any] | None,
    report: dict[str, Any] | None,
) -> list[str]:
    return _check_runtime_tranche_function_report(project_id, "glibc", policy_row, inventory, report)


def check_musl_tranche_function_report(
    project_id: str,
    policy_row: dict[str, Any] | None,
    inventory: dict[str, Any] | None,
    report: dict[str, Any] | None,
) -> list[str]:
    return _check_runtime_tranche_function_report(project_id, "musl", policy_row, inventory, report)


def check_bionic_tranche_function_report(
    project_id: str,
    policy_row: dict[str, Any] | None,
    inventory: dict[str, Any] | None,
    report: dict[str, Any] | None,
) -> list[str]:
    return _check_runtime_tranche_function_report(project_id, "bionic", policy_row, inventory, report)


def _check_handoff_process_diagnostic_binding(
    end_to_end: dict[str, Any],
    child_root: Path,
    *,
    project_id: str,
) -> list[str]:
    label = f"{project_id}: reported process diagnostic"
    first_failure = end_to_end.get("firstFailure")
    first_failure = first_failure if isinstance(first_failure, dict) else {}
    reported = first_failure.get("processDiagnostic")
    sidecar_path = child_root / "handoff-process-diagnostic.json"
    if sidecar_path.is_symlink():
        return [f"{label} child sidecar is a symlink"]
    if not sidecar_path.exists():
        if reported is not None:
            return [f"{label} has no retained child sidecar"]
        replay = first_failure.get("replay")
        if (
            first_failure.get("stage") == "baseline-target-behavior"
            and isinstance(replay, dict)
            and replay.get("commandId") == "real-sample.native-image-handoff"
            and isinstance(replay.get("exitStatus"), int)
            and not isinstance(replay.get("exitStatus"), bool)
            and replay["exitStatus"] != 0
        ):
            isolation_path = child_root / "handoff-isolation.json"
            if isolation_path.is_symlink():
                return [f"{label} retained handoff isolation result is a symlink"]
            try:
                isolation_metadata = isolation_path.lstat()
                if (
                    not stat.S_ISREG(isolation_metadata.st_mode)
                    or isolation_metadata.st_size <= 0
                    or isolation_metadata.st_size > 64 * 1024
                ):
                    return [f"{label} retained handoff isolation result is not a bounded regular file"]
                isolation_result = json.loads(isolation_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                return [f"{label} retained handoff isolation result is unreadable or malformed"]
            isolation_errors = validate_isolation_result(isolation_result)
            if isolation_errors:
                return [f"{label} retained handoff isolation result is invalid"]
            if (
                isolation_result.get("attempted") is True
                and isolation_result.get("readinessSeen") is True
                and isolation_result.get("outcome") == "target-exit"
                and isinstance(isolation_result.get("targetStatus"), int)
                and not isinstance(isolation_result.get("targetStatus"), bool)
                and isolation_result["targetStatus"] != 0
            ):
                return [f"{label} post-readiness handoff failure has no retained process diagnostic"]
        return []
    try:
        metadata = sidecar_path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size <= 0 or metadata.st_size > 64 * 1024:
            return [f"{label} child sidecar is not a bounded regular file"]
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return [f"{label} child sidecar is unreadable or malformed"]
    if not isinstance(sidecar, dict):
        return [f"{label} child sidecar is not an object"]

    command_path = child_root / "handoff-command.json"
    if command_path.is_symlink():
        return [f"{label} command record is a symlink"]
    try:
        command_metadata = command_path.lstat()
        if not stat.S_ISREG(command_metadata.st_mode) or command_metadata.st_size <= 0 or command_metadata.st_size > 64 * 1024:
            return [f"{label} command record is not a bounded regular file"]
        command = json.loads(command_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return [f"{label} command record is unreadable or malformed"]
    if not isinstance(command, dict) or command.get("commandId") != "real-sample.native-image-handoff":
        return [f"{label} command record is unsupported"]
    exit_status = command.get("exitStatus")
    if isinstance(exit_status, bool) or not isinstance(exit_status, int):
        return [f"{label} command record has no valid exit status"]
    try:
        expected = project_handoff_process_diagnostic(sidecar, expected_exit_status=exit_status)
    except ValueError:
        return [f"{label} child sidecar is invalid"]
    if reported is None or reported != expected:
        return [f"{label} differs from the retained child diagnostic"]
    return []


def check_real_sample_child_evidence(
    sample_root: Path,
    artifacts_root: Path,
    *,
    project_id: str,
    tier: str,
    runtime: str,
    source_sha256: str,
    end_to_end: dict[str, Any],
) -> list[str]:
    unit = f"real-sample.{project_id}"
    child_root = artifacts_root / "protected-image" / tier / runtime / unit
    errors = _check_handoff_process_diagnostic_binding(
        end_to_end,
        child_root,
        project_id=project_id,
    )
    stages = end_to_end.get("stages")
    protected_stage = next(
        (stage for stage in stages if isinstance(stage, dict) and stage.get("name") == "protected-image"),
        None,
    ) if isinstance(stages, list) else None
    candidate_stage = next(
        (stage for stage in stages if isinstance(stage, dict) and stage.get("name") == "candidate"),
        None,
    ) if isinstance(stages, list) else None
    if protected_stage is None or candidate_stage is None:
        return errors + [f"{project_id}: end-to-end stages omit candidate or Protected Image"]
    if child_root.is_symlink():
        return errors + [f"{project_id}: Protected Image root is a symlink"]
    if not child_root.exists():
        if end_to_end.get("status") == "passed" or protected_stage.get("status") == "passed":
            errors.append(f"{project_id}: Protected Image root is missing for a passed row")
        elif candidate_stage.get("status") == "passed" and protected_stage.get("status") == "not-run":
            errors.append(f"{project_id}: Protected Image stage is not-run after candidate passed")
        return errors
    if not child_root.is_dir():
        return errors + [f"{project_id}: Protected Image root is not a directory"]
    if candidate_stage.get("status") != "passed" and protected_stage.get("status") == "not-run":
        return errors + [f"{project_id}: Protected Image root exists although the candidate stage did not run"]

    stage: dict[str, Any] = {}
    try:
        stage_value = read_json(child_root / "stage.json", f"{project_id} Protected Image stage")
        if isinstance(stage_value, dict):
            stage = stage_value
    except EvidenceError:
        errors.append(f"{project_id}: Protected Image stage record is missing or malformed")
    protected_argv = [
        sys.executable,
        str(SCRIPT_DIR / "check-protected-image-evidence.py"),
        str(child_root),
        "--tier", tier,
        "--runtime", runtime,
        "--unit", unit,
    ]
    if stage.get("status") != "passed":
        protected_argv.append("--expect-failure")
    try:
        result = subprocess.run(
            protected_argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if result.returncode != 0:
            errors.append(f"{project_id}: independent Protected Image checker rejected retained child evidence")
    except (OSError, subprocess.TimeoutExpired):
        errors.append(f"{project_id}: independent Protected Image checker could not complete")

    child_statuses: dict[str, str] = {}
    for name in ("stage.json", "rehydration.json", "handoff.json", "target-loader.json", "behavioral-oracle.json"):
        try:
            record = read_json(child_root / name, f"{project_id} child {name}")
        except EvidenceError:
            child_statuses[name] = "missing"
            continue
        child_statuses[name] = record.get("status") if isinstance(record, dict) else "malformed"

    row_child_bindings = (
        ("protected-image", "stage.json"),
        ("rehydrated-native-image", "rehydration.json"),
        ("baseline-target-behavior", "behavioral-oracle.json"),
    )
    for row_stage_name, child_record_name in row_child_bindings:
        row_stage = next(
            (item for item in stages if isinstance(item, dict) and item.get("name") == row_stage_name),
            None,
        ) if isinstance(stages, list) else None
        if row_stage is not None and row_stage.get("status") == "passed":
            child_status = child_statuses.get(child_record_name, "missing")
            if child_status != "passed":
                errors.append(
                    f"{project_id}: row stage {row_stage_name} passed but child {child_record_name} status is {child_status}"
                )
    if end_to_end.get("status") == "passed":
        for name, status in child_statuses.items():
            if status != "passed":
                errors.append(
                    f"{project_id}: passed end-to-end row requires child {name} to pass; observed {status}"
                )
    rehydration_argv = [
        sys.executable,
        str(SCRIPT_DIR / "check-rehydration-evidence.py"),
        str(child_root),
        "--tier", tier,
        "--runtime", runtime,
        "--unit", unit,
        "--sanitized-real-sample",
        "--source-sha256", source_sha256,
    ]
    if not child_statuses or any(status != "passed" for status in child_statuses.values()):
        rehydration_argv.append("--expect-failure")
    try:
        result = subprocess.run(
            rehydration_argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if result.returncode != 0:
            errors.append(f"{project_id}: independent rehydration checker rejected retained child evidence")
    except (OSError, subprocess.TimeoutExpired):
        errors.append(f"{project_id}: independent rehydration checker could not complete")
    return errors


def check_pilot_function_protection(
    project: dict[str, Any],
    root: Path,
    protection_policy: dict[str, Any] | None,
    source_sha256: str | None,
    bionic_policy: dict[str, Any] | None = None,
) -> list[str]:
    project_id = project.get("projectId")
    if not isinstance(project_id, str):
        return ["function-protection project has no projectId"]
    pilots = protection_policy.get("pilotCandidates") if isinstance(protection_policy, dict) else None
    pilot = pilots.get(project_id) if isinstance(pilots, dict) else None
    if pilot is None:
        return []
    sample_root = root / project_id
    errors: list[str] = []
    provenance = project.get("provenance") if isinstance(project.get("provenance"), dict) else {}
    target = project.get("target") if isinstance(project.get("target"), dict) else {}
    member_path = provenance.get("artifactPath")
    archive_url = provenance.get("archiveUrl")
    archive_version = provenance.get("version")
    archive_sha256 = provenance.get("archiveSha256")
    runtime = target.get("runtime")
    identity_key = project.get("identityKey")
    if (
        not isinstance(pilot, dict)
        or pilot.get("memberPath") != member_path
        or pilot.get("runtime") != runtime
    ):
        errors.append(f"{project_id}: pilot policy member/runtime does not match the locked manifest")
    if not all(isinstance(value, str) and value for value in (member_path, archive_url, archive_version, runtime, identity_key)):
        return errors + [f"{project_id}: manifest lacks function-protection identity/provenance fields"]
    try:
        archive_sha256 = require_hash(archive_sha256, f"{project_id}: locked archive SHA-256")
        closure_path = sample_root / "runtime-closure.json"
        runtime_closure_sha256 = _sha256_path(closure_path)
    except (EvidenceError, OSError) as error:
        return errors + [str(error)]
    projects = protection_policy.get("projects", {})
    project_policy = projects.get(project_id, {}) if isinstance(projects, dict) else {}
    selectors = project_policy.get("selectors", []) if isinstance(project_policy, dict) else []
    passes = project_policy.get("passes", pilot.get("passes", [])) if isinstance(project_policy, dict) else pilot.get("passes", [])
    if not isinstance(selectors, list):
        return errors + [f"{project_id}: protection selectors must be an explicit list"]
    if not isinstance(passes, list):
        return errors + [f"{project_id}: protection passes must be an explicit list"]
    for field, actual in (
        ("memberPath", member_path),
        ("archiveSha256", archive_sha256),
        ("runtime", runtime),
        ("passes", pilot.get("passes")),
    ):
        if project_policy.get(field) != actual:
            errors.append(f"{project_id}: protection policy {field} does not match the locked pilot")
    policy_source_sha256 = project_policy.get("sourceSha256")
    if not isinstance(policy_source_sha256, str) or not SHA256.fullmatch(policy_source_sha256):
        errors.append(f"{project_id}: protection policy sourceSha256 must lock the measured member ELF")
    elif source_sha256 is not None and policy_source_sha256 != source_sha256:
        errors.append(f"{project_id}: protection policy sourceSha256 differs from retained input hash")
    selection_status = project_policy.get("selectionStatus", "selected") if isinstance(project_policy, dict) else "selected"
    ineligible_inventory = project_policy.get("ineligibleInventory", {}) if isinstance(project_policy, dict) else {}
    errors.extend(
        f"{project_id}: {message}"
        for message in check_function_protection_report(
            sample_root / "function-protection",
            expected_project_id=project_id,
            expected_identity_key=identity_key,
            expected_member_path=member_path,
            expected_archive_url=archive_url,
            expected_archive_version=archive_version,
            expected_archive_sha256=archive_sha256,
            expected_runtime=runtime,
            expected_source_sha256=source_sha256,
            expected_runtime_closure_sha256=runtime_closure_sha256,
            expected_passes=passes,
            policy_selectors=selectors,
            expected_runtime_lock_sha256=(
                str(bionic_policy.get("lockSha256"))
                if project_id == "nodejs" and isinstance(bionic_policy, dict)
                else None
            ),
            expected_runtime_loader_path=(
                str(bionic_policy.get("loader"))
                if project_id == "nodejs" and isinstance(bionic_policy, dict)
                else None
            ),
            policy_selection_status=selection_status,
            measured_ineligible_symbols=(
                ineligible_inventory.get("symbols", []) if isinstance(ineligible_inventory, dict) else []
            ),
            measured_ineligibility_reason=(
                project_policy.get("reason") if isinstance(project_policy, dict) else None
            ),
        )
    )
    return errors


def expected_function_protection_aggregate(
    projects: list[dict[str, Any]],
    root: Path,
    protection_policy: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    tracked_rows = protection_policy.get("pilotCandidates")
    if not isinstance(tracked_rows, dict):
        return {}, ["protection policy tracked rows must be an object"]
    project_by_id = {project.get("projectId"): project for project in projects}
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    glibc_count = 0
    musl_count = 0
    bionic_count = 0
    for project_id in sorted(tracked_rows):
        project = project_by_id.get(project_id)
        target = project.get("target") if isinstance(project, dict) else None
        runtime = target.get("runtime") if isinstance(target, dict) else None
        if runtime == "glibc":
            glibc_count += 1
        elif runtime == "musl":
            musl_count += 1
        elif runtime == "bionic":
            bionic_count += 1
        sample_root = root / project_id / "function-protection"
        try:
            report = read_json(sample_root / "report.json", f"{project_id}/function-protection/report.json")
            checksums = read_json(sample_root / "checksums.json", f"{project_id}/function-protection/checksums.json")
        except EvidenceError as error:
            errors.append(str(error))
            continue
        if not isinstance(report, dict) or not isinstance(checksums, dict):
            errors.append(f"{project_id}: function-protection aggregate inputs must be objects")
            continue
        selection = report.get("selection") if isinstance(report.get("selection"), dict) else {}
        records.append({
            "projectId": project_id,
            "identityKey": project.get("identityKey") if isinstance(project, dict) else None,
            "memberPath": report.get("memberPath"),
            "selectionStatus": selection.get("status"),
            "requestedSelectorCount": selection.get("requestedSelectorCount"),
            "uniqueRequestedFunctionCount": selection.get("uniqueRequestedFunctionCount"),
            "firstFailure": selection.get("firstFailure"),
            "counts": report.get("counts"),
            "artifact": f"{project_id}/function-protection/report.json",
            "rootSha256": checksums.get("rootSha256"),
        })
    return {
        "schemaVersion": 3,
        "trackedProjectCount": len(tracked_rows),
        "glibcProjectCount": glibc_count,
        "muslProjectCount": musl_count,
        "bionicProjectCount": bionic_count,
        "observedProjectCount": len(records),
        "records": records,
    }, errors


def check_sample(
    project: dict[str, Any],
    tier: str,
    root: Path,
    closures: dict[str, Any] | None = None,
    protection_policy: dict[str, Any] | None = None,
) -> list[str]:
    project_id = project.get("projectId")
    if not isinstance(project_id, str) or not project_id:
        raise EvidenceError("manifest project has no projectId")
    sample_root = root / project_id
    errors: list[str] = []
    try:
        sample_root.relative_to(root)
    except ValueError:
        return [f"{project_id}: path escapes artifact root"]
    if not sample_root.is_dir() or sample_root.is_symlink():
        return [f"{project_id}: evidence directory is missing or a symlink"]
    for relative in REQUIRED_FILES:
        try:
            require_non_empty(sample_root / relative, f"{project_id}/{relative}")
        except EvidenceError as error:
            errors.append(str(error))
    logs = sample_root / "logs"
    if not logs.is_dir() or logs.is_symlink() or not any(path.is_file() and path.stat().st_size > 0 for path in logs.rglob("*")):
        errors.append(f"{project_id}: logs directory is missing or empty")

    result_path = sample_root / "result.json"
    if not result_path.is_file():
        return errors
    try:
        result = read_json(result_path, f"{project_id}/result.json")
    except EvidenceError as error:
        errors.append(str(error))
        return errors
    if not isinstance(result, dict):
        errors.append(f"{project_id}: result root must be an object")
        return errors
    if result.get("schemaVersion") != 2:
        errors.append(f"{project_id}: result schemaVersion must be 2")
    failure = result.get("firstFailureLayer")
    if failure is not None and failure not in FIRST_FAILURE_LAYERS:
        errors.append(f"{project_id}: unsupported firstFailureLayer {failure!r}")
    if result.get("tier") != tier:
        errors.append(f"{project_id}: result tier does not match {tier}")
    if result.get("projectId") != project_id:
        errors.append(f"{project_id}: result projectId does not match directory")
    cli_success = result.get("cliSuccess")
    if not isinstance(cli_success, bool):
        errors.append(f"{project_id}: result must retain cliSuccess as a boolean")
    # Isolation environment failures occur after the fingerprint comparison
    # has already run. Only failures before that stage may omit its result or
    # relabel a completed comparison as an early failure.
    early_failure = failure in {"acquisition", "fingerprint"}
    expected = layer_expectations(project, closures, tier)
    layers = result.get("layers")
    if not isinstance(layers, dict):
        errors.append(f"{project_id}: result.layers must be an object")
        return errors
    for layer in LAYERS:
        layer_result = layers.get(layer)
        if not isinstance(layer_result, dict):
            errors.append(f"{project_id}: result.layers.{layer} is missing")
            continue
        actual = layer_result.get("actual")
        allowed_results = STATIC_RESULTS if layer == "static" else RESULTS
        if actual not in allowed_results:
            errors.append(f"{project_id}/{layer}: unsupported actual result {actual!r}")
        if layer_result.get("expected") != expected[layer]:
            errors.append(f"{project_id}/{layer}: result expectation does not match registry")
        if actual != expected[layer]:
            errors.append(f"{project_id}/{layer}: expected {expected[layer]!r}, observed {actual!r}")
        if actual == "not-applicable" and not isinstance(layer_result.get("reason"), str):
            errors.append(f"{project_id}/{layer}: not-applicable result requires a reason")
        if actual == "environment-unavailable" and not isinstance(layer_result.get("reason"), str):
            errors.append(f"{project_id}/{layer}: environment-unavailable result requires a reason")

    fingerprint: dict[str, Any] | None = None
    fingerprint_path = sample_root / "elf-fingerprint.json"
    try:
        value = read_json(fingerprint_path, f"{project_id}/elf-fingerprint.json")
        if not isinstance(value, dict) or value.get("projectId") != project_id:
            errors.append(f"{project_id}: fingerprint projectId does not match directory")
        else:
            fingerprint = value
            if fingerprint.get("schemaVersion") != 2:
                errors.append(f"{project_id}: fingerprint schemaVersion must be 2")
            if "error" in fingerprint:
                if not early_failure or not isinstance(fingerprint.get("unknownFields"), list) or not fingerprint["unknownFields"]:
                    errors.append(f"{project_id}: generic fingerprint failure evidence is not a valid early-failure record")
            else:
                errors.extend(check_fingerprint_shape(fingerprint, project_id))
                if project_id == "nodejs":
                    try:
                        lock_path = Path(__file__).resolve().parents[1] / "fixtures/real-samples/bionic-node-runtime-lock.json"
                        lock_document = read_json(lock_path, "reviewed bionic Node.js runtime lock")
                        from bionic_node_lock import validate_lock_document
                        lock_errors = validate_lock_document(lock_document)
                        if lock_errors:
                            errors.append("nodejs: bionic runtime lock is invalid: " + "; ".join(lock_errors))
                        else:
                            expected_runpath = lock_document.get("execution", {}).get("runpath")
                            dependencies = fingerprint.get("dependencies")
                            if not isinstance(dependencies, dict):
                                errors.append("nodejs: fingerprint dependencies must retain the ELF path metadata")
                            else:
                                if dependencies.get("runpath") != [expected_runpath]:
                                    errors.append("nodejs: fingerprint DT_RUNPATH does not match the reviewed absolute RUNPATH")
                                if dependencies.get("rpath") != []:
                                    errors.append("nodejs: fingerprint DT_RPATH must be an empty list for the reviewed Node.js image")
                    except (EvidenceError, OSError, UnicodeError, ImportError) as error:
                        errors.append(f"nodejs: could not validate the retained ELF fingerprint path metadata: {error}")
            if not (early_failure and "error" in fingerprint):
                try:
                    require_hash(fingerprint.get("fileSha256"), f"{project_id}: fingerprint fileSha256")
                except EvidenceError as error:
                    errors.append(str(error))
    except EvidenceError as error:
        errors.append(str(error))

    try:
        source_hash = require_hash(result.get("artifactSha256"), f"{project_id}: result artifactSha256")
    except EvidenceError as error:
        source_hash = ""
        if not early_failure:
            errors.append(str(error))
    if (
        fingerprint is not None
        and source_hash
        and "error" not in fingerprint
        and fingerprint.get("fileSha256") != source_hash
    ):
        errors.append(f"{project_id}: result artifactSha256 does not match fingerprint fileSha256")

    try:
        hash_values = parse_key_value_file(sample_root / "hashes.txt", f"{project_id}/hashes.txt")
    except EvidenceError as error:
        hash_values = {}
        errors.append(str(error))
    if source_hash and hash_values.get("sourceArtifactSha256") != source_hash:
        errors.append(f"{project_id}: hashes.txt sourceArtifactSha256 does not match result artifactSha256")
    try:
        source_hash_from_file = require_hash(hash_values.get("sourceArtifactSha256"), f"{project_id}: sourceArtifactSha256")
    except EvidenceError as error:
        source_hash_from_file = ""
        if not early_failure:
            errors.append(str(error))

    try:
        closure_record = read_json(sample_root / "runtime-closure.json", f"{project_id}/runtime-closure.json")
    except EvidenceError as error:
        closure_record = {}
        errors.append(str(error))
    runtime = project.get("target", {}).get("runtime") if isinstance(project.get("target"), dict) else None
    runtime_applicable = expected["baseline"] != "not-applicable" or expected["outerWrapper"] != "not-applicable"
    accepted_runtime_layers = [
        layer
        for layer in RUNTIME_EXECUTION_LAYERS
        if isinstance(layers.get(layer), dict)
        and layers[layer].get("actual") == "accepted-and-runs"
    ]
    bionic_policy: dict[str, Any] | None = None
    if not isinstance(closure_record, dict) or not closure_record:
        errors.append(f"{project_id}: runtime closure record must be a structured non-empty object")
    else:
        if closure_record.get("schemaVersion") != 1:
            errors.append(f"{project_id}: runtime closure record schemaVersion must be 1")
        if closure_record.get("projectId") != project_id:
            errors.append(f"{project_id}: runtime closure projectId does not match directory")
        if closure_record.get("runtime") != runtime:
            errors.append(f"{project_id}: runtime closure runtime does not match registry")
        status = closure_record.get("status")
        if runtime_applicable and status not in {"assembled", "environment-unavailable"}:
            errors.append(f"{project_id}: applicable runtime closure must be assembled or retain an explicit environment failure")
        if not runtime_applicable and status not in {"assembled", "not-applicable", "environment-unavailable"}:
            errors.append(f"{project_id}: runtime closure status is unsupported")
        if accepted_runtime_layers and status != "assembled":
            errors.append(
                f"{project_id}: accepted {', '.join(accepted_runtime_layers)} execution requires "
                "runtime closure status=assembled"
            )
        if project_id == "nodejs" and closures is not None:
            try:
                lock_path = Path(__file__).resolve().parents[1] / "fixtures/real-samples/bionic-node-runtime-lock.json"
                lock_document = read_json(lock_path, "reviewed bionic Node.js runtime lock")
                from bionic_node_lock import lock_file_sha256
                lock_sha = lock_file_sha256(lock_path)
                bionic_runtime = closures.get("runtimes", {}).get("bionic", {})
                if lock_sha != bionic_runtime.get("nodejsLockSha256"):
                    errors.append("nodejs: runtime-closures.json bionic lock digest differs from reviewed lock")
                if closure_record.get("lockSha256") != lock_sha:
                    errors.append("nodejs: runtime-closure evidence lock digest differs from reviewed lock")
                bionic_policy = {
                    **lock_document.get("execution", {}),
                    "lockSha256": lock_sha,
                    "image": lock_document.get("baseImage", {}).get("requestedRef"),
                    "imageId": lock_document.get("baseImage", {}).get("id"),
                    "loader": lock_document.get("execution", {}).get("loader"),
                }
            except (EvidenceError, OSError, UnicodeError, ImportError) as error:
                errors.append(f"nodejs: could not resolve reviewed bionic execution policy: {error}")
        if project_id == "nodejs" and closures is not None:
            errors.extend(check_bionic_node_summary(
                sample_root,
                result,
                str(bionic_policy.get("lockSha256", "")) if bionic_policy else "",
                str(bionic_policy.get("runpath", BIONIC_NODE_RUNPATH)) if bionic_policy else BIONIC_NODE_RUNPATH,
                str(bionic_policy.get("image", "")) if bionic_policy else "",
                str(bionic_policy.get("imageId", "")) if bionic_policy else "",
                str(bionic_policy.get("loader", "/system/bin/linker64")) if bionic_policy else "/system/bin/linker64",
            ))
        closure_has_runtime_hash = isinstance(closure_record.get("runtimeArtifactSha256"), str) and bool(
            closure_record.get("runtimeArtifactSha256")
        )
        if runtime_applicable and (status == "assembled" or closure_has_runtime_hash or accepted_runtime_layers):
            try:
                runtime_hash = require_hash(
                    hash_values.get("runtimeArtifactSha256"), f"{project_id}: runtimeArtifactSha256"
                )
            except EvidenceError as error:
                runtime_hash = ""
                errors.append(str(error))
            if source_hash_from_file and runtime_hash and runtime_hash != source_hash_from_file:
                errors.append(f"{project_id}: source and reconstructed runtime artifact hashes differ")
            for key, actual in (
                ("sourceArtifactSha256", source_hash_from_file),
                ("runtimeArtifactSha256", runtime_hash),
            ):
                if actual and closure_record.get(key) != actual:
                    errors.append(f"{project_id}: runtime closure {key} does not match hashes.txt")

    comparison_path = sample_root / "fingerprint-comparison.json"
    try:
        comparison = read_json(comparison_path, f"{project_id}/fingerprint-comparison.json")
        if not isinstance(comparison, dict) or comparison.get("projectId") != project_id:
            errors.append(f"{project_id}: fingerprint comparison projectId does not match directory")
        elif comparison.get("schemaVersion") != 2:
            errors.append(f"{project_id}: fingerprint comparison schemaVersion must be 2")
        elif early_failure:
            if comparison.get("status") not in {"not-applicable", "failed"} or not isinstance(comparison.get("reason"), str):
                errors.append(f"{project_id}: early failure fingerprint comparison must retain a structured reason")
        elif comparison.get("status") != "passed":
            errors.append(f"{project_id}: fingerprint comparison must have status=passed")
    except EvidenceError as error:
        errors.append(str(error))

    errors.extend(check_product_report(sample_root, project_id, source_hash, cli_success))
    execution: dict[str, Any] | None = None
    try:
        execution_value = read_json(sample_root / "execution.json", f"{project_id}/execution.json")
        if not isinstance(execution_value, dict):
            errors.append(f"{project_id}: execution.json root must be an object")
        else:
            execution = execution_value
            registry_artifact_path = declared_artifact_path(project)
            if registry_artifact_path is None:
                errors.append(f"{project_id}: provenance.artifactPath is missing or invalid")
            elif execution.get("artifactPath") != registry_artifact_path:
                errors.append(f"{project_id}: execution artifactPath does not match provenance.artifactPath")
            if expected["baseline"] != "not-applicable" or expected["outerWrapper"] != "not-applicable":
                baseline_command, command_errors = effective_baseline_command(project, closures)
                errors.extend(command_errors)
            else:
                baseline_command = None
            outer_mode = effective_outer_mode(project, closures)
            if expected["outerWrapper"] != "not-applicable" and outer_mode is None:
                errors.append(f"{project_id}: resolved outer mode is missing from registry/closure policy")
            for layer in ("baseline", "outerWrapper"):
                layer_result = layers.get("baseline" if layer == "baseline" else "outerWrapper", {})
                actual_layer = layer_result.get("actual") if isinstance(layer_result, dict) else "environment-unavailable"
                errors.extend(
                    check_execution_layer(
                        sample_root,
                        execution,
                        project_id,
                        layer,
                        expected[layer],
                        actual_layer,
                        expected_command=baseline_command,
                        expected_mode=outer_mode if layer == "outerWrapper" else None,
                        bionic_policy=bionic_policy if project_id == "nodejs" else None,
                    )
                )
            if closures is not None:
                policy = effective_closure_policy(project, closures)
                baseline_policy = policy.get("baseline", {})
                outer_policy = policy.get("outerWrapper", {})
                if expected["baseline"] != "not-applicable" and isinstance(baseline_policy, dict):
                    expected_status = baseline_policy.get("expectedStatus", 0)
                    if execution.get("baseline", {}).get("expectedStatus") != expected_status:
                        errors.append(f"{project_id}: execution baseline expectedStatus does not match the locked closure")
                if expected["outerWrapper"] != "not-applicable" and isinstance(outer_policy, dict):
                    expected_status = outer_policy.get("expectedStatus", baseline_policy.get("expectedStatus", 0)) if isinstance(baseline_policy, dict) else outer_policy.get("expectedStatus", 0)
                    if execution.get("outerWrapper", {}).get("expectedStatus") != expected_status:
                        errors.append(f"{project_id}: execution outer expectedStatus does not match the locked closure")
    except EvidenceError as error:
        errors.append(str(error))
    errors.extend(check_execution_markers(sample_root, execution, project_id))
    if execution is not None:
        errors.extend(check_outer_equivalence(
            sample_root,
            project_id,
            execution,
            expected["outerWrapper"],
            layers.get("outerWrapper", {}).get("actual", "environment-unavailable"),
        ))
    errors.extend(check_pack_report(
        sample_root,
        project_id,
        expected["outerWrapper"],
        layers.get("outerWrapper", {}).get("actual", "environment-unavailable"),
        execution,
    ))
    marker_path = sample_root / "raw-inputs-removed.txt"
    if marker_path.is_file():
        try:
            marker = marker_path.read_text(encoding="utf-8").strip()
            if marker != "raw-inputs-removed=true":
                errors.append(f"{project_id}: raw input cleanup marker is invalid")
        except (OSError, UnicodeError) as error:
            errors.append(f"{project_id}: raw input cleanup marker is unreadable: {error}")
    elif result.get("schemaVersion") == 2:
        errors.append(f"{project_id}: schema-2 evidence must retain the raw input cleanup marker")
    errors.extend(
        check_pilot_function_protection(
            project,
            root,
            protection_policy,
            source_hash_from_file if source_hash_from_file else None,
            bionic_policy=bionic_policy,
        )
    )
    tracked_rows = protection_policy.get("pilotCandidates", {}) if isinstance(protection_policy, dict) else {}
    tracked_row = tracked_rows.get(project_id) if isinstance(tracked_rows, dict) else None
    protection_rows = protection_policy.get("projects", {}) if isinstance(protection_policy, dict) else {}
    protection_row = protection_rows.get(project_id) if isinstance(protection_rows, dict) else None
    tracked_runtime_for_tranche = tracked_row.get("runtime") if isinstance(tracked_row, dict) else None
    if isinstance(tracked_row, dict) and tracked_runtime_for_tranche in {"glibc", "musl", "bionic"}:
        try:
            inventory_report = read_json(sample_root / "function-protection" / "inventory.json", f"{project_id}/function-protection/inventory.json")
        except EvidenceError:
            inventory_report = None
        try:
            function_report_for_tranche = read_json(sample_root / "function-protection" / "report.json", f"{project_id}/function-protection/report.json")
        except EvidenceError:
            function_report_for_tranche = None
        tranche_report_check = {
            "glibc": check_glibc_tranche_function_report,
            "musl": check_musl_tranche_function_report,
            "bionic": check_bionic_tranche_function_report,
        }[tracked_runtime_for_tranche]
        errors.extend(tranche_report_check(
            project_id,
            protection_row if isinstance(protection_row, dict) else None,
            inventory_report if isinstance(inventory_report, dict) else None,
            function_report_for_tranche if isinstance(function_report_for_tranche, dict) else None,
        ))
    if tracked_row is not None:
        expected_runtime = project.get("target", {}).get("runtime") if isinstance(project.get("target"), dict) else None
        tranche_environment_check = {
            "glibc": check_glibc_tranche_environment,
            "musl": check_musl_tranche_environment,
            "bionic": check_bionic_tranche_environment,
        }.get(tracked_runtime_for_tranche)
        if tranche_environment_check is not None:
            errors.extend(tranche_environment_check(
                project_id,
                tracked_runtime_for_tranche,
                result,
                closure_record if isinstance(closure_record, dict) else None,
            ))
        if not isinstance(tracked_row, dict) or expected_runtime != tracked_row.get("runtime"):
            errors.append(f"{project_id}: registry runtime does not match the measured protection row")
        else:
            protected_root = (
                root.parent.parent / "protected-image" / tier / expected_runtime
                / f"real-sample.{project_id}"
            )
            errors.extend(check_real_sample_measurement(
                sample_root,
                protected_root,
                expected_project_id=project_id,
                expected_tier=tier,
                expected_runtime=expected_runtime,
                expected_source_sha256=source_hash_from_file or None,
            ))
    selection_policy = (
        protection_policy.get("projects", {}).get(project_id, {})
        if isinstance(protection_policy, dict) and isinstance(protection_policy.get("projects"), dict)
        else {}
    )
    tracked_runtime = tracked_row.get("runtime") if isinstance(tracked_row, dict) else None
    if (
        project_id == "gnu-bash"
        or (tracked_runtime in {"glibc", "musl", "bionic"} and selection_policy.get("selectionStatus", "selected") == "selected")
    ):
        function_report_path = sample_root / "function-protection" / "report.json"
        try:
            function_report = read_json(function_report_path, f"{project_id}/function-protection/report.json")
        except EvidenceError:
            function_report = None
        end_to_end = function_report.get("endToEnd") if isinstance(function_report, dict) else None
        if end_to_end is not None:
            if isinstance(end_to_end, dict):
                errors.extend(check_real_sample_child_evidence(
                    sample_root,
                    root.parent.parent,
                    project_id=project_id,
                    tier=tier,
                    runtime=tracked_runtime if isinstance(tracked_runtime, str) else "glibc",
                    source_sha256=source_hash_from_file or "",
                    end_to_end=end_to_end,
                ))
            else:
                errors.append(f"{project_id}: end-to-end report must be an object")
    return errors


def check_aggregate_binding(
    aggregate: dict[str, Any],
    projects: list[dict[str, Any]],
    root: Path,
    *,
    tier: str = "pr",
    dispositions: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Recompute the complete CI aggregate from retained evidence.

    ``aggregate.json`` is an output projection, never an authority.  Every
    per-project identity, fingerprint observation, hash, layer outcome, and
    feature histogram entry is rebuilt from the retained fingerprint/result/
    closure/hash files and the locked manifest policy.  In particular, a
    result's syntactically valid ``firstFailureLayer`` is not accepted as a
    source of truth.
    """
    errors: list[str] = []
    dispositions = dispositions or {}
    if aggregate.get("evidenceMode") != "ci-evidence":
        errors.append("aggregate.json evidenceMode must be ci-evidence for retained CI evidence")
    records = aggregate.get("records")
    if not isinstance(records, list):
        return errors + ["aggregate.json records must be an array for retained CI evidence"]
    project_by_id = {project.get("projectId"): project for project in projects}
    record_by_id: dict[str, dict[str, Any]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict) or not isinstance(record.get("projectId"), str):
            errors.append(f"aggregate.json records[{index}] must retain a projectId")
            continue
        project_id = record["projectId"]
        if project_id in record_by_id:
            errors.append(f"aggregate.json records contain duplicate projectId {project_id}")
        record_by_id[project_id] = record
    expected_ids = set(project_by_id)
    if set(record_by_id) != expected_ids or len(records) != len(expected_ids):
        errors.append("aggregate.json records must contain exactly one record for every retained result.json")

    expected_layer_counts: dict[str, Counter[str]] = {layer: Counter() for layer in LAYERS}
    expected_result_counts: Counter[str] = Counter()
    expected_first_failure_counts: Counter[str] = Counter()
    expected_first_failures: list[dict[str, Any]] = []
    expected_records: list[dict[str, Any]] = []
    expected_producers: Counter[str] = Counter()
    expected_runtimes: Counter[str] = Counter()
    expected_loaders: Counter[str] = Counter()
    expected_page_sizes: Counter[str] = Counter()
    expected_diagnostics: Counter[str] = Counter()
    expected_unexpected: list[dict[str, Any]] = []
    feature_projects: dict[str, set[str]] = {}
    feature_identities: dict[str, set[str]] = {}
    feature_producers: dict[str, Counter[str]] = {}
    feature_runtimes: dict[str, Counter[str]] = {}
    feature_failures: dict[str, Counter[str]] = {}
    feature_diagnostics: dict[str, Counter[str]] = {}
    declared_features: Counter[str] = Counter()

    def add_feature(feature: str, project_id: str, identity: str, producer: str, runtime: str, failure: str | None, diagnostics: list[str]) -> None:
        feature_projects.setdefault(feature, set()).add(project_id)
        feature_identities.setdefault(feature, set()).add(identity.casefold())
        feature_producers.setdefault(feature, Counter())[producer] += 1
        feature_runtimes.setdefault(feature, Counter())[runtime] += 1
        if failure:
            feature_failures.setdefault(feature, Counter())[failure] += 1
        for code in diagnostics:
            feature_diagnostics.setdefault(feature, Counter())[code] += 1

    def reviewed_disposition(feature: str) -> dict[str, Any]:
        value = dispositions.get(feature)
        if isinstance(value, dict) and isinstance(value.get("status"), str) and isinstance(value.get("reason"), str):
            return {
                "status": value["status"],
                "reason": value["reason"],
                "source": value.get("source", "reviewed-feature-dispositions"),
            }
        return {
            "status": "deferred",
            "reason": "Observed after the registry disposition freeze; queue for the next evidence review wave.",
            "source": "aggregate-default",
        }

    for project in projects:
        project_id = project.get("projectId")
        if not isinstance(project_id, str):
            errors.append("aggregate.json cannot bind a project without a projectId")
            continue
        identity = project.get("identityKey")
        target = project.get("target") if isinstance(project.get("target"), dict) else {}
        target_runtime = target.get("runtime")
        target_loader = target.get("loader")
        try:
            result = read_json(root / project_id / "result.json", f"{project_id}/result.json")
            fingerprint = read_json(root / project_id / "elf-fingerprint.json", f"{project_id}/elf-fingerprint.json")
            closure = read_json(root / project_id / "runtime-closure.json", f"{project_id}/runtime-closure.json")
            hashes = parse_key_value_file(root / project_id / "hashes.txt", f"{project_id}/hashes.txt")
        except EvidenceError as error:
            errors.append(str(error))
            continue
        if not isinstance(result, dict) or not isinstance(fingerprint, dict) or not isinstance(closure, dict):
            errors.append(f"{project_id}: aggregate evidence records must be objects")
            continue
        layers = result.get("layers")
        if not isinstance(layers, dict):
            errors.append(f"{project_id}: result.json layers are required for aggregate binding")
            continue
        record = record_by_id.get(project_id)
        if not isinstance(record, dict):
            continue

        fingerprint_error = "error" in fingerprint
        declared = project.get("featureFingerprint") if isinstance(project.get("featureFingerprint"), dict) else {}
        observed = fingerprint if not fingerprint_error else declared
        runtime_value = str(observed.get("runtime", target_runtime if target_runtime is not None else "unknown"))
        loader_value = str(observed.get("loader", observed.get("interpreter", target_loader) or "unknown"))
        producer_value = str(observed.get("producer", declared.get("producer", "unknown")))
        page_value = observed.get("pageSize", target.get("pageSize", "unknown"))
        page_size = str(page_value if page_value is not None else "unknown")
        feature_list = sorted(observed_features(observed))[:512] if isinstance(observed, dict) else []
        fingerprint_source = "ci-evidence"

        if runtime_value != target_runtime:
            errors.append(f"aggregate.json record {project_id} runtime does not match fingerprint and manifest policy")
        if loader_value != target_loader:
            errors.append(f"aggregate.json record {project_id} loader does not match fingerprint and manifest policy")
        if not fingerprint_error:
            for field, value in (("producer", fingerprint.get("producer")), ("pageSize", fingerprint.get("pageSize"))):
                if field == "pageSize" and value is None:
                    # Older bounded fingerprints may omit page size; the
                    # aggregate then binds the policy's declared page size (or
                    # the explicit unknown sentinel) instead.
                    continue
                if not isinstance(value, (str, int)) or isinstance(value, bool):
                    errors.append(f"{project_id}: fingerprint {field} is missing or invalid for aggregate binding")
            if fingerprint.get("runtime") != target_runtime or fingerprint.get("loader", fingerprint.get("interpreter")) != target_loader:
                errors.append(f"{project_id}: fingerprint runtime/loader do not match the locked target policy")
        if closure.get("runtime") != target_runtime or closure.get("loader") != target_loader:
            errors.append(f"{project_id}: runtime closure runtime/loader do not match the locked target policy")

        artifact_hash = result.get("artifactSha256")
        source_hash = result.get("sourceArtifactSha256")
        runtime_hash = result.get("runtimeArtifactSha256")
        for field, value in (("artifactSha256", artifact_hash), ("sourceArtifactSha256", source_hash), ("runtimeArtifactSha256", runtime_hash)):
            if value is not None:
                try:
                    require_hash(value, f"{project_id}: result {field}")
                except EvidenceError as error:
                    errors.append(str(error))
        if not fingerprint_error and fingerprint.get("fileSha256") != artifact_hash:
            errors.append(f"{project_id}: fingerprint fileSha256 does not match result artifactSha256")
        for field, retained in (
            ("sourceArtifactSha256", hashes.get("sourceArtifactSha256")),
            ("runtimeArtifactSha256", hashes.get("runtimeArtifactSha256")),
        ):
            result_value = result.get(field)
            closure_value = closure.get(field)
            if retained is not None and result_value != retained:
                errors.append(f"{project_id}: {field} does not match hashes.txt")
            if retained is not None and closure_value != retained:
                errors.append(f"{project_id}: runtime closure {field} does not match hashes.txt")

        derived_failure = first_failure_layer(layers)
        explicit_failure = result.get("firstFailureLayer")
        if derived_failure is None and fingerprint_error and explicit_failure in {"acquisition", "fingerprint", "parse-model"}:
            # There is no decoded layer for an acquisition/model failure; the
            # structured fingerprint error is the only retained evidence for
            # this pre-layer boundary.
            derived_failure = explicit_failure
        if derived_failure:
            expected_first_failure_counts[derived_failure] += 1
            expected_first_failures.append({
                "projectId": project_id,
                "identityKey": identity,
                "firstFailureLayer": derived_failure,
                "artifact": f"{project_id}/result.json",
            })
        if explicit_failure != derived_failure:
            # Early acquisition/fingerprint diagnostics are allowed only when
            # the retained fingerprint explicitly proves that no model existed.
            if not (fingerprint_error and explicit_failure in {"acquisition", "fingerprint", "parse-model"} and explicit_failure == derived_failure):
                errors.append(f"{project_id}: result firstFailureLayer is not derived from retained layer outcomes")

        layer_copy: dict[str, Any] = {}
        feature_layer_codes: list[str] = []
        for layer in LAYERS:
            result_layer = layers.get(layer)
            if not isinstance(result_layer, dict):
                errors.append(f"{project_id}: result.json layer {layer} is missing for aggregate binding")
                result_layer = {}
            layer_copy[layer] = result_layer
            actual = result_layer.get("actual")
            expected_layer_counts[layer][str(actual)] += 1
            expected_result_counts[str(actual)] += 1
            code = diagnostic_code(layer, result_layer)
            if code:
                expected_diagnostics[code] += 1
                feature_layer_codes.append(code)
            if result_layer.get("expected") != actual:
                expected_unexpected.append({
                    "projectId": project_id,
                    "identityKey": identity,
                    "layer": layer,
                    "expected": result_layer.get("expected"),
                    "actual": actual,
                    "diagnostic": code,
                    "artifact": f"{project_id}/result.json",
                })

        expected_record = {
            "projectId": project_id,
            "identityKey": identity,
            "runtime": runtime_value,
            "loader": loader_value,
            "producer": producer_value,
            "pageSize": page_size,
            "fingerprintSource": fingerprint_source,
            "features": feature_list,
            "artifact": f"{project_id}/result.json",
            "artifactSha256": artifact_hash,
            "sourceArtifactSha256": source_hash,
            "runtimeArtifactSha256": runtime_hash,
            "firstFailureLayer": derived_failure,
            "layers": layer_copy,
        }
        for field, expected_value in expected_record.items():
            if record.get(field) != expected_value:
                errors.append(f"aggregate.json record {project_id} {field} does not match retained evidence")
        expected_records.append(expected_record)
        expected_producers[producer_value] += 1
        expected_runtimes[runtime_value] += 1
        expected_loaders[loader_value] += 1
        expected_page_sizes[page_size] += 1
        for feature in feature_list:
            add_feature(feature, project_id, str(identity), producer_value, runtime_value, derived_failure, feature_layer_codes)
        declared_tags = declared.get("expectedFeatureTags", []) if isinstance(declared, dict) else []
        if isinstance(declared_tags, list):
            for feature in declared_tags[:256]:
                if isinstance(feature, str):
                    declared_features[feature] += 1

    identity_count = len({str(project.get("identityKey", "")).casefold() for project in projects})
    expected_histogram: list[dict[str, Any]] = []
    for feature in sorted(feature_projects):
        identities = sorted(feature_identities[feature])
        count = len(identities)
        expected_histogram.append({
            "feature": feature,
            "identityCount": count,
            "identityPercent": round(count * 100.0 / identity_count, 2) if identity_count else 0.0,
            "identityKeys": identities,
            "projectIds": sorted(feature_projects[feature]),
            "variants": sorted(feature_projects[feature]),
            "producerCoverage": {key: value for key, value in sorted(feature_producers[feature].items())},
            "runtimeCoverage": {key: value for key, value in sorted(feature_runtimes[feature].items())},
            "firstFailureLayers": {key: value for key, value in sorted(feature_failures.get(feature, Counter()).items())},
            "diagnostics": {key: value for key, value in sorted(feature_diagnostics.get(feature, Counter()).items())},
            "thresholdTriggered": (round(count * 100.0 / identity_count, 2) if identity_count else 0.0) >= 5.0,
            "disposition": reviewed_disposition(feature),
        })

    def counter_json(counter: Counter[str]) -> dict[str, int]:
        return {key: value for key, value in sorted(counter.items())}

    expected_first_failure_json = counter_json(expected_first_failure_counts)
    expected_top = {
        "observationSources": {"ci-evidence": len(projects)},
        "projectIds": sorted(expected_ids),
        "identityKeys": sorted({str(project.get("identityKey", "")).casefold() for project in projects}),
        "layerCounts": {layer: {key: value for key, value in sorted(counter.items())} for layer, counter in expected_layer_counts.items()},
        "firstFailureLayers": expected_first_failure_json,
        "firstFailures": sorted(expected_first_failures, key=lambda item: item["projectId"]),
        "runtimeCoverage": counter_json(expected_runtimes),
        "loaderCoverage": counter_json(expected_loaders),
        "pageSizeCoverage": counter_json(expected_page_sizes),
        "producerCoverage": counter_json(expected_producers),
        "diagnosticCoverage": counter_json(expected_diagnostics),
        "resultClassification": counter_json(expected_result_counts),
        "featureCoverage": {item["feature"]: item["identityCount"] for item in expected_histogram},
        "featureHistogram": expected_histogram,
        "declaredFeatureCoverage": counter_json(declared_features),
        "unexpectedOutcomes": expected_unexpected,
        "projectIdentityGroups": {
            identity: sorted(
                project_id
                for project_id in project_by_id
                if str(project_by_id[project_id].get("identityKey", "")).casefold() == identity
            )
            for identity in sorted({str(project.get("identityKey", "")).casefold() for project in projects})
        },
    }
    for field, expected_value in expected_top.items():
        if aggregate.get(field) != expected_value:
            errors.append(
                f"aggregate.json {field} do not match retained evidence"
                if field in {"layerCounts", "records"}
                else f"aggregate.json {field} does not match retained evidence"
            )
    if aggregate.get("records") != expected_records:
        errors.append("aggregate.json records do not match retained fingerprint/result/closure evidence")
    return errors


def load_dispositions(path: Path) -> dict[str, dict[str, Any]]:
    value = read_json(path, "feature dispositions")
    raw = value.get("dispositions", value)
    if not isinstance(raw, dict):
        raise EvidenceError("feature dispositions must be an object")
    dispositions: dict[str, dict[str, Any]] = {}
    for feature, disposition in raw.items():
        if not isinstance(feature, str) or not isinstance(disposition, dict):
            raise EvidenceError("feature dispositions contain an invalid entry")
        status = disposition.get("status")
        reason = disposition.get("reason")
        if status not in {"support-candidate", "rejected", "deferred"} or not isinstance(reason, str) or not reason.strip():
            raise EvidenceError(f"feature disposition for {feature!r} is incomplete")
        dispositions[feature] = disposition
    return dispositions


def main() -> int:
    arguments = parse_args()
    manifest = arguments.manifest.resolve()
    candidates = arguments.candidates
    if candidates is None:
        sibling = manifest.with_name("candidates.json")
        candidates = sibling if sibling.is_file() else None
    dispositions_path = arguments.dispositions
    if dispositions_path is None:
        sibling = manifest.with_name("feature-dispositions.json")
        repository_default = Path(__file__).resolve().parents[1] / "fixtures/real-samples/feature-dispositions.json"
        dispositions_path = sibling if sibling.is_file() else repository_default if repository_default.is_file() else None
    root = (arguments.artifact_root or Path(".artifacts/real-samples") / arguments.tier).resolve()
    closures = None
    if arguments.runtime_closures is not None:
        try:
            closures = read_json(arguments.runtime_closures, "runtime closures")
        except EvidenceError as error:
            print(f"FAIL real-sample evidence gate: {error}", file=sys.stderr)
            return 1
    try:
        run_validator(manifest, candidates, arguments.runtime_closures)
        protection_policy = run_protection_policy_validator(arguments.protection_policy)
        manifest_data = read_json(manifest, "manifest")
        projects = manifest_projects(manifest_data)
        dispositions = load_dispositions(dispositions_path) if dispositions_path is not None else {}
        if not root.is_dir():
            raise EvidenceError(f"artifact root is missing: {root}")
        coverage_errors = required_execution_policy_errors(projects, arguments.tier, closures)
        if coverage_errors:
            raise EvidenceError("tier runtime coverage policy is incomplete:\n  " + "\n  ".join(coverage_errors))
        check_sanitization_postcondition(root)
        ensure_tree_is_text(root)
        errors: list[str] = []
        errors.extend(check_uploaded_payload_budget(root.parent.parent))
        project_ids = {project.get("projectId") for project in projects}
        for project in projects:
            errors.extend(check_sample(project, arguments.tier, root, closures, protection_policy))
        aggregate_json = root / "aggregate.json"
        aggregate_md = root / "aggregate.md"
        require_non_empty(aggregate_json, "aggregate.json")
        require_non_empty(aggregate_md, "aggregate.md")
        aggregate = read_json(aggregate_json, "aggregate.json")
        if not isinstance(aggregate, dict):
            errors.append("aggregate.json root must be an object")
        else:
            expected_protection, protection_aggregate_errors = expected_function_protection_aggregate(
                projects, root, protection_policy
            )
            errors.extend(protection_aggregate_errors)
            if aggregate.get("functionProtection") != expected_protection:
                tracked_count = len(protection_policy.get("pilotCandidates", {}))
                errors.append(
                    f"aggregate.json functionProtection does not match the {tracked_count} tracked child reports"
                )
            if aggregate.get("tier") != arguments.tier:
                errors.append("aggregate.json tier does not match requested tier")
            required_count = len(projects)
            if aggregate.get("requiredProjectCount") != required_count:
                errors.append(f"aggregate.json requiredProjectCount must be {required_count}")
            aggregate_ids = set(aggregate.get("projectIds", [])) if isinstance(aggregate.get("projectIds"), list) else set()
            if aggregate_ids != project_ids:
                errors.append("aggregate.json projectIds do not match the locked registry")
            if aggregate.get("observedProjectCount") != required_count:
                errors.append(f"aggregate.json observedProjectCount must be {required_count}")
            if aggregate.get("schemaVersion") != 2:
                errors.append("aggregate.json schemaVersion must be 2")
            else:
                if aggregate.get("identityCount") != required_count:
                    errors.append("aggregate.json identityCount must equal the locked distinct identity count")
                coverage = aggregate.get("coverage")
                target = manifest_data.get("corpus", {}).get("targetProjectCount")
                if not isinstance(coverage, dict) or not isinstance(coverage.get("approvedTargetProjectCount"), int):
                    errors.append("aggregate.json coverage must declare approvedTargetProjectCount")
                elif coverage.get("approvedTargetProjectCount") != target:
                    errors.append("aggregate.json coverage target does not match the manifest target")
                elif coverage.get("currentIdentityCount") != aggregate.get("identityCount"):
                    errors.append("aggregate.json coverage currentIdentityCount is inconsistent")
                elif coverage.get("shortfall") != max(0, target - aggregate.get("identityCount", 0)):
                    errors.append("aggregate.json coverage shortfall is inconsistent")
                histogram = aggregate.get("featureHistogram")
                if not isinstance(histogram, list):
                    errors.append("aggregate.json featureHistogram must be an array")
                else:
                    for index, item in enumerate(histogram):
                        if not isinstance(item, dict):
                            errors.append(f"aggregate.json featureHistogram[{index}] must be an object")
                            continue
                        disposition = item.get("disposition")
                        if not isinstance(disposition, dict) or not isinstance(disposition.get("status"), str) or not isinstance(disposition.get("reason"), str):
                            errors.append(f"aggregate.json featureHistogram[{index}] must record a disposition and reason")
                        feature = item.get("feature")
                        identity_count = item.get("identityCount")
                        identity_keys = item.get("identityKeys")
                        identity_percent = item.get("identityPercent")
                        if (
                            not isinstance(identity_count, int)
                            or identity_count <= 0
                            or not isinstance(identity_keys, list)
                            or len(identity_keys) != identity_count
                            or len(set(identity_keys)) != identity_count
                            or not all(isinstance(key, str) and key for key in identity_keys)
                        ):
                            errors.append(f"aggregate.json featureHistogram[{index}] has inconsistent identity counts")
                        elif (
                            not isinstance(identity_percent, (int, float))
                            or not isinstance(aggregate.get("identityCount"), int)
                            or round(identity_count * 100.0 / aggregate["identityCount"], 2) != identity_percent
                        ):
                            errors.append(f"aggregate.json featureHistogram[{index}] has inconsistent identityPercent")
                        if item.get("thresholdTriggered") is True:
                            reviewed = dispositions.get(feature)
                            if reviewed is None:
                                errors.append(f"aggregate.json featureHistogram[{index}] lacks a reviewed disposition for {feature!r}")
                            elif (
                                not isinstance(item.get("disposition"), dict)
                                or item["disposition"].get("status") != reviewed.get("status")
                                or item["disposition"].get("reason") != reviewed.get("reason")
                            ):
                                errors.append(f"aggregate.json featureHistogram[{index}] disposition does not match the reviewed record for {feature!r}")
                first_failure = aggregate.get("firstFailureLayers")
                if not isinstance(first_failure, dict) or not set(first_failure).issubset(set(FIRST_FAILURE_LAYERS)):
                    errors.append("aggregate.json firstFailureLayers contains an unsupported taxonomy layer")
            errors.extend(
                check_aggregate_binding(
                    aggregate,
                    projects,
                    root,
                    tier=arguments.tier,
                    dispositions=dispositions,
                )
            )
        if errors:
            raise EvidenceError("\n  ".join(errors))
    except EvidenceError as error:
        print(f"FAIL real-sample evidence gate: {error}", file=sys.stderr)
        return 1
    print(f"PASS real-sample evidence gate: tier={arguments.tier}; checked {len(projects)} projects and all layers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
