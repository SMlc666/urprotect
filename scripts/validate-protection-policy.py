#!/usr/bin/env python3
"""Validate the explicit-selector policy used by real-sample protection runs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from real_sample_symbol_inventory import validate_protection_selectors


PASSES = {"control-flow-flattening", "register-permutation"}
RUNTIMES = {"glibc", "musl", "bionic"}
TIERS = ("pr", "nightly", "release")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_SELECTED_FUNCTION_PROBES = {
    "bind9": ["/usr/bin/dig", "-v"],
    "iproute2": ["/sbin/ip", "-V"],
    "ffmpeg": ["/usr/bin/ffmpeg", "-version"],
}
INDEX_SELECTOR = re.compile(r"^(symtab|dynsym):(0|[1-9][0-9]*)$")
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPOSITORY_ROOT / "fixtures/real-samples/manifest.json"
BASH_SLICE2_SELECTOR_AMENDMENT = {
    "previousSelector": "dynsym:2385",
    "previousIdentity": {
        "table": "dynsym",
        "index": 2385,
        "name": "main",
        "address": "0x32b80",
        "size": 6268,
    },
    "previousOutcome": {
        "classification": "PassUnsupported",
        "diagnostic": {
            "code": "ProtectionUnsupportedInstruction",
            "message": "The selected function has no return instruction in its bounded CFG.",
        },
    },
    "investigationSelector": "dynsym:260",
    "investigationIdentity": {
        "table": "dynsym",
        "index": 260,
        "name": "test_binop",
        "address": "0x86810",
        "size": 256,
    },
    "behaviorProbe": {
        "name": "test-binop-numeric-greater-than",
        "argv": ["/bin/bash", "-c", "test 7 -gt 4"],
        "purpose": "Exercise the selected Bash test_binop implementation in baseline and transformed runs.",
    },
    "reason": (
        "Slice 2 investigation selector added after the original Slice 1 main selector returned "
        "PassUnsupported; the original outcome remains recorded above."
    ),
}


def fail(message: str) -> None:
    raise SystemExit(message)


def expected_candidate_rows() -> dict[str, tuple[str, str]]:
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"could not read locked real-sample manifest: {error}")
    rows = manifest.get("corpus", {}).get("projects", []) if isinstance(manifest, dict) else []
    expected: dict[str, tuple[str, str]] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("projectId"), str):
            fail("locked real-sample manifest contains a malformed project row")
        target = row.get("target")
        runtime = target.get("runtime") if isinstance(target, dict) else None
        if runtime not in RUNTIMES:
            continue
        provenance = row.get("provenance")
        member_path = provenance.get("artifactPath") if isinstance(provenance, dict) else None
        if not isinstance(member_path, str) or not member_path:
            fail(f"{row['projectId']}: {runtime} manifest row has no declared member path")
        expected[row["projectId"]] = (member_path, runtime)
    if sum(runtime == "glibc" for _, runtime in expected.values()) != 78:
        fail("locked manifest must declare exactly 78 glibc project rows")
    if sum(runtime == "musl" for _, runtime in expected.values()) != 21:
        fail("locked manifest must declare exactly 21 musl project rows")
    if sum(runtime == "bionic" for _, runtime in expected.values()) != 1:
        fail("locked manifest must declare exactly one Bionic project row")
    return expected


def validate_selector_review(project_id: str, selectors: list[str], reviews: object) -> None:
    if not isinstance(reviews, list) or len(reviews) != len(selectors):
        fail(f"{project_id}: every selected tranche selector requires one reviewed identity")
    for index, (selector, review) in enumerate(zip(selectors, reviews)):
        label = f"{project_id}: selectorReview[{index}]"
        if not isinstance(review, dict) or set(review) != {"selector", "identity", "reason"}:
            fail(f"{label} must contain only selector, identity, and reason")
        if review.get("selector") != selector:
            fail(f"{label} selector does not match the exact policy selector")
        identity = review.get("identity")
        if not isinstance(identity, dict) or set(identity) != {"table", "index", "name", "address", "size"}:
            fail(f"{label} review identity has an invalid shape")
        table = identity.get("table")
        symbol_index = identity.get("index")
        name = identity.get("name")
        address = identity.get("address")
        size = identity.get("size")
        if (
            table not in {"symtab", "dynsym"}
            or not isinstance(symbol_index, int)
            or isinstance(symbol_index, bool)
            or symbol_index < 0
            or not isinstance(name, str)
            or not name
            or not isinstance(address, str)
            or re.fullmatch(r"0x[0-9a-fA-F]+", address) is None
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > 0xFFFFFFFFFFFFFFFF
        ):
            fail(f"{label} review identity is malformed")
        indexed = INDEX_SELECTOR.fullmatch(selector)
        if indexed is not None and (table, symbol_index) != (indexed.group(1), int(indexed.group(2))):
            fail(f"{label} review identity does not match its exact selector")
        if selector.startswith("name:") and name != selector[5:]:
            fail(f"{label} review identity does not match its exact selector")
        reason = review.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason.encode("utf-8")) > 1024:
            fail(f"{label} must include a bounded review reason")


def validate_selected_function_behavior_probe(
    project_id: str,
    policy_row: dict,
    manifest_projects: dict[str, dict],
    closure_projects: dict[str, dict],
) -> None:
    probe = policy_row.get("selectedFunctionBehaviorProbe")
    required_argv = REQUIRED_SELECTED_FUNCTION_PROBES.get(project_id)
    if required_argv is not None and probe is None:
        fail(f"{project_id}: selected-function behavior probe is required by the reviewed locked argv")
    if probe is None:
        return
    label = f"{project_id}: selectedFunctionBehaviorProbe"
    if not isinstance(probe, dict) or set(probe) != {"tiers", "argv", "purpose"}:
        fail(f"{label} must contain exactly tiers, argv, and purpose")
    if probe.get("tiers") != list(TIERS):
        fail(f"{label} must explicitly apply to PR, nightly, and release")
    argv = probe.get("argv")
    if (
        not isinstance(argv, list)
        or not argv
        or len(argv) > 32
        or any(
            not isinstance(argument, str)
            or not argument
            or len(argument.encode("utf-8")) > 4096
            or any(ord(character) < 0x20 or ord(character) == 0x7F for character in argument)
            for argument in argv
        )
    ):
        fail(f"{label} argv must be a bounded list of non-empty control-free strings")
    if required_argv is not None and argv != required_argv:
        fail(f"{label} argv differs from the reviewed selected-function probe")
    purpose = probe.get("purpose")
    if not isinstance(purpose, str) or not purpose.strip() or len(purpose.encode("utf-8")) > 1024:
        fail(f"{label} must explain the reviewed selected-function probe")

    project = manifest_projects.get(project_id)
    provenance = project.get("provenance") if isinstance(project, dict) else None
    artifact_path = provenance.get("artifactPath") if isinstance(provenance, dict) else None
    execution_policy = project.get("executionPolicy") if isinstance(project, dict) else None
    baseline = execution_policy.get("baseline") if isinstance(execution_policy, dict) else None
    manifest_argv = baseline.get("command") if isinstance(baseline, dict) else None
    closure = closure_projects.get(project_id)
    closure_baseline = closure.get("baseline") if isinstance(closure, dict) else None
    closure_argv = closure_baseline.get("command") if isinstance(closure_baseline, dict) else None
    if (
        not isinstance(artifact_path, str)
        or not artifact_path
        or argv[0] != "/" + artifact_path.lstrip("/")
        or argv != manifest_argv
        or argv != closure_argv
    ):
        fail(f"{label} argv must match the manifest artifact and exact runtime-closure baseline command")


def validate(policy: dict) -> None:
    if policy.get("schemaVersion") != 1:
        fail("protection policy schemaVersion must be 1")
    default = policy.get("default")
    if not isinstance(default, dict) or default.get("status") != "not-applicable":
        fail("protection policy default must be explicit not-applicable")
    if re.search(r"(?<![A-Za-z0-9_])all(?:-functions)?(?![A-Za-z0-9_])", json.dumps(policy, sort_keys=True), re.IGNORECASE):
        fail("protection policy must not contain an all-functions selector")
    projects = policy.get("projects")
    if not isinstance(projects, dict):
        fail("protection policy projects must be an object")
    try:
        manifest_document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        closure_document = json.loads(
            (REPOSITORY_ROOT / "fixtures/real-samples/runtime-closures.json").read_text(encoding="utf-8")
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"could not load manifest/runtime-closure locks for behavior-probe validation: {error}")
    manifest_rows = manifest_document.get("corpus", {}).get("projects", [])
    manifest_projects = {
        row["projectId"]: row
        for row in manifest_rows
        if isinstance(row, dict) and isinstance(row.get("projectId"), str)
    }
    closure_projects = closure_document.get("projects", {})
    if not isinstance(closure_projects, dict):
        fail("runtime-closure projects must be an object for behavior-probe validation")
    pilots = policy.get("pilotCandidates")
    expected_candidates = expected_candidate_rows()
    if not isinstance(pilots, dict) or set(pilots) != set(expected_candidates):
        fail("protection policy pilotCandidates must contain all 78 glibc, 21 musl, and one Bionic row")
    if set(projects) != set(expected_candidates):
        fail("protection policy must record selection or measured ineligibility for every planned row")
    for project_id, entry in projects.items():
        if not isinstance(project_id, str) or not project_id:
            fail("protection policy project IDs must be non-empty strings")
        if not isinstance(entry, dict):
            fail(f"{project_id}: protection policy entry must be an object")
        validate_selected_function_behavior_probe(
            project_id, entry, manifest_projects, closure_projects
        )
        selectors = entry.get("selectors")
        passes = entry.get("passes")
        runtime = entry.get("runtime")
        selection_status = entry.get("selectionStatus", "selected")
        if not isinstance(selectors, list) or any(not isinstance(value, str) or not value for value in selectors):
            fail(f"{project_id}: selectors must be an explicit string list")
        if selection_status == "selected":
            if not selectors:
                fail(f"{project_id}: selected policy rows require at least one exact selector")
            selector_errors = validate_protection_selectors(selectors)
            if selector_errors:
                fail(f"{project_id}: " + "; ".join(selector_errors))
            if "ineligibleInventory" in entry or "reason" in entry:
                fail(f"{project_id}: selected policy rows must not carry ineligibility evidence")
            if runtime in RUNTIMES:
                validate_selector_review(project_id, selectors, entry.get("selectorReview"))
        elif selection_status == "ineligible":
            if selectors:
                fail(f"{project_id}: measured-ineligible policy rows must not contain selectors")
            reason = entry.get("reason")
            evidence = entry.get("ineligibleInventory")
            if not isinstance(reason, str) or not reason.strip() or len(reason.encode("utf-8")) > 4096:
                fail(f"{project_id}: measured ineligibility requires a bounded reason")
            if runtime in RUNTIMES and "selectorReview" in entry:
                fail(f"{project_id}: measured-ineligible policy rows must not carry selector reviews")
            if not isinstance(evidence, dict) or not isinstance(evidence.get("symbols"), list):
                fail(f"{project_id}: measured ineligibility requires exact inventory symbols")
            symbols = evidence["symbols"]
            if evidence.get("selectableFunctionCount") != len(symbols):
                fail(f"{project_id}: measured ineligibility symbol count is incomplete")
            identities = set()
            for index, symbol in enumerate(symbols):
                if not isinstance(symbol, dict) or set(symbol) != {"table", "index", "name", "address", "size"}:
                    fail(f"{project_id}: ineligibleInventory.symbols[{index}] has an invalid identity shape")
                table = symbol.get("table")
                symbol_index = symbol.get("index")
                name = symbol.get("name")
                address = symbol.get("address")
                size = symbol.get("size")
                if (
                    table not in {"symtab", "dynsym"}
                    or not isinstance(symbol_index, int)
                    or isinstance(symbol_index, bool)
                    or symbol_index < 0
                    or not isinstance(name, str)
                    or not name
                    or not isinstance(address, str)
                    or re.fullmatch(r"0x[0-9a-fA-F]+", address) is None
                    or not isinstance(size, int)
                    or isinstance(size, bool)
                    or size <= 0
                ):
                    fail(f"{project_id}: ineligibleInventory.symbols[{index}] is malformed")
                identity = (table, symbol_index)
                if identity in identities:
                    fail(f"{project_id}: ineligibleInventory repeats a symbol identity")
                identities.add(identity)
        else:
            fail(f"{project_id}: selectionStatus must be selected or ineligible")
        if not isinstance(passes, list) or not passes or any(value not in PASSES for value in passes):
            fail(f"{project_id}: passes must contain only known explicit passes")
        if runtime not in RUNTIMES:
            fail(f"{project_id}: runtime must be one of {sorted(RUNTIMES)}")
        if entry.get("memberPath") is None or not isinstance(entry.get("memberPath"), str) or not entry["memberPath"]:
            fail(f"{project_id}: exact memberPath is required for a selector lock")
        if not isinstance(entry.get("archiveSha256"), str) or not SHA256.fullmatch(entry["archiveSha256"]):
            fail(f"{project_id}: archiveSha256 must bind the locked package")
        if not isinstance(entry.get("sourceSha256"), str) or not SHA256.fullmatch(entry["sourceSha256"]):
            fail(f"{project_id}: sourceSha256 must bind the extracted member ELF")
        if set(passes) == PASSES and entry.get("combinedOrder") != [
            "control-flow-flattening",
            "register-permutation",
        ]:
            fail(f"{project_id}: combinedOrder must preserve flatten-then-permute")
    for project_id, (member_path, runtime) in expected_candidates.items():
        entry = pilots.get(project_id)
        project_entry = projects.get(project_id)
        if not isinstance(entry, dict):
            fail(f"{project_id}: pilot candidate metadata must be an object")
        if entry.get("memberPath") != member_path or entry.get("runtime") != runtime:
            fail(f"{project_id}: pilot candidate member/runtime differs from the reviewed plan")
        if entry.get("passes") != ["control-flow-flattening"]:
            fail(f"{project_id}: candidate must start with control-flow-flattening only")
        if not isinstance(project_entry, dict):
            fail(f"{project_id}: pilot selection state is missing from projects")
        if (
            project_entry.get("memberPath") != member_path
            or project_entry.get("runtime") != runtime
            or project_entry.get("passes") != entry.get("passes")
        ):
            fail(f"{project_id}: pilot selector/ineligibility lock differs from candidate metadata")
    bash_policy = projects.get("gnu-bash", {})
    if (
        bash_policy.get("selectors") != [BASH_SLICE2_SELECTOR_AMENDMENT["investigationSelector"]]
        or bash_policy.get("selectorAmendment") != BASH_SLICE2_SELECTOR_AMENDMENT
    ):
        fail("gnu-bash: Slice 1 selector amendment history or Slice 2 investigation selector is invalid")
    fixtures = policy.get("smokeFixtures")
    if not isinstance(fixtures, dict) or not fixtures:
        fail("protection policy must retain an explicit symbolized smoke fixture")
    for fixture_id, entry in fixtures.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("selectors"), list):
            fail(f"{fixture_id}: smoke fixture selectors are required")
        if any(
            not isinstance(selector, str)
            or selector.casefold() in {"all", "all-functions", "auto", "automatic", "*"}
            for selector in entry["selectors"]
        ):
            fail(f"{fixture_id}: smoke fixture must not use automatic or all-functions selection")
        if set(entry.get("runtime", [])) != RUNTIMES:
            fail(f"{fixture_id}: smoke fixture must cover glibc, musl, and bionic")
        if set(entry.get("passes", [])) != PASSES:
            fail(f"{fixture_id}: smoke fixture must cover both protection passes")
        if entry.get("combinedOrder") != [
            "control-flow-flattening",
            "register-permutation",
        ]:
            fail(f"{fixture_id}: smoke fixture combinedOrder is incorrect")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Validate selected and measured-ineligible function-protection rows. "
            "Each selected glibc, musl, or Bionic selector requires one reviewed identity."
        )
    )
    parser.add_argument("policy", type=Path, help="Path to protection-policy.json.")
    args = parser.parse_args()
    try:
        validate(json.loads(args.policy.read_text()))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"could not read protection policy: {error}")
    print(f"PASS protection policy: {args.policy}")


if __name__ == "__main__":
    main()
