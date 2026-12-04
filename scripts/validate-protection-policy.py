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
SHA256 = re.compile(r"^[0-9a-f]{64}$")
PILOT_CANDIDATES = {
    "gnu-bash": ("bin/bash", "glibc"),
    "caddy": ("usr/bin/caddy", "glibc"),
    "alpine-7zip": ("usr/bin/7z", "musl"),
    "nodejs": ("data/data/com.termux/files/usr/bin/node", "bionic"),
}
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


def validate(policy: dict) -> None:
    if policy.get("schemaVersion") != 1:
        fail("protection policy schemaVersion must be 1")
    default = policy.get("default")
    if not isinstance(default, dict) or default.get("status") != "not-applicable":
        fail("protection policy default must be explicit not-applicable")
    if "all" in json.dumps(policy, sort_keys=True).lower():
        fail("protection policy must not contain an all-functions selector")
    projects = policy.get("projects")
    if not isinstance(projects, dict):
        fail("protection policy projects must be an object")
    pilots = policy.get("pilotCandidates")
    if not isinstance(pilots, dict) or set(pilots) != set(PILOT_CANDIDATES):
        fail("protection policy pilotCandidates must contain exactly the four planned project rows")
    if not set(PILOT_CANDIDATES).issubset(projects):
        fail("protection policy must record a selector or measured ineligibility for every pilot row")
    for project_id, entry in projects.items():
        if not isinstance(project_id, str) or not project_id:
            fail("protection policy project IDs must be non-empty strings")
        if not isinstance(entry, dict):
            fail(f"{project_id}: protection policy entry must be an object")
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
        elif selection_status == "ineligible":
            if selectors:
                fail(f"{project_id}: measured-ineligible policy rows must not contain selectors")
            reason = entry.get("reason")
            evidence = entry.get("ineligibleInventory")
            if not isinstance(reason, str) or not reason.strip() or len(reason.encode("utf-8")) > 4096:
                fail(f"{project_id}: measured ineligibility requires a bounded reason")
            if not isinstance(evidence, dict) or not isinstance(evidence.get("symbols"), list):
                fail(f"{project_id}: measured ineligibility requires exact inventory symbols")
            symbols = evidence["symbols"]
            if not symbols or evidence.get("selectableFunctionCount") != len(symbols):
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
    for project_id, (member_path, runtime) in PILOT_CANDIDATES.items():
        entry = pilots.get(project_id)
        project_entry = projects.get(project_id)
        if not isinstance(entry, dict):
            fail(f"{project_id}: pilot candidate metadata must be an object")
        if entry.get("memberPath") != member_path or entry.get("runtime") != runtime:
            fail(f"{project_id}: pilot candidate member/runtime differs from the reviewed plan")
        if entry.get("passes") != ["control-flow-flattening"]:
            fail(f"{project_id}: pilot candidate must start with control-flow-flattening only")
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
    parser = argparse.ArgumentParser()
    parser.add_argument("policy", type=Path)
    args = parser.parse_args()
    try:
        validate(json.loads(args.policy.read_text()))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"could not read protection policy: {error}")
    print(f"PASS protection policy: {args.policy}")


if __name__ == "__main__":
    main()
