#!/usr/bin/env python3
"""Collect a bounded, metadata-only inventory of defined ELF function symbols."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import selectors
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


MAX_SYMBOL_INVENTORY_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_SYMBOL_INVENTORY_RECORDS = 32_768
DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS = 45
TABLE_HEADER = re.compile(r"^Symbol table '([^']+)' contains ([0-9]{1,10}) entr(?:y|ies):")
SYMBOL_ROW = re.compile(
    r"^\s*([0-9]{1,20}):\s+([0-9a-fA-F]{1,16})\s+"
    r"(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})\s+"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*?)\s*$"
)
TABLE_INDEX_SELECTOR = re.compile(r"^(symtab|dynsym):(0|[1-9][0-9]*)$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
RUNTIMES = {"glibc", "musl", "bionic"}


class SymbolInventoryError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def validate_protection_selectors(selectors: Any) -> list[str]:
    """Validate exact selector forms without treating inventory as selection policy."""
    errors: list[str] = []
    if not isinstance(selectors, list) or not selectors:
        return ["protection selectors must be an explicit non-empty list"]
    seen: set[str] = set()
    for index, selector in enumerate(selectors):
        label = f"protection selector {index}"
        if not isinstance(selector, str) or not selector or selector != selector.strip():
            errors.append(f"{label} must be a non-empty exact string")
            continue
        if selector.casefold() in {"all", "all-functions", "auto", "automatic", "*"}:
            errors.append(f"{label} must not select all functions or use automatic selection")
            continue
        if selector in seen:
            errors.append(f"{label} duplicates an earlier selector")
            continue
        seen.add(selector)
        if TABLE_INDEX_SELECTOR.fullmatch(selector):
            continue
        if selector.startswith("name:"):
            name = selector[5:]
            if (
                not name
                or len(name.encode("utf-8")) > 1024
                or any(ord(char) < 0x20 or ord(char) == 0x7F for char in name)
                or "*" in name
                or "?" in name
            ):
                errors.append(f"{label} must contain one exact, bounded symbol name")
            continue
        errors.append(f"{label} must use name:<exact-name>, symtab:<index>, or dynsym:<index>")
    return errors


def parse_symbol_inventory(
    output: str,
    *,
    max_symbols: int = MAX_SYMBOL_INVENTORY_RECORDS,
) -> list[dict[str, Any]]:
    """Parse all defined, sized STT_FUNC identities from bounded readelf output.

    The parser verifies each readelf table's declared row count. It never
    truncates an inventory: an oversized table is a terminal inventory error.
    """
    if not isinstance(output, str) or not output:
        raise SymbolInventoryError("empty-output", "readelf produced no symbol inventory")
    if max_symbols <= 0:
        raise ValueError("max_symbols must be positive")

    symbols: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    current_table: str | None = None
    expected_rows: int | None = None
    observed_rows = 0
    table_count = 0

    def finish_table() -> None:
        if expected_rows is not None and observed_rows != expected_rows:
            raise SymbolInventoryError(
                "incomplete-table",
                f"readelf symbol table has {observed_rows} rows but declares {expected_rows}",
            )

    for line_number, line in enumerate(output.splitlines(), 1):
        header = TABLE_HEADER.match(line)
        if header:
            finish_table()
            section_name = header.group(1)
            if section_name == ".dynsym":
                current_table = "dynsym"
            elif section_name == ".symtab":
                current_table = "symtab"
            else:
                current_table = None
            expected_rows = int(header.group(2))
            observed_rows = 0
            table_count += 1
            continue
        if current_table is None:
            continue
        if line.lstrip().startswith("Num:"):
            continue
        if not line.strip():
            continue
        if line.lstrip().startswith("Symbol table "):
            continue
        row = SYMBOL_ROW.match(line)
        if row is None:
            if re.match(r"^\s*[0-9]+:", line):
                raise SymbolInventoryError(
                    "malformed-row", f"readelf symbol row {line_number} is malformed"
                )
            # readelf may print section annotations between the table header
            # and rows; they do not contribute to its declared symbol count.
            continue
        observed_rows += 1
        index = int(row.group(1))
        value = int(row.group(2), 16)
        size_token = row.group(3)
        size = int(size_token, 16 if size_token.lower().startswith("0x") else 10)
        if index > 0xFFFFFFFFFFFFFFFF or value > 0xFFFFFFFFFFFFFFFF or size > 0xFFFFFFFFFFFFFFFF:
            raise SymbolInventoryError(
                "numeric-overflow", f"readelf symbol row {line_number} contains an out-of-range numeric field"
            )
        symbol_type = row.group(4)
        section_index = row.group(7)
        name = row.group(8)
        if (
            symbol_type != "FUNC"
            or not section_index.isdecimal()
            or size <= 0
            or not name
            or "\ufffd" in name
        ):
            continue
        key = (current_table, index)
        if key in seen:
            raise SymbolInventoryError("duplicate-identity", "readelf repeated a symbol table/index identity")
        seen.add(key)
        symbols.append({
            "table": current_table,
            "index": index,
            "name": name,
            "address": f"0x{value:x}",
            "size": size,
        })
        if len(symbols) > max_symbols:
            raise SymbolInventoryError(
                "symbol-count-limit",
                f"defined STT_FUNC inventory exceeds the {max_symbols} record bound",
            )

    finish_table()
    if table_count == 0:
        raise SymbolInventoryError("unrecognized-output", "readelf output contains no symbol table headers")
    return symbols


def collect_symbol_inventory(
    input_path: Path,
    *,
    readelf: str = "readelf",
    output_limit_bytes: int = MAX_SYMBOL_INVENTORY_OUTPUT_BYTES,
    timeout_seconds: int = DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS,
    max_symbols: int = MAX_SYMBOL_INVENTORY_RECORDS,
) -> list[dict[str, Any]]:
    """Run readelf with strict time/output bounds and parse its complete output."""
    if output_limit_bytes <= 0 or timeout_seconds <= 0:
        raise ValueError("inventory output and timeout limits must be positive")
    if input_path.is_symlink() or not input_path.is_file():
        raise SymbolInventoryError("invalid-input", "symbol inventory input must be a regular file")
    try:
        process = subprocess.Popen(
            [readelf, "-Ws", "--wide", str(input_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
    except OSError as error:
        raise SymbolInventoryError("readelf-unavailable", f"readelf could not start: {error.strerror or error}") from error

    assert process.stdout is not None
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + timeout_seconds
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                raise SymbolInventoryError("timeout", "readelf exceeded the symbol inventory time bound")
            events = selector.select(remaining)
            if not events:
                process.kill()
                process.wait()
                raise SymbolInventoryError("timeout", "readelf exceeded the symbol inventory time bound")
            chunk = process.stdout.read1(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > output_limit_bytes:
                process.kill()
                process.wait()
                raise SymbolInventoryError("output-limit", "readelf exceeded the symbol inventory output bound")
            chunks.append(chunk)
        return_code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
    except SymbolInventoryError:
        raise
    except (OSError, subprocess.TimeoutExpired) as error:
        process.kill()
        process.wait()
        raise SymbolInventoryError("readelf-failed", "readelf could not finish symbol inventory") from error
    finally:
        selector.close()
        process.stdout.close()
    if return_code != 0:
        raise SymbolInventoryError("readelf-failed", f"readelf exited with status {return_code}")
    try:
        output = b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise SymbolInventoryError("invalid-output", "readelf symbol inventory is not UTF-8") from error
    return parse_symbol_inventory(output, max_symbols=max_symbols)


def resolve_protection_selectors(
    selectors: list[str],
    symbols: list[dict[str, Any]],
) -> dict[str, Any]:
    """Resolve reviewed selectors against the bounded inventory, deduplicating aliases."""
    validation_errors = validate_protection_selectors(selectors) if selectors else []
    if validation_errors:
        raise SymbolInventoryError("invalid-selector", "; ".join(validation_errors))
    if not selectors:
        if symbols:
            status = "blocked"
            failure = {
                "stage": "policy-selection",
                "diagnostic": {
                    "code": "SelectorNotFrozen",
                    "message": "No reviewed exact selector is registered for this project.",
                },
            }
        else:
            status = "ineligible"
            failure = {
                "stage": "selector-inventory",
                "diagnostic": {
                    "code": "NoSelectableFunction",
                    "message": "The bounded inventory contains no defined, sized STT_FUNC symbol.",
                },
            }
        return {
            "status": status,
            "requestedSelectors": [],
            "requestedSelectorCount": 0,
            "uniqueRequestedFunctionCount": 0,
            "resolutions": [],
            "firstFailure": failure,
        }

    resolutions: list[dict[str, Any]] = []
    resolved: dict[tuple[str, int], dict[str, Any]] = {}
    first_problem: tuple[str, str] | None = None
    for selector in selectors:
        if selector.startswith("name:"):
            matches = [item for item in symbols if item["name"] == selector[5:]]
        else:
            parsed = TABLE_INDEX_SELECTOR.fullmatch(selector)
            assert parsed is not None
            key = (parsed.group(1), int(parsed.group(2)))
            matches = [item for item in symbols if (item["table"], item["index"]) == key]
        resolutions.append({"selector": selector, "matches": matches})
        if len(matches) != 1 and first_problem is None:
            first_problem = ("missing" if not matches else "ambiguous", selector)
        if len(matches) == 1:
            item = matches[0]
            key = (item["table"], item["index"])
            prior = resolved.get(key)
            if prior is not None and prior != item:
                raise SymbolInventoryError("identity-conflict", "selector aliases disagree on symbol identity")
            resolved[key] = item

    if first_problem is None:
        status = "selected"
        failure = None
    else:
        problem, selector = first_problem
        status = "missing-selector" if problem == "missing" else "ambiguous-selector"
        failure = {
            "stage": "selector-resolution",
            "diagnostic": {
                "code": "FunctionNotFound" if problem == "missing" else "FunctionSelectorAmbiguous",
                "message": (
                    f"Exact selector {selector!r} did not match a defined STT_FUNC symbol."
                    if problem == "missing"
                    else f"Exact selector {selector!r} matches multiple symbol identities."
                ),
            },
        }
    return {
        "status": status,
        "requestedSelectors": list(selectors),
        "requestedSelectorCount": len(selectors),
        "uniqueRequestedFunctionCount": len(resolved) if first_problem is None else 0,
        "resolutions": resolutions,
        "firstFailure": failure,
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _failed_selection(selectors: list[str], code: str, message: str) -> dict[str, Any]:
    return {
        "status": "blocked",
        "requestedSelectors": list(selectors),
        "requestedSelectorCount": len(selectors),
        "uniqueRequestedFunctionCount": 0,
        "resolutions": [],
        "firstFailure": {
            "stage": "symbol-inventory",
            "diagnostic": {"code": code, "message": message},
        },
    }


def write_project_evidence(
    *,
    input_path: Path,
    manifest_path: Path,
    policy_path: Path,
    output_root: Path,
    project_id: str,
    member_path: str,
    archive_sha256: str,
    source_sha256: str,
    runtime: str,
    tier: str,
    runtime_closure_sha256: str | None = None,
    readelf: str = "readelf",
    output_limit_bytes: int = MAX_SYMBOL_INVENTORY_OUTPUT_BYTES,
    timeout_seconds: int = DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS,
    max_symbols: int = MAX_SYMBOL_INVENTORY_RECORDS,
) -> bool:
    """Write selection-only pilot evidence; no candidate is chosen automatically."""
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_projects = manifest.get("corpus", {}).get("projects", [])
    project = next(
        (item for item in manifest_projects if isinstance(item, dict) and item.get("projectId") == project_id),
        None,
    )
    if not isinstance(project, dict):
        raise SymbolInventoryError("manifest-project-missing", "pilot project is absent from the locked manifest")
    provenance = project.get("provenance")
    target = project.get("target")
    identity_key = project.get("identityKey")
    if not isinstance(provenance, dict) or not isinstance(target, dict) or not isinstance(identity_key, str):
        raise SymbolInventoryError("manifest-project-invalid", "pilot project has incomplete locked identity metadata")
    if (
        provenance.get("artifactPath") != member_path
        or provenance.get("archiveSha256") != archive_sha256
        or target.get("runtime") != runtime
    ):
        raise SymbolInventoryError("manifest-lock-mismatch", "pilot metadata differs from the locked manifest row")
    pilots = policy.get("pilotCandidates")
    pilot = pilots.get(project_id) if isinstance(pilots, dict) else None
    if pilot is None:
        return False
    if not isinstance(pilot, dict) or pilot.get("memberPath") != member_path or pilot.get("runtime") != runtime:
        raise SymbolInventoryError("pilot-policy-mismatch", "pilot project/member/runtime differs from the reviewed policy")
    if not SHA256.fullmatch(archive_sha256) or not SHA256.fullmatch(source_sha256):
        raise SymbolInventoryError("invalid-digest", "archive and source bindings must be SHA-256 digests")
    if runtime not in RUNTIMES or tier not in {"pr", "nightly", "release"}:
        raise SymbolInventoryError("invalid-metadata", "pilot runtime or tier is unsupported")
    if input_path.is_symlink() or not input_path.is_file():
        raise SymbolInventoryError("invalid-input", "symbol inventory input must be a regular file")
    if sha256_file(input_path) != source_sha256:
        raise SymbolInventoryError("source-hash-mismatch", "symbol inventory input hash differs from the locked member hash")

    projects = policy.get("projects")
    project_policy = projects.get(project_id) if isinstance(projects, dict) else None
    selectors = project_policy.get("selectors", []) if isinstance(project_policy, dict) else []
    if not isinstance(selectors, list):
        raise SymbolInventoryError("invalid-policy", "project selectors must be an explicit list")
    selection_policy_status = project_policy.get("selectionStatus", "selected") if isinstance(project_policy, dict) else "selected"
    selector_errors = validate_protection_selectors(selectors) if selectors else []
    if selector_errors:
        raise SymbolInventoryError("invalid-selector", "; ".join(selector_errors))
    if project_policy is not None:
        bindings = {
            "memberPath": member_path,
            "archiveSha256": archive_sha256,
            "sourceSha256": source_sha256,
            "runtime": runtime,
            "passes": pilot.get("passes"),
        }
        for field, expected in bindings.items():
            if project_policy.get(field) != expected:
                raise SymbolInventoryError("policy-lock-mismatch", f"project policy {field} differs from the measured input")

    inventory_status = "complete"
    inventory_failure = None
    try:
        symbols = collect_symbol_inventory(
            input_path,
            readelf=readelf,
            output_limit_bytes=output_limit_bytes,
            timeout_seconds=timeout_seconds,
            max_symbols=max_symbols,
        )
    except SymbolInventoryError as error:
        symbols = []
        inventory_status = "blocked"
        inventory_failure = {
            "code": "SymbolInventory" + "".join(part.title() for part in error.code.split("-")),
            "message": str(error)[:1024],
        }

    if inventory_status == "blocked":
        selection = _failed_selection(
            selectors,
            inventory_failure["code"],
            inventory_failure["message"],
        )
    elif selection_policy_status == "ineligible":
        ineligibility = project_policy.get("ineligibleInventory") if isinstance(project_policy, dict) else None
        expected_symbols = ineligibility.get("symbols") if isinstance(ineligibility, dict) else None
        reason = project_policy.get("reason") if isinstance(project_policy, dict) else None
        if not isinstance(expected_symbols, list) or symbols != expected_symbols:
            raise SymbolInventoryError(
                "ineligibility-inventory-mismatch",
                "bounded symbol inventory differs from the reviewed measured-ineligibility record",
            )
        if not isinstance(reason, str) or not reason.strip():
            raise SymbolInventoryError("invalid-ineligibility", "measured ineligibility requires an explicit reason")
        selection = {
            "status": "ineligible",
            "requestedSelectors": [],
            "requestedSelectorCount": 0,
            "uniqueRequestedFunctionCount": 0,
            "resolutions": [],
            "firstFailure": {
                "stage": "policy-ineligibility",
                "diagnostic": {"code": "MeasuredIneligibility", "message": reason},
            },
        }
    else:
        selection = resolve_protection_selectors(selectors, symbols)
    inventory_document = {
        "schemaVersion": 1,
        "producer": "run-real-sample-matrix.sh",
        "projectId": project_id,
        "memberPath": member_path,
        "archiveSha256": archive_sha256,
        "archiveUrl": provenance.get("archiveUrl"),
        "archiveVersion": provenance.get("version"),
        "runtime": runtime,
        "sourceSha256": source_sha256,
        "status": inventory_status,
        "outputLimitBytes": output_limit_bytes,
        "timeoutSeconds": timeout_seconds,
        "maxFunctionRecords": max_symbols,
        "selectableFunctionCount": len(symbols),
        "symbols": symbols,
        "failure": inventory_failure,
    }
    report = {
        "schemaVersion": 1,
        "producer": "run-real-sample-matrix.sh",
        "tier": tier,
        "projectId": project_id,
        "identityKey": identity_key,
        "memberPath": member_path,
        "archiveSha256": archive_sha256,
        "archiveUrl": provenance.get("archiveUrl"),
        "archiveVersion": provenance.get("version"),
        "runtime": runtime,
        "runtimeClosureSha256": runtime_closure_sha256,
        "sourceSha256": source_sha256,
        "passes": pilot.get("passes"),
        "candidateRunStatus": "not-started",
        "selection": selection,
        "functions": [],
        "counts": {
            "eligible": 0,
            "attempted": 0,
            "candidateGenerated": 0,
            "rejected": 0,
            "validatedPassed": 0,
            "validatedFailed": 0,
            "skipped": 0,
            "actuallyTransformed": 0,
        },
    }
    output_root.mkdir(parents=True, exist_ok=True)
    for name, document in (("inventory.json", inventory_document), ("report.json", report)):
        encoded = json.dumps(document, sort_keys=True, indent=2) + "\n"
        if len(encoded.encode("utf-8")) > MAX_SYMBOL_INVENTORY_OUTPUT_BYTES:
            raise SymbolInventoryError("serialized-output-limit", f"{name} exceeds the bounded evidence size")
        (output_root / name).write_text(encoded, encoding="utf-8")
    return True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--readelf", default="readelf")
    parser.add_argument("--output-limit-bytes", type=int, default=MAX_SYMBOL_INVENTORY_OUTPUT_BYTES)
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_SYMBOL_INVENTORY_TIMEOUT_SECONDS)
    parser.add_argument("--max-symbols", type=int, default=MAX_SYMBOL_INVENTORY_RECORDS)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument(
        "--output-root",
        type=Path,
        help="write bounded pilot selection evidence (inventory.json and report.json) under this directory",
    )
    parser.add_argument("--project-id")
    parser.add_argument("--member-path")
    parser.add_argument("--archive-sha256")
    parser.add_argument("--source-sha256")
    parser.add_argument("--runtime", choices=sorted(RUNTIMES))
    parser.add_argument("--tier", choices=("pr", "nightly", "release"))
    parser.add_argument("--runtime-closure-sha256")
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    if arguments.output_root is not None:
        required = (
            arguments.manifest,
            arguments.policy,
            arguments.project_id,
            arguments.member_path,
            arguments.archive_sha256,
            arguments.source_sha256,
            arguments.runtime,
            arguments.tier,
        )
        if any(value is None for value in required):
            print("FAIL symbol inventory: project evidence arguments are incomplete", file=sys.stderr)
            return 2
        try:
            written = write_project_evidence(
                input_path=arguments.input,
                manifest_path=arguments.manifest,
                policy_path=arguments.policy,
                output_root=arguments.output_root,
                project_id=arguments.project_id,
                member_path=arguments.member_path,
                archive_sha256=arguments.archive_sha256,
                source_sha256=arguments.source_sha256,
                runtime=arguments.runtime,
                tier=arguments.tier,
                runtime_closure_sha256=arguments.runtime_closure_sha256,
                readelf=arguments.readelf,
                output_limit_bytes=arguments.output_limit_bytes,
                timeout_seconds=arguments.timeout_seconds,
                max_symbols=arguments.max_symbols,
            )
        except (OSError, UnicodeError, json.JSONDecodeError, SymbolInventoryError) as error:
            print(f"FAIL symbol inventory: {error}", file=sys.stderr)
            return 1
        print("PASS symbol inventory: pilot evidence written" if written else "SKIP symbol inventory: project is not a pilot candidate")
        return 0
    if arguments.json is None:
        print("FAIL symbol inventory: --json or --output-root is required", file=sys.stderr)
        return 2
    try:
        symbols = collect_symbol_inventory(
            arguments.input,
            readelf=arguments.readelf,
            output_limit_bytes=arguments.output_limit_bytes,
            timeout_seconds=arguments.timeout_seconds,
            max_symbols=arguments.max_symbols,
        )
    except SymbolInventoryError as error:
        print(f"FAIL symbol inventory: {error.code}: {error}", file=sys.stderr)
        return 1
    document = {"schemaVersion": 1, "symbols": symbols, "selectableFunctionCount": len(symbols)}
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
    if len(encoded.encode("utf-8")) > MAX_SYMBOL_INVENTORY_OUTPUT_BYTES:
        print("FAIL symbol inventory: serialized inventory exceeds its bounded output size", file=sys.stderr)
        return 1
    arguments.json.parent.mkdir(parents=True, exist_ok=True)
    arguments.json.write_text(encoded, encoding="utf-8")
    print(f"PASS symbol inventory: {len(symbols)} selectable functions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
