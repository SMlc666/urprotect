#!/usr/bin/env python3
"""Compute the canonical Protected Image request digest used by UrProtect.Core."""

from __future__ import annotations

import argparse
import hashlib
import re
import struct
import sys


MAXIMUM_SELECTOR_COUNT = 64
MAXIMUM_SELECTOR_BYTES = 256
PASS_IDS = {
    "control-flow-flattening": 0,
    "register-permutation": 1,
}
FUNCTION_ID_PATTERN = re.compile(r"(?P<table>symtab|dynsym):(?P<index>0|[1-9][0-9]*)\Z")


def selector_display(function_id: str) -> str:
    match = FUNCTION_ID_PATTERN.fullmatch(function_id)
    if match is None:
        raise ValueError("selector must be symtab:<decimal-index> or dynsym:<decimal-index>")
    index = int(match.group("index"))
    if index > 0xFFFFFFFF:
        raise ValueError("selector index exceeds the product's UInt32 bound")
    return f"table={match.group('table')}, index={index}"


def request_digest(selectors: list[str], passes: list[str]) -> str:
    if not selectors or len(selectors) > MAXIMUM_SELECTOR_COUNT:
        raise ValueError("selector count must be between 1 and 64")
    if not passes or len(passes) > 2:
        raise ValueError("pass count must be between 1 and 2")

    encoded_selectors: list[bytes] = []
    for selector in selectors:
        if not selector:
            raise ValueError("selectors must be nonempty")
        try:
            encoded = selector.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("selector is not valid strict UTF-8") from exc
        if len(encoded) > MAXIMUM_SELECTOR_BYTES:
            raise ValueError("selector exceeds the 256-byte product bound")
        encoded_selectors.append(encoded)

    try:
        requested_pass_ids = [PASS_IDS[pass_name] for pass_name in passes]
    except KeyError as exc:
        raise ValueError(f"unsupported protection pass: {exc.args[0]}") from exc

    # Mirrors ProtectionPassOrdering.Normalize: canonical order and deduplication.
    ordered_pass_ids = sorted(set(requested_pass_ids))
    payload = bytearray(b"URP-PROTECTION-REQUEST-V1\0")
    payload.extend(struct.pack("<H", len(selectors)))
    for encoded in encoded_selectors:
        payload.extend(struct.pack("<H", len(encoded)))
        payload.extend(encoded)
    payload.append(len(ordered_pass_ids))
    payload.extend(ordered_pass_ids)
    return hashlib.sha256(payload).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selector",
        action="append",
        required=True,
        help="exact CLI function identity, such as dynsym:260",
    )
    parser.add_argument(
        "--pass",
        dest="passes",
        action="append",
        required=True,
        choices=tuple(PASS_IDS),
    )
    args = parser.parse_args()
    try:
        selectors = [selector_display(function_id) for function_id in args.selector]
        print(request_digest(selectors, args.passes))
    except ValueError as exc:
        print(f"request digest error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
