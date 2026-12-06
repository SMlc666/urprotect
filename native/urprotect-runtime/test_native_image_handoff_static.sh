#!/usr/bin/env bash
set -euo pipefail

helper="${1:-native/urprotect-runtime/build/native-image-handoff-static}"
if [[ ! -x "$helper" ]]; then
  echo "static native handoff helper is missing or not executable: $helper" >&2
  exit 2
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/urprotect-native-handoff-static.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

cat >"$work/target.c" <<'C'
#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc != 2) {
        return 9;
    }
    (void)puts(argv[1]);
    return 0;
}
C
${CC:-cc} -std=c11 -O2 -Wall -Wextra -Werror "$work/target.c" -o "$work/target"
image_hash="$(sha256sum "$work/target" | cut -d' ' -f1)"
rehydration_hash="$(printf 'synthetic rehydration record\n' | sha256sum | cut -d' ' -f1)"

env -u LD_LIBRARY_PATH -u LD_PRELOAD -u LD_AUDIT \
  "$helper" "$work/target" "$image_hash" "$rehydration_hash" \
  "$work/handoff.json" "$work/target.stdout" "$work/target.stderr" 4096 \
  -- "$work/target" native-handoff-static-ok

python3 - "$work" <<'PY'
import hashlib
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
record = json.loads((root / "handoff.json").read_text(encoding="utf-8"))
assert record["schemaVersion"] == 3
assert record["stage"] == "native-handoff"
assert record["status"] == "passed"
assert record["helperStatus"] == "passed"
assert record["helperExitCode"] == 0
assert record["rehydrationRecordSha256"] == hashlib.sha256(
    b"synthetic rehydration record\n"
).hexdigest()
assert record["memfdCreateInvoked"] is True
assert record["memfdCreated"] is True
assert record["fchmodStatus"] == "passed"
assert record["fsyncStatus"] == "passed"
assert record["sealsSupported"] is True and record["sealsApplied"] is True
assert record["execveatInvoked"] is True and record["execveatStatus"] == "passed"
assert record["targetStatus"] == 0 and record["targetSignal"] is None
assert (root / "target.stdout").read_bytes() == b"native-handoff-static-ok\n"
assert (root / "target.stderr").read_bytes() == b""
assert record["stdoutBytes"] == len(b"native-handoff-static-ok\n")
assert record["stderrBytes"] == 0
assert record["stdoutTruncated"] is False and record["stderrTruncated"] is False
PY
