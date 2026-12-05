#!/usr/bin/env bash
set -euo pipefail

helper="${1:-native/urprotect-runtime/build/native-image-handoff}"
if [[ ! -x "$helper" ]]; then
  echo "native handoff helper is missing or not executable: $helper" >&2
  exit 2
fi
work="$(mktemp -d "${TMPDIR:-/tmp}/urprotect-native-handoff.XXXXXX")"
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
image="$work/target"
image_hash="$(sha256sum "$image" | cut -d' ' -f1)"
rehydration_hash="$(printf 'synthetic rehydration record\n' | sha256sum | cut -d' ' -f1)"
cat >"$work/require-exec-memfd.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define TEST_MFD_EXEC 0x0010U
static int test_mfd_exec_unsupported;

int memfd_create(const char *name, unsigned int flags)
{
    if ((flags & TEST_MFD_EXEC) == 0U) {
        if (getenv("URPROTECT_TEST_REJECT_MFD_EXEC") == NULL && !test_mfd_exec_unsupported) {
            errno = EPERM;
            return -1;
        }
        return (int)syscall(SYS_memfd_create, name, flags);
    }
    if (getenv("URPROTECT_TEST_REJECT_MFD_EXEC") != NULL) {
        test_mfd_exec_unsupported = 1;
        errno = EINVAL;
        return -1;
    }
    int descriptor = (int)syscall(SYS_memfd_create, name, flags);
    if (descriptor < 0 && errno == EINVAL) {
        test_mfd_exec_unsupported = 1;
    }
    return descriptor;
}

int execveat(int dirfd, const char *path, char *const argv[], char *const envp[], int flags)
{
    if (getenv("URPROTECT_TEST_REJECT_ALL_EXECVEAT") != NULL
        || (getenv("URPROTECT_TEST_REJECT_EMPTY_PATH_EXECVEAT") != NULL
            && path[0] == '\0' && (flags & 0x1000) != 0)) {
        errno = EACCES;
        return -1;
    }
    return (int)syscall(SYS_execveat, dirfd, path, argv, envp, flags);
}
C
${CC:-cc} -std=c11 -O2 -fPIC -shared -Wall -Wextra -Werror \
  "$work/require-exec-memfd.c" -o "$work/require-exec-memfd.so"
LD_PRELOAD="$work/require-exec-memfd.so" \
  "$helper" "$image" "$image_hash" "$rehydration_hash" "$work/handoff.json" \
  "$work/target.stdout" "$work/target.stderr" 4096 -- "$work/target" native-handoff-ok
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
assert record["rehydrationRecordSha256"] == hashlib.sha256(b"synthetic rehydration record\n").hexdigest()
assert record["memfdCreateInvoked"] is True and record["memfdCreateErrno"] == 0
assert record["memfdExecFlagRequested"] is True
assert type(record["legacyMemfdFallback"]) is bool
scope = record["memfdNoexecScope"]
assert scope is None or type(scope) is int and scope in (0, 1, 2)
assert record["memfdCreated"] is True
assert record["fchmodStatus"] == "passed"
assert record["fsyncStatus"] == "passed"
assert record["sealsSupported"] is True and record["sealsApplied"] is True
assert record["execveatInvoked"] is True and record["execveatStatus"] == "passed"
assert record["execveatErrno"] == 0
assert record["execveatFallbackInvoked"] is False
assert record["execveatFallbackStatus"] == "not-run"
assert record["execveatFallbackErrno"] is None
assert record["execveatFallbackPath"] is None
assert record["targetStatus"] == 0 and record["targetSignal"] is None
assert (root / "target.stdout").read_bytes() == b"native-handoff-ok\n"
assert (root / "target.stderr").read_bytes() == b""
assert record["stdoutBytes"] == len(b"native-handoff-ok\n")
assert record["stderrBytes"] == 0
assert record["stdoutTruncated"] is False and record["stderrTruncated"] is False
PY

URPROTECT_TEST_REJECT_MFD_EXEC=1 LD_PRELOAD="$work/require-exec-memfd.so" \
  "$helper" "$image" "$image_hash" "$rehydration_hash" "$work/fallback.json" \
  "$work/fallback.stdout" "$work/fallback.stderr" 4096 -- "$work/target" native-handoff-fallback
python3 - "$work" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
record = json.loads((root / "fallback.json").read_text(encoding="utf-8"))
assert record["schemaVersion"] == 3
assert record["status"] == "passed"
assert record["memfdCreateInvoked"] is True and record["memfdCreateErrno"] == 0
assert record["memfdExecFlagRequested"] is True and record["legacyMemfdFallback"] is True
assert record["execveatInvoked"] is True and record["execveatStatus"] == "passed"
assert record["execveatFallbackInvoked"] is False
assert (root / "fallback.stdout").read_bytes() == b"native-handoff-fallback\n"
PY

set +e
URPROTECT_TEST_REJECT_EMPTY_PATH_EXECVEAT=1 LD_PRELOAD="$work/require-exec-memfd.so" \
  "$helper" "$image" "$image_hash" "$rehydration_hash" "$work/proc-fd-fallback.json" \
  "$work/proc-fd-fallback.stdout" "$work/proc-fd-fallback.stderr" 4096 -- "$work/target" native-handoff-proc-fd \
  >"$work/proc-fd-fallback.helper.stdout" 2>"$work/proc-fd-fallback.helper.stderr"
fallback_status=$?
set -e
if [[ "$fallback_status" -ne 0 ]]; then
  echo "descriptor-derived proc-fd fallback returned $fallback_status, expected 0" >&2
  cat "$work/proc-fd-fallback.helper.stderr" >&2
  exit 1
fi
python3 - "$work" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
record = json.loads((root / "proc-fd-fallback.json").read_text(encoding="utf-8"))
assert record["schemaVersion"] == 3
assert record["status"] == "passed"
assert record["execveatStatus"] == "failed"
assert record["execveatErrno"] == 13
assert record["execveatFallbackInvoked"] is True
assert record["execveatFallbackStatus"] == "passed"
assert record["execveatFallbackErrno"] == 0
assert record["execveatFallbackPath"].startswith("/proc/self/fd/")
assert record["loaderId"] == "kernel.execveat-at-empty-path-with-proc-self-fd-fallback"
assert (root / "proc-fd-fallback.stdout").read_bytes() == b"native-handoff-proc-fd\n"
PY

set +e
URPROTECT_TEST_REJECT_ALL_EXECVEAT=1 LD_PRELOAD="$work/require-exec-memfd.so" \
  "$helper" "$image" "$image_hash" "$rehydration_hash" "$work/proc-fd-failure.json" \
  "$work/proc-fd-failure.stdout" "$work/proc-fd-failure.stderr" 4096 -- "$work/target" should-not-run \
  >"$work/proc-fd-failure.helper.stdout" 2>"$work/proc-fd-failure.helper.stderr"
fallback_failure_status=$?
set -e
if [[ "$fallback_failure_status" -ne 67 ]]; then
  echo "denied descriptor-derived fallback returned $fallback_failure_status, expected 67" >&2
  exit 1
fi
python3 - "$work" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
record = json.loads((root / "proc-fd-failure.json").read_text(encoding="utf-8"))
assert record["schemaVersion"] == 3
assert record["status"] == "failed"
assert record["execveatErrno"] == 13
assert record["execveatFallbackInvoked"] is True
assert record["execveatFallbackStatus"] == "failed"
assert record["execveatFallbackErrno"] == 13
assert record["execveatFallbackPath"].startswith("/proc/self/fd/")
assert record["diagnostic"] == "ExecveatFailed"
PY

${CC:-cc} -std=c11 -O2 -Wall -Wextra -Werror \
  -Wl,--dynamic-linker=/urprotect-round11-missing-loader \
  "$work/target.c" -o "$work/missing-loader-target"
readelf -lW "$work/missing-loader-target" | grep -Fq '/urprotect-round11-missing-loader'
missing_image_hash="$(sha256sum "$work/missing-loader-target" | cut -d' ' -f1)"
set +e
LD_PRELOAD="$work/require-exec-memfd.so" "$helper" "$work/missing-loader-target" "$missing_image_hash" "$rehydration_hash" \
  "$work/execveat-failure.json" "$work/execveat-failure.stdout" \
  "$work/execveat-failure.stderr" 4096 -- "$work/missing-loader-target" \
  >"$work/execveat-failure.helper.stdout" 2>"$work/execveat-failure.helper.stderr"
missing_loader_status=$?
set -e
if [[ "$missing_loader_status" -ne 67 ]]; then
  echo "missing-interpreter execveat returned $missing_loader_status, expected 67" >&2
  exit 1
fi
python3 - "$work" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
record = json.loads((root / "execveat-failure.json").read_text(encoding="utf-8"))
assert record["schemaVersion"] == 3
assert record["status"] == "failed"
assert record["diagnostic"] == "ExecveatFailed"
assert record["helperExitCode"] == 67
assert record["memfdCreateInvoked"] is True and record["memfdCreateErrno"] == 0
assert record["execveatInvoked"] is True and record["execveatStatus"] == "failed"
assert record["execveatErrno"] == 2  # ENOENT from the missing PT_INTERP.
assert record["execveatFallbackInvoked"] is False
assert record["execveatFallbackStatus"] == "not-run"
assert record["execveatFallbackErrno"] is None
assert record["execveatFallbackPath"] is None
assert record["loaderId"] == "kernel.execveat-at-empty-path"
assert record["targetStatus"] == 127
assert (root / "execveat-failure.stdout").read_bytes() == b""
assert (root / "execveat-failure.stderr").read_bytes() == b""
PY

set +e
"$helper" "$image" "$(printf '%064d' 0)" "$rehydration_hash" "$work/tamper.json" "$work/tamper.stdout" "$work/tamper.stderr" 4096 -- "$work/target" should-not-run
status=$?
set -e
if [[ "$status" -ne 65 ]]; then
  echo "digest mismatch returned unexpected helper status: $status" >&2
  exit 1
fi
python3 - "$work" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
record = json.loads((root / "tamper.json").read_text(encoding="utf-8"))
assert record["status"] == "failed"
assert record["helperStatus"] == "failed"
assert record["diagnostic"] == "NativeImageDigestMismatch"
assert record["memfdCreated"] is False
assert record["execveatInvoked"] is False
assert (root / "tamper.stdout").read_bytes() == b""
assert (root / "tamper.stderr").read_bytes() == b""
PY

echo "PASS native memfd/execveat handoff helper"
