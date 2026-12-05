#!/usr/bin/env bash
set -u -o pipefail

usage() {
  printf 'usage: %s --tier pr|nightly|release --runtime glibc|musl|bionic [--unit UNIT] [--source C_SOURCE | --sample-input ELF --function-id symtab|dynsym:INDEX --expected-source-sha256 SHA256]\n' "$0" >&2
}

tier=''
runtime=''
unit='compat.protection-symbolized-fixture.glibc.outer-execveat'
source_file=''
sample_input=''
function_id=''
expected_source_sha256=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      tier="$2"
      shift 2
      ;;
    --runtime)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      runtime="$2"
      shift 2
      ;;
    --unit)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      unit="$2"
      shift 2
      ;;
    --source)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      source_file="$2"
      shift 2
      ;;
    --sample-input)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      sample_input="$2"
      shift 2
      ;;
    --function-id)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      function_id="$2"
      shift 2
      ;;
    --expected-source-sha256)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      expected_source_sha256="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage
      exit 2
      ;;
  esac
done

case "$tier" in
  pr|nightly|release) ;;
  *) echo "invalid protected-image tier: $tier" >&2; exit 2 ;;
esac
case "$runtime" in
  glibc|musl|bionic) ;;
  *) echo "invalid protected-image runtime: $runtime" >&2; exit 2 ;;
esac
if [[ ! "$unit" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ ]]; then
  echo "invalid protected-image unit: $unit" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "$sample_input" ]]; then
  [[ -z "$source_file" ]] || { echo "--source and --sample-input are mutually exclusive" >&2; exit 2; }
  [[ "$runtime" == glibc ]] || { echo "real-sample function selectors require the glibc runtime" >&2; exit 2; }
  [[ "$function_id" =~ ^(symtab|dynsym):(0|[1-9][0-9]*)$ ]] || { echo "real-sample function selectors require one exact function id" >&2; exit 2; }
  [[ "$expected_source_sha256" =~ ^[0-9a-f]{64}$ ]] || { echo "--expected-source-sha256 must be a lowercase SHA-256 digest" >&2; exit 2; }
  [[ "$sample_input" == /* ]] || { echo "--sample-input must be an absolute runner-temporary path" >&2; exit 2; }
  sample_input="$(realpath -e -- "$sample_input" 2>/dev/null || true)"
  [[ -n "$sample_input" && -f "$sample_input" && ! -L "$sample_input" ]] || { echo "real-sample input must be a regular unchanged ELF file" >&2; exit 2; }
else
  [[ -z "$function_id" && -z "$expected_source_sha256" ]] || { echo "real-sample selector flags require --sample-input" >&2; exit 2; }
  if [[ -z "$source_file" ]]; then
    source_file="$repo_root/fixtures/samples/protection/main.c"
  elif [[ "$source_file" != /* ]]; then
    source_file="$repo_root/$source_file"
  fi
  source_file="$(realpath -e -- "$source_file" 2>/dev/null || true)"
  case "$source_file" in
    "$repo_root/fixtures/samples/"*.c) ;;
    *) echo "source must be a regular fixture C file under fixtures/samples" >&2; exit 2 ;;
  esac
  [[ -f "$source_file" && ! -L "$source_file" ]] || { echo "source fixture is not a regular file" >&2; exit 2; }
fi
artifact_parent="${PROTECTED_IMAGE_ARTIFACT_ROOT:-${repo_root}/.artifacts/protected-image/${tier}/${runtime}}"
artifact_root="${artifact_parent}/${unit}"
work_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/urprotect-protected-image-${tier}-${runtime}-$$"
# Each invocation owns one evidence unit. Remove stale output before starting so a
# retry cannot mistake a previous successful artifact for a failed publication.
rm -rf -- "$artifact_root"
mkdir -p "$artifact_root" "$work_root"

artifact_path="$artifact_root/protected-image.bin"
role_path="$artifact_root/protected-image.json"
manifest_path="$artifact_root/SHA256SUMS"
stage_path="$artifact_root/stage.json"
stdout_path="$artifact_root/stdout.txt"
stderr_path="$artifact_root/stderr.txt"

cleanup() {
  rm -rf -- "$work_root"
}
trap cleanup EXIT

sha256_text() {
  printf '%s' "$1" | sha256sum | cut -d' ' -f1
}

command_digest="$(sha256_text "protect-image|${tier}|${runtime}|${unit}")"
environment_digest="$(env | LC_ALL=C sort | sha256sum | cut -d' ' -f1)"
producer_build=''
if [[ -f "$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll" ]]; then
  producer_build="$(sha256sum "$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll" | cut -d' ' -f1)"
fi
[[ -n "$producer_build" ]] || producer_build="$(sha256_text 'urprotect-cli:unavailable')"
producer_id='gcc-c-protection-fixture'
selector_args=(--function urp_transform_target)
if [[ -n "$sample_input" ]]; then
  producer_id='urprotect-real-sample-function'
  selector_args=(--function-id "$function_id")
fi

write_failure_stage() {
  local reason="$1"
  local source_digest='null'
  if [[ -f "$work_root/input" ]]; then
    source_digest="\"$(sha256sum "$work_root/input" | cut -d' ' -f1)\""
  fi
  python3 - "$stage_path" "$manifest_path" "$unit" "$runtime" "$producer_build" "$command_digest" "$environment_digest" "$source_digest" "$reason" "$producer_id" "$function_id" <<'PY'
import json
import pathlib
import sys

path, manifest, unit, profile, producer, command, environment, source, reason, producer_id, function_id = sys.argv[1:]
document = {
    "schemaVersion": 1,
    "stage": "protected-image-producer",
    "status": "failed",
    "unitId": unit,
    "profile": "outer-execveat" if profile in {"glibc", "musl", "bionic"} else profile,
    "sourceSha256": json.loads(source),
    "requestSha256": None,
    "producerId": producer_id,
    "producerBuildSha256": producer,
    "rehydratorConsumerId": "urprotect.rehydrator.v1",
    "artifactSha256": None,
    "artifactSize": None,
    "commandDigest": command,
    "environmentDigest": environment,
    "artifactPath": "protected-image.bin",
    "rolePath": "protected-image.json",
    "rawEvidenceManifestPath": "SHA256SUMS",
    "transformationStatus": "runner-failed",
    "transformedFunctionCount": 0,
    "selectors": [f"table={function_id.split(':', 1)[0]}, index={function_id.split(':', 1)[1]}"] if function_id else ["name=urp_transform_target"],
    "passes": ["control-flow-flattening"],
    "diagnostics": [{
        "severity": "Error",
        "code": "RunnerFailure",
        "message": reason[:4096],
        "offset": None,
    }],
    "publicationComplete": False,
}
pathlib.Path(path).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

required_commands=(python3 sha256sum sort find)
for required_command in "${required_commands[@]}"; do
  if ! command -v "$required_command" >/dev/null 2>&1; then
    printf 'missing required command: %s\n' "$required_command" >"$stderr_path"
    : >"$stdout_path"
    write_failure_stage "missing required command: $required_command"
    (cd "$artifact_root" && find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum) >"$manifest_path"
    python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
    exit 127
  fi
done

if [[ -n "$sample_input" ]]; then
  cp --preserve=mode -- "$sample_input" "$work_root/input"
  cmp -- "$sample_input" "$work_root/input" || { echo "real-sample input copy differs from the locked member bytes" >&2; exit 1; }
  source_sha256="$(sha256sum "$work_root/input" | cut -d' ' -f1)"
  if [[ "$source_sha256" != "$expected_source_sha256" ]]; then
    : > "$stdout_path"
    : > "$stderr_path"
    write_failure_stage 'real-sample input SHA-256 differs from the locked member'
    (cd "$artifact_root" && find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum) >"$manifest_path"
    python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
    exit 1
  fi
  cp --preserve=mode -- "$work_root/input" "$artifact_root/source-image.bin"
  request_sha256="$(python3 "$repo_root/scripts/compute-protected-image-request-sha256.py" --selector "$function_id" --pass control-flow-flattening)"
  cli_path="$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll"
  if [[ "${URPROTECT_PREBUILT_CLI:-0}" == '1' ]]; then
    [[ -s "$cli_path" ]] || { echo "prebuilt UrProtect CLI is unavailable" >&2; exit 1; }
    producer_command=(dotnet "$cli_path")
  else
    producer_command=(dotnet run --project "$repo_root/src/UrProtect.Cli" --configuration Release --no-restore --)
  fi
  producer_command+=(
    protect-image "$work_root/input"
    --artifact "$artifact_path"
    --role "$role_path"
    --manifest "$manifest_path"
    --stage "$stage_path"
    --unit "$unit"
    --profile outer-execveat
    --producer-id "$producer_id"
    --rehydrator urprotect.rehydrator.v1
    --source-sha256 "$source_sha256"
    --request-sha256 "$request_sha256"
    "${selector_args[@]}"
    --pass control-flow-flattening
    --json -
  )
  set +e
  "${producer_command[@]}" >"$work_root/producer.stdout" 2>"$work_root/producer.stderr"
  producer_status=$?
  set -e
  python3 - "$artifact_root/producer-command.json" "$producer_status" \
    "$(sha256sum "$work_root/producer.stdout" | cut -d' ' -f1)" \
    "$(sha256sum "$work_root/producer.stderr" | cut -d' ' -f1)" "$function_id" <<'PY_COMMAND_RECORD'
import json
import pathlib
import sys
path, status, stdout_sha256, stderr_sha256, function_id = sys.argv[1:]
pathlib.Path(path).write_text(json.dumps({
    "schemaVersion": 1,
    "commandId": "urprotect.protect-image",
    "argvTemplate": [
        "urprotect", "protect-image", "<SOURCE>", "--function-id", function_id,
        "--pass", "control-flow-flattening",
    ],
    "exitStatus": int(status),
    "stdoutSha256": stdout_sha256,
    "stderrSha256": stderr_sha256,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY_COMMAND_RECORD
  : > "$stdout_path"
  : > "$stderr_path"
  if [[ ! -s "$stage_path" ]]; then
    write_failure_stage "protect-image command exited ${producer_status} without a stage record"
  else
    python3 - "$stage_path" <<'PY_SANITIZE_STAGE'
import json
import pathlib
import sys
path = pathlib.Path(sys.argv[1])
document = json.loads(path.read_text(encoding="utf-8"))
for diagnostic in document.get("diagnostics", []):
    if isinstance(diagnostic, dict) and isinstance(diagnostic.get("message"), str):
        diagnostic["message"] = "Protected Image producer reported a sanitized failure."
for function in document.get("functions", []):
    if not isinstance(function, dict):
        continue
    for diagnostic in function.get("diagnostics", []):
        if isinstance(diagnostic, dict) and isinstance(diagnostic.get("message"), str):
            diagnostic["message"] = "Selected function producer reported a sanitized failure."
path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY_SANITIZE_STAGE
  fi
  python3 "$repo_root/scripts/normalize-protected-image-stage.py" "$stage_path" "$role_path" "$manifest_path"
  (
    cd "$artifact_root"
    find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum
  ) >"$manifest_path.tmp" && mv -f "$manifest_path.tmp" "$manifest_path"
  if [[ "$producer_status" -eq 0 ]]; then
    python3 "$repo_root/scripts/check-protected-image-evidence.py" \
      "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit"
    checker_status=$?
  else
    python3 "$repo_root/scripts/check-protected-image-evidence.py" \
      "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
    checker_status=$?
  fi
  rm -rf -- "$work_root"
  trap - EXIT
  if [[ "$producer_status" -ne 0 ]]; then
    exit "$producer_status"
  fi
  exit "$checker_status"
fi

cc=()
if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
  cc=(aarch64-linux-gnu-gcc)
elif command -v gcc >/dev/null 2>&1; then
  cc=(gcc)
else
  printf 'no AArch64 C compiler is available\n' >"$stderr_path"
  : >"$stdout_path"
  write_failure_stage 'no AArch64 C compiler is available'
  (cd "$artifact_root" && find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum) >"$manifest_path"
  python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
  exit 127
fi

mkdir -p "$work_root/build"
if ! "${cc[@]}" -std=c11 -O0 -g0 -fPIE -pie -Wl,--build-id=none \
    "$source_file" \
    "$repo_root/fixtures/samples/protection/target.S" \
    -o "$work_root/build/original" >"$work_root/compile.stdout" 2>"$work_root/compile.stderr"; then
  cp "$work_root/compile.stdout" "$stdout_path"
  cp "$work_root/compile.stderr" "$stderr_path"
  write_failure_stage 'frozen protection fixture compilation failed'
  (cd "$artifact_root" && find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum) >"$manifest_path"
  python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
  exit 1
fi

python3 - "$work_root/build/original" "$work_root/input" >"$work_root/fixture.stdout" 2>"$work_root/fixture.stderr" <<'PY'
from pathlib import Path
import struct
import sys

source = bytearray(Path(sys.argv[1]).read_bytes())
phoff = struct.unpack_from('<Q', source, 32)[0]
entry_size = struct.unpack_from('<H', source, 54)[0]
count = struct.unpack_from('<H', source, 56)[0]
for index in range(count):
    offset = phoff + index * entry_size
    if struct.unpack_from('<I', source, offset)[0] == 0x6474E552:
        struct.pack_into('<I', source, offset, 0)
        Path(sys.argv[2]).write_bytes(source)
        break
else:
    raise SystemExit('the frozen fixture has no GNU_RELRO entry to convert to PT_NULL')
PY
if [[ -s "$work_root/input" ]]; then
  cp "$work_root/input" "$artifact_root/source-image.bin"
fi
if [[ ! -s "$work_root/input" ]]; then
  cp "$work_root/fixture.stdout" "$stdout_path"
  cp "$work_root/fixture.stderr" "$stderr_path"
  write_failure_stage 'frozen protection fixture did not produce an input image'
  (cd "$artifact_root" && find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum) >"$manifest_path"
  python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
  exit 1
fi

source_sha256="$(sha256sum "$work_root/input" | cut -d' ' -f1)"
# Concurrent corpus workers share read-only CLI binaries. Avoid dotnet run's
# implicit build (and potential writes to bin/obj) after the one-time job build.
if [[ "${URPROTECT_PREBUILT_CLI:-0}" == '1' ]]; then
  cli_path="$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll"
  [[ -s "$cli_path" ]] || { echo "prebuilt UrProtect CLI is unavailable" >&2; exit 1; }
  producer_command=(dotnet "$cli_path")
else
  producer_command=(dotnet run --project "$repo_root/src/UrProtect.Cli" --configuration Release --no-restore --)
fi
producer_command+=(
  protect-image "$work_root/input"
  --artifact "$artifact_path"
  --role "$role_path"
  --manifest "$manifest_path"
  --stage "$stage_path"
  --unit "$unit"
  --profile outer-execveat
  --producer-id gcc-c-protection-fixture
  --rehydrator urprotect.rehydrator.v1
  --source-sha256 "$source_sha256"
  --function urp_transform_target
  --pass control-flow-flattening
  --json -
)

set +e
"${producer_command[@]}" >"$stdout_path" 2>"$stderr_path"
producer_status=$?
set -e

if [[ ! -s "$stage_path" ]]; then
  write_failure_stage "protect-image command exited ${producer_status} without a stage record"
fi

python3 "$repo_root/scripts/normalize-protected-image-stage.py" "$stage_path" "$role_path" "$manifest_path"

# The CLI's publisher atomically writes artifact, role, stage, and the initial
# producer manifest. Add the retained command streams and close the evidence tree
# after the process has stopped writing them.
(
  cd "$artifact_root"
  find . -type f ! -name 'SHA256SUMS*' -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum
) >"$manifest_path.tmp" && mv -f "$manifest_path.tmp" "$manifest_path"

if [[ "$producer_status" -eq 0 ]]; then
  python3 "$repo_root/scripts/check-protected-image-evidence.py" \
    "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit"
  checker_status=$?
else
  python3 "$repo_root/scripts/check-protected-image-evidence.py" \
    "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure
  checker_status=$?
fi

rm -rf -- "$work_root"
trap - EXIT
if [[ "$producer_status" -ne 0 ]]; then
  exit "$producer_status"
fi
exit "$checker_status"
