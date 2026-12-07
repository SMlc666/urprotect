#!/usr/bin/env bash
set -u -o pipefail

usage() {
  printf 'usage: %s --tier pr|nightly|release --runtime glibc [--profile outer-execveat|host-context-entry] [--unit UNIT] [--source C_SOURCE | --real-sample-input ELF --function-id symtab|dynsym:INDEX --runtime-root ROOT --baseline-argv-json JSON --source-sha256 SHA256]\n' "$0" >&2
}

tier=''
runtime=''
profile='outer-execveat'
unit=''
unit_set=0
source_file=''
real_sample_input=''
real_sample_function_id=''
runtime_root_arg=''
baseline_argv_json=''
expected_source_sha256=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      tier="$2"; shift 2 ;;
    --runtime)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      runtime="$2"; shift 2 ;;
    --profile)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      profile="$2"; shift 2 ;;
    --unit)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      unit="$2"; unit_set=1; shift 2 ;;
    --source)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      source_file="$2"; shift 2 ;;
    --real-sample-input)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      real_sample_input="$2"; shift 2 ;;
    --function-id)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      real_sample_function_id="$2"; shift 2 ;;
    --runtime-root)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      runtime_root_arg="$2"; shift 2 ;;
    --baseline-argv-json)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      baseline_argv_json="$2"; shift 2 ;;
    --source-sha256)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      expected_source_sha256="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done
case "$tier" in pr|nightly|release) ;; *) echo "invalid rehydration tier: $tier" >&2; exit 2 ;; esac
case "$runtime" in glibc) ;; *) echo "the frozen rehydration vertical slice requires glibc" >&2; exit 2 ;; esac
case "$profile" in outer-execveat|host-context-entry) ;; *) echo "invalid rehydration profile: $profile" >&2; exit 2 ;; esac
if [[ -n "$real_sample_input" ]]; then
  [[ -z "$source_file" && "$runtime" == glibc && "$profile" == outer-execveat ]] || { echo "real-sample rehydration requires glibc outer-execveat and no fixture source" >&2; exit 2; }
  [[ "$unit" =~ ^real-sample\.[A-Za-z0-9][A-Za-z0-9._:-]{0,100}$ ]] || { echo "real-sample rehydration unit is invalid" >&2; exit 2; }
  [[ "$real_sample_function_id" =~ ^(symtab|dynsym):(0|[1-9][0-9]*)$ ]] || { echo "real-sample rehydration requires one exact function id" >&2; exit 2; }
  [[ "$runtime_root_arg" == /* && -d "$runtime_root_arg" && ! -L "$runtime_root_arg" ]] || { echo "real-sample runtime root is missing or unsafe" >&2; exit 2; }
  [[ "$expected_source_sha256" =~ ^[0-9a-f]{64}$ ]] || { echo "real-sample source hash is invalid" >&2; exit 2; }
  [[ "$real_sample_input" == /* ]] || { echo "real-sample input must be an absolute path" >&2; exit 2; }
  real_sample_input="$(realpath -e -- "$real_sample_input" 2>/dev/null || true)"
  [[ -n "$real_sample_input" && -f "$real_sample_input" && ! -L "$real_sample_input" ]] || { echo "real-sample input must be a regular unchanged ELF" >&2; exit 2; }
  [[ "$baseline_argv_json" == \[*\] ]] || { echo "baseline command JSON must be an array" >&2; exit 2; }
elif [[ -n "$real_sample_function_id" || -n "$runtime_root_arg" || -n "$baseline_argv_json" || -n "$expected_source_sha256" ]]; then
  echo "real-sample rehydration flags require --real-sample-input" >&2
  exit 2
fi
isolation_checker_mode_args=()
if [[ -n "$real_sample_input" ]]; then
  isolation_checker_mode_args+=(--require-isolation-mode root)
fi
if [[ "$unit_set" -eq 0 ]]; then
  if [[ "$profile" == 'host-context-entry' ]]; then
    unit='compat.protection-host-context-fixture.glibc.host-context-entry'
  else
    unit='compat.protection-symbolized-fixture.glibc.outer-execveat'
  fi
fi
if [[ "$profile" == 'host-context-entry' ]]; then
  host_args=(--tier "$tier" --runtime "$runtime" --unit "$unit")
  if [[ -n "$source_file" ]]; then host_args+=(--source "$source_file"); fi
  exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run-host-context-rehydration-e2e.sh" "${host_args[@]}"
fi
if [[ ! "$unit" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ ]]; then
  echo "invalid rehydration unit: $unit" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "$real_sample_input" ]]; then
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
artifact_root="${PROTECTED_IMAGE_ARTIFACT_ROOT:-${repo_root}/.artifacts/protected-image/${tier}/${runtime}/${unit}}"
work_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/urprotect-rehydration-${tier}-${runtime}-$$"
mkdir -p "$artifact_root" "$work_root"

source_path="$artifact_root/source-image.bin"
protected_path="$artifact_root/protected-image.bin"
role_path="$artifact_root/protected-image.json"
producer_stage="$artifact_root/stage.json"
native_path="$artifact_root/native-image.bin"
native_role_path="$artifact_root/native-image.json"
rehydration_path="$artifact_root/rehydration.json"
handoff_path="$artifact_root/handoff.json"
target_loader_path="$artifact_root/target-loader.json"
behavior_path="$artifact_root/behavioral-oracle.json"
producer_parent="$(dirname "$artifact_root")"

retain_isolation_helper_diagnostic() {
  local side="$1"
  local result_path="$2"
  local wrapper_stdout_path="$3"
  local wrapper_stderr_path="$4"
  local isolation_stdout_path="$5"
  local isolation_stderr_path="$6"
  python3 "$repo_root/scripts/rehydration-isolation-diagnostics.py" \
    --root "$artifact_root" --side "$side" --result "$result_path" \
    --wrapper-stdout "$wrapper_stdout_path" --wrapper-stderr "$wrapper_stderr_path" \
    --isolation-stdout "$isolation_stdout_path" --isolation-stderr "$isolation_stderr_path"
}

retain_handoff_process_failure() {
  local result_path="$1"
  local isolation_stdout_path="$2"
  local isolation_stderr_path="$3"
  python3 "$repo_root/scripts/rehydration-isolation-diagnostics.py" \
    --root "$artifact_root" --side handoff --retain-handoff-process-failure \
    --result "$result_path" \
    --wrapper-stdout "$work_root/handoff.stdout" --wrapper-stderr "$work_root/handoff.stderr" \
    --isolation-stdout "$isolation_stdout_path" --isolation-stderr "$isolation_stderr_path"
}

close_manifest() {
  (
    cd "$artifact_root"
    find . -type f ! -name 'SHA256SUMS' ! -name 'SHA256SUMS.tmp' -printf '%P\n' \
      | LC_ALL=C sort \
      | while IFS= read -r path; do sha256sum "$path"; done
  ) >"$artifact_root/SHA256SUMS.tmp" && mv -f "$artifact_root/SHA256SUMS.tmp" "$artifact_root/SHA256SUMS"
}

real_sample_sanitize() {
  [[ -n "$real_sample_input" ]] || return 0
  rm -f -- "$source_path"
  for stream_path in \
    "$artifact_root/stdout.txt" "$artifact_root/stderr.txt" \
    "$artifact_root/baseline.stdout" "$artifact_root/baseline.stderr" \
    "$artifact_root/target.stdout" "$artifact_root/target.stderr" \
    "$artifact_root/handoff.stdout" "$artifact_root/handoff.stderr" \
    "$artifact_root/handoff-build.stdout" "$artifact_root/handoff-build.stderr" \
    "$artifact_root/rehydration-command.stdout" "$artifact_root/rehydration-command.stderr" \
    "$artifact_root/rehydration-run.stdout" "$artifact_root/rehydration-run.stderr" \
    "$artifact_root/negative-command.stdout" "$artifact_root/negative-command.stderr" \
    "$artifact_root/producer-check.stderr"; do
    [[ ! -e "$stream_path" ]] || : > "$stream_path"
  done
  close_manifest
}

cleanup_rehydration_runner() {
  local cleanup_status=$?
  trap - EXIT
  if [[ -n "$real_sample_input" ]]; then
    real_sample_sanitize || cleanup_status=2
  fi
  rm -rf -- "$work_root"
  exit "$cleanup_status"
}
trap cleanup_rehydration_runner EXIT

# The rehydration runner owns a clean unit tree and regenerates the producer
# evidence so it can be executed independently of the preceding CI step.
rm -rf -- "$artifact_root"
mkdir -p "$artifact_root"
set +e
if [[ -n "$real_sample_input" ]]; then
  PROTECTED_IMAGE_ARTIFACT_ROOT="$producer_parent" \
    "$repo_root/scripts/run-protected-image-e2e.sh" \
    --tier "$tier" --runtime "$runtime" --unit "$unit" \
    --sample-input "$real_sample_input" --function-id "$real_sample_function_id" \
    --expected-source-sha256 "$expected_source_sha256" \
    >"$work_root/producer-run.stdout" 2>"$work_root/producer-run.stderr"
else
  PROTECTED_IMAGE_ARTIFACT_ROOT="$producer_parent" \
    "$repo_root/scripts/run-protected-image-e2e.sh" \
    --tier "$tier" --runtime "$runtime" --unit "$unit" --source "$source_file" \
    >"$work_root/producer-run.stdout" 2>"$work_root/producer-run.stderr"
fi
producer_runner_status=$?
set -e
isolation_dropper=''
if [[ -n "$real_sample_input" ]]; then
  isolation_dropper_source="$repo_root/scripts/isolation-dropper.c"
  isolation_dropper_dir="$work_root/isolation-dropper"
  isolation_dropper="$isolation_dropper_dir/urp-dropper"
  mkdir -p "$isolation_dropper_dir"
  chmod 711 "$work_root"
  chmod 755 "$isolation_dropper_dir"
  if ! command -v musl-gcc >/dev/null 2>&1; then
    echo 'real-sample rehydration requires musl-gcc for the launch-boundary dropper' >&2
    exit 2
  fi
  if ! musl-gcc -static -O2 -s "$isolation_dropper_source" -o "$isolation_dropper"; then
    echo 'could not build the real-sample launch-boundary dropper' >&2
    exit 2
  fi
  chmod 755 "$isolation_dropper"
fi
rm -f -- "$native_path" "$native_role_path" "$rehydration_path" "$handoff_path" \
  "$target_loader_path" "$behavior_path" "$artifact_root/behavior-comparison.json" \
  "$artifact_root/baseline.stdout" "$artifact_root/baseline.stderr" "$artifact_root/baseline.status" \
  "$artifact_root/target.stdout" "$artifact_root/target.stderr" "$artifact_root/handoff.stdout" \
  "$artifact_root/handoff.stderr" "$artifact_root/rehydration-command.stdout" \
  "$artifact_root/rehydration-command.stderr" "$artifact_root/rehydration-run.stdout" \
  "$artifact_root/rehydration-run.stderr" "$artifact_root/benchmark.json" \
  "$artifact_root/producer-check.stderr"

sha256_file() { sha256sum "$1" | cut -d' ' -f1; }
write_initial_environment() {
  python3 - "$artifact_root/environment.json" "$tier" "$runtime" "$unit" <<'PY'
import json
import os
import pathlib
import platform
import sys
path, tier, runtime, unit = sys.argv[1:]
document = {
    "schemaVersion": 1,
    "kind": "rehydration-environment",
    "tier": tier,
    "runtime": runtime,
    "unitId": unit,
    "architecture": platform.machine(),
    "kernel": platform.release(),
    "pageSize": os.sysconf("SC_PAGESIZE"),
    "strictLoader": "kernel.execveat-at-empty-path-with-descriptor-derived-proc-self-fd-eacces-fallback",
}
pathlib.Path(path).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}
write_failure_records() {
  local stage="$1"
  local reason="$2"
  python3 - "$artifact_root" "$stage" "$reason" "$unit" <<'PY'
import hashlib
import json
import pathlib
import sys
root, stage, reason, unit = sys.argv[1:]
root = pathlib.Path(root)
producer = {}
try:
    producer = json.loads((root / "stage.json").read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError):
    pass
source = producer.get("sourceSha256")
request = producer.get("requestSha256")
producer_id = producer.get("producerId", "gcc-c-protection-fixture")
producer_build = producer.get("producerBuildSha256") or hashlib.sha256(b"missing-producer-build").hexdigest()
consumer = producer.get("rehydratorConsumerId", "urprotect.rehydrator.v1")
protected_path = root / "protected-image.bin"
protected_hash = hashlib.sha256(protected_path.read_bytes()).hexdigest() if protected_path.is_file() else None
protected_size = protected_path.stat().st_size if protected_path.is_file() else None
record = {
    "schemaVersion": 1,
    "stage": "rehydration",
    "status": "failed",
    "unitId": unit,
    "profile": "outer-execveat",
    "abiId": "urprotect.protected-image.v1",
    "abiVersion": 1,
    "architecture": "AArch64",
    "sourceSha256": source,
    "requestSha256": request,
    "protectedImageSha256": protected_hash,
    "protectedImageSize": protected_size,
    "nativeImageSha256": None,
    "nativeImageSize": None,
    "producerId": producer_id,
    "producerBuildSha256": producer_build,
    "consumerId": consumer,
    "consumerBuildSha256": hashlib.sha256(b"rehydrator-not-started").hexdigest(),
    "layoutStrategy": "generic-elf-layout-v1",
    "handoffRecordPath": "handoff.json",
    "rawEvidenceManifestPath": "SHA256SUMS",
    "materializationStatus": "failed",
    "durationMilliseconds": 0,
    "cpuMilliseconds": None,
    "workingSetBytes": None,
    "firstFailureStage": stage,
    "diagnostics": [{
        "severity": "Error",
        "code": "UpstreamStageFailed" if stage != "rehydration" else "RehydrationRunnerFailure",
        "message": reason[:4096],
        "offset": None,
    }],
}
if not (root / "rehydration.json").is_file():
    (root / "rehydration.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if not (root / "handoff.json").is_file():
    process_diagnostic = {}
    try:
        process_diagnostic = json.loads((root / "handoff-process-diagnostic.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    process_observed = (
        isinstance(process_diagnostic, dict)
        and process_diagnostic.get("kind") == "native-handoff-process-diagnostic"
    )
    (root / "handoff.json").write_text(json.dumps({
    "schemaVersion": 1, "stage": "native-handoff", "status": "failed",
    "helperStatus": "not-observed" if process_observed else "not-run", "helperExitCode": None,
    "nativeImageSha256": None,
    "rehydrationRecordSha256": hashlib.sha256((root / "rehydration.json").read_bytes()).hexdigest(),
    "loaderId": None if process_observed else "kernel.execveat-at-empty-path",
    "memfdCreated": None if process_observed else False,
    "fchmodStatus": "not-observed" if process_observed else "not-run",
    "fsyncStatus": "not-observed" if process_observed else "not-run",
    "sealsSupported": None if process_observed else False,
    "sealsApplied": None if process_observed else False,
    "execveatInvoked": None if process_observed else False,
    "execveatStatus": "not-observed" if process_observed else "not-run",
    "targetStatus": None, "targetSignal": None,
    "stdoutBytes": None if process_observed else 0,
    "stderrBytes": None if process_observed else 0,
    "stdoutTruncated": None if process_observed else False,
    "stderrTruncated": None if process_observed else False,
    "targetDurationNanoseconds": None if process_observed else 0, "maxRssBytes": None,
    "firstFailureStage": stage, "diagnostic": reason[:256],
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if not (root / "target-loader.json").is_file():
    (root / "target-loader.json").write_text(json.dumps({
    "schemaVersion": 1, "stage": "target-loader", "status": "failed",
    "loaderId": "kernel.execveat-at-empty-path", "nativeImageSha256": None,
    "evidenceSha256": None, "targetStatus": None, "targetSignal": None,
    "firstFailureStage": stage,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if not (root / "behavioral-oracle.json").is_file():
    (root / "behavioral-oracle.json").write_text(json.dumps({
    "schemaVersion": 1, "stage": "behavioral-oracle", "status": "failed",
    "oracleId": "fixture.process-oracle.v1", "sourceSha256": source,
    "nativeImageSha256": None, "comparisonSha256": None,
    "firstFailureStage": stage,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
for stream_name in ("baseline.stdout", "baseline.stderr", "target.stdout", "target.stderr"):
    if not (root / stream_name).exists():
        (root / stream_name).write_bytes(b"")
if not (root / "benchmark.json").is_file():
    (root / "benchmark.json").write_text(json.dumps({
    "schemaVersion": 1, "unitId": unit, "rehydrationCpuMilliseconds": None,
    "rehydrationDurationMilliseconds": None, "producerEmissionDurationMilliseconds": None,
    "nativeImageSize": None, "handoffDurationNanoseconds": None,
    "maxRssBytes": None, "targetStatus": None, "firstFailureStage": stage,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}
write_real_sample_replay() {
  local path="$1" command_id="$2" argv_json="$3" status="$4" stdout_file="$5" stderr_file="$6"
  [[ -n "$real_sample_input" ]] || return 0
  local stdout_hash stderr_hash
  stdout_hash="$(sha256sum "$stdout_file" | cut -d' ' -f1)"
  stderr_hash="$(sha256sum "$stderr_file" | cut -d' ' -f1)"
  python3 - "$path" "$command_id" "$argv_json" "$status" "$stdout_hash" "$stderr_hash" <<'PY_REPLAY_RECORD'
import json
import pathlib
import sys
path, command_id, argv_json, status, stdout_sha256, stderr_sha256 = sys.argv[1:]
argv = json.loads(argv_json)
if not isinstance(argv, list) or any(not isinstance(value, str) for value in argv):
    raise SystemExit("real-sample replay argv is malformed")
pathlib.Path(path).write_text(json.dumps({
    "schemaVersion": 1,
    "commandId": command_id,
    "argvTemplate": argv,
    "exitStatus": int(status) % 256,
    "stdoutSha256": stdout_sha256,
    "stderrSha256": stderr_sha256,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY_REPLAY_RECORD
}

failure_stage=''
failure_reason=''
producer_check_status=0
if [[ ! -s "$producer_stage" || ! -s "$role_path" || ! -s "$protected_path" || ! -s "$source_path" ]]; then
  failure_stage='protected-image-producer'
  failure_reason='passed producer evidence and retained source image are required before rehydration'
else
  producer_status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"])' "$producer_stage")"
  set +e
  if [[ "$producer_status" == 'passed' ]]; then
    python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" \
      --tier "$tier" --runtime "$runtime" --unit "$unit" \
      >/dev/null 2>"$work_root/producer-check.stderr"
  else
    python3 "$repo_root/scripts/check-protected-image-evidence.py" "$artifact_root" \
      --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure \
      >/dev/null 2>"$work_root/producer-check.stderr"
  fi
  producer_check_status=$?
  set -e
  if [[ "$producer_check_status" -ne 0 ]]; then
    failure_stage='protected-image-producer'
    failure_reason="producer evidence checker returned ${producer_check_status}"
  else
    if [[ "$producer_status" != 'passed' ]]; then
      failure_stage='protected-image-producer'
      failure_reason='producer stage did not pass'
    fi
  fi
fi
write_initial_environment

cli="$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll"
core="$repo_root/src/UrProtect.Core/bin/Release/net8.0/UrProtect.Core.dll"
if [[ -z "$failure_stage" && ( ! -s "$cli" || ! -s "$core" ) ]]; then
  failure_stage='rehydration'
  failure_reason='the built managed rehydrator assemblies are missing'
fi

if [[ -z "$failure_stage" ]]; then
  mapfile -t role_values < <(python3 - "$role_path" <<'PY'
import json
import sys
role = json.load(open(sys.argv[1], encoding="utf-8"))
for field in ("unitId", "profile", "sourceSha256", "requestSha256", "producerId", "producerBuildSha256", "rehydratorConsumerId"):
    value = role.get(field)
    if not isinstance(value, str) or not value:
        raise SystemExit("role has a missing " + field)
    print(value)
PY
)
  if [[ "${#role_values[@]}" -ne 7 ]]; then
    failure_stage='protected-image-producer'
    failure_reason='producer role record is missing a required binding'
  else
    role_unit="${role_values[0]}"
    profile="${role_values[1]}"
    source_hash="${role_values[2]}"
    request_hash="${role_values[3]}"
    producer_id="${role_values[4]}"
    producer_build="${role_values[5]}"
    consumer_id="${role_values[6]}"
    consumer_build="$(sha256_file "$core")"
    artifact_hash="$(sha256_file "$protected_path")"
    if [[ "$role_unit" != "$unit" || "$profile" != 'outer-execveat' ]]; then
      failure_stage='protected-image-producer'
      failure_reason='producer unit or profile does not match the frozen vertical slice'
    elif [[ "$(sha256_file "$source_path")" != "$source_hash" ]]; then
      failure_stage='protected-image-producer'
      failure_reason='retained Source Image hash differs from the producer binding'
    elif [[ "$artifact_hash" != "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifactSha256"])' "$role_path")" ]]; then
      failure_stage='protected-image-producer'
      failure_reason='Protected Image artifact hash differs from its producer role'
    else
      rehydrate_command=(
        dotnet "$cli" rehydrate-image "$source_path"
        --artifact "$protected_path"
        --native-image "$native_path"
        --role "$native_role_path"
        --record "$rehydration_path"
        --unit "$unit"
        --profile "$profile"
        --source-sha256 "$source_hash"
        --request-sha256 "$request_hash"
        --producer-id "$producer_id"
        --producer-build-sha256 "$producer_build"
        --consumer-id "$consumer_id"
        --consumer-build-sha256 "$consumer_build"
        --json -
      )
      rehydration_stdout="$artifact_root/rehydration-command.stdout"
      rehydration_stderr="$artifact_root/rehydration-command.stderr"
      if [[ -n "$real_sample_input" ]]; then
        rehydration_stdout="$work_root/rehydration-command.stdout"
        rehydration_stderr="$work_root/rehydration-command.stderr"
        : > "$artifact_root/rehydration-command.stdout"
        : > "$artifact_root/rehydration-command.stderr"
      fi
      set +e
      "${rehydrate_command[@]}" >"$rehydration_stdout" 2>"$rehydration_stderr"
      rehydration_status=$?
      set -e
      if [[ "$rehydration_status" -ne 0 || ! -s "$rehydration_path" ]]; then
        failure_stage='rehydration'
        failure_reason="managed rehydration failed with status ${rehydration_status}"
      fi
      if [[ -n "$real_sample_input" ]]; then
        write_real_sample_replay "$artifact_root/rehydration-command.json" \
          urprotect.rehydrate-image \
          '["urprotect","rehydrate-image","<SOURCE>","--artifact","<PROTECTED>","--unit","real-sample.gnu-bash"]' \
          "$rehydration_status" "$rehydration_stdout" "$rehydration_stderr"
      fi
    fi
  fi
fi

if [[ -n "$failure_stage" ]]; then
  rm -f -- "$native_path" "$native_role_path"
  write_failure_records "$failure_stage" "$failure_reason"
  if [[ -n "$real_sample_input" ]]; then
    : >"$artifact_root/rehydration-run.stderr"
  else
    printf '%s\n' "$failure_reason" >"$artifact_root/rehydration-run.stderr"
  fi
  : >"$artifact_root/rehydration-run.stdout"
  close_manifest
  set +e
  python3 "$repo_root/scripts/check-rehydration-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure "${isolation_checker_mode_args[@]}" >/dev/null
  strict_checker_status=$?
  set -e
  if [[ -n "$real_sample_input" ]]; then
    real_sample_sanitize
    set +e
    python3 "$repo_root/scripts/check-rehydration-evidence.py" "$artifact_root" \
      --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure \
      --sanitized-real-sample --source-sha256 "$expected_source_sha256" \
      "${isolation_checker_mode_args[@]}" >/dev/null
    sanitized_checker_status=$?
    set -e
    if [[ "$strict_checker_status" -ne 0 || "$sanitized_checker_status" -ne 0 ]]; then
      echo "rehydration failure evidence checker rejected the retained tree" >&2
      exit 2
    fi
  elif [[ "$strict_checker_status" -ne 0 ]]; then
    echo "rehydration failure evidence checker rejected the retained tree" >&2
    exit 2
  fi
  echo "rehydration first failure: ${failure_stage}: ${failure_reason}" >&2
  exit 1
fi
negative_artifact="$work_root/negative-protected-image.bin"
negative_native="$artifact_root/negative-native-image.bin"
negative_role="$artifact_root/negative-native-image.json"
negative_record="$artifact_root/negative-rehydration.json"
negative_command_stdout="$artifact_root/negative-command.stdout"
negative_command_stderr="$artifact_root/negative-command.stderr"
if [[ -n "$real_sample_input" ]]; then
  negative_command_stdout="$work_root/negative-command.stdout"
  negative_command_stderr="$work_root/negative-command.stderr"
  : > "$artifact_root/negative-command.stdout"
  : > "$artifact_root/negative-command.stderr"
fi
cp "$protected_path" "$negative_artifact"
python3 - "$negative_artifact" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[-1] ^= 1
path.write_bytes(data)
PY
set +e
dotnet "$cli" rehydrate-image "$source_path" \
  --artifact "$negative_artifact" \
  --native-image "$negative_native" \
  --role "$negative_role" \
  --record "$negative_record" \
  --unit "$unit" --profile "$profile" \
  --source-sha256 "$source_hash" --request-sha256 "$request_hash" \
  --producer-id "$producer_id" --producer-build-sha256 "$producer_build" \
  --consumer-id "$consumer_id" --consumer-build-sha256 "$consumer_build" \
  --json - >"$negative_command_stdout" 2>"$negative_command_stderr"
negative_status=$?
set -e
negative_native_published=false
negative_loader_invoked=false
if [[ -s "$negative_native" || -s "$negative_role" || "$negative_status" -eq 0 ]]; then
  rm -f -- "$negative_native" "$negative_role"
  negative_rollback_status='failed'
  negative_failure_class='tampered-protected-image-was-accepted'
else
  negative_rollback_status='passed'
  negative_failure_class='ProtectedImageIntegrityMismatch'
fi
python3 - "$artifact_root/negative-rollback.json" "$unit" "$negative_rollback_status" "$negative_failure_class" <<'PY'
import json
import pathlib
import sys
path, unit, rollback, failure_class = sys.argv[1:]
document = {
    "schemaVersion": 1,
    "kind": "strict-chain-negative-witness",
    "status": "passed" if rollback == "passed" else "failed",
    "unitId": unit,
    "stage": "rehydration",
    "failureClass": failure_class,
    "rollbackStatus": rollback,
    "nativeImagePublished": False,
    "loaderInvoked": False,
    "loaderMarkerObserved": False,
    "artifactPath": "negative-protected-image.bin",
    "nativeImagePath": "negative-native-image.bin",
    "loaderMarkerPath": "target.stdout"
}
pathlib.Path(path).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

if [[ -n "$real_sample_input" ]]; then
  python3 - "$baseline_argv_json" >"$work_root/baseline-argv.nul" <<'PY_BASELINE_ARGV'
import json
import sys
import os
try:
    value = json.loads(sys.argv[1])
except json.JSONDecodeError as error:
    raise SystemExit(f"invalid baseline command JSON: {error.msg}")
if not isinstance(value, list) or not value or len(value) > 32 or any(
    not isinstance(item, str) or not item or "\x00" in item or "\n" in item for item in value
):
    raise SystemExit("baseline command JSON is outside its bounded argv form")
for item in value:
    sys.stdout.buffer.write(item.encode("utf-8") + b"\0")
PY_BASELINE_ARGV
  mapfile -d '' -t baseline_argv <"$work_root/baseline-argv.nul"
  [[ "${#baseline_argv[@]}" -gt 0 && "${#baseline_argv[@]}" -le 32 ]] || { echo "baseline command JSON produced an invalid argv" >&2; exit 2; }
  baseline_argv0="${baseline_argv[0]}"
  baseline_exec_argv=("${baseline_argv[@]}")
  baseline_runtime_root=''
  baseline_runtime_container='/tmp/urp-baseline-runtime'
  baseline_runtime_bind_args=()
  baseline_library_path_args=()
  if [[ "${baseline_argv[0]}" == "$real_sample_input" ]]; then
    baseline_runtime_root="$work_root/baseline-runtime"
    baseline_runtime_bind_args=(--read-bind "$baseline_runtime_root" "$baseline_runtime_container")
    baseline_library_path_args=(--library-path-dir "$baseline_runtime_container")
    baseline_runtime_source="$baseline_runtime_root/source-image"
    mkdir -m 0755 "$baseline_runtime_root"
    cp -- "$source_path" "$baseline_runtime_source"
    chmod 0755 "$baseline_runtime_source"
    if [[ "$(sha256_file "$baseline_runtime_source")" != "$source_hash" || "$source_hash" != "$expected_source_sha256" ]]; then
      echo 'read-only baseline runtime source does not match the protected-image source binding' >&2
      exit 2
    fi
    baseline_runtime_provider="$(dirname "$real_sample_input")/libtls-outer-path-provider.so"
    if [[ -e "$baseline_runtime_provider" || -L "$baseline_runtime_provider" ]]; then
      [[ -f "$baseline_runtime_provider" && ! -L "$baseline_runtime_provider" ]] || {
        echo 'real-sample TLS path provider is not a regular file' >&2
        exit 2
      }
      cp -- "$baseline_runtime_provider" "$baseline_runtime_root/libtls-outer-path-provider.so"
      chmod 0644 "$baseline_runtime_root/libtls-outer-path-provider.so"
    fi
    chmod 0755 "$baseline_runtime_root"
    python3 - "$artifact_root/baseline-runtime.json" "$source_hash" "$baseline_runtime_container" "$baseline_runtime_root" <<'PY_BASELINE_RUNTIME'
import hashlib
import json
import pathlib
import sys
record_path, source_hash, container_path, runtime_root = sys.argv[1:]
root = pathlib.Path(runtime_root)
provider = root / "libtls-outer-path-provider.so"
record = {
    "schemaVersion": 1,
    "kind": "rehydration-baseline-read-only-runtime-bind",
    "sourceSha256": source_hash,
    "sourcePath": container_path + "/source-image",
    "providerSha256": hashlib.sha256(provider.read_bytes()).hexdigest() if provider.is_file() else None,
    "providerPath": container_path + "/libtls-outer-path-provider.so" if provider.is_file() else None,
    "readOnly": True,
    "originalArgv0Preserved": True,
}
pathlib.Path(record_path).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY_BASELINE_RUNTIME
    baseline_exec_argv[0]="$baseline_runtime_container/source-image"
  fi
  : > "$artifact_root/baseline.stdout"
  : > "$artifact_root/baseline.stderr"
  set +e
  python3 "$repo_root/scripts/run-isolated-real-sample.py" \
    --mode auto --require-mode root \
    --rootfs "$runtime_root_arg" \
    "${baseline_runtime_bind_args[@]}" \
    "${baseline_library_path_args[@]}" \
    --stdout "$work_root/baseline.stdout" --stderr "$work_root/baseline.stderr" \
    --result-json "$work_root/baseline-result.json" \
    --timeout 30 --memory-bytes 536870912 --process-limit 32 --output-limit 1048576 \
    --dropper "$isolation_dropper" --argv0 "$baseline_argv0" \
    -- "${baseline_exec_argv[@]}" >"$work_root/baseline-helper.stdout" 2>"$work_root/baseline-helper.stderr"
  baseline_helper_return=$?
  set -e
  if [[ -s "$work_root/baseline-result.json" ]]; then
    baseline_status="$(python3 - "$work_root/baseline-result.json" <<'PY_BASELINE_STATUS'
import json
import sys
value=json.load(open(sys.argv[1], encoding="utf-8"))
target=value.get("targetStatus")
helper=value.get("helperStatus")
print(target if type(target) is int else helper if type(helper) is int else 125)
PY_BASELINE_STATUS
    )"
  else
    baseline_status=125
  fi
  cp "$work_root/baseline.stdout" "$artifact_root/baseline.stdout" 2>/dev/null || : >"$artifact_root/baseline.stdout"
  cp "$work_root/baseline.stderr" "$artifact_root/baseline.stderr" 2>/dev/null || : >"$artifact_root/baseline.stderr"
  if [[ "$baseline_helper_return" -ne 0 && ! -s "$work_root/baseline-result.json" ]]; then
    baseline_status=125
  fi
  if [[ -f "$work_root/baseline-result.json" && ! -L "$work_root/baseline-result.json" ]]; then
    cp -- "$work_root/baseline-result.json" "$artifact_root/baseline-isolation-result.json"
  fi
  python3 - "$work_root/baseline-result.json" "$artifact_root/baseline-isolation.json" \
    "$baseline_status" "$work_root/baseline.stdout" "$work_root/baseline.stderr" <<'PY_BASELINE_RECORD'
import hashlib
import json
import pathlib
import sys
result_path, record_path, status, stdout_path, stderr_path = sys.argv[1:]
try:
    result = json.loads(pathlib.Path(result_path).read_text(encoding="utf-8"))
except (OSError, UnicodeError, json.JSONDecodeError):
    result = {}
def digest(path):
    try:
        return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    except OSError:
        return hashlib.sha256(b"").hexdigest()
target_signal = result.get("targetSignal")
if type(target_signal) is not int or target_signal <= 0:
    target_signal = None
pathlib.Path(record_path).write_text(json.dumps({
    "schemaVersion": 1,
    "modeSelection": result.get("modeSelection"),
    "helperStatus": result.get("helperStatus") if type(result.get("helperStatus")) is int else None,
    "targetStatus": result.get("targetStatus") if type(result.get("targetStatus")) is int else None,
    "targetSignal": target_signal,
    "effectiveStatus": int(status),
    "stdoutSha256": digest(stdout_path),
    "stderrSha256": digest(stderr_path),
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY_BASELINE_RECORD
  if baseline_isolation_diagnostic="$(retain_isolation_helper_diagnostic \
    baseline "$work_root/baseline-result.json" \
    "$work_root/baseline-helper.stdout" "$work_root/baseline-helper.stderr" \
    "$work_root/baseline.stdout" "$work_root/baseline.stderr" 2>/dev/null)"; then
    if [[ -n "$baseline_isolation_diagnostic" ]]; then
      printf '%s\n' "$baseline_isolation_diagnostic" >&2
    fi
  else
    baseline_isolation_diagnostic='could not retain baseline isolation helper diagnostics'
    printf '%s\n' "$baseline_isolation_diagnostic" >&2
  fi
  write_real_sample_replay "$artifact_root/baseline-command.json" \
    real-sample.baseline-isolation '["real-sample.baseline-isolation","<LOCKED-ARGV>"]' \
    "$baseline_status" "$work_root/baseline.stdout" "$work_root/baseline.stderr"
else
  cp "$source_path" "$work_root/baseline"
  chmod 0755 "$work_root/baseline"
  set +e
  "$work_root/baseline" >"$artifact_root/baseline.stdout" 2>"$artifact_root/baseline.stderr"
  baseline_status=$?
  set -e
fi
printf '%s\n' "$baseline_status" >"$artifact_root/baseline.status"

native_helper="$repo_root/native/urprotect-runtime/build/native-image-handoff"
handoff_make_target='native-handoff-test'
handoff_prebuilt_variable='URPROTECT_NATIVE_HANDOFF_PREBUILT'
if [[ -n "$real_sample_input" ]]; then
  native_helper="$repo_root/native/urprotect-runtime/build/native-image-handoff-static"
  handoff_make_target='native-handoff-static-test'
  handoff_prebuilt_variable='URPROTECT_NATIVE_HANDOFF_STATIC_PREBUILT'
fi
helper_build_status=0
handoff_build_stdout="$artifact_root/handoff-build.stdout"
handoff_build_stderr="$artifact_root/handoff-build.stderr"
if [[ -n "$real_sample_input" ]]; then
  handoff_build_stdout="$work_root/handoff-build.stdout"
  handoff_build_stderr="$work_root/handoff-build.stderr"
  : > "$artifact_root/handoff-build.stdout"
  : > "$artifact_root/handoff-build.stderr"
  : > "$artifact_root/handoff.stdout"
  : > "$artifact_root/handoff.stderr"
fi
if [[ "${!handoff_prebuilt_variable:-0}" == '1' ]]; then
  printf '%s\n' 'Native handoff helper prebuilt before parallel workers.' >"$handoff_build_stdout"
  : >"$handoff_build_stderr"
else
  make -C "$repo_root/native/urprotect-runtime" "$handoff_make_target" >"$handoff_build_stdout" 2>"$handoff_build_stderr" || helper_build_status=$?
fi
if [[ "$helper_build_status" -eq 0 && -n "$real_sample_input" ]]; then
  static_headers="$work_root/native-image-handoff-static.program-headers.txt"
  if ! readelf -lW "$native_helper" >"$static_headers" \
      || grep -q 'INTERP' "$static_headers"; then
    helper_build_status=1
    printf '%s\n' 'real-sample handoff helper must be a static executable with no PT_INTERP' \
      >"$handoff_build_stderr"
  fi
fi
if [[ "$helper_build_status" -ne 0 || ! -x "$native_helper" ]]; then
  failure_stage='native-handoff'
  failure_reason="native handoff helper build failed with status ${helper_build_status}"
  write_failure_records "$failure_stage" "$failure_reason"
else
  architecture="$(uname -m)"
  if [[ "$architecture" != 'aarch64' && "$architecture" != 'arm64' ]]; then
    failure_stage='native-handoff'
    failure_reason="strict AArch64 native execution requires a native AArch64 host; observed ${architecture}"
    write_failure_records "$failure_stage" "$failure_reason"
  else
    if [[ -n "$real_sample_input" ]]; then
      target_evidence_root="$work_root/target-evidence"
      target_runtime_host="$target_evidence_root/$unit"
      target_runtime_bin="/tmp/urprotect-evidence/${unit}"
      mkdir -p "$target_runtime_host"
      chmod 0733 "$target_evidence_root"
      cp --preserve=mode "$native_helper" "$target_runtime_host/native-image-handoff"
      cp --preserve=mode "$native_path" "$target_runtime_host/native-image.bin"
      chmod 0755 "$target_runtime_host/native-image-handoff" "$target_runtime_host/native-image.bin"
      set +e
      python3 "$repo_root/scripts/run-isolated-real-sample.py" \
        --mode auto --require-mode root \
        --rootfs "$runtime_root_arg" \
        --write-bind "$target_evidence_root" /tmp/urprotect-evidence \
        "${baseline_runtime_bind_args[@]}" \
        "${baseline_library_path_args[@]}" \
        --stdout "$work_root/handoff-isolation.stdout" \
        --stderr "$work_root/handoff-isolation.stderr" \
        --result-json "$work_root/handoff-isolation-result.json" \
        --timeout 30 --memory-bytes 536870912 --process-limit 32 --output-limit 1048576 \
        --dropper "$isolation_dropper" \
        -- "$target_runtime_bin/native-image-handoff" \
        "$target_runtime_bin/native-image.bin" "$(sha256_file "$native_path")" "$(sha256_file "$rehydration_path")" \
        /tmp/urprotect-evidence/handoff.json /tmp/urprotect-evidence/target.stdout /tmp/urprotect-evidence/target.stderr 1048576 \
        -- "${baseline_argv[@]}" >"$work_root/handoff.stdout" 2>"$work_root/handoff.stderr"
      helper_status=$?
      set -e
      if [[ -f "$work_root/handoff-isolation-result.json" && ! -L "$work_root/handoff-isolation-result.json" ]]; then
        cp -- "$work_root/handoff-isolation-result.json" "$artifact_root/handoff-isolation.json"
      fi
      if handoff_isolation_diagnostic="$(retain_isolation_helper_diagnostic \
        handoff "$work_root/handoff-isolation-result.json" \
        "$work_root/handoff.stdout" "$work_root/handoff.stderr" \
        "$work_root/handoff-isolation.stdout" "$work_root/handoff-isolation.stderr" 2>/dev/null)"; then
        if [[ -n "$handoff_isolation_diagnostic" ]]; then
          printf '%s\n' "$handoff_isolation_diagnostic" >&2
        fi
      else
        handoff_isolation_diagnostic='could not retain handoff isolation helper diagnostics'
        printf '%s\n' "$handoff_isolation_diagnostic" >&2
      fi
      handoff_evidence_reclaim_status=0
      python3 "$repo_root/scripts/reclaim-root-isolated-evidence.py" \
        --root "$target_evidence_root" --child-uid 65534 --child-gid 65534 \
        >"$work_root/handoff-evidence-reclaim.stdout" 2>"$work_root/handoff-evidence-reclaim.stderr" \
        || handoff_evidence_reclaim_status=$?
      if [[ "$handoff_evidence_reclaim_status" -ne 0 ]]; then
        handoff_isolation_diagnostic='root-mode handoff evidence ownership validation failed'
        printf '%s\n' "$handoff_isolation_diagnostic" >&2
        cat "$work_root/handoff-evidence-reclaim.stderr" >&2
      fi
      write_real_sample_replay "$artifact_root/handoff-command.json" \
        real-sample.native-image-handoff \
        '["native-image-handoff","<NATIVE-IMAGE>","<LOCKED-ARGV>"]' \
        "$helper_status" "$work_root/handoff.stdout" "$work_root/handoff.stderr"
      if [[ "$handoff_evidence_reclaim_status" -eq 0 ]]; then
        for evidence_name in handoff.json target.stdout target.stderr; do
          if [[ -f "$target_evidence_root/$evidence_name" ]]; then
            cp --no-dereference -- "$target_evidence_root/$evidence_name" "$artifact_root/$evidence_name"
          fi
        done
      fi
      handoff_process_diagnostic=''
      if handoff_process_diagnostic="$(retain_handoff_process_failure \
        "$artifact_root/handoff-isolation.json" \
        "$work_root/handoff-isolation.stdout" "$work_root/handoff-isolation.stderr" 2>/dev/null)"; then
        if [[ -n "$handoff_process_diagnostic" ]]; then
          printf '%s\n' "$handoff_process_diagnostic" >&2
        fi
      else
        handoff_process_diagnostic='could not retain sanitized post-readiness handoff diagnostics'
        printf '%s\n' "$handoff_process_diagnostic" >&2
      fi
      [[ -f "$artifact_root/handoff.stdout" ]] || : > "$artifact_root/handoff.stdout"
      [[ -f "$artifact_root/handoff.stderr" ]] || : > "$artifact_root/handoff.stderr"
    else
      set +e
      timeout --signal=TERM --kill-after=2s 30s "$native_helper" \
        "$native_path" "$(sha256_file "$native_path")" "$(sha256_file "$rehydration_path")" "$handoff_path" \
        "$artifact_root/target.stdout" "$artifact_root/target.stderr" 1048576 \
        -- "$work_root/baseline" >"$artifact_root/handoff.stdout" 2>"$artifact_root/handoff.stderr"
      helper_status=$?
      set -e
    fi
    if [[ "$helper_status" -ne 0 || ! -s "$handoff_path" ]]; then
      failure_stage='native-handoff'
      if [[ -n "${handoff_process_diagnostic:-}" ]]; then
        failure_reason="$handoff_process_diagnostic"
      elif [[ -n "${handoff_isolation_diagnostic:-}" ]]; then
        failure_reason="$handoff_isolation_diagnostic"
      else
        failure_reason="native handoff helper returned status ${helper_status}"
      fi
      if [[ ! -s "$handoff_path" ]]; then
        write_failure_records "$failure_stage" "$failure_reason"
      fi
    fi
  fi
fi

# Bind the completed handoff back into the rehydration record. The native role
# is then refreshed against the final record bytes so every stage remains hash-bound.
if [[ -s "$rehydration_path" && -s "$handoff_path" ]]; then
  python3 - "$rehydration_path" "$handoff_path" "$native_role_path" <<'PY'
import hashlib
import json
import pathlib
import os
import tempfile
import sys

rehydration_path, handoff_path, role_path = map(pathlib.Path, sys.argv[1:])
original_rehydration_bytes = rehydration_path.read_bytes()
rehydration = json.loads(original_rehydration_bytes.decode("utf-8"))
handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
handoff_bytes = handoff_path.read_bytes()
rehydration["preHandoffRecordSha256"] = hashlib.sha256(original_rehydration_bytes).hexdigest()
rehydration["handoffRecordSha256"] = hashlib.sha256(handoff_bytes).hexdigest()
rehydration["handoffStatus"] = handoff.get("status")
rehydration_bytes = (json.dumps(rehydration, indent=2, sort_keys=True) + "\n").encode()
fd, temporary = tempfile.mkstemp(prefix=rehydration_path.name + ".", suffix=".tmp", dir=rehydration_path.parent)
os.close(fd)
try:
    pathlib.Path(temporary).write_bytes(rehydration_bytes)
    os.replace(temporary, rehydration_path)
finally:
    pathlib.Path(temporary).unlink(missing_ok=True)

if role_path.is_file():
    role = json.loads(role_path.read_text(encoding="utf-8"))
    role["rehydrationRecordSha256"] = hashlib.sha256(rehydration_bytes).hexdigest()
    role_bytes = (json.dumps(role, indent=2, sort_keys=True) + "\n").encode()
    fd, temporary = tempfile.mkstemp(prefix=role_path.name + ".", suffix=".tmp", dir=role_path.parent)
    os.close(fd)
    try:
        pathlib.Path(temporary).write_bytes(role_bytes)
        os.replace(temporary, role_path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)
PY
fi
if [[ -n "$failure_stage" && ! -s "$target_loader_path" ]]; then
  python3 - "$artifact_root" "$failure_stage" <<'PY'
import hashlib
import json
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
first_failure = sys.argv[2]
rehydration = json.loads((root / "rehydration.json").read_text(encoding="utf-8"))
native = root / "native-image.bin"
handoff_path = root / "handoff.json"
image_hash = hashlib.sha256(native.read_bytes()).hexdigest() if native.is_file() else None
handoff_hash = hashlib.sha256(handoff_path.read_bytes()).hexdigest() if handoff_path.is_file() else None
handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
(root / "target-loader.json").write_text(json.dumps({
    "schemaVersion": 1, "stage": "target-loader", "status": "not-run",
    "loaderId": handoff.get("loaderId", "kernel.execveat-at-empty-path"), "nativeImageSha256": image_hash,
    "evidenceSha256": handoff_hash, "handoffRecordSha256": handoff_hash,
    "targetStatus": None, "targetSignal": None, "firstFailureStage": first_failure,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
(root / "behavioral-oracle.json").write_text(json.dumps({
    "schemaVersion": 1, "stage": "behavioral-oracle", "status": "not-run",
    "oracleId": "fixture.process-oracle.v1", "sourceSha256": rehydration.get("sourceSha256"),
    "nativeImageSha256": image_hash, "comparisonSha256": None,
    "firstFailureStage": first_failure,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
fi

if [[ -z "$failure_stage" ]]; then
  target_loader_status=0
  python3 - "$artifact_root" "$native_path" <<'PY'
import hashlib
import json
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
native = pathlib.Path(sys.argv[2])
handoff_path = root / "handoff.json"
handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
image_hash = hashlib.sha256(native.read_bytes()).hexdigest()
handoff_hash = hashlib.sha256(handoff_path.read_bytes()).hexdigest()
stdout = (root / "target.stdout").read_bytes()
stderr = (root / "target.stderr").read_bytes()
passed = handoff.get("status") == "passed" and handoff.get("execveatStatus") == "passed" and handoff.get("execveatInvoked") is True
stage = {
    "schemaVersion": 1,
    "stage": "target-loader",
    "status": "passed" if passed else "failed",
    "loaderId": handoff.get("loaderId"),
    "nativeImageSha256": image_hash,
    "evidenceSha256": handoff_hash,
    "handoffRecordSha256": handoff_hash,
    "targetStatus": handoff.get("targetStatus"),
    "targetSignal": handoff.get("targetSignal"),
    "stdoutSha256": hashlib.sha256(stdout).hexdigest(),
    "stderrSha256": hashlib.sha256(stderr).hexdigest(),
    "stdoutBytes": len(stdout),
    "stderrBytes": len(stderr),
    "firstFailureStage": None if passed else "target-loader",
}
(root / "target-loader.json").write_text(json.dumps(stage, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
  if [[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"])' "$target_loader_path")" != 'passed' ]]; then
    failure_stage='target-loader'
    failure_reason='execveat target-loader stage did not pass'
  fi
fi

if [[ -z "$failure_stage" ]]; then
  signal_outcome_observed='no-signal'
  if [[ -n "$real_sample_input" ]]; then
    signal_outcome_observed="$(python3 - "$artifact_root/baseline-isolation.json" "$handoff_path" <<'PY_SIGNAL_OUTCOME'
import json
import sys
for path in sys.argv[1:]:
    value = json.load(open(path, encoding="utf-8"))
    signal = value.get("targetSignal")
    if type(signal) is int and signal > 0:
        print("signal-observed")
        break
else:
    print("no-signal")
PY_SIGNAL_OUTCOME
)"
  fi
  if [[ "$signal_outcome_observed" == 'signal-observed' ]]; then
    python3 "$repo_root/scripts/rehydration_behavior_evidence.py" --root "$artifact_root" --unit "$unit"
    if [[ "$(cat "$artifact_root/behavior-check.status")" != '0' ]]; then
      failure_stage='behavioral-oracle'
      failure_reason='baseline and rehydrated Native Image process outcomes differ'
    fi
  else
    target_status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["targetStatus"])' "$handoff_path")"
    source_hash="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sourceSha256"])' "$rehydration_path")"
    native_hash="$(sha256_file "$native_path")"
    python3 - "$artifact_root" "$unit" "$baseline_status" "$target_status" "$source_hash" "$native_hash" <<'PY'
import hashlib
import json
import pathlib
import sys
root, unit, baseline_status, target_status, source_hash, native_hash = sys.argv[1:]
root = pathlib.Path(root)
baseline_status = int(baseline_status)
target_status = int(target_status)
baseline_stdout = (root / "baseline.stdout").read_bytes()
target_stdout = (root / "target.stdout").read_bytes()
baseline_stderr = (root / "baseline.stderr").read_bytes()
target_stderr = (root / "target.stderr").read_bytes()
comparison = {
    "schemaVersion": 1,
    "unitId": unit,
    "oracleId": "fixture.process-oracle.v1",
    "sourceSha256": source_hash,
    "nativeImageSha256": native_hash,
    "baselineStatus": baseline_status,
    "targetStatus": target_status,
    "baselineStdoutSha256": hashlib.sha256(baseline_stdout).hexdigest(),
    "targetStdoutSha256": hashlib.sha256(target_stdout).hexdigest(),
    "baselineStderrSha256": hashlib.sha256(baseline_stderr).hexdigest(),
    "targetStderrSha256": hashlib.sha256(target_stderr).hexdigest(),
    "stdoutEqual": baseline_stdout == target_stdout,
    "stderrEqual": baseline_stderr == target_stderr,
    "statusEqual": baseline_status == target_status,
}
canonical = (json.dumps(comparison, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
comparison_hash = hashlib.sha256(canonical).hexdigest()
(root / "behavior-comparison.json").write_bytes(canonical)
passed = comparison["statusEqual"] and comparison["stdoutEqual"] and comparison["stderrEqual"] and baseline_status == 0
record = {
    "schemaVersion": 1,
    "stage": "behavioral-oracle",
    "status": "passed" if passed else "failed",
    "oracleId": "fixture.process-oracle.v1",
    "sourceSha256": source_hash,
    "nativeImageSha256": native_hash,
    "comparisonSha256": comparison_hash,
    "baselineStatus": baseline_status,
    "targetStatus": target_status,
    "stdoutEqual": comparison["stdoutEqual"],
    "stderrEqual": comparison["stderrEqual"],
    "firstFailureStage": None if passed else "behavioral-oracle",
}
(root / "behavioral-oracle.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
(root / "behavior-check.status").write_text("0\n" if passed else "1\n", encoding="utf-8")
PY
    if [[ "$(cat "$artifact_root/behavior-check.status")" != '0' ]]; then
      failure_stage='behavioral-oracle'
      failure_reason='frozen baseline and rehydrated Native Image behavior differ'
    fi
  fi
fi

python3 - "$artifact_root" <<'PY'
import json
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
record = json.loads((root / "rehydration.json").read_text(encoding="utf-8"))
handoff = json.loads((root / "handoff.json").read_text(encoding="utf-8"))
producer = json.loads((root / "stage.json").read_text(encoding="utf-8"))
benchmark = {
    "schemaVersion": 1,
    "unitId": record.get("unitId"),
    "rehydrationCpuMilliseconds": record.get("cpuMilliseconds"),
    "rehydrationDurationMilliseconds": record.get("durationMilliseconds"),
    "producerEmissionDurationMilliseconds": producer.get("emissionDurationMilliseconds"),
    "nativeImageSize": record.get("nativeImageSize"),
    "handoffDurationNanoseconds": handoff.get("targetDurationNanoseconds"),
    "maxRssBytes": handoff.get("maxRssBytes") or record.get("workingSetBytes"),
    "targetStatus": handoff.get("targetStatus"),
    "firstFailureStage": None,
}
(root / "benchmark.json").write_text(json.dumps(benchmark, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
if [[ -n "$failure_stage" ]]; then
  if [[ -n "$real_sample_input" ]]; then
    : >"$artifact_root/rehydration-run.stderr"
  else
    printf '%s\n' "$failure_reason" >"$artifact_root/rehydration-run.stderr"
  fi
  : >"$artifact_root/rehydration-run.stdout"
  python3 - "$artifact_root/benchmark.json" "$failure_stage" <<'PY'
import json
import pathlib
import sys
path = pathlib.Path(sys.argv[1])
document = json.loads(path.read_text(encoding="utf-8"))
document["firstFailureStage"] = sys.argv[2]
path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
else
  : >"$artifact_root/rehydration-run.stdout"
  : >"$artifact_root/rehydration-run.stderr"
fi

close_manifest
set +e
if [[ -n "$failure_stage" ]]; then
  python3 "$repo_root/scripts/check-rehydration-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure "${isolation_checker_mode_args[@]}"
  checker_status=$?
else
  python3 "$repo_root/scripts/check-rehydration-evidence.py" "$artifact_root" --tier "$tier" --runtime "$runtime" --unit "$unit" "${isolation_checker_mode_args[@]}"
  checker_status=$?
fi
strict_checker_status=$checker_status
if [[ -n "$real_sample_input" ]]; then
  real_sample_sanitize
  if [[ -n "$failure_stage" ]]; then
    python3 "$repo_root/scripts/check-rehydration-evidence.py" "$artifact_root" \
      --tier "$tier" --runtime "$runtime" --unit "$unit" --expect-failure \
      --sanitized-real-sample --source-sha256 "$expected_source_sha256" \
      "${isolation_checker_mode_args[@]}"
  else
    python3 "$repo_root/scripts/check-rehydration-evidence.py" "$artifact_root" \
      --tier "$tier" --runtime "$runtime" --unit "$unit" \
      --sanitized-real-sample --source-sha256 "$expected_source_sha256" \
      "${isolation_checker_mode_args[@]}"
  fi
  sanitized_checker_status=$?
  set -e
  rm -rf -- "$work_root"
  trap - EXIT
  if [[ "$strict_checker_status" -ne 0 || "$sanitized_checker_status" -ne 0 ]]; then
    exit 2
  fi
  if [[ -n "$failure_stage" ]]; then
    echo "rehydration first failure: ${failure_stage}: ${failure_reason}" >&2
    exit 1
  fi
  exit 0
fi
set -e
rm -rf -- "$work_root"
trap - EXIT
if [[ -n "$failure_stage" ]]; then
  echo "rehydration first failure: ${failure_stage}: ${failure_reason}" >&2
  exit 1
fi
exit "$checker_status"
