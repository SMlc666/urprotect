#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf 'usage: %s --tier pr|nightly|release --unit ROW --model MODEL --profile outer-execveat --runtime glibc --lifecycle current-thread --source ELF --function-id dynsym:INDEX --entry-status 43 --producer-id ID\n' "$0" >&2
}

tier=''
unit=''
model=''
profile=''
runtime=''
lifecycle=''
source_file=''
function_id=''
entry_status=''
producer_id=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier) [[ $# -ge 2 ]] || { usage; exit 2; }; tier="$2"; shift 2 ;;
    --unit) [[ $# -ge 2 ]] || { usage; exit 2; }; unit="$2"; shift 2 ;;
    --model) [[ $# -ge 2 ]] || { usage; exit 2; }; model="$2"; shift 2 ;;
    --profile) [[ $# -ge 2 ]] || { usage; exit 2; }; profile="$2"; shift 2 ;;
    --runtime) [[ $# -ge 2 ]] || { usage; exit 2; }; runtime="$2"; shift 2 ;;
    --lifecycle) [[ $# -ge 2 ]] || { usage; exit 2; }; lifecycle="$2"; shift 2 ;;
    --source) [[ $# -ge 2 ]] || { usage; exit 2; }; source_file="$2"; shift 2 ;;
    --function-id) [[ $# -ge 2 ]] || { usage; exit 2; }; function_id="$2"; shift 2 ;;
    --entry-status) [[ $# -ge 2 ]] || { usage; exit 2; }; entry_status="$2"; shift 2 ;;
    --producer-id) [[ $# -ge 2 ]] || { usage; exit 2; }; producer_id="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

case "$tier" in pr|nightly|release) ;; *) echo "invalid TLS evidence tier: $tier" >&2; exit 2 ;; esac
case "$model" in local-exec|initial-exec|local-dynamic|general-dynamic|tlsdesc) ;; *) echo "invalid TLS model: $model" >&2; exit 2 ;; esac
[[ "$profile" == outer-execveat && "$runtime" == glibc && "$lifecycle" == current-thread ]] || {
  echo 'outer TLS evidence requires outer-execveat / glibc / current-thread' >&2; exit 2;
}
[[ "$unit" == "$model.outer-execveat.glibc.current-thread" ]] || { echo 'unit ID does not bind the selected tuple' >&2; exit 2; }
[[ "$entry_status" == 43 ]] || { echo 'outer TLS entry status must be 43' >&2; exit 2; }
[[ "$producer_id" == "gcc-aarch64-tls-outer-${model}-fixture" ]] || { echo 'producer ID does not belong to the selected model' >&2; exit 2; }
[[ "$function_id" =~ ^dynsym:(0|[1-9][0-9]*)$ ]] || { echo 'outer TLS requires one exact dynsym selector' >&2; exit 2; }
case "$(uname -m)" in aarch64|arm64) ;; *) echo "environment-unavailable: outer TLS execution requires native AArch64; got $(uname -m)" >&2; exit 2 ;; esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact_parent="${TLS_EVIDENCE_ARTIFACT_ROOT:-${repo_root}/.artifacts/tls-runtime/${tier}}"
artifact_parent="$(realpath -m -- "$artifact_parent")"
row_root="$artifact_parent/$unit"
source_rel="$(python3 - "$repo_root/fixtures/tls-runtime-matrix.json" "$model" <<'PY'
import json, pathlib, sys
registry=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(registry["outerSourceFixtures"][sys.argv[2]])
PY
)"
path_fixture_rel="$(python3 - "$repo_root/fixtures/tls-runtime-matrix.json" <<'PY'
import json, pathlib, sys
registry=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(registry["outerPathFixture"])
PY
)"
expected_source="$(realpath -e -- "$repo_root/$source_rel")"
path_fixture="$(realpath -e -- "$repo_root/$path_fixture_rel")"
[[ -f "$expected_source" && ! -L "$expected_source" ]] || { echo 'registered outer TLS executable is missing or unsafe' >&2; exit 2; }
[[ -f "$path_fixture" && ! -L "$path_fixture" ]] || { echo 'registered outer path fixture is missing or unsafe' >&2; exit 2; }
if [[ "$source_file" != /* ]]; then source_file="$repo_root/$source_file"; fi
source_file="$(realpath -e -- "$source_file")"
[[ "$source_file" == "$expected_source" ]] || { echo 'source fixture does not belong to the selected outer TLS model' >&2; exit 2; }
selector_listing="$(readelf --dyn-syms -W "$source_file")"
mapfile -t selector_indices < <(printf '%s\n' "$selector_listing" | awk '$1 ~ /^[0-9]+:/ && $4 == "FUNC" && $NF == "urp_entry" { value=$1; sub(/:$/, "", value); print value }')
[[ "${#selector_indices[@]}" -eq 1 && "$function_id" == "dynsym:${selector_indices[0]}" ]] || {
  echo 'function selector does not belong to the outer TLS model fixture' >&2; exit 2;
}

mkdir -p "$row_root"
[[ ! -L "$row_root" ]] || { echo 'outer TLS evidence root must not be a symlink' >&2; exit 2; }
cp -- "$source_file" "$row_root/source-image.bin"
cp -- "$path_fixture" "$row_root/path-provider.so"
source_sha="$(sha256sum "$source_file" | cut -d' ' -f1)"
python3 - "$row_root/outer-profile-invocation.json" "$unit" "$model" "$source_rel" "$source_sha" "$function_id" "$entry_status" "$producer_id" "$path_fixture_rel" "$row_root/path-provider.so" <<'PY_INVOCATION'
import hashlib, json, pathlib, sys
output,unit,model,source_fixture,source_sha,selector,entry_status,producer,path_fixture,path_provider=sys.argv[1:]
pathlib.Path(output).write_text(json.dumps({
  "schemaVersion":1,
  "kind":"tls-outer-execveat-profile-invocation",
  "rowId":unit,"model":model,"profile":"outer-execveat",
  "runtime":"glibc","lifecycle":"current-thread",
  "sourcePath":f"{unit}/source-image.bin","sourceFixture":source_fixture,
  "sourceSha256":source_sha,"functionSymbol":"urp_entry",
  "functionSelector":selector,"expectedEntryStatus":int(entry_status),
  "producerId":producer,"pathProviderFixture":path_fixture,
  "pathProviderPath":f"{unit}/path-provider.so",
  "pathProviderSha256":hashlib.sha256(pathlib.Path(path_provider).read_bytes()).hexdigest(),
},indent=2,sort_keys=True)+"\n",encoding="utf-8")
PY_INVOCATION

outer_isolation_dropper_dir="$row_root/outer-isolation-dropper"
outer_isolation_dropper="$outer_isolation_dropper_dir/urp-dropper"
mkdir -p "$outer_isolation_dropper_dir"
if ! command -v musl-gcc >/dev/null 2>&1; then
  echo 'outer TLS isolation requires musl-gcc for the root-mode identity dropper' >&2
  exit 2
fi
if ! musl-gcc -static -O2 -s "$repo_root/scripts/isolation-dropper.c" -o "$outer_isolation_dropper" \
    >"$row_root/outer-isolation-dropper-build.stdout" 2>"$row_root/outer-isolation-dropper-build.stderr"; then
  echo 'could not build the outer TLS root-mode identity dropper' >&2
  exit 2
fi
chmod 0755 "$outer_isolation_dropper"

probe_stdout="$row_root/outer-isolation-probe.stdout"
probe_stderr="$row_root/outer-isolation-probe.stderr"
probe_json="$row_root/outer-isolation-probe.json"
probe_status=0
probe_failure_code=''
if ! sudo_path="$(command -v sudo)"; then
  sudo_path='sudo'
  bwrap_path="$(command -v bwrap || printf 'bwrap')"
  probe_command=(sudo -n "$bwrap_path" --die-with-parent --new-session --unshare-net --unshare-pid --unshare-ipc --unshare-uts
    --clearenv --cap-drop ALL --cap-add CAP_SETGID --cap-add CAP_SETUID --ro-bind / / --tmpfs /tmp
    --proc /proc --dev /dev --chdir /tmp --setenv PATH /bin:/usr/bin:/sbin:/usr/sbin -- /bin/true)
  printf '%s\n' 'sudo is missing; root-mode isolation preflight cannot run' >"$probe_stderr"
  : >"$probe_stdout"
  probe_status=127
  probe_failure_code='root-credentials-missing'
elif ! bwrap_path="$(command -v bwrap)"; then
  bwrap_path='bwrap'
  probe_command=("$sudo_path" -n "$bwrap_path" --die-with-parent --new-session --unshare-net --unshare-pid --unshare-ipc --unshare-uts
    --clearenv --cap-drop ALL --cap-add CAP_SETGID --cap-add CAP_SETUID --ro-bind / / --tmpfs /tmp
    --proc /proc --dev /dev --chdir /tmp --setenv PATH /bin:/usr/bin:/sbin:/usr/sbin -- /bin/true)
  printf 'bubblewrap is missing\n' >"$probe_stderr"
  : >"$probe_stdout"
  probe_status=127
  probe_failure_code='bubblewrap-missing'
else
  probe_command=("$sudo_path" -n "$bwrap_path" --die-with-parent --new-session --unshare-net --unshare-pid --unshare-ipc --unshare-uts
    --clearenv --cap-drop ALL --cap-add CAP_SETGID --cap-add CAP_SETUID --ro-bind / / --tmpfs /tmp
    --proc /proc --dev /dev --chdir /tmp --setenv PATH /bin:/usr/bin:/sbin:/usr/sbin
    --setenv LD_LIBRARY_PATH /lib:/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu/blas:/usr/lib/aarch64-linux-gnu/lapack:/lib/arm-linux-gnueabihf:/usr/lib/arm-linux-gnueabihf
    -- /bin/true)
  set +e
  "${probe_command[@]}" >"$probe_stdout" 2>"$probe_stderr"
  probe_status=$?
  set -e
  if [[ "$probe_status" -ne 0 ]]; then
    if [[ "$probe_status" -eq 1 && ! -s "$probe_stdout" ]] \
      && printf '%s\n' 'bwrap: Creating new namespace failed: Operation not permitted' \
        | cmp -s - "$probe_stderr"; then
      probe_failure_code='namespace-creation-denied'
    else
      probe_failure_code='unexpected-probe-failure'
    fi
  fi
fi
python3 - "$probe_json" "$unit" "$model" "$probe_status" "$probe_failure_code" "${probe_command[@]}" <<'PY'
import hashlib, json, pathlib, sys
output,unit,model,status,failure_code,*command=sys.argv[1:]
root=pathlib.Path(output).parent
stdout=root/"outer-isolation-probe.stdout"; stderr=root/"outer-isolation-probe.stderr"
stdout_data=stdout.read_bytes(); stderr_data=stderr.read_bytes()
unavailable=failure_code == "namespace-creation-denied"
record={
  "schemaVersion":1,"kind":"tls-outer-execveat-environment-probe","rowId":unit,
  "model":model,"profile":"outer-execveat","runtime":"glibc","lifecycle":"current-thread",
  "stage":"outer-process-isolation-preflight",
  "status":"environment-unavailable" if unavailable else "passed" if int(status)==0 else "failed",
  "failureCode":failure_code or None,"commandId":"bubblewrap.namespace-probe.v1",
  "command":command,"exitStatus":int(status),
  "stdoutPath":f"{unit}/outer-isolation-probe.stdout",
  "stderrPath":f"{unit}/outer-isolation-probe.stderr",
  "stdoutSha256":hashlib.sha256(stdout_data).hexdigest(),
  "stderrSha256":hashlib.sha256(stderr_data).hexdigest(),
  "diagnostic":stderr_data.decode("utf-8",errors="replace"),
}
pathlib.Path(output).write_text(json.dumps(record,indent=2,sort_keys=True)+"\n",encoding="utf-8")
PY
if [[ "$probe_status" -ne 0 ]]; then
  if [[ "$probe_failure_code" == 'namespace-creation-denied' ]]; then
    echo "environment-unavailable: outer process isolation preflight: $(cat "$probe_stderr")" >&2
    exit 75
  fi
  if [[ "$probe_failure_code" == 'bubblewrap-missing' ]]; then
    echo 'outer process isolation preflight cannot run because bubblewrap is missing' >&2
    exit 1
  fi
  echo "outer process isolation preflight failed unexpectedly (status $probe_status)" >&2
  exit 1
fi

child_unit="real-sample.$unit"
protected_unit="real-sample.$unit.protected"
negative_unit="real-sample.$unit.negative"
child_root="$row_root/children/rehydration/$child_unit"
protected_parent="$row_root/children/protected"
protected_root="$protected_parent/$protected_unit"
negative_parent="$row_root/children/nearest-negative"
negative_root="$negative_parent/$negative_unit"
mkdir -p "$child_root" "$protected_parent" "$negative_parent"

if [[ "${URPROTECT_PREBUILT_CLI:-0}" != 1 || ! -s "$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll" ]]; then
  echo 'prebuilt UrProtect CLI is unavailable for outer TLS evidence' >&2
  exit 2
fi

set +e
PROTECTED_IMAGE_ARTIFACT_ROOT="$protected_parent" URPROTECT_PREBUILT_CLI=1 \
  "$repo_root/scripts/run-protected-image-e2e.sh" \
  --tier "$tier" --runtime glibc --unit "$protected_unit" \
  --sample-input "$source_file" --function-id "$function_id" --expected-source-sha256 "$source_sha" \
  >"$row_root/protected-producer.stdout" 2>"$row_root/protected-producer.stderr"
protected_runner_status=$?
set -e
if [[ "$protected_runner_status" -ne 0 ]]; then
  echo "outer TLS protected-image child failed with status $protected_runner_status" >&2
  exit 1
fi
set +e
python3 "$repo_root/scripts/check-protected-image-evidence.py" "$protected_root" \
  --tier "$tier" --runtime glibc --unit "$protected_unit" \
  >"$row_root/protected-checker.stdout" 2>"$row_root/protected-checker.stderr"
protected_checker_status=$?
set -e
[[ "$protected_checker_status" -eq 0 ]] || { echo 'independent outer TLS Protected Image checker failed' >&2; exit 1; }

baseline_argv="[\"$source_file\"]"
set +e
PROTECTED_IMAGE_ARTIFACT_ROOT="$child_root" URPROTECT_PREBUILT_CLI=1 \
  "$repo_root/scripts/run-rehydration-e2e.sh" \
  --tier "$tier" --runtime glibc --profile outer-execveat --unit "$child_unit" \
  --real-sample-input "$source_file" --function-id "$function_id" --runtime-root / \
  --baseline-argv-json "$baseline_argv" --source-sha256 "$source_sha" \
  >"$row_root/rehydration-runner.stdout" 2>"$row_root/rehydration-runner.stderr"
rehydration_runner_status=$?
set -e
rehydration_diagnostic_only=0
if [[ "$rehydration_runner_status" -ne 0 ]]; then
  if ! python3 "$repo_root/scripts/tls_outer_diagnostic_continuation.py" \
      --child-status "$rehydration_runner_status" --rehydration-root "$child_root" \
      >"$row_root/rehydration-continuation.stdout" 2>"$row_root/rehydration-continuation.stderr"; then
    echo "outer TLS rehydration child failed with status $rehydration_runner_status and does not have a validated materialization for downstream diagnostics" >&2
    exit 1
  fi
  rehydration_diagnostic_only=1
  echo "outer TLS rehydration child failed with status $rehydration_runner_status; continuing outer-profile diagnostics without changing the row failure" >&2
fi
rehydration_checker_args=(
  "$repo_root/scripts/check-rehydration-evidence.py" "$child_root"
  --tier "$tier" --runtime glibc --unit "$child_unit"
  --sanitized-real-sample --source-sha256 "$source_sha"
  --require-isolation-mode root
)
if [[ "$rehydration_diagnostic_only" -eq 1 ]]; then
  rehydration_checker_args+=(--expect-failure)
fi
set +e
python3 "${rehydration_checker_args[@]}" \
  >"$row_root/rehydration-checker.stdout" 2>"$row_root/rehydration-checker.stderr"
rehydration_checker_status=$?
set -e
[[ "$rehydration_checker_status" -eq 0 ]] || { echo 'independent outer TLS rehydration checker failed' >&2; exit 1; }

set +e
PROTECTED_IMAGE_ARTIFACT_ROOT="$negative_parent" URPROTECT_PREBUILT_CLI=1 \
  "$repo_root/scripts/run-protected-image-e2e.sh" \
  --tier "$tier" --runtime glibc --unit "$negative_unit" \
  --sample-input "$source_file" --function-id dynsym:0 --expected-source-sha256 "$source_sha" \
  >"$row_root/nearest-negative-runner.stdout" 2>"$row_root/nearest-negative-runner.stderr"
negative_runner_status=$?
set -e
if [[ "$negative_runner_status" -eq 0 || -e "$negative_root/protected-image.bin" || -e "$negative_root/protected-image.json" ]]; then
  echo 'nearest outer TLS selector negative published an artifact or unexpectedly passed' >&2
  exit 1
fi
set +e
python3 "$repo_root/scripts/check-protected-image-evidence.py" "$negative_root" \
  --tier "$tier" --runtime glibc --unit "$negative_unit" --expect-failure \
  >"$row_root/nearest-negative-checker.stdout" 2>"$row_root/nearest-negative-checker.stderr"
negative_checker_status=$?
set -e
[[ "$negative_checker_status" -eq 0 ]] || { echo 'nearest outer TLS selector negative checker failed' >&2; exit 1; }

native_image="$child_root/native-image.bin"
[[ -f "$native_image" && ! -L "$native_image" ]] || { echo 'outer TLS rehydration child has no retained Native Image' >&2; exit 1; }
cp -- "$child_root/protected-image.bin" "$row_root/protected-image.bin"
cp -- "$native_image" "$row_root/native-image.bin"
launcher_build="$row_root/native-launcher-build"
launcher="${launcher_build}/urprotect-launcher"
if [[ -n "${TLS_OUTER_NATIVE_LAUNCHER_PATH:-}" ]]; then
  launcher="$(realpath -e -- "$TLS_OUTER_NATIVE_LAUNCHER_PATH")"
  [[ -f "$launcher" && -x "$launcher" && ! -L "$TLS_OUTER_NATIVE_LAUNCHER_PATH" ]] || {
    echo 'prebuilt outer native launcher is missing, unsafe, or not executable' >&2; exit 2;
  }
else
  make -C "$repo_root/native/urprotect-launcher" CC="${NATIVE_LAUNCHER_CC:-cc}" \
    BUILD_DIR="$launcher_build" launcher >"$row_root/launcher-build.stdout" 2>"$row_root/launcher-build.stderr"
fi
[[ -x "$launcher" && ! -L "$launcher" ]] || { echo 'path-preserving native launcher build did not publish its executable' >&2; exit 1; }
if [[ "$launcher" != "$row_root/outer-launcher" ]]; then cp -- "$launcher" "$row_root/outer-launcher"; fi

wrapper="$row_root/outer-wrapper.bin"
pack_report="$row_root/outer-pack.json"
pack_stdout="$row_root/outer-pack.stdout"
pack_stderr="$row_root/outer-pack.stderr"
pack_args=(dotnet "$repo_root/src/UrProtect.Cli/bin/Release/net8.0/urprotect.dll" pack "$native_image"
  --output "$wrapper" --launcher "$launcher" --profile outer-execveat --path-preserving --json "$pack_report")
set +e
"${pack_args[@]}" >"$pack_stdout" 2>"$pack_stderr"
pack_status=$?
set -e
[[ "$pack_status" -eq 0 && -s "$wrapper" && -s "$pack_report" ]] || { echo "path-preserving outer pack failed with status $pack_status" >&2; exit 1; }
python3 - "$row_root/outer-pack-invocation.json" "$pack_status" "$launcher" "$native_image" "$wrapper" <<'PY'
import hashlib, json, pathlib, sys
out,status,launcher,source,wrapper=sys.argv[1:]
def sha(path): return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
pathlib.Path(out).write_text(json.dumps({
    "schemaVersion":1,
    "commandId":"urprotect.pack",
    "argvTemplate":["urprotect","pack","<NATIVE-IMAGE>","--output","<WRAPPER>","--launcher","<NATIVE-LAUNCHER>","--profile","outer-execveat","--path-preserving"],
    "dispatchProfile":"outer-execveat",
    "pathPreserving":True,
    "executionMode":"outer-path-preserving",
    "exitStatus":int(status),
    "nativeImageSha256":sha(source),
    "launcherSha256":sha(launcher),
    "wrapperSha256":sha(wrapper),
},indent=2,sort_keys=True)+"\n",encoding="utf-8")
PY

runner_temp_root="$(realpath -e -- "${RUNNER_TEMP:-${TMPDIR:-/tmp}}")"
[[ -d "$runner_temp_root" && ! -L "$runner_temp_root" ]] || {
  echo 'runner temporary root is not a regular directory for the outer runtime bind' >&2
  exit 2
}
outer_runtime_root="$runner_temp_root/urprotect-outer-runtime-${unit}-$$"
outer_runtime_container='/tmp/urp-outer-runtime'
mkdir -m 0755 -- "$outer_runtime_root"
outer_runtime_root="$(realpath -e -- "$outer_runtime_root")"
[[ -d "$outer_runtime_root" && ! -L "$outer_runtime_root" ]] || {
  echo 'outer runtime staging directory is not a regular directory' >&2
  exit 2
}
trap 'rm -rf -- "$outer_runtime_root"' EXIT
cp -- "$row_root/source-image.bin" "$outer_runtime_root/source-image"
cp -- "$row_root/path-provider.so" "$outer_runtime_root/libtls-outer-path-provider.so"
cp -- "$wrapper" "$outer_runtime_root/outer-wrapper.bin"
chmod 0755 "$outer_runtime_root/source-image" "$outer_runtime_root/outer-wrapper.bin"
chmod 0644 "$outer_runtime_root/libtls-outer-path-provider.so"
[[ "$(sha256sum "$outer_runtime_root/source-image" | cut -d' ' -f1)" == "$source_sha" ]] || {
  echo 'outer runtime staged source hash differs from the profile source' >&2
  exit 1
}
[[ "$(sha256sum "$outer_runtime_root/libtls-outer-path-provider.so" | cut -d' ' -f1)" == \
   "$(sha256sum "$row_root/path-provider.so" | cut -d' ' -f1)" ]] || {
  echo 'outer runtime staged path provider differs from its retained fixture' >&2
  exit 1
}
[[ "$(sha256sum "$outer_runtime_root/outer-wrapper.bin" | cut -d' ' -f1)" == \
   "$(sha256sum "$wrapper" | cut -d' ' -f1)" ]] || {
  echo 'outer runtime staged launcher wrapper differs from the packed executable' >&2
  exit 1
}

for side in baseline target; do
  if [[ "$side" == baseline ]]; then
    command_path="$outer_runtime_container/source-image"
    original_command_path="$source_file"
  else
    command_path="$outer_runtime_container/outer-wrapper.bin"
    original_command_path="$wrapper"
  fi
  set +e
  python3 "$repo_root/scripts/run-isolated-real-sample.py" \
    --mode auto --require-mode root --rootfs / --dropper "$outer_isolation_dropper" \
    --read-bind "$outer_runtime_root" "$outer_runtime_container" \
    --library-path-dir "$outer_runtime_container" --argv0 "$original_command_path" \
    --stdout "$row_root/outer-$side.stdout" --stderr "$row_root/outer-$side.stderr" \
    --result-json "$row_root/outer-$side-isolation.json" \
    --timeout 30 --memory-bytes 536870912 --process-limit 32 --output-limit 1048576 \
    -- "$command_path" >"$row_root/outer-$side-helper.stdout" 2>"$row_root/outer-$side-helper.stderr"
  isolation_status=$?
  set -e
  [[ -s "$row_root/outer-$side-isolation.json" ]] || { echo "outer $side isolation helper produced no result" >&2; exit 1; }
  python3 - "$row_root/outer-$side-isolation.json" "$isolation_status" <<'PY'
import json, pathlib, sys
path,status=sys.argv[1:]
record=json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
record["processStatus"]=int(status)
pathlib.Path(path).write_text(json.dumps(record,indent=2,sort_keys=True)+"\n",encoding="utf-8")
PY
done

python3 - "$row_root" "$unit" "$model" "$child_unit" "$protected_unit" "$negative_unit" \
  "$function_id" "$entry_status" "$source_sha" "$path_fixture" "$path_fixture_rel" "$runtime" \
  "$protected_checker_status" "$rehydration_checker_status" "$negative_checker_status" "$negative_runner_status" \
  "$rehydration_runner_status" "$rehydration_diagnostic_only" <<'PY'
import hashlib, json, pathlib, subprocess, sys
root=pathlib.Path(sys.argv[1]).resolve()
unit,model,child_unit,protected_unit,negative_unit,selector,entry_status,source_sha,path_fixture,path_fixture_rel,runtime=sys.argv[2:13]
protected_check,rehydration_check,negative_check,negative_runner=map(int,sys.argv[13:17])
rehydration_runner_status,rehydration_diagnostic_only=map(int,sys.argv[17:19])
def sha(path): return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
readelf=subprocess.run(["readelf","-dW",str(root/"source-image.bin")],check=True,text=True,capture_output=True).stdout
runpath=next((line.split("[",1)[1].split("]",1)[0] for line in readelf.splitlines() if "(RUNPATH)" in line),None)
if not runpath or not pathlib.Path(runpath).is_absolute(): raise SystemExit("outer model fixture has no absolute RUNPATH")
record={
  "schemaVersion":1,"kind":"tls-outer-execveat-model","rowId":unit,"model":model,
  "profile":"outer-execveat","runtime":runtime,"lifecycle":"current-thread",
  "sourcePath":f"{unit}/source-image.bin","sourceSha256":source_sha,
  "protectedPath":f"{unit}/protected-image.bin","protectedSha256":sha(root/"protected-image.bin"),
  "nativeImagePath":f"{unit}/native-image.bin","nativeImageSha256":sha(root/"native-image.bin"),
  "entrySymbol":"urp_entry","functionSelector":selector,"expectedEntryStatus":int(entry_status),
  "pathProviderFixture":path_fixture_rel,
  "pathProviderPath":f"{unit}/path-provider.so","pathProviderSha256":sha(root/"path-provider.so"),
  "pathProviderAbsolutePath":str(pathlib.Path(runpath)/"libtls-outer-path-provider.so"),
  "outerLauncherPath":f"{unit}/outer-launcher","outerLauncherSha256":sha(root/"outer-launcher"),
  "packReportPath":f"{unit}/outer-pack.json","packReportSha256":sha(root/"outer-pack.json"),
  "packInvocationPath":f"{unit}/outer-pack-invocation.json","packInvocationSha256":sha(root/"outer-pack-invocation.json"),
  "wrapperPath":f"{unit}/outer-wrapper.bin","wrapperSha256":sha(root/"outer-wrapper.bin"),
  "baselineIsolationPath":f"{unit}/outer-baseline-isolation.json","baselineIsolationSha256":sha(root/"outer-baseline-isolation.json"),
  "targetIsolationPath":f"{unit}/outer-target-isolation.json","targetIsolationSha256":sha(root/"outer-target-isolation.json"),
  "baselineStdoutPath":f"{unit}/outer-baseline.stdout","baselineStderrPath":f"{unit}/outer-baseline.stderr",
  "targetStdoutPath":f"{unit}/outer-target.stdout","targetStderrPath":f"{unit}/outer-target.stderr",
  "childRehydrationRoot":f"{unit}/children/rehydration/{child_unit}",
  "childProtectedRoot":f"{unit}/children/protected/{protected_unit}",
  "nearestNegativeRoot":f"{unit}/children/nearest-negative/{negative_unit}",
  "childRehydrationManifestSha256":sha(root/"children/rehydration"/child_unit/"SHA256SUMS"),
  "childProtectedManifestSha256":sha(root/"children/protected"/protected_unit/"SHA256SUMS"),
  "nearestNegativeManifestSha256":sha(root/"children/nearest-negative"/negative_unit/"SHA256SUMS"),
  "childCheckerResultsPath":f"{unit}/child-checker-results.json",
  "childCheckers":{"protectedImage":protected_check,"rehydration":rehydration_check,"nearestNegative":negative_check},
  "rehydrationRunnerExitStatus":rehydration_runner_status,
  "rehydrationExecutionStatus":"diagnostic-only-failed-native-handoff" if rehydration_diagnostic_only else "passed",
  "nearestNegative":{"kind":"wrong-dynsym-selector","functionSelector":"dynsym:0","runnerExitStatus":negative_runner,"publication":"not-published"},
}
(root/"outer-model.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n",encoding="utf-8")
checks={"schemaVersion":1,"rowId":unit,"protectedImageExitStatus":protected_check,
        "rehydrationExitStatus":rehydration_check,"nearestNegativeExitStatus":negative_check}
(root/"child-checker-results.json").write_text(json.dumps(checks,indent=2,sort_keys=True)+"\n",encoding="utf-8")
PY

python3 - "$row_root" "$unit" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]); unit=sys.argv[2]
baseline=(root/"outer-baseline.stdout").read_bytes(); target=(root/"outer-target.stdout").read_bytes()
baseline_err=(root/"outer-baseline.stderr").read_bytes(); target_err=(root/"outer-target.stderr").read_bytes()
baseline_result=json.loads((root/"outer-baseline-isolation.json").read_text(encoding="utf-8"))
target_result=json.loads((root/"outer-target-isolation.json").read_text(encoding="utf-8"))
def digest(data): return hashlib.sha256(data).hexdigest()
comparison={"schemaVersion":1,"rowId":unit,"oracleId":"fixture.outer-execveat.path-preserving.v1",
  "baselineStatus":baseline_result.get("targetStatus"),"targetStatus":target_result.get("targetStatus"),
  "baselineHelperStatus":baseline_result.get("helperStatus"),"targetHelperStatus":target_result.get("helperStatus"),
  "baselineStdoutSha256":digest(baseline),"targetStdoutSha256":digest(target),
  "baselineStderrSha256":digest(baseline_err),"targetStderrSha256":digest(target_err),
  "statusEqual":baseline_result.get("targetStatus")==target_result.get("targetStatus"),
  "stdoutEqual":baseline==target,"stderrEqual":baseline_err==target_err,
  "expectedStatus":0,"expectedStdout":"TLS:43\n","expectedStderr":""}
canonical=(json.dumps(comparison,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
(root/"outer-behavior-comparison.json").write_bytes(canonical)
passed=(comparison["baselineStatus"]==0 and comparison["targetStatus"]==0
  and comparison["baselineHelperStatus"] is None and comparison["targetHelperStatus"] is None
  and baseline==b"TLS:43\n" and target==b"TLS:43\n" and not baseline_err and not target_err
  and comparison["statusEqual"] and comparison["stdoutEqual"] and comparison["stderrEqual"])
oracle={**comparison,"stage":"outer-behavioral-oracle","status":"passed" if passed else "failed",
  "firstFailureStage":None if passed else "outer-behavioral-oracle",
  "comparisonSha256":hashlib.sha256(canonical).hexdigest()}
(root/"outer-behavioral-oracle.json").write_text(json.dumps(oracle,indent=2,sort_keys=True)+"\n",encoding="utf-8")
if not passed: raise SystemExit("outer baseline/target behavior did not match the exact TLS oracle")
PY

if [[ "$rehydration_diagnostic_only" -eq 1 ]]; then
  echo "outer TLS diagnostic stages completed, but rehydration child failure status $rehydration_runner_status keeps the row runtime-failure" >&2
  exit 1
fi
printf 'TLS transformed outer-execveat evidence: PASS (%s, %s)\n' "$model" "$function_id"
