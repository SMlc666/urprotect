# urprotect

`urprotect` is **UrProtect Validator 0.1** with the current **AArch64 ELF
Wrapper v3** runtime shell, a C#/.NET command-line product for conservative ELF64 AArch64
validation and outer ELF packaging.
It validates supported `ET_DYN` PIE executables and dynamically linked shared
objects, emits a stable JSON report, can produce a byte-identical no-op copy,
can wrap a supported executable in a new self-extracting AArch64 ELF, and can
perform explicitly selected function-level protection on the initial supported
symbol-bounded subset.

The wrapper stores the complete source ELF as a deterministic compressed
payload, verifies its SHA-256 digest, writes it to an anonymous Linux memfd,
and uses `execveat(AT_EMPTY_PATH)` so the normal kernel/interpreter/dynamic
loader starts the original program. No executable temporary pathname is
created. It is an outer packaging and integrity result, not a custom ELF
loader or an in-process code protection transformation.

## Build

The project targets .NET 8 and keeps AArch64 decoding behind a project-owned
AsmStone adapter. The pinned AsmStone implementation is integrated separately
from the ELF model so the parser does not depend on a general-purpose ELF
library.

The vendored AsmStone revision and its attribution files are under
`third_party/AsmStone`. The project uses AsmStone only through the adapter and
does not duplicate its generated AArch64 instruction catalog.

```sh
dotnet restore
dotnet build --configuration Release
dotnet test --configuration Release
```

## Quickstart

Validate an AArch64 ELF and print the human-readable result:

```sh
urprotect validate ./program
```

Generic validation is structural and decoder-independent by default. Use the
explicit `--observe-analysis` option only when whole-image instruction
observation is wanted.

Create a safe no-op copy and a machine-readable report:

```sh
urprotect validate ./program \
  --copy ./program.checked \
  --json ./program.report.json
```

Stream exactly one JSON document to stdout:

```sh
urprotect validate ./program --json - > report.json
```

## Explicit function protection

Protection is opt-in: no function is transformed unless it is selected and at
least one pass is named. Exact symbol names use `STT_FUNC` entries from both
`.symtab` and `.dynsym`; an ambiguous name must be disambiguated with a table
identity or address selector. The initial writer requires a symbol-bounded,
instruction-aligned function, a complete supported AArch64 CFG, and a legal
bounded output layout. A spare program-header slot is not required: when the
existing table is full, the layout planner may relocate it if the checked ELF
layout permits. A failed selected function aborts the complete operation and
publishes no protected output.

```sh
urprotect protect ./program \
  --output ./program.protected \
  --function target_function \
  --pass control-flow-flattening \
  --pass register-permutation \
  --json ./program.protection.json
```

When both passes are requested, the report and emitted pipeline order are
always `control-flow-flattening` followed by `register-permutation`. Use
`--function-id symtab:<index>` / `dynsym:<index>` or
`--function-address 0x...` to resolve duplicate names. The protection report
contains the resolved identity, range, register-resource plan, pass outcome,
output hash, and atomic publication result.

Exit codes are stable: `0` success, `2` usage, `3` filesystem failure, `4`
invalid/unsupported ELF, `5` output identity/publication failure, and `10`
unexpected internal failure. The `--copy` path never serializes the parsed
model; it publishes only after byte-for-byte identity is proven.

The protection writer does not implement a custom in-process loader or claim
physical Android-device compatibility. Unsupported instructions, unresolved
control flow, insufficient register resources, and layouts without a legal
placement are reported as explicit protection failures rather than rewritten
heuristically.

The conditional compatibility claim and its proof boundary are documented in
[`COMPATIBILITY.md`](COMPATIBILITY.md). The machine-readable obligations and
evidence map live in `fixtures/manifest.json`.

## Current AArch64 Packaging Profiles

Pack a Linux ARM64 dynamically linked `ET_DYN` PIE executable with a
`PT_INTERP` interpreter through the explicit outer profile:

```sh
urprotect pack ./program \
  --output ./program.wrapped \
  --launcher ./urprotect-launcher \
  --profile outer-execveat \
  --json ./program.pack.json
```

Pack a declared HostContext entry image through its matching launcher:

```sh
urprotect pack ./entry-image.so \
  --output ./entry-image.host.wrapped \
  --launcher ./host-context-launcher \
  --profile host-context-entry \
  --entry-symbol urp_entry \
  --json ./entry-image.pack.json
```

The optional registered-worker lifecycle is explicitly requested with
`--thread-lifetime`; it is available only for the native AArch64 glibc
HostContext contract and remains off by default:

```sh
urprotect pack ./threaded-entry.so \
  --output ./threaded-entry.host.wrapped \
  --launcher ./host-context-launcher \
  --profile host-context-entry \
  --thread-lifetime
```

Build the small native launcher on a native AArch64 host with the pinned musl
toolchain used by CI:

```sh
./native/urprotect-launcher/build.sh
./native/urprotect-launcher/build.sh test
```

The outer launcher is a static AArch64 `ET_DYN` PIE with no interpreter or
shared-library dependencies. The HostContext launcher is a profile-matched
AArch64 runtime executable that uses the sealed-memfd adapter. `pack` requires
an explicit profile-matched `--launcher`; it never silently turns the C# packer
into a runtime wrapper or falls back between profiles. Current production packaging emits the current v3 frame for the selected
execution profile.

The outer profile supports native ARM64 Linux glibc and is exercised by the PR
covering fixture matrix. The first HostContext production slice supports a
declared AArch64 `ET_DYN` entry image exposing `urp_entry` through the native
sealed-memfd adapter. Shared objects without the entry profile, static
`ET_EXEC`, Android/bionic production packaging, payload encryption, and full
custom in-process loading remain rejected or deferred. The frame stores a source basename for
`argv[0]`;
path separators are rejected and no payload directory is taken from the
environment. Both the native launcher and the managed self-contained host use
the same anonymous memfd handoff; the managed handoff has a dedicated ARM64
integration smoke. Its bounded symbolic rows retain GLOB_DAT status 29 and
cover one additional native-glibc-only PLT subset: a complete NOW-bound RELA
PLT table containing only JUMP_SLOT for an undefined weak, default-visible
function, with no dependencies or symbol-version tags. The managed fixture
observes the unresolved function pointer as zero and returns status 53. This is
not generic PLT or cross-libc HostContext support; malformed and out-of-subset
tables are rejected before loader handoff. The existing `libc.so.6` dependency
slice separately accepts `DT_GNU_HASH` and a complete, bounded `DT_VERSYM`/
`DT_VERNEED`/`DT_VERNEEDNUM` import-requirement chain whose version-need file
names match that `DT_NEEDED` library. The native loader resolves those
imports under `RTLD_NOW`; versioned definitions and versioned HostContext entry
selection remain unsupported. The managed dependency fixture exercises this
slice on native AArch64 glibc and returns status 37. Versioned requirements
attached to recognized musl/bionic sonames and SysV `DT_HASH` variants remain
rejected by this slice. It also rejects `DT_SYMBOLIC`; `DT_GNU_HASH` and a
bounded version-symbol table are required. A separate, narrow
`runtime.host-context.bounded-glibc-loader-dependency` row accepts the unique
direct pair `libc.so.6` + `ld-linux-aarch64.so.1` in either `DT_NEEDED` order
on native AArch64 glibc. It requires `LD_LIBRARY_PATH`, `LD_PRELOAD`, and
`LD_AUDIT` unset or empty before memfd handoff; unknown/duplicate/extra
dependencies and payload path tags remain rejected. This pair does not promote
arbitrary dependency graphs or musl/bionic HostContext support.

Release bundles are produced only for native ARM64 glibc and musl runtime variants:

```sh
./scripts/package-release.sh 0.2.0 .artifacts/release
./scripts/release-smoke.sh .artifacts/release
```

Each archive contains the single-file executable, supported-boundary README,
third-party notices, provenance, and an SBOM-equivalent inventory. The musl
bundle must be smoke-tested in an environment providing
`/lib/ld-musl-aarch64.so.1`.

The release workflow also runs the musl bundle inside a pinned ARM64 musl
container when the host does not provide compatible C++/zlib runtime libraries.

## Regression profiles

The repository keeps a machine-readable regression map in
[`tests/regression-matrix.json`](tests/regression-matrix.json). Validate its
coverage and evidence schema with:

```sh
python3 scripts/validate-regression-matrix.py tests/regression-matrix.json
python3 tests/test_regression_matrix.py
```

The managed concurrency and large-input smoke profile is bounded and
deterministic:

```sh
./scripts/run-regression-stress.sh --tier pr
```

Nightly increases workers, iterations, and the multi-megabyte input profile;
both profiles retain a parameter manifest and test result artifact. The
coverage-guided fuzzer uses a pinned SharpFuzz/libFuzzer bridge and has
separate ELF and payload-frame targets:

```sh
./scripts/run-coverage-fuzz.sh --tier pr
./scripts/run-coverage-fuzz.sh --tier nightly
```

PR fuzzing uses a fixed seed and run count. Nightly and release profiles use a
bounded wall-clock budget, RSS limit, maximum input size, crash/timeout artifact
prefix, and retained corpus. The existing deterministic parser mutation tests
remain independent regression coverage. The fuzzer bridge uses a verified
file-backed mmap portability patch because some native ARM64 CI kernels do not
expose System V shared memory; this changes only the test transport, not the
instrumented coverage signal.

## Fixture Matrix

The fixture manifest covers a small, explicit set of ELF producers instead of
claiming a full language/toolchain Cartesian product:

```sh
./scripts/run-fixture-matrix.sh --tier pr
./scripts/run-fixture-matrix.sh --tier nightly
./scripts/run-fixture-matrix.sh --tier release
./scripts/run-packed-fixture-matrix.sh --tier pr
```

The native Linux fixture runner builds and executes C/C++ (GCC and LLVM/Clang),
Rust, Go, musl-gcc, Zig, and NativeAOT samples. Nightly ARM64 CI installs
Ubuntu Noble musl packages at the pinned `1.2.4-2` version and Zig 0.13.0 from
the official checksum-verified archive before running the required tiers.
Each executable is validated and copied through the no-op CLI, then the
baseline and copied output behavior are compared. The release tier adds one
explicit GCC C PIE hardening witness using the existing `gcc-c` builder; its
readelf oracle requires GNU RELRO and BIND_NOW, and the release CI job gates
its retained evidence separately from PR/nightly selection. A missing required
toolchain or invalid output fails the job rather than falling back to glibc;
Android and bionic lanes are handled by their separate runtime jobs.

The packed fixture runner first builds the native PR covering set and the
static native ARM64 launcher, runs the native codec/integration checks, packs
each executable, verifies that wrapper bytes differ, and compares
baseline/wrapped status and standard streams through the real loader.

The native bionic lane is separate from Android framework testing:

```sh
./scripts/run-bionic-fixture.sh
```

It runs the pinned `termux/termux-docker` ARM64 image and uses the live Termux
package index only to locate the exact compiler packages listed in
`fixtures/manifest.json`. Every newly installed package has a locked version,
repository-relative artifact name, SHA-256, license identifiers, and license
source; the lane verifies the downloaded set and every digest before installing
it, and fails if the package closure changes. The digest-pinned image fixes the
base package set. The lane builds an AArch64 PIE with `/system/bin/linker64`,
verifies normal execution and the linker's direct identity probe, and retains
the before/after package inventories, lock, hash-verification output, apt logs,
image digest, Termux source revision, linker identity, and page-size facts.
This makes the compiler inputs reproducible even though the index used to find
the pinned artifacts is live. The lane also builds and runs the native
HostContext self-test inside Termux: a current HostContext frame reaches the real
adapter, which checks sealed memfd bytes, dispatches `urp_entry`, and releases
the image without an executable temporary pathname. The result, build log,
shared-object ELF report, package lock, and hash verification are retained.
This validates the bionic implementation of the narrow adapter slice; the
managed production-pack row has its separate native-glibc v3 oracle. The lane
refuses AVD, Waydroid, QEMU, and
non-ARM fallback and does not claim Android framework or physical-device
behavior.

Render the same manifest into a reviewable matrix report:

```sh
python3 scripts/render-compatibility-matrix.py \
  fixtures/manifest.json --output .artifacts/compatibility-matrix.md
```

The Android sample is an APK/JNI baseline fixture, not a packed-output test.
The released Android Emulator cannot boot an `arm64-v8a` system image on an
x86_64 host, even with `-accel off`. On
the GitHub x86_64 runner the project therefore uses an x86_64 API 35 AVD in
TCG/software CPU mode with Android's `libndk_translation.so` native bridge to
load the arm64-v8a library:

```sh
./scripts/run-android-avd.sh
```

The script never claims physical-device, native ARM64 hardware, or a full
ARM64 Android guest. It exercises bionic, the Android linker,
`System.loadLibrary`, and JNI with an AArch64 native library through the
native-bridge translation path. If the host lacks Android command-line tools,
an emulator, or Gradle, it records an `ANDROID_AVD_UNAVAILABLE` report instead
of silently skipping the capability.

The native-bridge AVD job is intentionally optional for manual CI runs because
software-emulated boot can take many minutes. Scheduled runs execute it
automatically, and published releases execute the release validation tier; use
the `run_android_native_bridge` workflow-dispatch input to opt in when manually
validating the Android path. Core build/test and native fixture jobs do not
depend on this optional manual job.

Native CI jobs retain an environment manifest with the host architecture,
kernel/libc, page size, toolchain versions, and emulation indicators. Native
ARM64 jobs fail if the runner is not `aarch64`; the Android native-bridge job
records its x86_64 host and translated execution mode separately. Fixture,
benchmark, and Android evidence is uploaded even when the job fails.

## Public real-sample CI corpus

The repository also tracks a locked ecology corpus in
[`fixtures/real-samples/manifest.json`](fixtures/real-samples/manifest.json). It
contains exactly 100 distinct public AArch64 project identities, including 78
glibc, 21 musl, and one bionic observation. The reviewed corpus includes the
original Debian/glibc and Termux/bionic samples, Alpine/musl BusyBox, real
ET_EXEC boundaries, 60 additional Debian Bookworm ARM64 packages, and 20
distinct Alpine v3.22 AArch64 APK packages. Package/runtime variants do not
increase the identity count. `candidates.json` retains the three rejected
public candidates with rationale; `selection.md` records the source/runtime
mix and immutable package/index hashes. The shortfall to the approved target
of 100 is zero. No raw archive or ELF binary is committed.

Local validation remains metadata-only and sample-free:

```sh
python3 scripts/validate-real-samples.py \
  fixtures/real-samples/manifest.json \
  --candidates fixtures/real-samples/candidates.json --tier pr
python3 tests/test_real_sample_manifest.py
python3 tests/test_real_sample_fingerprint.py
python3 tests/test_real_sample_evidence.py
python3 tests/test_real_sample_security.py
```

The checked-in metadata-only baseline aggregate is
[`fixtures/real-samples/baseline-aggregate.json`](fixtures/real-samples/baseline-aggregate.json).
CI keeps the top-level aggregate at schema 2, with distinct-identity feature
frequencies, producer/runtime/loader/page-size coverage, diagnostics, and
first-failure layers. Its nested `functionProtection` projection is schema 3
and records `trackedProjectCount`, `glibcProjectCount`, `muslProjectCount`, and
`bionicProjectCount` alongside per-project records and checksum roots. Baseline
metadata does not promote product support.

Every pull request runs the full 100-project suite on the native
`ubuntu-24.04-arm` runner; no affected-path or sample filter can reduce it.
Scheduled runs use the same registry and runner as `nightly`, and published
releases use it as `release`, adding retention/repeat strength without
replacing PR coverage. The CI-only runner downloads into `RUNNER_TEMP`, checks
archive and extracted-file SHA-256 values, rejects archive traversal, records a
bounded `readelf`/UrProtect report, compares ELF64/little-endian/AArch64/ET_DYN
identity and interpreter against the registry policy, and removes raw inputs
on exit. It never uploads the downloaded archive, ELF, or runtime rootfs.

The merged Slice 4a PR observation covered all 78 registry-declared glibc rows:
31 had individually reviewed exact selectors and 47 were measured-ineligible.
The merged Slice 4b tranche wires all 21 registry-declared musl rows into the
tracked policy, for 100 tracked rows overall (78 glibc, 21 musl, 1 Bionic).
CNB AArch64 inventory review selected only `alpine-fsarchiver` `dynsym:247`
(`main`) and `alpine-dropbear` `dynsym:151` (`sha256_init`); the other 19 musl
rows have explicit measured-ineligible records. All tracked rows retain an
explicit report, and selectors remain exact and individually reviewed.
The ineligible musl inventories show 16 projects with only `_init`/`_fini`,
`busybox` with only utmp-family compatibility routines, `alpine-patchelf` with
lifecycle and generic C++ support routines, and `alpine-zstd` with lifecycle,
trace-hook, and thread-pool helpers but no application entry point or core
compression/decompression function.

Slice 4c tracks one Bionic row, `nodejs`. The lock now uses the Termux
`nodejs_26.14.0_aarch64.deb` archive (SHA-256
`04d8939b6fc4ff3d7c42d46c9700a214813e51e1385451eb2d52725bf269618c`) and
re-derived selector `dynsym:6681` → `main` (`0x249a278`, size 8) from the
locked ELF (SHA-256
`c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37`). Local
Release CLI static validation passes. The refreshed function-protection CLI
replay exits 4 and fails closed at `SemanticPlan` with `InvalidInput` /
`UnwindMetadataMalformed` at offset 20,016,920; no candidate was published and
no transformed function is accepted. Run
[#48051287790](https://github.com/SMlc666/urprotect/actions/runs/48051287790)
is historical for the earlier ICU 78.3 pin: it passed static validation but
the linker could not find `libicui18n.so.79`. Run
[#48059085142](https://github.com/SMlc666/urprotect/actions/runs/48059085142)
then recorded a missing libc++ symbol after setup and wrapper packing passed.
Run [#48070954614](https://github.com/SMlc666/urprotect/actions/runs/48070954614)
passed baseline and outer-wrapper under the then-pinned libsqlite 3.54.1-2
closure: both exited 0, printed `v26.14.0`, and were behavior-equivalent. That
archive is now historical because it rotated out of the CF pool.

The schema-2 lock records all 12 direct Node.js `DT_NEEDED` SONAMEs and their
providers, plus all six GNU version-needs groups. It uses the exact Termux
libc++ 30 archive over the image's libc++ 29 because the new archive exports
the reported symbol; the earlier lock also refreshed c-ares 1.34.8 → 1.34.9,
libsqlite 3.53.4 → 3.54.1-2, and npm 11.20.0 → 12.2.3. The libsqlite
3.54.1-2 pin is historical and has since rotated out of the CF pool. The
current lock pins libsqlite 3.55.0 at 691,112 bytes with SHA-256
`0c8374c392f60b43eb61437dae1b30d1a45807960a6b80f356a398b6b722ea3a`; its
downloaded bytes match the current CF `Packages.gz` index. The lock binds the
index digest and archive sizes/SHA-256 values. A new runner
preflight compares `readelf` output from the locked Node.js binary with the
direct dependency closure and rejects missing providers or changed GNU version
needs before running either target. The same run's function-protection replay
exited 125 with non-empty stdout and empty stderr, leaving no raw CLI producer
report for classification; the artifact projected `CandidateUnavailable` / `Unknown` /
`ProducerOutcomeUnavailable`. The output limit is the producer runner's 1 MiB
capture bound, not Bionic isolation: the `urprotect protect` CLI prints its
diagnostics before writing its report, so the runner terminated it first. The
candidate subprocess now has a 16 MiB bound matching the producer-report limit.
Runs [#48349192649](https://github.com/SMlc666/urprotect/actions/runs/48349192649)
and its rerun failed before Node.js execution because preflight could not
acquire the historical `libsqlite` 3.54.1-2 archive. The lock now uses 3.55.0;
run [#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at code/evidence head `a424d30` confirms the refreshed closure: Node.js baseline
and outer-wrapper are `accepted-and-runs`. This PR-tier runtime result does not
change the locked Node.js ELF or its reviewed function-row result:
`InvalidInput` / `UnwindMetadataMalformed` at offset 20,016,920. Bionic remains
unqualified and the function row remains rejected. Run #48349192649's retained
function-protection report carries that same outcome and source hash, so its
closure acquisition failure does not disagree with the candidate gate.
The later run [#48080107831](https://github.com/SMlc666/urprotect/actions/runs/48080107831)
retains producer exit 4 and the exact `InvalidInput` /
`UnwindMetadataMalformed` outcome at offset 20,016,920. Its stage-level
`CandidateUnavailable` wraps the missing candidate; `producerOutcome` separately
retains the product-specific diagnostic. The gate failure came from its stale
expected offset for the removed 26.4.0-1 binary; the checker now pins 20,016,920.
Exact-head hosted run [#48087701714](https://github.com/SMlc666/urprotect/actions/runs/48087701714),
bound to code/evidence head `bfaf0db`, records `accepted-and-runs` for both
Node.js baseline and outer-wrapper. The function row retains the same
`InvalidInput` / `UnwindMetadataMalformed` outcome at offset 20,016,920, with
no candidate published. Across all 34 selected functions, the artifact records
six validated positives (`gnu-bash`, `python`, `postgresql`, `wget`, `zip`, and
`gdb`) and 28 terminal rejections; an independent replay passes all 100 project
rows and layers. This is PR-tier evidence only; nightly
and release remain open, the Bionic lock remains
`compatibilityStatus=not-established` / unqualified, and `runtimeEvidence`
remains false.

The earlier exact-head PR run [#47617021851](https://github.com/SMlc666/urprotect/actions/runs/47617021851)
used the removed Node.js 26.4.0-1 archive and old selector `dynsym:20826`;
its passing baseline and outer-wrapper observations are historical for that
binary and do not re-establish the refreshed row. Run
[#47981487618](https://github.com/SMlc666/urprotect/actions/runs/47981487618)
is a historical pre-refresh snapshot: its retained Node.js row failed source
acquisition for the removed archive, so its `environment-unavailable` static,
baseline, and outer-wrapper outcomes are not evidence for 26.14.0. The Bionic
tranche gate continues to reject environment-unavailable closure, layer, or
row-measurement evidence.

The exact-head Slice 4a PR run #47556788568 (head `801b6eb`) measured the
then-current 80 tracked rows. Its independent gate passed all 100 registry projects and
every layer; all 78 glibc reports passed, with no omitted inputs or
environment-unavailable rows. The slowest glibc row was `mpv` at 15,085 ms and
the largest glibc row evidence was Python at 7,956,186 bytes. The uncompressed
upload payload was 52,280,884 bytes across 2,744 files, and raw inputs were
absent. This is the Slice 4a PR observation only; Slice 4b evidence is recorded
separately below.

The exact-head Slice 4b PR run [#47599849965](https://github.com/SMlc666/urprotect/actions/runs/47599849965)
(head `4c97e3c`) independently passed 21/21 musl reports, with zero omitted
inputs and zero environment-unavailable musl rows. The aggregate evidence
replay also passed all 100 registry projects and layers. Across the musl
tranche, the slowest row was `alpine-fsarchiver` at 2,968 ms (2,968,819,813 ns) and the
largest sanitized row evidence was `alpine-fish` at 435,525 bytes. The full
visible 100-row upload was 52,429,216 uncompressed bytes across 2,830 files,
within the 536,870,912-byte tier budget. All musl row runtime and sanitized
evidence measurements were within the 600,000 ms and 16 MiB per-row budgets;
raw inputs were absent. The two selected functions ended in terminal
candidate-stage `PassUnsupported` / `ProtectionUnsupportedInstruction`
rejections; neither generated a candidate or transformed function. This
records the PR tier only. Nightly and release must pass independently before
the three-tier acceptance boxes can close.

The historical exact-head Slice 4c PR run [#47617021851](https://github.com/SMlc666/urprotect/actions/runs/47617021851)
(head `fd0f08f`, old 26.4.0-1 archive) independently passed all 100 project reports and layers,
including the one Bionic `nodejs` report. The complete inventory resolved
`dynsym:20826` to `main` (`0x240ef80`, size 8), and the terminal report retained
`PassUnsupported` / `AddressUnmapped` at offset 37,810,052 with
`candidateGenerated=false` and zero transformed functions. Bionic baseline and
outer-wrapper both recorded `accepted-and-runs`. The exact runtime interval was
29,892,725,629 ns (29,892 ms in the summary), and sanitized row evidence was
9,961,975 bytes. The tier upload contained 52,429,220 uncompressed bytes across
2,830 files. The independent replay verified all checksum roots and raw-input
absence; all row and tier costs were within their ratified budgets. This is
PR-tier evidence only: nightly and release remain pending, and the Bionic lock
remains `not-established`/unqualified.

PR #57's hosted run [#47808199893](https://github.com/SMlc666/urprotect/actions/runs/47808199893)
at code/evidence head `93034ff` and on the old Node.js 26.4.0-1 binary failed
the real-sample gate on the changed
Bionic producer outcome. The retained artifact still says
`Unknown` / `ProducerOutcomeUnavailable`; an exact locked CLI replay reports a
single `UnwindMetadataMalformed` error because the `.eh_frame_hdr` contains
bytes outside its declared FDE table (offset 19,702,912), with output
publication failing closed. The runner now preserves that unique structured
error as `InvalidInput`; ambiguous or unsafe diagnostics remain Unknown. No
candidate file was published, the Bionic lock remains unqualified, and no
transformed function is accepted. In the same artifact, `less` moved to a
specific unsupported-instruction rejection; `htop` and `mpv` reached behavior
validation and failed there; `php` remains Unknown because its locked CLI report
has two top-level semantic-plan errors without a unique per-function cause. The
later exact-head run [#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270)
at code/evidence head `26c4a46` now provides the post-fix PR-tier evidence for
these five rows; the recorded outcomes appear in the Slice 4 status below.

PR #57 run [#47818890534](https://github.com/SMlc666/urprotect/actions/runs/47818890534)
at code/evidence head `e07d7ec` reproduced the htop and mpv child-checker
failure. Their baselines exited 0; each transformed target ended by signal 11.
The child runner stopped before retaining the behavior comparison because it
assumed every target had an integer exit status, and the checker also rejected
the retained signal outcome. The branch now writes a hash-bound signal-aware
behavior record and verifies it against the retained baseline, handoff, and
target-loader records. Local replay of a projection from the hosted status and
stream digests passes the child checker with failure at `behavioral-oracle`;
this artifact is historical and incomplete. The later exact-head run
[#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270)
retains the signal-aware outcomes; see the current Slice 4 row summary below.

The earlier elimination-slice-1 run [#47655012919](https://github.com/SMlc666/urprotect/actions/runs/47655012919)
(head `c42db40`) recorded passing end-to-end and selected-function validation
outcomes for `gnu-bash` `dynsym:260` and `python` `dynsym:785`, including
same-runtime behavior checks. At that head, the evidence gate rejected both
reports because their runtime-loader SHA-256 fields were null. The producer was
updated to measure the actual loader resolved inside each row's runtime
closure, failing closed if it is missing or unsafe.

The later exact-head run [#47659392847](https://github.com/SMlc666/urprotect/actions/runs/47659392847)
(head `ea86bb9`) passed the independent evidence gate for all 100 projects and
layers. Exactly two selected rows are validated transformed observations:
`gnu-bash` `dynsym:260` (`test_binop`) and `python` `dynsym:785` (`Py_BytesMain`).
The other 32 selected functions remain terminal rejections. This is PR-tier
evidence only; nightly and release remain open. It makes no broader production
eligibility or support claim.

The local Elimination Slice 3 replay found that all 13 retained
`ProtectionUnsupportedInstruction` rows first stop at `ADRP`. Bounded address
reference collection now permits four locked rows to generate transformed
candidates (`alpine-dropbear`, `alpine-fsarchiver`, `postgresql`, and `wget`).
The Release CLI path uses the same workflow and analyzer; a CLI regression
exercises file-backed ADRP/LDR retention through `urprotect protect`. A locked
input replay confirmed the four candidates and exposed the nine later limits:
six direct calls without an in-function successor, one conditional branch with
unresolved NZCV input, and two relocation-owner cases (with `iproute2` also
reaching unowned `GLOB_DAT` imports). The direct CLI report shows all nine
blockers. Its two relocation/import diagnostics are top-level rather than
function-level, so the matrix projection retains those two rows as `Unknown` /
`ProducerOutcomeUnavailable`; the other seven have precise function-level
diagnostics.

Hosted PR run [#47753481165](https://github.com/SMlc666/urprotect/actions/runs/47753481165)
is bound to code/evidence head `72d2469`; its artifact independently passed
all 100 project rows and layers. The
`postgresql` and `wget` rows pass full end-to-end validation; `alpine-dropbear`
and `alpine-fsarchiver` generate candidates but fail independent Protected
Image validation. Across all 34 selected functions, the hosted artifact records
4 validated positives and 30 rows with end-to-end status `rejected`. Two of
those rows (`bind9` and `iproute2`) remain `Unknown` /
`ProducerOutcomeUnavailable`, so their precise producer classification remains
unresolved. These are PR-tier results;
nightly and release remain open. The downloaded artifact also contained an
older unscoped tree with the 13 ADRP-only records. The run-named artifact is the
matching evidence for code/evidence head `72d2469`, so the apparent
CLI/workflow divergence was caused by comparing different artifact trees.

The local Elimination Slice 4 replay traced the five `AddressUnmapped` rows to
direct tail branches whose targets have exact executable ownership: three
unique `STT_FUNC` extents and two unique `.eh_frame` extents. The producer now
emits those branches only after proving the target mapping and extent. The
locked Release CLI transforms and publishes `htop` and `mpv`; `less` reaches a
separate unsupported-instruction blocker, while `nodejs` and `php` produce a
function candidate but still fail closed during unwind-header or relocation
validation. All five local CLI runtimes are below the row runtime ceiling, but
these runs do not establish independent end-to-end positives or sanitized
evidence measurements. The historical exact-head PR run on the old
26.4.0-1 Node.js binary
[#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270)
at code/evidence head `26c4a46` passed and is the evidence of record for these
five rows. It records `htop` and `mpv` rejected at
`baseline-target-behavior` (baseline exit 0, target signal 11), `less` as
`PassUnsupported` / `ProtectionUnsupportedInstruction` at offset 115,548,
`nodejs` as `InvalidInput` / `UnwindMetadataMalformed` at offset 19,702,912,
and `php` as `Unknown` / `ProducerOutcomeUnavailable`. Totals remain four
validated positives and 30 terminal rejections. The Slice 3 artifact
[#47753481165](https://github.com/SMlc666/urprotect/actions/runs/47753481165)
is historical for these five rows. This is PR-tier evidence only; nightly and
release remain open, and the Bionic lock remains unqualified.

Pre-Slice-6 local Elimination Slice 5 CLI replays advance the four bounded-CFG no-return
rows and gdb `xrealloc` beyond their former CFG errors. Two publish CLI
candidates (`zip`, `gdb`); three reach later relocation/import failures
(`ffmpeg`, `perl`, `traceroute`). These local runs establish no validated
positive. The earlier run [#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270)
is historical for these rows. Hosted PR artifact
[#47981487618](https://github.com/SMlc666/urprotect/actions/runs/47981487618)
is a historical pre-refresh snapshot bound to code/evidence head `500a007`.
It records
six validated positives (`gnu-bash`, `python`, `postgresql`, `wget`, `zip`,
and `gdb`) and 27 terminal rejections among the 33 selected rows it could
execute. It validates `zip` and `gdb` as new positives and eliminates the
bounded-CFG no-return category. `ffmpeg`, `perl`, and `traceroute` now stop at
candidate publication in the `RELATIVE` / `GLOB_DAT` relocation-owner family.
The artifact's Node.js row is blocked at source acquisition by the removed
26.4.0-1 archive and therefore contributes no refreshed Bionic function
outcome. This is PR-tier evidence only; it does not qualify the Bionic lock.
The historical `gnu-bash`
`dynsym:2385` `main` selector is not active in that artifact; its current
selected function is `dynsym:260` `test_binop`. At that checkpoint, refreshed-
binary run #48087701714 superseded the pre-refresh totals with six validated
positives and 28 terminal rejections across all 34 selected functions. Run
#48213475610 later recorded 8/26, and PR #59's final run #48233350534 records
14/20. PR #60's 14/20 row totals are from run #48424666886 at code/evidence
head `a424d30`; hosted run #48450635664 at code/PR head `9630112` confirms the
call-target proof change, and run #48459205407 at head `584ada6` confirms the
`RET Xn` operand-specific fail-closed change. Run #48467640742 at head
`6ab9dc5` confirms the X30-value and bounded-fallthrough fixes. Runs
#48332112597 at `9ebc3ac` and #48311229433 at `b2d5fca` are historical Slice 7
snapshots.

**Local Elimination Slice 6 producer replay.**
Fresh Release CLI replays used the six exact policy-locked archives and ELF
members. The producer now proves 25 selected-function `R_AARCH64_RELATIVE`
owners through unique writable `.got` slots and exact allocated-section / load
segment targets, and five versioned object `GLOB_DAT` imports: `stderr@GLIBC_2.17`
from `libc.so.6` and `__stack_chk_guard@GLIBC_2.17` from
`ld-linux-aarch64.so.1`. Source rehydration re-derives these owners and rejects
missing or mismatched version facts.

| Project / selector | Local Release CLI outcome |
| --- | --- |
| `bind9` `dynsym:372` | `main` transforms; candidate publishes |
| `iproute2` `dynsym:716` | `main` transforms; candidate publishes |
| `php` `dynsym:2339` | `sapi_startup` transforms; candidate publishes |
| `ffmpeg` `dynsym:371` | `main` transforms; candidate publishes |
| `perl` `dynsym:289` | `main` transforms, then publication fails closed on `UnwindAddressMapMissing` at 3,458,019 and `UnwindMetadataUnsupported` at 3,457,980 |
| `traceroute` `dynsym:82` | `error` transforms; candidate publishes |

Candidate publication is not independent row validation. At that earlier
checkpoint, run [#48087701714](https://github.com/SMlc666/urprotect/actions/runs/48087701714)
at code/evidence head `bfaf0db` was the hosted record: six validated positives
and 28 terminal rejections. It was later superseded by the exact-head PR #59
evidence below. Nightly and release remain open; the Bionic lock remains
unqualified.

**PR #59 interim hosted evidence.** Run
[#48213475610](https://github.com/SMlc666/urprotect/actions/runs/48213475610)
at code/evidence head `11563be` (then the PR head) recorded 8 validated
positives and 26 terminal rejections across all 34 selected functions. That
interim snapshot is superseded by the final hosted result below.

The `nmap` `dynsym:539` positive in run `48213475610` is a same-tier change between code snapshots.
The earlier `BL` +0x200/no-fallthrough note was a local diagnosis; run
`48087701714` at `bfaf0db` retained only `CandidateUnavailable` / `Unknown`
for the same selector and source. The prior artifact has no specific producer
diagnostic, so the transition is not attributed to that local BL diagnosis or
a tier change.

Run `48213475610` has four Slice 6 behavior-stage failures. `bind9`
`dynsym:372`, `iproute2` `dynsym:716`, and `ffmpeg` `dynsym:371` failed under
invalid version-probe argv even though the PR project-baseline layer was
not-applicable; baseline and target statuses/streams matched at status 1,
255, and 1, respectively. Their runtime-closure argv are `/usr/bin/dig -v`,
`/sbin/ip -V`, and `/usr/bin/ffmpeg -version`. The local policy and runner now bind
those same commands as tier-scoped selected-function probes and require the
probe, manifest, and closure argv to agree. The project-baseline layer remains
not-applicable for PR. `php` `dynsym:2339` is a real behavior failure in that
artifact: baseline exit 0, transformed target signal 11. Its source branch at
`0x28aba0` targets the exact FDE-owned function at `0x28ea70`; rehydration had
left that external `Branch26` bound to the stale pre-placement address. The
local fix re-derives the exact external owner and re-encodes the branch. The
locked local CLI now publishes the PHP candidate; the final hosted run below
confirms PHP behavior passes. A source-present GLOB_DAT claim now must
match an exact validated object-owner or typed dynamic-import contract; the
orphan-claim regression and existing import workflows pass. Fresh hosted
confirmation is recorded below.

**Final PR #59 hosted evidence.** The director-verified artifact for run
[#48233350534](https://github.com/SMlc666/urprotect/actions/runs/48233350534)
is fully green and bound to code/evidence head `edf2e9d`. It records **14
validated positives and 20 rejections among the 34 selected rows**: `bind9`,
`ffmpeg`, `gdb`, `gnu-bash`, `htop`, `iproute2`, `mpv`, `nmap`, `php`,
`postgresql`, `python`, `traceroute`, `wget`, and `zip` are validated
positives. This remains the PR #59 evidence of record at code/evidence head
`edf2e9d`; the later PR #60 result is recorded separately below.

The external `Branch26` rebind resolved the stale-branch behavior failures for
`php`, `htop`, and `mpv`; all three pass behavior. The corrected locked probes
validate `bind9`, `iproute2`, and `ffmpeg`. Perl remains rejected as hosted
`Unknown`, while its precise local CLI unwind blockers remain
`UnwindAddressMapMissing` at `3,458,019` and `UnwindMetadataUnsupported` at
`3,457,980`. These are PR-tier results only; nightly and release remain open,
and the Bionic lock remains unqualified.

**Elimination Slice 7 hosted evidence and guard-proof review fix.** Hosted run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
passed at code/evidence head `a424d30`, with **14 validated positives and 20
rejections**. It records `apache2` `dynsym:3347` as `Unknown` /
`ProducerOutcomeUnavailable` with no diagnostic offset retained; `neovim`
`dynsym:2543` as `CandidateNeedsValidation` / `IndirectTargetUnresolved` at
554,460; and `nginx` `dynsym:1073` as `CandidateNeedsValidation` /
`IndirectTargetUnresolved` at 153,140. These are the latest hosted
classifications for those rows. Run [#48332112597](https://github.com/SMlc666/urprotect/actions/runs/48332112597)
at code head `9ebc3ac` and the earlier run
[#48311229433](https://github.com/SMlc666/urprotect/actions/runs/48311229433)
at `b2d5fca` are historical snapshots.

The resolver proves the ADRP/ADD table-base producer dominates each dependent
step and indexed load across modeled CFG paths. It checks every resolved table
and default destination for dispatch cycles, rejects conditional-guard re-entry
without a fresh CMP, and fails closed if the checked index or NZCV cannot be
shown to survive to the next load. Commit `0935d00` adds a regression where a
signed-16 table entry targets B.LS and the post-load target ADD overwrites the
checked index; both analysis and workflow reject it before candidate
publication. Fresh locked Release CLI replays after this fix reject all three
rows and publish no candidate. Apache2 locally reports
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at 260,672 because a
resolved dispatch destination can reach the indexed load without a fresh
bounds guard; its hosted projection is `Unknown` / `ProducerOutcomeUnavailable`
with no offset. Neovim is `CandidateNeedsValidation` / `IndirectTargetUnresolved`
at 554,460 both locally and hosted. Nginx is `CandidateNeedsValidation` /
`IndirectTargetUnresolved` at 153,140 both locally and hosted; the current local
guard walk also rejects a resolved destination that can reach the indexed load
without a fresh bounds guard.

Hosted run [#48439680256](https://github.com/SMlc666/urprotect/actions/runs/48439680256)
evaluated code/PR head `927bf35`. Its real-sample matrix and CI quality gate
passed, and managed tests passed after the FIFO-flake rerun; the director-verified
rerun result is 845/845. This confirms the guard-proof change in `0935d00` on
that code head. Hosted run [#48450635664](https://github.com/SMlc666/urprotect/actions/runs/48450635664)
completed successfully at code/PR head `9630112`: the real-sample matrix,
managed tests, and CI quality gate passed, with artifacts bound to that head.
The director-verified summary was 18 passing / 24 skipped with no rerun. This
confirms call-target modeling in `26ea809`. The **14 positives / 20 rejections**
above remain attributed to run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at code head `a424d30`. Hosted run [#48459205407](https://github.com/SMlc666/urprotect/actions/runs/48459205407)
completed successfully at code/PR head `584ada6`; the real-sample matrix,
managed tests, and CI quality gate passed, with a director-verified summary of
18 passed / 24 skipped. It confirms the `RET Xn` operand-specific fail-closed
change in `3627a3c`. The newer X30-value tracking and bounded-fallthrough
changes are also confirmed by hosted run
[#48467640742](https://github.com/SMlc666/urprotect/actions/runs/48467640742)
at code/PR head `6ab9dc5` (18 passed / 24 skipped; matrix, managed tests, and
quality gate succeeded). The newer external-branch LR check and missing-call-
continuation checks are confirmed by hosted run
[#48477332570](https://github.com/SMlc666/urprotect/actions/runs/48477332570)
at code/PR head `853eefb` (18 passed / 24 skipped; matrix, managed tests, and
quality gate succeeded). This confirms `227b0e6`; the **14 positives / 20
rejections** remain attributed to run #48424666886 at `a424d30`. The newer
entry-prefix and base-dominance X30 propagation fix is confirmed by hosted run
[#48487358297](https://github.com/SMlc666/urprotect/actions/runs/48487358297)
at code/PR head `c8ae262` (18 passed / 24 skipped; matrix, managed tests, and
quality gate succeeded); this confirms `c1787de`. The **14 positives / 20
rejections** still belong to run #48424666886 at `a424d30`. The additional
exit-aware `HasCallOrClobberOnPath` update is confirmed by hosted run
[#48493967394](https://github.com/SMlc666/urprotect/actions/runs/48493967394)
at code/PR head `d4da65e` (18 passed / 24 skipped; matrix, managed tests, and
quality gate succeeded); this confirms `f163cef`. The **14 positives / 20
rejections** still belong to run #48424666886 at `a424d30`. This docs-only
commit is the PR head; CI on it confirms documentation only, not a new evidence
run. Nightly and release remain open.

### Elimination Slice 8: BLR target provenance — hosted record and review fixes

Historical Slice 8 PR-tier evidence of record was run
[#48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842),
bound to code/evidence head `986bec0` (superseded by run
[#48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014)
at `6dc68f7`, recorded under Slice 9 below). Its green, PR-clean artifact
recorded **14 validated positives / 20 rejections among 34 selected rows**. All six
Slice 8 rows are `CandidateNeedsValidation` / `IndirectTargetUnresolved`, with
no candidate, matching local outcomes: `aria2` `dynsym:27` at 4,740; `cpio`
`dynsym:141` at 92,644; `gnu-tar` `dynsym:240` at 262,292; `git`
`dynsym:262` at 2,599,656; `caddy` `dynsym:140` at `0x4714f8`; and
`git-lfs` `dynsym:83` at `0x4684a8`. The
original 14/20 baseline remains attributed to run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at code/evidence head `a424d30`; #48880649018 at `4e54397`,
#48868451575 at `b0bd7db`,
#48855581996 at `6c760e5`,
#48816010838 at `0268b8b`, #48784099591 at `1c0d14d`,
#48742594466 at `ee66049`, #48691042833 at `66331ea`,
#48652766223 at `1821236`, #48644979423 at `85d092e`, and #48567233394 at
`c5c51ba` and #48838658504 at `b9aaa68` are historical hosted records.
Nightly and release remain open. Run #48896046842 confirms the re-review 9
code fix `de2561b` at code/evidence head `986bec0`. This is historical Slice 8
evidence; it is superseded by the Slice 10 hosted record below and does not
verify the later Slice 10 review fixes.

### Elimination Slice 10: bounded closed-entry inventory producer

The table below records the last six locked Release CLI replays before review
checkpoints `1270131`, `eb16965`, `fad9575`, `7a2ffa6`, `adab292`,
`01aac5b`, `3938c14`, `2bab8eb`, `578e792`, `44ab92d`, `e648618`,
`51db36e`, `d90dd1c`, `5996ae3`, `a10a27d`, `bd80f01`, `e738763`,
`06ebdec`, `f6e2e6a`, `5f7ad7f`, `b09dbce`, `7ca5ab7`, `f054b1e`,
`40e9745`, `4516620`, `d17f7ec`, `c8557a5`, `50ca779`, `0ae6f5d`,
`a67cc38`, and `63a1c7b`. Those
runs exited
4 at `SemanticPlan`,
published no candidate, and retained `CandidateNeedsValidation`. They are not
fresh replays of those checkpoints: sanitized evidence removed the locked raw members,
and the repository's acquisition and execution path is CI-only. The current
review-follow-up code therefore has focused local regression evidence, but no
new six-row CLI replay claim.

| Row | Last local result before review-follow-up fixes |
| --- | --- |
| `aria2` `dynsym:27` | `IndirectTargetUnresolved` at 4,740; closed-entry inventory unavailable because `.gcc_except_table` unwind routes are not modeled. |
| `cpio` `dynsym:141` | `IndirectTargetUnresolved` at 92,644; the inventory stops at an unbounded computed BLR at `0x43c0`. |
| `gnu-tar` `dynsym:240` | `IndirectTargetUnresolved` at 262,292; the inventory stops at an unbounded computed BLR at `0xb560`. |
| `git` `dynsym:262` | `IndirectTargetUnresolved` at 2,599,656; BLR `0x207c4` loads X3 from one of 141 RELATIVE pointer slots in `0x3907f8..0x391530` (stride `0x18`, field `+8`). The table is in writable `.data` outside `PT_GNU_RELRO`, so its exact initial values do not establish an immutable runtime target set. The selected RELATIVE slot `0x3a13f0` points to `0x27a360` but is also outside RELRO; inventory stops before that separate slot check. |
| `caddy` `dynsym:140` | `FunctionAnalysisIncomplete` at 4,658,444 after the inventory and exact `runtime.rt0_go` owner proof succeed. |
| `git-lfs` `dynsym:83` | `FunctionAnalysisIncomplete` at 4,621,500 after the inventory and exact `runtime.rt0_go` owner proof succeed. |

These dispositions identify the observed source and first producer blocker;
they do not prove that any unresolved target set is impossible. The generic
producer is bounded to 16 MiB of source, 4 MiB of allocated executable-section
bytes, 1,000,000 route facts, 8 MiB of route-identity text, and 1,048,576
link-register route instructions. The Go path has separate limits of 64 MiB of
source, 32 MiB of executable-section bytes, 64 MiB of pclntab bytes, 2,000,000
functions, 1,000,000 route facts, 32 MiB of route material, 1,048,576
link-register route instructions, and a 32 MiB direct-ingress probe. Each path
also bounds its executable-data probe (4 MiB generic, 32 MiB Go).

`PF_X PT_LOAD` flags remain the runtime permission authority. Every executable
load must be file-backed without a memory tail, aligned, non-overlapping, and
contain mapped allocated executable code; a data-only executable load leaves
the inventory unavailable. Every allocated executable section must map to
exactly one such load, be aligned and non-overlapping, and decode word by word.
Direct roots and transfer targets must resolve to an exact decoded instruction
in those executable sections. Aligned direct or validated-table targets in
data, executable gaps, or unmapped space fail closed; a fallthrough to the
exact start of a source-validated Go terminal-undefined suffix remains its
narrow modeled terminal sink. Allocated non-`SHF_EXEC` sections that share a `PF_X`
load are bounded-probed for control-transfer and exception encodings; non-code
load gaps are raw-pointer-probed. Non-allocated metadata is not runtime-mapped
and is excluded. These checks do not turn data into functions or create a
general BLR-owner set. Uncovered roots/targets, unmapped gaps, malformed
sections, unsupported unwind routes, and budget exhaustion fail closed.

Defined non-local dynamic-symbol entries are roots regardless of symbol type
or size when they resolve to executable code; non-executable data values do not
become code roots, and uncovered executable roots fail closed. Nonselected
computed transfers fail closed except exact executable PLT `BR X17` stubs,
the bounded undefined weak-function `GLOB_DAT`
`ADRP/LDR/CBZ/MOV/BR X16` hook, and Go's fully validated read-only indexed
`BR X27` tables. ELF entry, lifecycle, function-symbol, FDE, IRELATIVE, and
IFUNC roots into PLT code fail closed, as does fallthrough from outside PLT
code into it. Go indexed-table destinations exclude all PLT code, including
exact stub starts. An admitted direct call may target PLT code only at an exact
validated stub entry; internal PLT fallthrough remains part of that stub route.
Weak-hook
routes require exact hook entry with no mid-sequence ingress, the expected
branch mnemonic/register, and exclusive relocation ownership; weak hooks also
require one `PT_INTERP`, a writable file-backed slot, exactly one
`PT_GNU_RELRO` header in the image with exact file-offset and memory coverage,
no same-name loader-visible definition in dynamic symbols or
the at-most-2,000,000-row bounded static-symbol scan (malformed or over-budget
tables fail closed), and no overlapping RELA or RELR writer. Go table routes
require the exact guard and base/load sequence, bounded immutable table
bytes, and validated destinations. The bounded Go CFG follows intra-owner BL
targets and exact validated sibling `BR X27` table edges; any reachable
unmodeled sibling indirect branch or out-of-range index fails closed. Go
protected-range ingress checks include FDE starts and all defined non-local
dynamic-symbol starts, including NOTYPE and zero-size rows. No
startup, async-preemption, signal-return, or other runtime callback waiver
closes an unbounded computed route. An FDE identifies a call site's source
range but never bounds its BLR destination. The image-wide X30 route proof
checks modeled roots and reachable flow. Route joins preserve X30 addresses
unless each incoming value is independently safe; returns and external exits
reject X30 values into undecoded `PF_X` memory, PLT/weak-hook entries and
interiors, and guarded Go-transfer interiors. The only undecoded-`PF_X`
exception is an authentic BL/BLR continuation at the exact start of a
source-validated Go terminal-undefined suffix. X30 memory provenance reads
only unique file-backed loader-stable slots: read-only slots or writable
exact-RELRO slots when a runtime linker will apply relocations and seal RELRO
(exactly one `PT_INTERP`, or an `ET_DYN` `SharedObject` loaded by another
image's linker). Static PIE has no interpreter to apply relocations or seal
RELRO, so its writable RELRO ranges are not stable. Dynamic RELATIVE slots
require a dynamic relocation row, symbol index zero, a nonnegative addend,
and exclusive writer ownership; section-linked RELATIVE rows are unsupported.
Section-backed pointers require ABS64, a valid ordinary in-range
`st_shndx` or `SHN_ABS`, and checked signed `S+A`; reserved indices such as
`SHN_COMMON` and unresolved `SHN_XINDEX` fail closed. A section-linked
`SHN_UNDEF` never falls back to `.dynsym`; dynamic relocations resolve through
`.dynsym`, and section-only relocations through their linked table. Plain
64-bit LDR provenance uses its effective address (the pre-update base for
post-index forms), while every W-register write clears address provenance.
For a section-only ABS64 pointer read, the raw file word must already equal
resolved `S+A`: the runtime loader does not apply section relocations. Dynamic
RELATIVE values retain their separate loader-applied proof. The shared Generic
and Go route walk applies bounded stack-write effects to exact local targets
with one exact body extent. Those effects require contiguous decoded
instructions, modeled control flow, a returning path at the entry SP, and work
within fixed instruction and state budgets. A bounded local-call summary joins
all returning paths. It retains an old caller-slot fact only when unchanged on
every path. New stack-base spills propagate only when identical across every
path; X0-X29 stack-base facts are conservatively merged, with disagreement
represented as unknown and returned to the caller. New consistent spills
remain tracked at any caller-relative offset, including below callee-entry SP.
A divergent spill, escaped alias, missing return, or work-budget exhaustion
fails closed.
Unresolved BLR and unknown-ABI calls never preserve caller stack facts. A
source-proved canonical BLR owner callsite or exact validated AAPCS stub may
preserve them only with known SP, no stack-base spills or aliases in X0-X29,
and no saved-X30 or code-address spill below SP. X19-X29 provenance survives
only such an exact validated AAPCS call; Go and unknown-ABI calls clear it.

The indirect-call owner prepass uses a separate memory-effect contract: until
it has a bounded callee memory-write summary, every direct or indirect call
clears stack-stored owner facts, including `ImportedFunction` and `ElfAddress`
facts. `ValidatedAapcsCallSites` are produced only by selected exact-owner
proofs for canonical `BLR`; authenticated forms remain inventoried but do not
produce a validated call site. The shared LR consumer checks the indirect-call
flag and canonical `BLR` mnemonic again before accepting a site.
The transfer model tracks saved X30, stack-base, and exact 64-bit GPR address
spills through unindexed SP-relative LDR/LDUR and LDP/LDNP reloads; overlapping
writes invalidate affected facts. Pair memory footprints include both lanes
for LDP/LDNP/LDPSW and supported exclusive pair forms; an unknown lane shape
fails closed. The decoder classifies pair store/load writeback with the base
aliasing either data lane as unclassified, so it cannot create trusted spill
facts. The lifecycle-array and relocation-offset readers keep their own
resolvers.
GPR pair-load output facts are snapshotted from the pre-instruction state so
writeback and an earlier output lane cannot change a later lane's slot lookup.
SP stack-slot facts follow checked 64-bit ADD/SUB-immediate operations from a
tracked stack-derived base, including its current displacement, and pure
64-bit MOV aliases. Unsupported SP writes, including masks and unmodeled arithmetic,
clear the tracked offset. Unknown returns and exits also fail closed.
Rehydration rederives the closed-entry inventory from the same source digest
before Native Image publication. HostContext X0 callback evidence
can only come from the exact HostContext proof context; a generic
function-owner provider cannot
substitute for missing HostContext closed-entry evidence.

The bounded Go CFG evaluates MOVZ shifts in unsigned wide values before its
table-index cap, clears X0–X30 range facts on call continuations, and clears
X30 on intra-function callee edges. ABS64 addends that cannot produce a
representable target, including `long.MinValue` underflow, return
`Unsupported` without throwing. Writable RELRO checks require exactly one
`PT_GNU_RELRO` header across the image in lifecycle, X30-pointer, and
relative-owner consumers; read-only file-backed slots do not require RELRO.

External DSOs, host callbacks that re-enter the selected function,
signal-context edits, and external `longjmp`/context-restore implementations
are outside this image-local inventory scope. `child.general-ownership`
remains open. Round 4 also invalidates
saved X30 facts on overlapping stack stores and X19–X29 address facts across
Go/unknown-ABI calls, with regressions for overlapping widths, stack aliases,
non-overlapping stores, paired spills, and unknown-call clobbers. Same-name
defined exports cannot be claimed as GLOB_DAT imports; producer and source
revalidation regressions pin the rejection. Round 4 makes publication
dispatch exhaustive for retained BLR owner kinds: exact targets require a
static-pointer contract; runtime targets require a source-revalidated
HostContext, in-image, or uniquely bound ELF-import contract; TLSDESC is
accepted only by its exact source-bound contract; other BLR claims fail closed.
The stack-slot route walk has a 1,048,576-operation aggregate work budget and a
4,096-live-slot cap; lifecycle arrays have a 1 MiB / 131,072-slot aggregate
limit per scan phase with exact duplicate ranges skipped. Regressions cover an
unowned selected-helper BLR on production-default rehydration, straight-line
stack-state growth, and lifecycle-array deduplication/caps. The re-review 4
fixes use decoder memory-effect classes for saved-X30 tracking, discard saved
slots across unknown calls when a stack-derived pointer escapes, and require
full-width reloads; regressions cover CAS, LDADD, SWP, passed-slot calls, LDR
W30, and LDP W29/W30. All decoded indirect calls, including BLRAA/BLRAB and
their zero-modifier forms, enter owner/completeness scans; authenticated forms
fail closed without a recognized contract. Lifecycle relocation slots now
use a shared dynamic/section RELA offset index capped at 262,144 source rows;
loader, lifecycle, instruction-relocation, and LR-route lookups reuse it.
Re-review 5 also closes saved-X30 invalidation gaps for 16-byte CASP/STXP
writes and stack-derived aliases copied or spilled before an unknown call.
Regressions cover both pair-atomic forms, MOV copies, and spill/reload aliases.
Review-fix checkpoints `1270131` and `eb16965` close AGY's eight findings at
their shared producer/proof boundaries: HostContext planning and publication
require the exact HostContext closed-entry context without a generic-owner
fallback; Go BLR/FDE membership no longer acts as a destination proof, and the
X30 route scan includes sibling Go functions and modeled call targets; `PF_X`
loads, non-code regions, and raw data-pointer paths are included in bounded
route checks; PLT/weak-GOT entries require exact entry, register, sequence, and
RELA/RELR writer checks and reject same-name loader-visible definitions in
dynamic symbols and bounded static symbol tables, including non-function
symbols; Go `SVC` and runtime-resume waivers are removed except
the exact validated read-only X27 table route; CFG state tracks MOVZ shifts,
SP aliases, call clobbers, flags, destination registers, and full memory write
footprints; and relocation results are accepted only for supported pointer
types. Regression coverage was run locally: the relevant DirectInvoker filters
passed 290/290, `FunctionProtectionTests` passed 90/90, closed-entry and
rehydration filters passed 7/7, write/provenance filters passed 10/10, Go
computed-transfer filters passed 21/21, and terminal-range positives and
negatives passed 7/7. The weak-GOT symbol/route regression filters also passed
15/15 after the static-export fix. These are focused checks, not hosted
validation or a fresh six-row replay. No selector was broadened, no new
positive is claimed, and
`child.general-ownership` remains open.

Review 7 closes caller-stack and spill-provenance gaps at the shared LR route
transfer, requires raw section-only ABS64 pointer words to match resolved
`S+A`, and rejects pair memory writeback when the base aliases a data lane.
Checkpoint regressions were red before fixes and pass in the combined focused
Release direct-invocation probe (28/28 methods); the Release test-project build
completed with zero warnings and errors. Checkpoints are `f054b1e`
(stack-base reload provenance), `40e9745` (BL/BLR caller-stack invalidation),
`4516620` (section ABS64 raw-value match), and `d17f7ec` (pair writeback
alias). No fresh six-row replay, new positive, selector broadening, or support
promotion is claimed; `child.general-ownership` remains open.

The Slice 8-era local replays all rejected before publication as
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at their reviewed
offsets; Slice 10's newer local outcomes are listed above. Run #48838658504 confirms hosted evidence through code head `b9aaa68`;
run #48896046842 was the Slice 8 hosted record through code/evidence head
`986bec0` (confirming re-review 9 code fix `de2561b`), now superseded by run
#48914386014 at `6dc68f7`.

The ratified Slice 4 measurement ceilings are 600,000 ms runtime and 16 MiB
sanitized evidence per row, plus 512 MiB of uncompressed uploaded evidence per
tier. A row over either per-row ceiling fails the gate. CI measures the visible
uncompressed payload before upload and skips the artifact upload if it exceeds
the tier ceiling. The 100-row Slice 4 summary lists every tracked row with row
and tier budget status. Payload-byte limits count retained file contents, not
the compressed artifact size.

The result gate distinguishes static validation from execution: static success
is `validated` (the sample process did not run), while execution success is
`accepted-and-runs`. Other results are `expected-rejected`,
`unexpected-rejection`, `unexpected-acceptance`, `runtime-failure`,
`environment-unavailable`, and `not-applicable`. A missing isolation capability
for an applicable oracle fails the required CI gate. Ordinary packages are
explicitly `not-applicable` to HostContext unless they declare `urp_entry`; a
real-sample observation discovers or locks a regression and does not
automatically promote an ELF/HostContext support claim.

Terminal rejections remain unresolved engineering debt until converted into
validated positives or supported by evidence of fundamental theoretical
impossibility. Closing three-tier measurement acceptance confirms complete
measurements; it does not resolve a rejection or establish production
eligibility. Automatic production eligibility is based on validated positive
observations; negative observations do not establish eligibility, and “cannot
do it now” is not an accepted resting state.

Compatibility changes must include a real-sample impact table in the plan:
project IDs, feature/layer, oracle, expected result, and evidence path. A new
support claim still requires a controlled positive fixture, nearest-negative
fixture, stable diagnostic, layer-specific oracle, contract update, and
retained real-sample evidence.

### Elimination Slice 9 — terminal direct calls

Local replay produced independently rehydrated AArch64 candidates for
**gawk, irssi, tig and Lua**. All five reviewed selectors now pass the
terminal BL check. Graphviz still stops at three unversioned object imports.
The proof requires a versioned libc symbol, exclusive relocation slot and
exact PLT instructions. Rehydration checks the source call, retained map and
fixup, and final branch target. No selector or function extent changed.

The preceding hosted PR-tier success was director-verified
[#49007590738](https://github.com/SMlc666/urprotect/actions/runs/49007590738)
at `e1572f2cc31fcb46c5b751c852ec6dbf67091aff`: 18 successful checks, 0
failing, and 24 skipped; `managed-tests` passed 1236/1236; `protection-and-tls`
passed its 60-row transformed TLS runtime matrix; and the PR-tier real-sample
gate checked 100 projects and all layers.

An earlier green hosted observation recorded here is run
[#49129630165](https://github.com/SMlc666/urprotect/actions/runs/49129630165):
PR #63 `pull_request`, branch `feat/closed-entry-inventory`, full head
`e70956d5e1476ecd9e348bde75f88f27058d3246`, conclusion `success`; all required
CI jobs were green. Its real-sample artifact verifies the existing 18
positives and records no new positives. This hosted run predates review-fix
checkpoints `1270131` and `eb16965` and does not verify that code or this
documentation checkpoint. The preceding PR #62 observation
[#49029356127](https://github.com/SMlc666/urprotect/actions/runs/49029356127)
at `3d58203fab9b3b14e0516f52d83e674e2150aa8a` remains historical; it reported
18 successful checks, 0 failing, and 24 skipped, with `managed-tests` at
1249/1249 and the 60-row transformed TLS runtime matrix green. Its preceding failed run
[#49024295557](https://github.com/SMlc666/urprotect/actions/runs/49024295557)
remains historical: it recorded 1248/1249 managed tests and the architecture
boundary failure, both corrected by the commits included in `3d58203`.

The later review-follow-up run
[#49157854152](https://github.com/SMlc666/urprotect/actions/runs/49157854152)
at head `4bdf01971eff68bc0058c818e50e803e0772695b` failed managed tests
38/1,387. Its assertion traces show inventory rejection during fixture
creation, not a FIFO timeout. The local correction distinguishes shared-object
`e_entry` from executable roots, gives the synthetic static-pointer fixture a
read-only metadata load and separate code load, and aligns review regressions
with the exact HostContext planning/publication checks. Release build passed;
90 direct focused test-method invocations passed. Local VSTest could not
connect to testhost within 90 seconds, so no local VSTest suite pass is claimed.
The earlier #49129630165 artifact still verifies the prior 18 positives with
no new positives; it predates and does not verify that correction.

The previous hosted baseline is run
[#49166608113](https://github.com/SMlc666/urprotect/actions/runs/49166608113)
at code head `a25a9a99ae975cfde75c5cfed83bfeebc8a46964`: CI was green and its
artifact verifies the 18 existing positives with no new positives. It
confirms the correction for run #49157854152 and is superseded as the latest
hosted observation by the run below.

At the prior checkpoint, the last fully green hosted observation was run
[#49179042360](https://github.com/SMlc666/urprotect/actions/runs/49179042360)
at code head `727bace5fe6c4bbb98614ac45a4b2e4edc9f6134`; the pull-request run
completed successfully with green CI. Its real-sample artifact verifies the
18 existing positives and records no new positives. It predates local
checkpoints `01aac5b`, `3938c14`, `2bab8eb`, and `578e792`, so it does not
verify those changes. No fresh six-row replay or support promotion is claimed;
`child.general-ownership` remains open.

The subsequent hosted run
[#49191836168](https://github.com/SMlc666/urprotect/actions/runs/49191836168)
tested PR head `5c7c7db` and failed `managed-tests` (1,407/1,409 passed).
The genuine failure was the exact Morestack call-continuation return into its
source-validated terminal-undefined suffix; local checkpoint `44ab92d` now
preserves only that exact call continuation. The other failure was the known
two-second FIFO promptness timeout; the isolated FIFO case passed locally. All
other validation jobs, including `real-sample-matrix`, succeeded. Run
`49191836168` predates `44ab92d` and does not verify this fix.

The preceding fully green hosted observation was run
[#49212101732](https://github.com/SMlc666/urprotect/actions/runs/49212101732)
at head `28ee228ed168eef018e7b85ca002dca77d4d369f`; all required CI jobs were
green, and its real-samples artifact verifies the 18 existing positives with
no new positives. It predates local review-5 checkpoints `d90dd1c`, `5996ae3`,
`a10a27d`, and `bd80f01`, so it does not verify those changes. Focused local
Release direct-invocation checks passed for SP aliases, X30 pointer sources,
static-PIE RELRO, and relocation symbol indices. No fresh six-row replay, new
positive, selector broadening, or support promotion is claimed;
`child.general-ownership` remains open.

The latest fully green hosted observation is run
[#49238731294](https://github.com/SMlc666/urprotect/actions/runs/49238731294)
at code head `bbb62a3866b17e369243fa22f09303c97d5a1dba`; GitHub reports the CI
run completed successfully. Its real-samples artifact verifies the 18 existing
positives and records no new positives. It predates local review-7 checkpoints
`f054b1e`, `40e9745`, `4516620`, and `d17f7ec`, so it does not verify those
changes. The Release test-project build completed with zero warnings/errors,
and the focused direct-invocation probe passed 28/28 methods. No full VSTest
suite pass or fresh six-row replay is claimed. No new positive, selector
broadening, or support promotion is claimed; `child.general-ownership` remains
open.

The subsequent hosted run
[#49255219819](https://github.com/SMlc666/urprotect/actions/runs/49255219819)
at head `8158acc7a07dcf2d8cbd86adc75b54e08673c0eb` failed both
`managed-tests` and `protection-and-tls`. The managed failures included
closed-entry owner and fixture routes ending in `IndirectTargetUnresolved` or
`unsafe-return`; the CFI/unwind producer in `protection-and-tls` stopped at
`urp_entry`'s BLR with `function-owner-link-register-route-inventory:unsafe-return`
and emitted zero transformed functions. Its preceding transformed TLS matrix
step passed. The shared cause was loss of an exact static callback target
spilled through an SP-relative slot after unconditional call invalidation; the
bounded local call-effect fix is checkpointed at `c8557a5`. The local Debug
test-project build passed and the focused direct-invocation probe passed
16/16 cases, including rejection of an unselected computed transfer. The
hosted logs contain no FIFO failure. There was no fresh six-row replay, new
positive, selector broadening, or support promotion at this checkpoint;
`child.general-ownership` remains open.

Hosted run
[#49278194334](https://github.com/SMlc666/urprotect/actions/runs/49278194334)
at `db746e5e4e390e6e5e7e5482003736c83c47c764` then passed `protection-and-tls`,
`real-sample-matrix`, and every required lane except `managed-tests`; the
quality-gate failed because that lane failed. Managed tests passed 1,461/1,462.
The sole failure was the old assertion in
`GenericClosedEntryInventorySeparatesDirectBranchFromCallStackEffects`: a
bounded exact call to the selected entry now correctly proves the selected
route closure. The test is split into explicit direct-call and direct-branch
positive cases at checkpoint `50ca779`. Its Debug build passed, and focused
direct invocation passed 10/10 cases including those positives and the
unselected-transfer and malicious-callee negatives. The hosted failure has no
FIFO evidence; it is a stale test expectation. Run `49278194334` exercises the
previous code checkpoint in its successful lanes but is not a fully green
run and does not verify `50ca779`. At that checkpoint the latest fully green
row-count artifact was run `49238731294` (18 existing positives, no new
positives); no fresh six-row replay or support promotion is claimed.

The later fully green hosted run
[#49284984963](https://github.com/SMlc666/urprotect/actions/runs/49284984963)
completed successfully at code head
`2f166acc0953fee6c587cf102434b31a1416f68b`; its real-samples artifact verifies
18 existing positives and no new positives. It predates review-8 code
checkpoint `0ae6f5d`, so it does not verify that local correction. The Debug
test-project build passed with zero warnings/errors, and focused direct
invocation passed 27/27 cases across 19 methods. The VSTest wrapper timed out
connecting to testhost and is not counted as a pass. The sanitized checkout
does not retain the six raw row members, so no fresh local locked-row replay is
claimed. No new positive, selector broadening, support promotion, or
impossibility finding is claimed; `child.general-ownership` remains open.

Hosted run
[#49309668740](https://github.com/SMlc666/urprotect/actions/runs/49309668740)
tested `3f56ec9465f7708365846998b6388d76d1c398ca` and failed
`managed-tests` (37 failures, 1,441 passes) and `protection-and-tls`. The
transformed TLS matrix passed; the CFI producer then stopped at `urp_entry`
BLR `0x10030` with `function-owner-link-register-route-inventory:unsafe-return`.
The managed failures shared the producer gap: exact selected HostContext and
GLOB_DAT call owners had no call-effect fact while the closed-entry inventory
was being built. Checkpoint `a67cc38` adds a bounded owner-proof prepass for
those exact selected call sites, reuses both relocation snapshots, and keeps
publication-time HostContext validation profile-bound. All 37 hosted failing
cases passed through focused direct invocation, along with unknown-ABI and
unselected-computed-transfer negatives. The Debug test-project build passed
with zero warnings/errors. The filtered VSTest run could not connect to
testhost within 90 seconds and is not counted. Neither failed hosted log
contains a FIFO failure. Run `49309668740` predates `a67cc38`; at that point,
the latest fully green row-count artifact was run `49284984963` (18 existing
positives, no new positives). No fresh six-row replay, selector broadening, support
promotion, or impossibility finding is claimed; `child.general-ownership`
remains open.

Review-9 local checkpoint `63a1c7b` fixes the shared local-call summary and
owner-proof boundaries. The summary now returns consistent X0-X29 stack-base
known/unknown facts and consistent stack-base spills at any offset, including
below callee-entry SP; an escaped or divergent summary fails closed. The owner
prepass clears stack-stored owner facts across every call because it has no
callee memory-write summary. Only a selected exact-owner canonical `BLR` proof
can produce a validated AAPCS callsite, and the LR consumer checks that form
again. Authenticated indirect calls stay inventoried and fail closed. The
Debug test-project build passed with zero warnings/errors; focused direct
invocation passed 16 cases across 12 methods. This is local verification.

Formal review-1 checkpoint `ff214e1` carries one source-bound no-return
evidence provider through all seven production rehydration source-reanalysis
siblings. The retained fixture covers RELATIVE and GLOB_DAT owner validation
and an external Branch26 tail fixup; a source-mutation regression confirms
rehydration rejects the changed no-return loop. The Release test-project and
full solution builds passed with zero warnings/errors, and focused direct
invocation passed 15 cases across 12 methods. Filtered VSTest timed out after
starting without reporting discovery or results, so it is not counted as a
suite pass.

Hosted run
[#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
completed successfully at exact code head `b6edb07`; `managed-tests`,
`real-sample-matrix`, and every other non-skipped job passed. Its artifact
records 18 validated positives and 16 rejections among 34 selected projects;
the other 66 are ineligible, the retained-evidence checker passed all 100
projects, and no new positive was added. It includes the formal re-review-2
fixes. It was superseded as the latest fully green run by
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337),
which passed every non-skipped job at exact code/evidence head
`f33db58976f80788e44c28d5d788dcab5de94fcc`; `managed-tests` passed 1,503/1,503.
Run #49504125985 remains the intervening matrix-pass / known FIFO timeout
record described below. No selector broadening, support promotion, or
impossibility finding is claimed. The Git RELATIVE slot remains outside
`PT_GNU_RELRO`; aria2's vtable and cpio/gnu-tar parser callback sets remain
unbounded by retained evidence. Caddy and Git-LFS retain their exact
`runtime.rt0_go` owners, and `child.general-ownership` remains open.

Formal re-review 2 found that external-tail rehydration and sibling selected-
function reanalysis could omit the source-bound indirect-call owner provider or
HostContext proof context. Rehydration now constructs each source-bound proof
once and passes it through all relevant owner and tail analyzers. Static-call
revalidation also rejects incomplete CFG analysis explicitly and preserves an
indirect-call owner provider when no unwind provider is supplied. Red-first
regressions cover an untouched positive rehydration, a GLOB_DAT-only import
followed by an external Branch26 tail under both profiles, and incomplete
static-call analysis with and without owner evidence. The Release test-project
build passed with zero warnings/errors; 18 focused direct invocations passed.
Hosted run [#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
at `b6edb07` confirms these review-2 changes.

The latest fully green hosted artifact is run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
at exact code/evidence head `f33db58976f80788e44c28d5d788dcab5de94fcc`.
Every non-skipped job passed, including `managed-tests` (1,503/1,503) and
`real-sample-matrix`. The artifact retains **18 validated positives / 16
rejections** among 34 selected projects, with 66 ineligible, and the same 18
positive projects as run #49472328039. No new positive was added. Its Slice 11
records remain candidate-stage rejections. The local Luna re-review-4 code
checkpoints described below postdate this hosted head and are not verified by
this run.
The row-level disposition history remains attributed to director-verified
[run #48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014)
at `6dc68f7` (green CI and CLEAN PR status): it added **gawk, irssi, tig, and
perl** with none of the prior 14 positives lost. **Lua** passed candidate,
protected-image, and rehydration, and
recorded `BehaviorValidationFailed` at `baseline-target-behavior` (equal
stdout/stderr streams and both exit statuses 1, so no stream mismatch is
claimed). **Graphviz** recorded `CandidateUnavailable` with hosted
`producerOutcome` `Unknown` / `ProducerOutcomeUnavailable`; its three
unversioned `R_AARCH64_GLOB_DAT` `IndirectTargetUnresolved` diagnostics remain
local CLI observations. The historical **14 validated positives / 20
rejections** record remains at
[run #48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842)
(`986bec0`) and the baseline at
[run #48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
(`a424d30`). Nightly, release, and support promotion remain open; no support
classification is promoted by these PR-tier records.

### Elimination Slice 11: jump-table guard re-entry

The bounded signed32 and signed-16x4 relative jump-table resolver now follows
returning external direct calls through their exact in-function continuation,
keeps local call targets in the proof, and uses an exact source-bound no-return
result only to remove that call's return edge. The same evidence provider is
used during source rehydration. Direct branch entry into a guarded interval is
accepted only when the bounded route reaches a fresh compare or terminates
before the indexed load. Unknown indirect calls and unproven X30 restoration
remain fail-closed.

Release `protect` and `protect-image` replay used the three policy-locked
members and exact selectors. Apache2 `dynsym:3347` remains
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at offset 260,672: its
B.HI edge reaches loop head `0x3fa08`, and the returning `apr_getopt` route can
take `CBNZ W0` at `0x3fa1c` to `0x3fc84` and reach unresolved `BLR X2` at
`0x3ffa0` before the repeated compare. Neovim `dynsym:2543` remains
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at 554,460 because a
dispatch route reaches `RET X30` at `0x88974` without proven entry-X30
restoration. Nginx `dynsym:1073` remains `CandidateNeedsValidation` /
`IndirectTargetUnresolved` at 153,140 because its B.LS return route reaches
`RET X30` at `0x255a8` without proven entry-X30 restoration. Each Protected
Image producer failed with `publicationComplete=false`; no Protected Image was
emitted, so row-level rehydration was not run. The retained no-return fixture
does pass publication and source revalidation.

These local producer observations are not behavior validations. The latest
hosted real-sample artifact, from run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
at exact code/evidence head `f33db58976f80788e44c28d5d788dcab5de94fcc`,
records all three rows as `CandidateNeedsValidation` /
`IndirectTargetUnresolved`: apache2 at 260,672, neovim at 554,460, and nginx
at 153,140. Each stopped at candidate generation with `CandidateUnavailable`;
no candidate, Protected Image, or Native Image was produced, so rehydration and
behavior validation did not run. In both the current and preceding hosted
artifacts, `Unknown` / `ProducerOutcomeUnavailable` belongs to Graphviz, not
apache2. The hosted total remains **18 validated positives / 16 rejections**
with no new positive or support claim.

Sol re-review 3 found that pinned external-table consumer reanalysis dropped
unwind evidence for FDE-owned tails, external-tail revalidation discarded the
already validated pinned-table analysis, and rejected requests could still
construct source-wide HostContext proofs. The rehydrator now carries the pinned
consumer analysis through tail-fixup validation, rederives it with the source
owner evidence providers, and defers proof construction until artifact identity
and source parsing pass. Red-first regressions reproduced both symbol- and
FDE-owned tail failures and verified digest/artifact rejection gates. The
Release test-project build passed with zero warnings/errors and eight focused
direct invocations passed. Run #49504125985 at `9648867` includes these
changes and its real-sample matrix passed, but all three rows remained
candidate-stage rejections; their rehydration-tail paths were not exercised.

The same hosted run's only failed lane was `managed-tests`: the existing
`LinuxSafeFileInputTests.RejectsFifoPromptlyWithoutAnExternalWriter` assertion
timed out at exactly two seconds. This is the previously observed FIFO timing
flake: the same assertion failed in runs #47267103195 and #48735300773, while
prior isolated executions passed three replays and 100/100 invocations. The
bounded open already uses Linux `O_NONBLOCK`; its test previously included
ThreadPool scheduling in the measured interval. Checkpoint `7c1997a` runs the
same bounded assertion on a dedicated long-running worker. The Release test
project built, but filtered VSTest could not connect to testhost within 90
seconds. A temporary direct invoker executed the exact FIFO test method 100/100
times successfully; this is focused method evidence, not a VSTest-suite pass.
Run #49515641337 at exact code/evidence head
`f33db58976f80788e44c28d5d788dcab5de94fcc` supersedes that status and verifies
`7c1997a`; all non-skipped jobs passed. The local re-review-4 code checkpoints
postdate that run and remain pending hosted verification. No push was performed.

## Luna re-review 4 — demand-gated HostContext inventory

The review's eager-inventory finding was traced across both production factory
call sites and the rehydration consumers. Rehydration now validates the source
profile before building source proof providers, decodes and validates the
canonical semantic snapshot before requesting HostContext proof, and constructs
the whole-image inventory only when a selected HostContext entry has an
indirect call requiring closed-entry evidence. The callback validator checks
call applicability before requesting that context. Producer planning now
resolves and validates selectors/ranges before applying the same selected-entry
call-demand gate. Missing proof still fails closed; no candidate or support
claim is inferred from absent evidence.

Red-first regressions observed one factory call under emulated eager ordering
for a snapshotless artifact and for a selected entry with no BLR; after the fix,
those cases make zero calls, while a selected HostContext indirect-call case
constructs the context once. The Release test-project build passed with zero
warnings/errors. The full local Rehydration-category fallback directly invoked
all 24 cases from 21 methods successfully. Standard VSTest could not connect
to testhost within 90 seconds, so this is not reported as a VSTest-suite pass.
Code checkpoints are `daa9fff`, `1386b1c`, and `631863f`.

The latest green hosted evidence remains run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
at exact code/evidence head `f33db58976f80788e44c28d5d788dcab5de94fcc`.
Its artifact records 18 validated positives / 16 rejections among 34 selected
projects and 66 ineligible projects, with no new positive versus run
#49472328039. Apache2, Neovim, and Nginx remain candidate-stage
`CandidateNeedsValidation` / `IndirectTargetUnresolved` failures at offsets
260,672, 554,460, and 153,140; no candidate, Protected Image, Native Image,
rehydration, or behavior result exists for those rows. The run predates the
three local review-4 code checkpoints, so hosted verification of those changes
remains open. Slice 11 remains in progress; no support promotion is claimed.

## CI Cache Policy

CI caches NuGet packages from the pinned project lock files, while
`gradle/actions/setup-gradle` owns Gradle caching. The Android job restores its
SDK cache before Android setup into a runner-writable SDK root and caches only
the pinned command-line tools, API 35 emulator, platform-tools, build-tools,
CMake, NDK, and x86_64 Google APIs system-image directories. Build outputs,
APKs, and AVD runtime state are intentionally not cached. Android cache
hit/miss status is reported in the workflow summary; clean AVD snapshot caching
remains deferred until it has a deterministic reset contract. The SDK cache
uses a writable runner-temp root rather than the root-owned preinstalled SDK;
this avoids tar permission failures during cache restore.

## CLI

The CLI exposes five commands: `validate`, `pack`, `protect`, `protect-image`,
and `rehydrate-image`. `protect` writes a selected-function output directly.
`protect-image` publishes a layout-neutral protected artifact; `rehydrate-image`
independently validates it and materializes a Native Image.

```sh
dotnet run --project src/UrProtect.Cli -- validate ./program --copy ./program.checked
```

`dotnet run` is suitable for validation and packing when paired with the
native launcher. For `pack`, pass the static ARM64 launcher with `--launcher`;
a framework host such as `dotnet` and the C# packer itself are never used as
the wrapper launcher.

### Protected Image production and rehydration

This managed example uses the checked-in `liburp-versioned.so` fixture,
`symtab:23`, and `control-flow-flattening`. Run it from the repository root:

```sh
dotnet build UrProtect.sln --configuration Release

source=tests/UrProtect.Core.Tests/Fixtures/SymbolVersions/liburp-versioned.so
mkdir -p ./artifacts
example_root="$(mktemp -d ./artifacts/rehydration-example.XXXXXX)"
source_sha256="$(sha256sum "$source" | cut -d' ' -f1)"
request_sha256="$(python3 scripts/compute-protected-image-request-sha256.py \
  --selector symtab:23 --pass control-flow-flattening)"
consumer_build_sha256="$(sha256sum \
  src/UrProtect.Core/bin/Release/net8.0/UrProtect.Core.dll | cut -d' ' -f1)"

dotnet run --project src/UrProtect.Cli --configuration Release --no-build \
  --no-restore -- protect-image "$source" \
  --artifact "$example_root/protected-image.bin" \
  --role "$example_root/protected-image.json" \
  --manifest "$example_root/SHA256SUMS" \
  --stage "$example_root/producer-stage.json" \
  --unit compat.protection-symbolized-fixture.glibc.outer-execveat \
  --profile outer-execveat \
  --producer-id gcc-c-protection-fixture \
  --rehydrator urprotect.rehydrator.v1 \
  --source-sha256 "$source_sha256" \
  --request-sha256 "$request_sha256" \
  --function-id symtab:23 \
  --pass control-flow-flattening \
  --json "$example_root/producer-report.json"

role="$example_root/protected-image.json"
unit_id="$(jq -r '.unitId' "$role")"
profile="$(jq -r '.profile' "$role")"
source_sha256="$(jq -r '.sourceSha256' "$role")"
request_sha256="$(jq -r '.requestSha256' "$role")"
producer_id="$(jq -r '.producerId' "$role")"
producer_build_sha256="$(jq -r '.producerBuildSha256' "$role")"
consumer_id="$(jq -r '.rehydratorConsumerId' "$role")"

dotnet run --project src/UrProtect.Cli --configuration Release --no-build \
  --no-restore -- rehydrate-image "$source" \
  --artifact "$example_root/protected-image.bin" \
  --native-image "$example_root/native-image.elf" \
  --role "$example_root/native-image.json" \
  --record "$example_root/rehydration.json" \
  --unit "$unit_id" \
  --profile "$profile" \
  --source-sha256 "$source_sha256" \
  --request-sha256 "$request_sha256" \
  --producer-id "$producer_id" \
  --producer-build-sha256 "$producer_build_sha256" \
  --consumer-id "$consumer_id" \
  --consumer-build-sha256 "$consumer_build_sha256" \
  --json "$example_root/rehydration-report.json"
```

The producer writes the Protected Image, its role record, a closed `SHA256SUMS`
manifest, and the producer-stage record. The role binds the unit, profile,
source and request digests, producer ID/build digest, and rehydrator consumer
ID. Rehydration takes those bindings from the role and the consumer build SHA-256
from the built Core assembly; it writes the Native Image, native-image role,
and rehydration record. A failed producer or rehydration does not publish its
success artifact. This command materializes bytes and validates their bindings;
it does not load or execute the image. Native handoff is a separate step.

| Profile | Input | Execution boundary |
| --- | --- | --- |
| `outer-execveat` | Linux AArch64 `ET_DYN` PIE with `PT_INTERP` | A separate static ARM64 launcher hands the wrapped image to the kernel through `execveat`. |
| `host-context-entry` | Declared AArch64 `ET_DYN` image exposing `urp_entry` | The profile-matched HostContext launcher uses the sealed-memfd adapter; the first production slice is native AArch64 glibc. |

The copy path is published only after the output bytes have been compared with
the input. Unknown or unsupported data is never rebuilt by the no-op pipeline.
