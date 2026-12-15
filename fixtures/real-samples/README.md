# Public AArch64 real-sample corpus

This directory describes the public real-sample compatibility corpus. It does
not contain executable samples. The registry and candidate ledger contain only
provenance, hashes, expected ELF facts, selection rationale, and execution
policy.

## Locked registry

The selected registry contains exactly **100 distinct upstream project
identities**. The approved target is 100 and the shortfall is zero. A libc,
distribution, package, build, or version variant is a nested attribute of one
project and never adds to the count. `selection.md` lists every selected
identity and the reviewed source/runtime mix.

The reviewed increment is 23 promoted Debian deferred candidates, 37 new
Debian Bookworm AArch64 projects, and 20 new Alpine v3.22 AArch64 APK
projects. The resulting runtime mix is 78 glibc, 21 musl, and 1 bionic
identity. The Alpine APK increment alone contributes 20 distinct musl
projects.

The Debian package-index SHA-256 is
`2ddb1737692e8c45c53e8d57c0ce4cd21c78c5703b830c3226b1423566a06c00`. The
registry-observed Alpine source-index SHA-256 is
`1b76ed780dcf5c798c2fc8e47f796a6de7dde4e989f76d7b73d8f19f17dc8798`; it
continues to anchor the selected APK source records. The musl runtime resolver
separately pins the signed Alpine v3.22/aarch64 APKINDEX bytes currently
observed as SHA-256
`58e5ad5492759c9df3f7830d5db2512989f42e4b53b2cd9bbceea67de7d57c16` on
2026-12-06 from
`https://dl-4.alpinelinux.org/alpine/v3.22/main/aarch64/APKINDEX.tar.gz`.
Resolver index changes fail closed until the lock is reviewed; package
archives and the declared sample APKs remain checked against their exact
archive hashes. The `alpine-libarchive` sample is locked to `libarchive-tools
3.8.11-r0` (APK SHA-256
`30205685c656aedd914dd4fb2c4397c12b3cc7b6010a2a0142b064ca76adf270`);
its extracted `usr/bin/bsdtar` identity is SHA-256
`39a96688e55b8269dd19214343a8abf76286314e6f4ff6cf741b2d60ed0f324b`,
657,448 bytes. This source/static metadata refresh leaves the existing baseline
and outer-wrapper expected results unchanged and is not runtime evidence.

`runtime-closures.json` is the execution policy for the complete registry. It
locks the Debian `Packages.xz` and Alpine `APKINDEX` inputs, resolver family,
loader identity, and the required baseline/outer layer attempts for every
registry identity. The canonical nightly/release policy for every baseline and outer-wrapper
layer is `accepted-and-runs`; a missing or unassembled closure is an observed
`environment-unavailable` failure, never an expected policy result. The PR tier
uses explicit per-project `tierOverrides` to limit dynamic execution to the
three required runtime witnesses. The runner resolves only the locked transitive
Debian `Depends` and Alpine providers into a
temporary rootfs; it never uses ambient host libraries. The bionic identity is
backed by the reviewed `bionic-node-runtime-lock.json`, which records the
pinned Termux image, base inventory, exact Node.js dependency archive
metadata, absolute RUNPATH policy, and bounded execution contract. The host-owned Python
runner implements locked archive acquisition, data-only extraction,
`/system/bin/linker64` execution, and path-preserving outer-wrapper
oracles. The lock metadata and candidate provenance are not runtime evidence.
The earlier exact-head Slice 4c PR run records positive Bionic baseline and
outer-wrapper execution for the then-locked Node.js 26.4.0-1 binary. The
refreshed 26.14.0 closure first exposed a missing ICU SONAME in run
[#48051287790](https://github.com/SMlc666/urprotect/actions/runs/48051287790),
then a libc++ symbol mismatch in
[#48059085142](https://github.com/SMlc666/urprotect/actions/runs/48059085142).
Run [#48070954614](https://github.com/SMlc666/urprotect/actions/runs/48070954614)
used the refreshed closure: baseline and outer-wrapper both exited 0, printed
`v26.14.0`, and were behavior-equivalent. This is PR-tier runtime evidence
only. Nightly and release evidence remain open; `compatibilityStatus` remains
`not-established`, `runtimeEvidence` remains false, and the Bionic support
claim remains unqualified.

The checked-in schema-2 lock now binds the Node.js ELF's 12 direct
`DT_NEEDED` SONAMEs and six GNU version-needs groups to the image inventory or
locked packages. `libicu` 79.1 was already refreshed. This round adds the
Termux `libc++` 30 archive as a data-only override of base-image `libc++` 29
(its exported dynamic symbol table contains the missing symbol), and refreshes
the mirror-rotated c-ares 1.34.8 → 1.34.9, libsqlite 3.53.4 → 3.54.1-2, and
npm 11.20.0 → 12.2.3 archives. The 3.54.1-2 libsqlite pin is historical; the
CF pool has since rotated it out. The current lock pins libsqlite 3.55.0 from
the current CF index (691,112 bytes, SHA-256
`0c8374c392f60b43eb61437dae1b30d1a45807960a6b80f356a398b6b722ea3a`). Its
downloaded bytes match the index size and digest. The index digest and archive
hashes are recorded in the lock. A local preflight re-reads the locked ELF and
rejects any direct SONAME or version need not covered by that closure. Run
#48070954614 passed the PR-tier baseline and outer-wrapper checks with the
previous 3.54.1-2 closure; the result is historical for that package set.
Runs #48349192649 and its rerun failed during preflight archive acquisition
for `libsqlite`, before Node.js execution. Run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886),
bound to code/evidence head `a424d30`, confirms PR-tier baseline and outer-wrapper
`accepted-and-runs` with the 3.55.0 closure. Nightly and release remain open.
Bionic qualification remains `not-established` / `runtimeEvidence=false`; no
transformed-function acceptance is claimed.

The Debian closure for `mpv` keeps the existing 256-unique-package bound. It
resolves to 246 unique packages from the registry-locked Debian index; package
archives are checked by size and SHA-256, and the assembled closure remains
bound to the registry closure digest. Debian assembly has a bounded 300-second
window, exactly half of the ratified 600-second per-row runtime budget. Other
closure families retain their existing 120-second assembly window.


A maintainer may dispatch CI with `capture_bionic_node_closure=true` to produce
`.artifacts/bionic/c-termux-bionic-pie/nodejs-candidate-lock.json`. This is
candidate metadata only: the capture uses a live Termux package index to locate
archives, records and verifies each downloaded package's SHA-256 and control
metadata, then deletes all raw archives. Review the package set and image
identity before promoting it into `runtime-closures.json`; the candidate does not
establish runtime support or satisfy a baseline/outer execution gate.
## Local boundary

Local commands are metadata-only:

```sh
python3 scripts/validate-real-samples.py \
  fixtures/real-samples/manifest.json \
  --candidates fixtures/real-samples/candidates.json
python3 tests/test_real_sample_manifest.py
```

They do not download, extract, or launch a real sample. The execution entry
point requires both the GitHub Actions environment and a native AArch64 runner:

```sh
./scripts/run-real-sample-matrix.sh --tier pr
```

The command is intentionally CI-only. It downloads each locked artifact into
`RUNNER_TEMP`, verifies its SHA-256, extracts it into a private temporary
directory, records static evidence, and removes the temporary tree on exit.
Raw archives and binaries are never copied into the repository or uploaded.

## CI execution and evidence

Every pull request runs all 100 approved projects. Scheduled and release runs
reuse the exact registry and runner and may add repeatability or release
evidence, never a subset. Nightly and release require an `accepted-and-runs` baseline and outer-wrapper
oracle for all 100 identities: a missing reviewed closure is recorded as
`environment-unavailable` and fails the gate, never `not-applicable`, an
expected environment result, or a silent omission.
`not-applicable` remains reserved for layers such as HostContext whose contract
does not apply to an ordinary executable. The historical exact-head Slice 4c PR run
[#47617021851](https://github.com/SMlc666/urprotect/actions/runs/47617021851)
records `accepted-and-runs` for Bionic `nodejs` baseline and outer-wrapper
execution through `/system/bin/linker64` on the old 26.4.0-1 archive. This is
PR-tier runtime evidence only for that binary; nightly and release remain
pending, and the refreshed lock remains `not-established`/unqualified. The
candidate lock itself never establishes compatibility.

The runner records these layers. Static success is `validated`: it proves
bounded fingerprinting and UrProtect validation only, and never claims that the
sample process ran.

1. static ELF fingerprint and UrProtect JSON validation;
2. baseline execution in the runtime closure declared by
   `runtime-closures.json`;
3. outer-wrapper behavior in the same closure through the profile-matched
   native launcher;
4. HostContext behavior only for an image with the declared `urp_entry`
   contract.

Result vocabulary is fixed:

```text
validated
accepted-and-runs
expected-rejected
unexpected-rejection
unexpected-acceptance
runtime-failure
environment-unavailable
not-applicable
```

For each applicable baseline or outer-wrapper layer, `execution.json` records
whether the isolated helper was actually invoked. A real helper invocation
points to `logs/*.helper.json`; that record separates `attempted`, `targetStatus`,
and the helper-only 124/125 `helperStatus` sentinels (the bionic output-limit
helper uses 126). A helper status always retains null target and container
statuses; a target exit 125 has `helperStatus=null`, `targetStatus=125`, and is
`runtime-failure`. Runner failures before helper invocation (for example, a
missing closure or unsupported path mode) point instead to
`logs/*.preflight.json` and use
`outcome=preflight-environment-unavailable`, with `attempted=false` and null
helper/target statuses. A target that exits 124 or 125 after readiness remains a
`runtime-failure`; a helper timeout or pre-readiness namespace/setup failure
retains its helper sentinel and has no target status.

The evidence root is `.artifacts/real-samples/<tier>/`. It contains normalized
fingerprints, bounded readelf output, reports, hashes, environment facts,
result JSON, logs, and an aggregate report. It does not contain source
archives, ELF executables, shared objects, or runtime rootfs contents.
The top-level aggregate remains schema 2 and includes distinct-identity feature
histograms, producer/runtime/loader and page-size coverage, diagnostics, result
classifications, and the fixed first-failure taxonomy
(`acquisition`, `fingerprint`, `parse-model`, `static-validation`, `outer`,
`host-context`, `environment`). Its nested `functionProtection` evidence is
schema 3, with `trackedProjectCount`, `glibcProjectCount`, `muslProjectCount`,
and `bionicProjectCount` alongside per-project selection records and checksum
roots.

Function-protection evidence under `<project>/function-protection/` now covers
all 100 tracked registry rows: 78 glibc, 21 musl, and 1 Bionic. Each
`inventory.json` contains a bounded, metadata-only inventory of defined, sized
`STT_FUNC` symbols, and each `report.json` binds the inventory and selection
outcome to the locked input. The glibc tranche has 31 individually reviewed
exact selectors and 47 measured-ineligible rows. The musl tranche has exact
selectors only for `alpine-fsarchiver` `dynsym:247` (`main`) and
`alpine-dropbear` `dynsym:151` (`sha256_init`); its other 19 rows are
measured-ineligible with complete inventories and reasons retained. No function
is selected automatically or via an all-functions selector. A row with no
selectable function still receives an explicit measured report.

The current Slice 4c Bionic lock selects `nodejs_26.14.0_aarch64.deb` and
reviews `dynsym:6681` → `main` (`0x249a278`, size 8) against ELF SHA-256
`c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37`. The
Release CLI static validation passes. The function-protection CLI stops at
exit 4 with `InvalidInput` / `UnwindMetadataMalformed` at offset 20,016,920; no
candidate was published and no transformed-function acceptance is claimed.
On 2026-12-15, the original pool URLs for this Node.js archive, Alpine
`apk-tools 2.14.13-r0`, and Alpine OpenSSH `10.0_p1-r11` returned 404. The
manifest and Node.js lock now use TUNA and Huawei Cloud mirror URLs for those
same archives. Each mirror copy was downloaded, checked against the existing
archive size and full SHA-256, and safely extracted; the declared member hashes
also matched. This is an archive-availability repair only: package identities,
source-index provenance, expected results, selectors, and runtime claims are
unchanged.
Run #48051287790 is historical for the closure's earlier ICU 78.3 pin: it
recorded `libicui18n.so.79 not found`, which the 79.1 archive corrected. Run
#48059085142 then recorded the libc++ 29/30 symbol mismatch. Run
[#48070954614](https://github.com/SMlc666/urprotect/actions/runs/48070954614)
passed PR-tier baseline and outer-wrapper with the then-current 3.54.1-2
libsqlite archive; that package pin is now historical. The current lock uses
libc++ 30 over image libc++ 29, c-ares 1.34.9, libsqlite 3.55.0, and npm
12.2.3. The Node.js binary's `DT_NEEDED` remains `libsqlite3.so`; the new
archive supplies that path as a symlink to `libsqlite3.so.3.55.0`. Its
transitive `DT_NEEDED` entries are covered by the existing closure, and the
Node.js binary's 12 direct SONAMEs and six GNU version-needs groups are
unchanged. Runs #48349192649 and its rerun failed before target execution at
preflight acquisition of the old `libsqlite` archive. Run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886),
bound to code/evidence head `a424d30`, now confirms that baseline and
outer-wrapper both `accepted-and-runs` with the refreshed archive. This is
PR-tier evidence only; nightly and release remain open, and Bionic remains
unqualified. Run #48349192649's retained function-protection report
records `InvalidInput` / `UnwindMetadataMalformed` at offset 20,016,920 for the
same Node.js ELF hash, matching the existing reviewed candidate outcome; the
runtime dependency refresh does not change that function-row result.
The same run's function-protection candidate replay exited 125 with empty
stderr and non-empty stdout. The producer report was not retained, so the row
was projected as `Unknown` / `ProducerOutcomeUnavailable`; the local CLI's
reviewed result remains `InvalidInput` / `UnwindMetadataMalformed` at offset
20,016,920. The runner's ordinary 1 MiB subprocess output cap terminated the
CLI before it published its JSON report. The candidate path now allows up to
the producer report's 16 MiB bound while preserving the smaller cap for other
subprocesses. Run [#48080107831](https://github.com/SMlc666/urprotect/actions/runs/48080107831)
then retained producer exit 4 and `InvalidInput` /
`UnwindMetadataMalformed` at offset 20,016,920. The generic stage-level
`CandidateUnavailable` describes the absent candidate; `producerOutcome` carries
the unique product diagnostic. The gate failure was a stale checker expectation
for the removed 26.4.0-1 offset, now updated to 20,016,920. Exact-head hosted
run [#48087701714](https://github.com/SMlc666/urprotect/actions/runs/48087701714),
bound to code/evidence head `bfaf0db`, records `accepted-and-runs` for Node.js
baseline and outer-wrapper. The selected function remains rejected at candidate
generation with `InvalidInput` / `UnwindMetadataMalformed` at offset 20,016,920;
no candidate was published. Across all 34 selected functions, the artifact
records six validated positives (`gnu-bash`, `python`, `postgresql`, `wget`,
`zip`, and `gdb`) and 28 terminal rejections, and its independent replay passes
all 100 project rows and layers. This is PR-tier evidence only;
nightly and release remain open. The Bionic tranche gate still rejects
`environment-unavailable` runtime-closure, baseline or outer-wrapper layer,
and row-measurement evidence. No transformed-function acceptance is claimed,
and Bionic remains unqualified (`runtimeEvidence=false`,
`compatibilityStatus=not-established`).
The prior `dynsym:20826` identity and
`AddressUnmapped` result at offset 37,810,052 belong to the removed 26.4.0-1
archive and remain historical.

In PR #57 run [#47808199893](https://github.com/SMlc666/urprotect/actions/runs/47808199893),
the retained artifact still records `Unknown` / `ProducerOutcomeUnavailable`
for the Node candidate stage, which is why the hosted gate failed. The exact
locked 26.4.0-1 CLI replay reports the selected function transformed internally but
publication failed closed at `SemanticPlan`: its unique Error diagnostic is
`UnwindMetadataMalformed`, “The .eh_frame_hdr contains bytes outside its
declared FDE table.” at offset 19,702,912. The runner now projects only that
unique, well-formed top-level diagnostic as `InvalidInput`; ambiguous or unsafe
diagnostics remain Unknown. No candidate file was published and the Bionic lock
remains unqualified; no transformed-function acceptance is claimed. In that
same artifact, `less` has a specific `ProtectionUnsupportedInstruction`
outcome, `htop` and `mpv` fail independent behavior validation after candidate,
Protected Image, and rehydrated-image stages pass, and `php` remains Unknown
because its CLI report has two top-level `SemanticPlanMalformed` errors without
a unique per-function cause. Exact-head run
[#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270)
at code/evidence head `26c4a46` now verifies the updated Node outcome and
evidence gate; the current five-row results appear below.

The 19 musl measured-ineligible rows have these inventory findings: `busybox`
exposes only utmp-family compatibility routines; `alpine-7zip`,
`alpine-apk-tools`, `alpine-bc`, `alpine-diffutils`, `alpine-dosfstools`,
`alpine-ed`, `alpine-fish`, `alpine-fping`, `alpine-libarchive`,
`alpine-mandoc`, `alpine-mc`, `alpine-memcached`, `alpine-openssh`,
`alpine-parted`, `alpine-patch`, and `alpine-bluez` expose only `_init`/`_fini`;
`alpine-patchelf` exposes lifecycle and generic C++ support routines; and
`alpine-zstd` exposes lifecycle, trace-hook, and thread-pool helper symbols but
no application entry point or core compression/decompression function.

An ineligible row must retain a complete inventory, including when the locked
symbol list is empty. An incomplete or emptied inventory fails the gate even
when its checksum closure is refreshed. The retained symbol list and terminal
`MeasuredIneligibility` diagnostic reason must match the policy's locked
ineligibility evidence exactly.

Every selected function has a terminal outcome. When a candidate fails without
a sanitized producer classification, the report records an explicit `Unknown`
classification and the fixed `ProducerOutcomeUnavailable` diagnostic, then
retains the candidate-stage and function-level terminal rejection:

```json
{
  "classification": "Unknown",
  "diagnostic": {
    "code": "ProducerOutcomeUnavailable",
    "message": "No sanitized producer classification was retained."
  }
}
```

The `Unknown` fallback applies only when the producer report or its diagnostic
is absent, malformed, unsafe, or outside the reviewed sanitizer grammar. In a
separate checker-execution outcome, bounded supervisor statuses 124 (timeout),
125 (output limit), and 127 (launch/log failure) are retained as checker status
`unavailable` with `supervisorStatus` and `IndependentCheckerUnavailable`. The
stage and end-to-end row use `environment-unavailable`, while the function's
`validationStatus` remains `not-run`; the checker was neither a completed
rejection nor a validation success, so the row earns no positive credit.

A local exact-selector replay of the seven rows formerly retained as
`ProducerOutcomeUnavailable`, fresh registry-locked producer reports yielded:

- `aria2` `dynsym:27`, `cpio` `dynsym:141`, `gnu-tar` `dynsym:240`, and `git`
  `dynsym:262`: `CandidateNeedsValidation` / `IndirectTargetUnresolved`, with
  producer offsets 4,740; 92,644; 262,292; and 2,599,656. The sanitized
  diagnostics retain the exact `BLR X3` or `BLR X2` target-provenance summary.
- `htop` `dynsym:616`: `PassUnsupported` / `AddressUnmapped` at offset 69,008;
  the selected `main` branch target is outside its symbol range.
- `iproute2` `dynsym:716`: `PassUnsupported` /
  `ProtectionUnsupportedInstruction` at offset 60,868.
- `lua` `dynsym:107`: `PassUnsupported` /
  `ProtectionUnsupportedInstruction` at offset 40,256. The raw ELF name
  `lua_pushfstring` is reconciled with the reviewed versioned selector
  `lua_pushfstring@@LUA_5.4` by exact table/index/address/size identity.

The exact-head PR run [#47725806746](https://github.com/SMlc666/urprotect/actions/runs/47725806746),
head `a8b6b1c`, was green, and its downloaded artifact passed independent
checking for all 100 projects and layers. It retains the seven classifications
above with `ProducerOutcomeUnavailable` at zero. Across the 34 selected
functions, 2 are validated positives and 32 remain terminal rejections. Within
those rejections, the unsupported call/indirect-branch/PC-relative instruction
family has 13 rows, `AddressUnmapped` has 5, and BLR target-provenance failures
have 6. The earlier run [#47721606257](https://github.com/SMlc666/urprotect/actions/runs/47721606257)
is bound to head `05745fb` and independently replays to the same counts. These
are PR-tier results only; nightly and release remain open, and none of the
seven rows is a validated positive.

The local Elimination Slice 3 replay traced the first unsupported instruction
in all 13 retained rows to `ADRP`; the plan records each exact selector,
function-relative offset, and opcode word. A bounded analyzer change now
collects file-backed ADRP references in call-free functions and retains the
existing mapped-range and conflict checks. The Release CLI entry path calls the
same `FunctionProtectionWorkflow.Execute` and `ProtectionWorkflow.ExecuteFinal`
path; a CLI regression now pins a file-backed ADRP/LDR fixture through
`urprotect protect`. A locked-input replay through that command rechecked all
13 archive/member digests and selector identities. It generated candidates for
`alpine-dropbear`, `alpine-fsarchiver`, `postgresql`, and `wget`. The other nine
reach later limits: `gawk`, `graphviz`, `irssi`, `nmap`, `tig`, and `lua` stop at
a direct `BL` without an in-function fallthrough successor; `redis` stops at a
conditional branch with NZCV state not produced in its block; `bind9` and
`iproute2` reach `R_AARCH64_RELATIVE` type 1027 without a typed semantic owner,
and `iproute2` also reaches `GLOB_DAT` data imports without a validated
object-data owner. In the historical run at code/evidence head `72d2469`, the
CLI returned those relocation/import diagnostics at report top level and the
matrix projection retained `bind9` and `iproute2` as `Unknown` /
`ProducerOutcomeUnavailable`. The projection gap was fixed separately; the
local Elimination Slice 6 record below documents the subsequently added exact
owner model. The historical hosted report remains unchanged.

Hosted PR run [#47753481165](https://github.com/SMlc666/urprotect/actions/runs/47753481165)
is bound to code/evidence head `72d2469`; its artifact independently passed all
100 project rows and layers. Of the
13 ADRP rows, `postgresql` and `wget` pass the full end-to-end contract;
`alpine-dropbear` and `alpine-fsarchiver` produce candidates but fail the
independent Protected Image stage; the other nine remain at their downstream
blockers above. Across all 34 selected functions, this run records 4 validated
positives and 30 rows with end-to-end status `rejected`. Two of those rows
(`bind9` and `iproute2`) remain `Unknown` / `ProducerOutcomeUnavailable`, so
their precise producer classification is unresolved. These are PR-tier
results; nightly and release remain open. The download also contained an older
unscoped artifact tree with the 13 ADRP-only records; the run-named tree is the
matching evidence for code/evidence head `72d2469`. The mismatch came from
comparing different artifact trees, not from a CLI path that bypasses ADRP
retention.

The local Elimination Slice 4 replay of the five `AddressUnmapped` rows found
direct `B` tail transfers to separately owned executable extents. The source
instruction words and targets were recomputed from the locked AArch64 bytes;
target ownership is either an exact `STT_FUNC` extent or a unique,
nonoverlapping `.eh_frame` FDE. The producer keeps both selected-symbol sizes
and fail-closed mapping checks unchanged.

| Project / selector | Branch file offset → target | Target owner | Local Release CLI outcome |
| --- | --- | --- | --- |
| `less` `dynsym:94` `error` | `0x1c570` → `0x1b930` | FDE `0x1b930..0x1b9ec`; no function symbol | 2,826 ms; advances to `ProtectionUnsupportedInstruction` at `0x1c35c`, no output |
| `htop` `dynsym:616` `main` | `0x10d90` → `0x14ed0` | `CommandLine_run`, 2,316 bytes | 2,760 ms; transforms and publishes |
| `mpv` `dynsym:1382` `main` | `0x665c0` → `0xe60d4` | `mpv_main`, 332 bytes | 3,522 ms; transforms and publishes |
| `nodejs` `dynsym:20826` `main` | `0x240ef84` → `0x1914560` | `_ZN4node5StartEiPPc`, 684 bytes | Historical 26.4.0-1 binary; 76,748 ms; candidate created, publication rejected because 24 zero bytes follow the declared `.eh_frame_hdr` table |
| `php` `dynsym:2339` `sapi_startup` | `0x28aba0` → `0x28ea70` | FDE `0x28ea70..0x28ea90`; no function symbol | 3,145 ms; candidate created, publication rejected for two unowned `R_AARCH64_RELATIVE` relocation slots (type 1027) |

These local CLI results are below the 600,000 ms runtime ceiling, but CLI time
is not a sanitized row-evidence measurement, and candidate generation or
publication alone is not an independent end-to-end positive. Exact-head PR run
[#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270)
at code/evidence head `26c4a46` passed and is the evidence of record for these
five rows. It records `htop` and `mpv` rejected at
`baseline-target-behavior` (baseline exit 0, target signal 11), `less` as
`PassUnsupported` / `ProtectionUnsupportedInstruction` at offset 115,548,
`nodejs` as `InvalidInput` / `UnwindMetadataMalformed` at offset 19,702,912,
and `php` as `Unknown` / `ProducerOutcomeUnavailable`. Across all selected
functions, totals remain four validated positives and 30 terminal rejections.
The Slice 3 artifact [#47753481165](https://github.com/SMlc666/urprotect/actions/runs/47753481165),
which recorded five `AddressUnmapped` outcomes, is historical for these five
rows. This is PR-tier evidence only; nightly and release remain open, and the
Bionic lock remains unqualified.

PR #57 run [#47818890534](https://github.com/SMlc666/urprotect/actions/runs/47818890534)
at head `e07d7ec` retained htop and mpv baseline exit status 0 and transformed
target signal 11. Their child evidence lacked `behavior-comparison.json` and
`behavioral-oracle.json`: the runner attempted to cast the signal outcome's
null exit status to an integer and stopped before writing those outcome
records; cleanup closed `SHA256SUMS` over the incomplete tree.
The checker also rejected signal outcomes even when the native handoff and
target-loader records agreed. The branch now retains an explicit exit-or-signal
comparison and checks it against those records and their stream digests. A
local replay reconstructed the missing comparison from retained status and
digest fields and passed the child checker with `firstFailureStage` set to
`behavioral-oracle`. That artifact remains historically incomplete; the later
exact-head run above retains the signal-aware records. htop and mpv remain
rejected at `baseline-target-behavior`.

`firstFailureLayer` is derived from retained layer outcomes; a supplied summary
value cannot override them. Before Protected Image `SHA256SUMS` is closed,
stage and role evidence paths are normalized to unit-relative paths so the
checksummed child evidence remains relocatable.

Pre-Slice-6 local CLI replays advance the four bounded-CFG no-return
rows and gdb `xrealloc` beyond their earlier producer diagnostics. Exact
function/FDE extents and versioned PLT ownership close the reported paths;
`zip` and `gdb` publish CLI candidates, while `ffmpeg`, `perl`, and `traceroute`
then stop on relocation/import semantics. Those pre-Slice-6 CLI results are
local producer observations, not independent end-to-end positives. Run
#47830336270 is historical for these rows. Hosted PR artifact
[#47981487618](https://github.com/SMlc666/urprotect/actions/runs/47981487618)
is a historical pre-refresh snapshot bound to code/evidence head `500a007`.
It records six
validated positives (`gnu-bash`, `python`, `postgresql`, `wget`, `zip`, and
`gdb`) and 27 terminal rejections among 33 selected rows. `zip` and `gdb` are
new validated positives, and the no-return CFG blocker is eliminated as a
category. `ffmpeg`, `perl`, and `traceroute` now fail at candidate publication
in the `RELATIVE` / `GLOB_DAT` relocation-owner family. The same artifact could
not acquire the old Node.js 26.4.0-1 archive; its environment-unavailable
Node.js record is not evidence for the refreshed binary. This is PR-tier
evidence only. The refreshed-binary run #48087701714 supersedes its totals with
six validated positives and 28 terminal rejections across all 34 selected
functions; its Node.js outcomes are recorded above. The earlier `gnu-bash`
`dynsym:2385` `main` outcome is historical; that artifact's active selector is
`dynsym:260` `test_binop`.

Terminal rejections remain unresolved engineering debt until converted into
validated positives or supported by evidence of fundamental theoretical
impossibility. Closing three-tier measurement acceptance confirms complete
measurements; it does not resolve a rejection or establish production
eligibility. Automatic production eligibility is based on validated positive
observations; negative observations do not establish eligibility, and “cannot
do it now” is not an accepted resting state.

The PR run #47556788568 at head `801b6eb` measured all 80 tracked function-
protection rows (78 glibc rows plus the Alpine 7zip and Node.js controls). The
independent gate passed all 100 project reports and layers. The glibc maximum
was 15,085 ms (`mpv`) and 7,956,186 sanitized bytes (Python). The tier upload
contained 52,280,884 uncompressed bytes across 2,744 files. Nightly and release
Slice 4a evidence remains pending. Payload bytes count retained file contents,
not the compressed artifact size.

The exact-head PR run #47599849965 at head `4c97e3c` independently passed all
21 musl reports, with zero omitted and zero environment-unavailable rows. The
independent aggregate replay also passed all 100 registry projects and layers.
The slowest musl row was `alpine-fsarchiver` at 2,968 ms (2,968,819,813 ns); the
largest sanitized musl row was `alpine-fish` at 435,525 bytes. The full visible
100-row upload contained 52,429,216 uncompressed bytes across 2,830 files,
within the 536,870,912-byte tier ceiling. All musl row runtime and sanitized
evidence measurements were within the ratified 600,000 ms and 16 MiB per-row
ceilings. The two selected functions ended in terminal candidate-stage
`PassUnsupported` / `ProtectionUnsupportedInstruction` rejections; neither
generated a candidate or transformed function. This is PR-tier evidence only;
nightly and release evidence remain pending, and all three-tier acceptance
checkboxes remain open. Payload bytes count retained file contents, not the
compressed artifact size.

The historical exact-head Slice 4c PR run
[#47617021851](https://github.com/SMlc666/urprotect/actions/runs/47617021851)
(head `fd0f08f`, old 26.4.0-1 archive) independently passed all 100 project reports and layers,
including the one Bionic `nodejs` report, with zero omitted inputs and zero
environment-unavailable rows. The Node.js inventory was complete and resolved
`dynsym:20826` to `main` (`0x240ef80`, size 8). Its closed terminal
end-to-end record retained `PassUnsupported` / `AddressUnmapped` at offset
37,810,052; `candidateGenerated` was false, and no function was transformed.
Its Bionic baseline and outer-wrapper both recorded `accepted-and-runs`. The
exact monotonic interval was 29,892,725,629 ns (29,892 ms in the summary), and
sanitized row evidence was 9,961,975 bytes, within the 600,000 ms and 16 MiB
per-row ceilings. The upload contained 52,429,220 uncompressed bytes across
2,830 files, within the 536,870,912-byte tier ceiling; the replay verified
checksum roots and raw-input absence. This is PR-tier evidence only. Nightly
and release remain pending; the Bionic lock remains `not-established` and
unqualified, and the result does not validate a transformed function.

The earlier elimination-slice-1 hosted run
[#47655012919](https://github.com/SMlc666/urprotect/actions/runs/47655012919)
(head `c42db40`) retained passing end-to-end records for the only two selected
rows that passed validation: `gnu-bash` `dynsym:260` (`test_binop`) and `python`
`dynsym:785` (`Py_BytesMain`). All six stages passed for each, including
same-runtime baseline/target behavior. Their measurements were 12,999 ms /
2,337,521 sanitized bytes and 13,942 ms / 7,958,760 bytes, within the per-row
ceilings. The matrix gate and retained-evidence recheck rejected both because
`runtimeIdentity.loaderSha256` was null, so neither counted as a
checker-accepted positive at that head. The old producer skipped the declared
`/lib/ld-linux-aarch64.so.1` symlink; it now resolves and hashes the actual
loader file within the row's runtime closure, with bounded traversal and
fail-closed handling for missing or unsafe paths.

The later exact-head run
[#47659392847](https://github.com/SMlc666/urprotect/actions/runs/47659392847)
(head `ea86bb9`) passed the independent evidence gate for all 100 projects and
layers. It records exactly two validated transformed rows: `gnu-bash`
`dynsym:260` (`test_binop`) and `python` `dynsym:785` (`Py_BytesMain`); the other
32 selected functions remain terminal rejections. The two row measurements
were 13,866 ms / 2,337,583 sanitized bytes and 13,229 ms / 7,958,901 bytes,
within the ratified per-row ceilings. This is PR-tier evidence only; nightly
and release remain pending. The Bionic lock remains unqualified, and this result
makes no broader production-eligibility or support claim.

A metadata-only baseline is retained at
`fixtures/real-samples/baseline-aggregate.json` and
`fixtures/real-samples/baseline-aggregate.md`. It is generated without network
or ELF acquisition:

```sh
python3 scripts/render-real-sample-report.py \
  fixtures/real-samples/manifest.json --tier pr --registry-only \
  --artifact-root fixtures/real-samples \
  --output-json fixtures/real-samples/baseline-aggregate.json \
  --output-markdown fixtures/real-samples/baseline-aggregate.md
```

Baseline fields are labelled registry metadata; only the CI aggregate produced
from acquired, hash-verified samples is an observation report. Features at or
above the 5% distinct-identity threshold carry an explicit roadmap disposition
in `feature-dispositions.json`; this record does not promote product support.

The post-run gate checks all 100 project directories, all four layers, the
runtime-closure expectations, aggregate project IDs, non-empty evidence,
cleanup markers, and the absence of raw binary-like files. Coverage is
tier-specific: PR requires accepted baseline and outer-wrapper witnesses for
BusyBox/musl, GNU coreutils `ls`/glibc, and Termux Node.js/bionic; nightly and
release require accepted baseline and outer-wrapper results for every
registry identity. A closure default
of `accepted-and-runs` never promotes a registry `not-applicable` policy. A
missing policy, runtime closure, or isolation capability is recorded as an
explicit failure and fails the required CI job; it is not relabeled as a
compatibility pass.

### Ratified Phase 2 row and upload budgets

The ratified limits are 600,000 ms (10 minutes) and 16,777,216 sanitized
evidence bytes (16 MiB) per row, plus 536,870,912 bytes (512 MiB, uncompressed)
for the complete tier upload. The row gate compares the retained monotonic
nanosecond interval directly with the runtime ceiling and independently
recounts sanitized regular-file bytes. Either per-row overage fails the gate.
Before upload, CI totals the visible uncompressed evidence payload and skips
the artifact upload when it exceeds the tier ceiling. The CI summary lists all
100 tracked rows and their row and tier budget status. If a Slice 4 row
systematically exceeds a ratified limit, that limit must be renegotiated with
the user; it is never raised silently.

## CI-first compatibility workflow

When a later compatibility task changes the parser, validator, packer,
launcher, native runtime, fixture contract, or compatibility docs, its PRD
must include a real-sample impact table for every affected sample and layer.
A real observation never widens a product compatibility claim by itself. A new
support claim still requires controlled positive and nearest-negative fixtures,
stable diagnostics, an appropriate oracle, and synchronized contract and
documentation evidence.

### Elimination Slice 6: RELATIVE / GLOB_DAT owners

Fresh local Release CLI replays used the six locked archive/member pairs for
`bind9` `dynsym:372`, `iproute2` `dynsym:716`, `php` `dynsym:2339`, `ffmpeg`
`dynsym:371`, `perl` `dynsym:289`, and `traceroute` `dynsym:82`. The source
evidence gives 25 unique `R_AARCH64_RELATIVE` slots and five selected
object-import `GLOB_DAT` slots. Each RELATIVE slot is aligned and owned by one
writable file-backed `.got` section and writable PT_LOAD; each addend has one
allocated section and load-segment target. The producer does not widen any
symbol extent or guess ownership. The GLOB_DAT slots are undefined global
default-visible `STT_OBJECT` symbols with unique exact `DT_VERSYM` /
`DT_VERNEED` facts. `stderr@GLIBC_2.17` names `libc.so.6`, and
`__stack_chk_guard@GLIBC_2.17` names `ld-linux-aarch64.so.1`; the source
contract and rehydration verifier bind those facts to the relocation slot and
source image. The neighbor `traceroute` `__stack_chk_guard` slot is not read by
selected `error` and is not included among its owner references.

| Project / selector | Fresh local Release CLI result |
| --- | --- |
| `bind9` `dynsym:372` | `main` transforms and the candidate publishes |
| `iproute2` `dynsym:716` | `main` transforms and the candidate publishes |
| `php` `dynsym:2339` | `sapi_startup` transforms and the candidate publishes |
| `ffmpeg` `dynsym:371` | `main` transforms and the candidate publishes |
| `perl` `dynsym:289` | `main` transforms; publication remains rejected by `UnwindAddressMapMissing` at 3,458,019 and `UnwindMetadataUnsupported` at 3,457,980 |
| `traceroute` `dynsym:82` | `error` transforms and the candidate publishes |

These CLI results do not execute the AArch64 binaries or satisfy the
independent same-runtime behavior contract. Hosted run
[#48087701714](https://github.com/SMlc666/urprotect/actions/runs/48087701714)
at code/evidence head `bfaf0db` was the hosted record at that earlier
checkpoint: six validated positives and 28 terminal rejections. It was later
superseded by the exact-head PR #59 evidence below. Nightly and release remain
open; the Bionic lock remains unqualified.

For local verification, the Release test project built with zero warnings and
errors; twelve focused owner, tamper-rejection, fail-closed, mixed-import-edge,
external-provider, FDE-provider, and CLI test methods passed by direct invocation. The standard
VSTest host did not connect to its testhost within 30 seconds and is not counted
as passing. The architecture-boundary check passed, as did the 37-test Python
outcome suite.

**PR #59 interim hosted evidence.** Run
[#48213475610](https://github.com/SMlc666/urprotect/actions/runs/48213475610)
at code/evidence head `11563be` (then the PR head) recorded 8 validated
positives and 26 terminal rejections among all 34 selected functions. This
interim snapshot is superseded by the final hosted result below.

The `nmap` `dynsym:539` positive is a same-PR-tier transition across code
snapshots. The plan's earlier `BL` +0x200/no-fallthrough diagnosis was local;
the prior hosted run `48087701714` at `bfaf0db` retained only
`CandidateUnavailable` / `Unknown` for the same selector and source. That
artifact has no specific producer diagnostic, so the transition is not
attributed to the local BL diagnosis or a tier difference.

In run `48213475610`, `bind9` `dynsym:372`, `iproute2` `dynsym:716`, and
`ffmpeg` `dynsym:371` failed at `baseline-target-behavior` after their
baseline and target invocations returned matching nonzero outcomes: status 1
for `bind9`, 255 for `iproute2`, and 1 for `ffmpeg`. The PR
project-baseline layer was not-applicable, the selected-function runner
required status zero, and the manifest used invalid `--version` argv instead
of the runtime-closure commands `/usr/bin/dig -v`, `/sbin/ip -V`, and
`/usr/bin/ffmpeg -version`. These are invalid behavior oracles on that
artifact, not demonstrated transformation mismatches. The current policy
binds each selected-function probe to that same argv for PR, nightly, and
release, and the runner checks agreement with both locks; the project baseline
remains not-applicable in PR. `php` `dynsym:2339` is a real failure in the
artifact: baseline exit 0, transformed target signal 11 after successful
handoff. The stale external `Branch26` in `sapi_startup` at `0x28aba0` failed
to retain its exact FDE-owned target `0x28ea70` through rehydration placement.
The local rehydrator now re-derives that owner and re-encodes the branch; the
locked CLI publishes a transformed PHP candidate, and the final hosted run
below confirms behavior passes. A source-present orphan GLOB_DAT claim is now
rejected unless it matches an exact object-owner or typed dynamic-import
contract. The new orphan regression and existing function/object import
workflow tests pass.

Local review-fix verification passed: the Release test-project build had zero
warnings/errors; direct invocation passed four external-tail tests and seven
GLOB_DAT owner tests. Python suites passed protection E2E 39/39, protection
evidence 44/44, manifest 27/27, and retained sample evidence 49/49. The
production architecture-boundary check and protection-policy, PR manifest,
and runtime-closure validators passed. These x86_64 CLI replays do not execute
the AArch64 targets; hosted run `48233350534` supplies the behavior evidence.

### Elimination Slice 8: BLR target provenance — hosted record and review fixes

The historical Slice 8 hosted PR-tier evidence of record was run
[#48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842),
bound to code/evidence head `986bec0` (superseded by Slice 9 run
[#48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014)
at `6dc68f7`, recorded below). Its green, PR-clean artifact recorded
**14 validated positives / 20 rejections across all 34 selected rows**. All
six Slice 8 rows are `CandidateNeedsValidation` / `IndirectTargetUnresolved`,
with no candidate and matching the local outcomes; locked local CLI results
are listed below. The original 14/20 baseline remains attributed to
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at `a424d30`. Run #48880649018 at `4e54397`, #48868451575 at `b0bd7db`,
#48855581996 at `6c760e5`,
#48816010838 at `0268b8b`,
#48784099591 at `1c0d14d`, #48742594466 at `ee66049`,
#48691042833 at `66331ea`, #48652766223 at
`1821236`, #48644979423 at `85d092e`, and #48567233394 at `c5c51ba` are
historical hosted records. This is PR-tier evidence only; nightly and release
remain open. Run #48880649018 confirms duplicate-destination fix `28cc428`.
Run #48896046842 confirms the confirmation re-review 9 code fix `de2561b` at
code/evidence head `986bec0`. This is historical Slice 8 evidence; the current
Slice 10 hosted record and review-follow-up status are recorded below.

The last six exact locked Release CLI replays below predate review-fix
checkpoints `1270131`, `eb16965`, `fad9575`, `7a2ffa6`, `adab292`,
`01aac5b`, `3938c14`, `2bab8eb`, `578e792`, `44ab92d`, `e648618`,
`51db36e`, `d90dd1c`, `5996ae3`, `a10a27d`, `bd80f01`, `e738763`,
`06ebdec`, `f6e2e6a`, `5f7ad7f`, `b09dbce`, `7ca5ab7`, `f054b1e`,
`40e9745`, `4516620`, `d17f7ec`, `c8557a5`, `50ca779`, `0ae6f5d`,
`a67cc38`, and `63a1c7b`. The
sanitized local evidence no longer contains the raw locked members, and the
repository's acquisition and execution path is CI-only, so these rows are not
fresh replays of the current code.

| Row | Source-derived BLR target | Historical hosted outcome at `c5c51ba` | Hosted outcome at `#48896046842` / `986bec0` | Last local CLI outcome before review-follow-up fixes |
| --- | --- | --- | --- | --- |
| `aria2` `dynsym:27`, X3 at 4,740 | X0 object → vtable load → slot at `+32`; selected-function evidence does not bound the runtime object class or virtual-slot target set. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 4,740. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 4,740. | Exit 4, no candidate; `IndirectTargetUnresolved` at 4,740. Source-bound disposition: `.gcc_except_table` unwind routes are not modeled. |
| `cpio` `dynsym:141`, X3 at 92,644 | X28 parser state → callback load from malloc-backed descriptor state; no bounded callback target set is retained. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 92,644. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 92,644. | Exit 4, no candidate; `IndirectTargetUnresolved` at 92,644. Inventory blocker: unbounded computed BLR at `0x43c0`, separate from the selected parser callback. |
| `gnu-tar` `dynsym:240`, X3 at 262,292 | Its own locked bytes show X28 parser state → callback load; no bounded callback target set is retained. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 262,292. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 262,292. | Exit 4, no candidate; `IndirectTargetUnresolved` at 262,292. Inventory blocker: unbounded computed BLR at `0xb560`, separate from the selected parser callback. |
| `git` `dynsym:262`, X2 at 2,599,656 | RELATIVE slot `0x3a13f0` points to `0x27a360`, an executable FDE start; slot is outside PT_GNU_RELRO. | `PassUnsupported` / `ProtectionUnsupportedInstruction` at 2,599,704 (`__stack_chk_fail@plt` at bounded end). | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 2,599,656. | Exit 4, no candidate; `IndirectTargetUnresolved` at 2,599,656. Inventory blocker: BLR `0x207c4` reads X3 from one of 141 RELATIVE pointer slots in `0x3907f8..0x391530` (stride `0x18`, field `+8`). The table is writable `.data` outside RELRO, so initial relocation values do not prove runtime immutability. The selected RELATIVE slot `0x3a13f0` points to `0x27a360` but is also outside RELRO; inventory stops before that separate slot check. |
| `caddy` `dynsym:140`, X2 at `0x4714f8` | ADRP/ADD forms the exact Go pclntab entry `runtime.rt0_go` at `0x46e090`. | `CandidateNeedsValidation` / `FunctionAnalysisIncomplete` at `0x47150c`. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at `0x4714f8`. | Exit 4, no candidate; exact closed-entry inventory and `runtime.rt0_go` owner pass, then `FunctionAnalysisIncomplete` at 4,658,444. |
| `git-lfs` `dynsym:83`, X2 at `0x4684a8` | ADRP/ADD forms Go pclntab entry `runtime.rt0_go` at `0x465050`. | `CandidateNeedsValidation` / `FunctionAnalysisIncomplete` at `0x4684bc`. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at `0x4684a8`. | Exit 4, no candidate; exact closed-entry inventory and `runtime.rt0_go` owner pass, then `FunctionAnalysisIncomplete` at 4,621,500. |

Run #48644979423 historically projected these rows as `Unknown` because its
normalizer did not recognize the exact closed-entry diagnostic. The projection
fix accepts only the unique matching function-level error and top-level failed
`SemanticPlan` record with unpublished output, and emits a fixed safe summary
with the original offset. Run #48742594466 confirms the projection and
round-2 inventory/publication code at `ee66049`; the independent checker
remains unchanged, and ambiguous, malformed, unsafe, or unbound reports remain
`Unknown`.

Earlier review fixes established `PT_GNU_RELRO` coverage as a necessary
condition before a RELATIVE slot can be treated as immutable. Review 5 also
requires a runtime-loader profile, so static-PIE RELRO is not treated as
relocated or sealed. The other review fixes discard address provenance after
W-register arithmetic, invalidate X19–X29 across Go or unknown-ABI calls, and
enforce ARM64 Go pclntab quantum 4 plus aligned text, entries, and ranges.
Round 4 also invalidates
saved X30 facts on overlapping stack stores and X19–X29 address facts across
Go/unknown-ABI calls, with regressions for store widths/aliases, non-overlap,
paired spills, and call clobbers. A GLOB_DAT import with a name matching a
defined export now rejects at producer analysis and source revalidation, with
regressions at both boundaries. Round 4 makes publication
dispatch exhaustive for retained BLR owner kinds: exact targets require a
static-pointer contract; runtime targets require a source-revalidated
HostContext, in-image, or uniquely bound ELF-import contract; TLSDESC is
accepted only by its exact source-bound contract; other BLR claims fail closed.
The stack-slot route walk has a 1,048,576-operation aggregate work budget and a
4,096-live-slot cap; lifecycle arrays have a 1 MiB / 131,072-slot aggregate
limit per scan phase with exact duplicate ranges skipped. Regressions cover an
unowned selected-helper BLR on production-default rehydration, straight-line
stack-state growth, and lifecycle-array deduplication/caps. The generic Slice
10 HostContext producer accepts at most 16 MiB of source, 4 MiB of allocated
executable-section bytes, 1,000,000 route facts, 8 MiB of route-identity text,
and 1,048,576 link-register route instructions. Its executable-data probe is
capped at 4 MiB. The Go function-owner path accepts at most 64 MiB of source,
32 MiB of executable-section bytes, 64 MiB of pclntab data, 2,000,000
functions, 1,000,000 route facts, 32 MiB of route material, 1,048,576
link-register route instructions, and a 32 MiB executable-data probe.

`PF_X PT_LOAD` flags remain authoritative for runtime permissions. Each such
load must be file-backed without a memory tail, aligned, non-overlapping, and
contain a mapped allocated executable section. Executable sections must map to
exactly one executable load, be aligned and non-overlapping, and decode word
by word. Direct roots and transfer targets must resolve to an exact decoded
instruction in those sections. Aligned direct or validated-table targets in
data, executable gaps, or unmapped space fail closed; a fallthrough to the
exact start of a source-validated Go terminal-undefined suffix remains its
narrow modeled terminal sink. Allocated non-`SHF_EXEC` sections mapped by
`PF_X` loads are bounded-probed for control-transfer and exception encodings;
non-code load gaps are scanned for raw pointers into the selected interior.
Non-allocated metadata is skipped because it is not mapped at runtime. These
probes do not treat data as functions or collect a general BLR-owner set.
Isolated data-only executable loads, uncovered roots/targets, undecoded gaps,
ambiguous mappings, malformed sections, unsupported unwind routes, and budget
exhaustion fail closed.

Defined non-local dynamic-symbol entries are roots regardless of symbol type
or size when they resolve to executable code; non-executable data values do not
become code roots, and uncovered executable roots fail closed. Nonselected
computed transfers fail closed except exact executable PLT `BR X17` stubs,
the bounded undefined weak-function `GLOB_DAT`
`ADRP/LDR/CBZ/MOV/BR X16` hook, and Go's validated bounded read-only indexed
`BR X27` tables. ELF entry, lifecycle, function-symbol, FDE, IRELATIVE, and
IFUNC roots into PLT code fail closed, as does fallthrough from outside PLT
code into it. Go indexed-table destinations exclude all PLT code, including
exact stub starts. An admitted direct call may target PLT code only at an exact
validated stub entry; internal PLT fallthrough remains part of that stub route.
Weak-hook
routes require exact hook entry with no mid-sequence ingress, the expected
`BR` mnemonic/register, and exclusive relocation-writer proof. Weak hooks
additionally require one `PT_INTERP`, an
exact writable file-backed slot, full file/memory coverage by one
`PT_GNU_RELRO`, no same-name loader-visible definition in dynamic symbols or
the bounded static-symbol scan (at most 2,000,000 rows; malformed or over-budget
tables fail closed), and no overlapping RELA or RELR writer. A Go
indexed table requires its exact compare/guard, ADRP/ADD base,
indexed load, immutable table bytes, and validated destinations. The bounded
Go CFG follows intra-owner BL targets and exact validated sibling `BR X27`
table edges; any reachable unmodeled sibling indirect branch or out-of-range
index fails closed. Go protected-range ingress checks include FDE starts and
all defined non-local dynamic-symbol starts, including NOTYPE and zero-size
rows. FDE membership gives a computed call site's source extent only; it never
proves the destination. No startup-main, async-preemption, SVC,
signal-return, or runtime callback waiver closes an otherwise unbounded
computed transfer. The X30 inventory includes sibling Go code and modeled call
targets; its state propagation follows modeled roots and reachable routes.
Route joins preserve X30 addresses unless each incoming value is independently
safe. Both returns and external exits reject X30 values into undecoded `PF_X`
memory, PLT/weak-hook entries and interiors, and guarded Go-transfer interiors.
The only undecoded-`PF_X` exception is an authentic BL/BLR continuation at the
exact start of a source-validated Go terminal-undefined suffix. X30 memory
provenance reads only unique file-backed loader-stable slots: read-only slots
or writable exact-RELRO slots when a runtime linker will apply relocations and
seal RELRO (exactly one `PT_INTERP`, or an `ET_DYN` `SharedObject` loaded by
another image's linker). Static PIE has no interpreter to apply relocations or
seal RELRO, so writable RELRO ranges are not stable. Dynamic RELATIVE slots
require a dynamic relocation row, symbol index zero, a nonnegative addend, and
exclusive writer ownership; section-linked RELATIVE rows are unsupported.
Dynamic symbols resolve only through `.dynsym`, while section-only symbols
resolve only through their linked table; section-linked `SHN_UNDEF` never
falls back to `.dynsym`. Section-backed pointers require ABS64, a valid
ordinary in-range
`st_shndx` or `SHN_ABS`, and checked signed `S+A`; reserved indices such as
`SHN_COMMON` and unresolved `SHN_XINDEX` fail closed. Plain 64-bit LDR
provenance uses the effective address (the pre-update base for post-index
forms), while every W-register write clears address provenance. A section-only
ABS64 pointer read additionally requires the raw file word to equal resolved
`S+A`, because the runtime loader does not apply section relocations. SP
stack-slot facts follow checked 64-bit ADD/SUB-immediate operations from a
tracked stack-derived base, including its current displacement, and pure
64-bit MOV aliases. Unsupported SP writes, including masks and unmodeled
arithmetic, clear the tracked offset. Unknown exits and returns also fail
closed. The shared Generic and Go route analyzer applies bounded stack-write
effects for exact image-local call targets with one exact body extent. Unknown
or unbounded calls, recursive or ambiguous targets, unmodeled memory effects,
and escaped stack aliases invalidate caller spill facts and fail closed. A
bounded local-call summary joins all returning paths. It retains an old
caller-slot fact only when unchanged on every path. New stack-base spills
propagate only when identical across every path; X0-X29 stack-base facts are
conservatively merged, with disagreement represented as unknown and returned
to the caller. New consistent spills remain tracked at any caller-relative
offset, including below callee-entry SP. A divergent spill, escaped alias,
missing return, or work-budget exhaustion fails closed. Unresolved BLR and unknown-ABI calls
never preserve caller stack facts. A source-proved canonical BLR owner
callsite or exact validated AAPCS stub may preserve them only with known SP,
no stack-base spills or aliases in X0-X29, and no saved-X30 or code-address
spill below SP. X19-X29 provenance survives only an exact validated AAPCS
call; Go and unknown-ABI calls clear it. The indirect-call owner prepass uses
a separate memory-effect contract: until it has a bounded callee memory-write
summary, every direct or indirect call clears stack-stored owner facts,
including `ImportedFunction` and `ElfAddress` facts. Only selected exact-owner
proofs for canonical `BLR` produce `ValidatedAapcsCallSites`; authenticated
forms remain inventoried but do not produce a validated site. The shared LR
consumer independently checks the indirect-call flag and canonical `BLR`
mnemonic. The transfer model tracks saved X30,
stack-base, and exact 64-bit GPR address spills through unindexed SP-relative
LDR/LDUR and LDP/LDNP reloads; overlapping writes invalidate those facts. Pair
memory footprints include both lanes for LDP/LDNP/LDPSW and supported
exclusive pair forms; unknown lane shape fails closed. Indexed or
unknown-address loads and non-GPR destinations preserve unknown/escape state,
so overwriting or laundering a spill cannot restore trust. Pair store/load
writeback that aliases the base with either data lane is unclassified and
cannot establish spill facts. Lifecycle-array and relocation-offset
consumers retain their separate bounded readers.

The relocation classifier resolves only supported absolute pointer kinds and
requires defined relocation symbols to use `SHN_ABS` or a valid ordinary
in-range section index. Reserved indices, including `SHN_COMMON` and
unresolved `SHN_XINDEX`, are unsupported; unresolved imports retain only the
narrow `GLOB_DAT`/`JUMP_SLOT` disposition. Known PC-relative/instruction/TLS
forms are not pointer targets, while unknown or unsupported write types fail
closed. PLT/GOT protection accounts for RELA and RELR writers. HostContext X0
evidence is attached only through the exact
HostContext proof context and is rederived from the source at publication;
generic function-owner evidence cannot fill a missing HostContext inventory.
The recorded six row outcomes above are last pre-review-repair observations,
not current-head replays or impossibility findings. `child.general-ownership`
remains open; the inventory makes no general computed-owner completeness
claim. Git's selected RELATIVE slot `0x3a13f0` is outside `PT_GNU_RELRO`.

Review 6 fixes shared pair-load provenance by snapshotting output address and
stack-base facts before memory transfer and deriving every pair lane from the
same pre-instruction state. The Go range CFG clears X0–X30 facts on call
continuations. Lifecycle, X30-pointer, and relative-owner consumers now
require exactly one `PT_GNU_RELRO` header in the image; section-linked
`SHN_UNDEF` cannot fall through to `.dynsym`, and `R_AARCH64_RELATIVE`
resolves only from dynamic rows with symbol index zero. Focused Release
direct-invocation checks passed 20/20 methods. These local review-6 changes do
not change the hosted totals or claim a new six-row replay.

Review-fix checkpoints `1270131` and `eb16965` also close Go CFG, LR, and weak
GOT symbol soundness gaps: MOVZ high-half shifts, SP arithmetic and `SUB SP`
escapes, Go caller-saved
register invalidation, flags and multi-register destinations, atomic/pair
store footprints, and exact X30 stack-slot reloads. The focused local filters
passed: DirectInvoker 290/290, `FunctionProtectionTests` 90/90, closed-entry
inventory/rehydration 7/7, memory-write/provenance 10/10, Go
computed-transfer 21/21, terminal-range 7/7, and weak-GOT symbol/route
regressions 15/15. These focused checks do not replace a current-head six-row
CLI replay or hosted run.
The HostContext inventory does not enumerate jump-table owners. Review 4
additionally uses decoder memory-effect classification for X30 stack facts,
invalidates saved slots when an unknown
callee receives a stack-derived pointer, and restores X30 provenance only from
full-width reloads; regressions cover CAS, LDADD, SWP, passed-slot calls,
LDR W30, and LDP W29/W30. BLRAA/BLRAB/BLRAAZ/BLRABZ now enter every decoded
indirect-call inventory and reject because no authenticated-call owner
contract exists; decoder/projector and retained-dispatch regressions cover
those forms. The entry inventory and LR route proof share a single bounded
dynamic/section RELA offset index (262,144 source rows examined once); resolver,
lifecycle, relocation-presence, relocated-pointer, and route-root lookups reuse
it instead of rescanning tables per instruction. Tests pin single enumeration,
dynamic-versus-section origin, ambiguous offsets, and over-budget rejection.

The inventory claim is image-local. External DSOs and host callbacks that may
re-enter the selected function, external `longjmp`/`setcontext` implementations,
and external signal handlers that rewrite a signal context are outside its
declared observation scope; in-image `SVC`, exception returns, unbounded `BR`,
and unresolved loader entries fail closed. The exact HostContext dynamic entry
is the only ABI seed, with X0 treated as the documented HostContext argument;
callers that violate that API contract are not validated here.

For confirmation re-review 6, the Release CLI and test-project builds
completed with zero warnings/errors. A direct-invocation harness passed 17/17
focused cases, including the generated pair/RMW memory-effect cases, FMOV
stack-derived-pointer escape, repeated relative-owner lookup, and shared
closed-entry index regressions. The provider enumeration regression was red
before caching (eight lookups rescanned the relocation lists); it now observes
one dynamic and one section-relocation enumeration. VSTest compiled the
focused assembly but its testhost failed to connect within 90 seconds; no
suite pass is claimed. The six extracted-member digests match policy. The
Slice 8-era Release CLI rows exited 4 without a candidate and retained
`CandidateNeedsValidation` / `IndirectTargetUnresolved`; the current Slice 10
local dispositions are in the table above. These x86_64 replays do not execute
AArch64 target behavior. Run #48896046842 was the Slice 8 hosted
record for code/evidence head `986bec0` and confirmed re-review 9 code fix
`de2561b`; it is superseded by run #48914386014 at `6dc68f7`.
No Slice 8 row is a validated positive under the stricter local proof.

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
`Unknown`, while the local CLI retains `UnwindAddressMapMissing` at
`3,458,019` and `UnwindMetadataUnsupported` at `3,457,980`. This is PR-tier
evidence only; nightly and release remain open, and the Bionic lock remains
unqualified.

### Elimination Slice 7: jump-table target resolution

The hosted evidence for the 14/20 row totals is run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886),
bound to code/evidence head `a424d30`. It passed with **14 validated positives
and 20 rejections**. `apache2` `dynsym:3347` is `Unknown` /
`ProducerOutcomeUnavailable` with no diagnostic offset retained; `neovim`
`dynsym:2543` is `CandidateNeedsValidation` / `IndirectTargetUnresolved` at
554,460; and `nginx` `dynsym:1073` is `CandidateNeedsValidation` /
`IndirectTargetUnresolved` at 153,140. Run
[#48332112597](https://github.com/SMlc666/urprotect/actions/runs/48332112597)
at code head `9ebc3ac` and run
[#48311229433](https://github.com/SMlc666/urprotect/actions/runs/48311229433)
at `b2d5fca` are historical Slice 7 records. Run `48233350534` at code head
`edf2e9d` remains the historical PR #59 snapshot.

The resolver rejects guard re-entry without a fresh CMP, proves the ADRP/ADD
table-base producer across modeled CFG routes and dispatch cycles, and fails
closed when a checked index or NZCV may not survive to the next load. Commit
`0935d00` adds a regression with a signed-16 entry targeting B.LS and a target
ADD that overwrites the checked index; analysis and workflow reject it before
candidate publication. Fresh locked Release CLI replays after this fix reject
all three rows with no candidate published. Apache2's precise local result is
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at 260,672 because a
resolved dispatch destination can reach the indexed load without a fresh
bounds guard; the hosted artifact instead projects `Unknown` /
`ProducerOutcomeUnavailable` without an offset. Neovim is
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at 554,460 both locally
and hosted. Nginx is `CandidateNeedsValidation` / `IndirectTargetUnresolved` at
153,140 both locally and hosted; the current local guard walk also rejects a
resolved destination that can reach the indexed load without a fresh bounds
guard.

Hosted run
[#48439680256](https://github.com/SMlc666/urprotect/actions/runs/48439680256)
evaluated code/PR head `927bf35`. Its real-sample matrix and CI quality gate
passed, and managed tests passed after the FIFO-flake rerun; the director-verified
rerun result is 845/845. This confirms the guard-proof change in `0935d00` on
that code head. Hosted run
[#48450635664](https://github.com/SMlc666/urprotect/actions/runs/48450635664)
completed successfully at code/PR head `9630112`; its real-sample matrix,
managed tests, and CI quality gate passed, with artifacts bound to that head.
The director-verified summary was 18 passing / 24 skipped with no rerun. It
confirms the call-target modeling in `26ea809`. Hosted run
[#48459205407](https://github.com/SMlc666/urprotect/actions/runs/48459205407)
completed successfully at code/PR head `584ada6`; the real-sample matrix,
managed tests, and CI quality gate passed, with a director-verified summary of
18 passed / 24 skipped. It confirms the `RET Xn` operand-specific fail-closed
change in `3627a3c`. The **14 positives / 20 rejections** above remain attributed to run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at code head `a424d30`. The newer X30-value tracking and bounded-fallthrough
changes are confirmed by hosted run
[#48467640742](https://github.com/SMlc666/urprotect/actions/runs/48467640742)
at code/PR head `6ab9dc5` (18 passed / 24 skipped; matrix, managed tests, and
quality gate succeeded). The newer external-branch LR check and missing-call-
continuation checks are confirmed by hosted run
[#48477332570](https://github.com/SMlc666/urprotect/actions/runs/48477332570)
at code/PR head `853eefb` (18 passed / 24 skipped; matrix, managed tests, and
quality gate succeeded). This confirms `227b0e6`. The **14 positives / 20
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

### Elimination Slice 9 — locked terminal BL replay

Both archive and source SHA-256 values matched the glibc policy for all five
members. Release CLI replay used the existing `control-flow-flattening` pass
and exact dynamic symbol indices. Each final BL reaches a PLT stub owned by
`__stack_chk_fail@GLIBC_2.17` from `libc.so.6`.

| Project | Selector | BL offset | Local outcome |
|---|---|---|---|
| gawk | `dynsym:316` error | +0xcc | Native candidate rehydrated |
| graphviz | `dynsym:46` main | +0x2e0 | Semantic plan rejected, no artifact |
| irssi | `dynsym:483` main | +0x554 | Native candidate rehydrated |
| tig | `dynsym:197` warn | +0xec | Native candidate rehydrated |
| lua | `dynsym:107` lua_pushfstring@@LUA_5.4 | +0xcc | Native candidate rehydrated |

Graphviz's `dot_builtins` imports `Agdirected` at `0x1ffa0`, `GvExitOnUsage`
at `0x1ffc8` and `MemTest` at `0x1ffd0` through `R_AARCH64_GLOB_DAT`.
Each lacks the required non-global version and unique provider binding.
These three `IndirectTargetUnresolved` diagnostics are local CLI observations
for those object owners.

The dated replay table above and post-fix replays record local CLI and
rehydration outcomes only. The preceding hosted PR-tier success was
director-verified [run #49007590738](https://github.com/SMlc666/urprotect/actions/runs/49007590738)
at `e1572f2cc31fcb46c5b751c852ec6dbf67091aff`: 18 successful checks, 0
failing, and 24 skipped; `managed-tests` passed 1236/1236; `protection-and-tls`
passed its 60-row transformed TLS runtime matrix; and the PR-tier real-sample
gate checked 100 projects and all layers.

An earlier green hosted observation recorded here is run
[#49129630165](https://github.com/SMlc666/urprotect/actions/runs/49129630165):
PR #63 `pull_request`, branch `feat/closed-entry-inventory`, full head
`e70956d5e1476ecd9e348bde75f88f27058d3246`, conclusion `success`; all required
CI jobs were green. Its real-sample artifact verifies the existing 18
positives and records no new positives. This run predates review-fix
checkpoints `1270131` and `eb16965`; it does not verify that code or this
documentation update. Run
[#49029356127](https://github.com/SMlc666/urprotect/actions/runs/49029356127)
at `3d58203fab9b3b14e0516f52d83e674e2150aa8a` is historical PR #62 evidence,
with 18 successful checks, 0 failing, and 24 skipped; `managed-tests` passed
1249/1249 and the 60-row transformed TLS runtime matrix was green. Its
preceding failed run
[#49024295557](https://github.com/SMlc666/urprotect/actions/runs/49024295557)
remains historical: it recorded 1248/1249 managed tests and the architecture
boundary failure, both corrected by the commits included in `3d58203`.

The subsequent hosted run
[#49157854152](https://github.com/SMlc666/urprotect/actions/runs/49157854152)
at `4bdf019` failed 38/1,387 managed tests because fixture assumptions around
shared-object `e_entry`, executable metadata, and generic evidence fallback
conflicted with the exact inventory gate. The local correction preserved the
fail-closed checks and is recorded in the Slice 10 plan. The previous hosted
baseline is run
[#49166608113](https://github.com/SMlc666/urprotect/actions/runs/49166608113)
at `a25a9a99ae975cfde75c5cfed83bfeebc8a46964`: CI was green and its artifact
verifies the 18 existing positives with no new positives. It confirms the
correction for run #49157854152 and is superseded as the latest hosted
observation by the run below.

At the prior checkpoint, the last fully green hosted observation was run
[#49179042360](https://github.com/SMlc666/urprotect/actions/runs/49179042360)
at code head `727bace5fe6c4bbb98614ac45a4b2e4edc9f6134`; the pull-request run
completed successfully with green CI. Its artifact verifies the 18 existing
positives and records no new positives. It predates local checkpoints
`01aac5b`, `3938c14`, `2bab8eb`, and `578e792`, so it does not verify those
changes. No fresh six-row replay or support promotion is claimed;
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
changes. The Release test-project build completed with zero warnings/errors;
the focused Release direct-invocation probe passed 28/28 methods. No full
VSTest suite pass or fresh six-row replay is claimed. No new positive, selector
broadening, or support promotion is claimed; `child.general-ownership` remains
open.

The next hosted run
[#49255219819](https://github.com/SMlc666/urprotect/actions/runs/49255219819)
at `8158acc7a07dcf2d8cbd86adc75b54e08673c0eb` failed `managed-tests` and
`protection-and-tls`. The CFI/unwind producer stopped at `urp_entry`'s BLR
with `function-owner-link-register-route-inventory:unsafe-return` and zero
transformed functions; the preceding transformed TLS matrix step passed. The
managed failures also included closed-entry owner routes ending in
`IndirectTargetUnresolved` or `unsafe-return`. The shared fix restores exact
SP-relative code-address spills across bounded local call effects and is
checkpointed at `c8557a5`. The local Debug build passed, and 16/16 focused
direct-invocation cases passed, including rejection of an unselected computed
transfer. No FIFO failure appears in the hosted logs.
At that point, the local checkpoint had no post-fix hosted verification or
fresh six-row CLI replay; the subsequent hosted run is recorded below. The last
fully green row-count artifact remained run `49238731294`, with 18 existing
positives and no new positives. No new positive or support promotion is
claimed.

The later hosted run
[#49278194334](https://github.com/SMlc666/urprotect/actions/runs/49278194334)
at `db746e5e4e390e6e5e7e5482003736c83c47c764` passed the real-sample matrix
and `protection-and-tls`, but `managed-tests` had one stale assertion failure
(1,461/1,462 passed). It expected an exact direct BL to the selected entry to
fail even though the bounded call summary proves that route. The assertion was
split into direct-call and direct-branch positive facts at `50ca779`; 10/10
focused direct-invocation cases pass locally. The failed log contains no FIFO
failure. At that checkpoint, the latest fully green row-count artifact was
run `49238731294`; that run verifies 18 existing positives and no new
positives. This task did not yet claim a new six-row replay or support
promotion.

The subsequent fully green hosted run
[#49284984963](https://github.com/SMlc666/urprotect/actions/runs/49284984963)
completed successfully at code head
`2f166acc0953fee6c587cf102434b31a1416f68b`. Its real-samples artifact verifies
18 existing positives and no new positives. It predates local review-8 code
checkpoint `0ae6f5d`, so it does not verify that correction. The Debug test
project built with zero warnings/errors, and focused direct invocation passed
27/27 cases across 19 methods; the VSTest wrapper timed out connecting to
testhost and is not counted. Sanitized local evidence does not retain the six
raw row members, so there is no fresh local locked-row replay. No new positive,
selector broadening, support promotion, or impossibility finding is claimed;
`child.general-ownership` remains open.

Hosted run
[#49309668740](https://github.com/SMlc666/urprotect/actions/runs/49309668740)
tested `3f56ec9465f7708365846998b6388d76d1c398ca` and failed
`managed-tests` (37 failures, 1,441 passes) and `protection-and-tls`. The
transformed TLS matrix passed before the CFI producer failed at `urp_entry`
BLR `0x10030` with `function-owner-link-register-route-inventory:unsafe-return`.
The shared root was missing call-effect evidence for exact selected HostContext
and GLOB_DAT owners during inventory construction. Checkpoint `a67cc38` adds a
bounded prepass for those proved call sites, reuses the bounded dynamic and
section-relocation snapshots, and binds HostContext publication revalidation
to the expected profile and entry. Focused direct invocation passed all 37
hosted failing cases plus unknown-ABI and unselected-computed-transfer
controls; the Debug test-project build passed with zero warnings/errors. The
filtered VSTest run could not connect to testhost within 90 seconds and is not
counted. Neither failed log contains a FIFO failure. At that point, the latest
fully green row-count artifact was run `49284984963`, with 18 existing
positives and no new positives. No fresh six-row replay, selector broadening, support
promotion, or impossibility finding is claimed; `child.general-ownership`
remains open.

Review-9 local checkpoint `63a1c7b` fixes the shared local-call summary and
owner-proof boundaries. Focused direct invocation passed 16 cases across 12
methods, and the Debug test-project build passed with zero warnings/errors.
Those are local results; they do not include a fresh six-row locked replay.

Formal review-1 checkpoint `ff214e1` passes one source-bound no-return evidence
provider through all seven production rehydration source-reanalysis siblings.
The retained fixture covers RELATIVE and GLOB_DAT owner validation and an
external Branch26 tail fixup; a source-mutation regression confirms
rehydration rejects the changed no-return loop. The Release test-project and
full solution builds passed with zero warnings/errors. Focused direct
invocation passed 15 cases across 12 methods. Filtered VSTest timed out after
starting without reporting discovery or results and is not counted as a suite
pass.

Hosted run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
passed every non-skipped job at exact code/evidence head
`f33db58976f80788e44c28d5d788dcab5de94fcc`, including `managed-tests`
(1,503/1,503) and `real-sample-matrix`. Its artifact confirms 18 validated
positives / 16 rejections among 34 selected projects; the other 66 are
ineligible, the retained-evidence checker passed all 100 projects, and the
same 18 projects remain positive as in run #49472328039. No new positive was
added. Apache2, Neovim, and Nginx remain candidate-stage rejections; no row
reached rehydration. This run is the latest green hosted observation for code
through `f33db589`; the local review-4 commits below postdate it.
No selector broadening, support promotion, or impossibility finding is claimed.
The Git RELATIVE slot remains outside
`PT_GNU_RELRO`; aria2's vtable and cpio/gnu-tar parser callback sets remain
unbounded by retained evidence. Caddy and Git-LFS retain their exact
`runtime.rt0_go` owners, and
`child.general-ownership` remains open.

The latest hosted artifact retains **18 validated positives / 16 rejections**
and records no new positive at run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
(`f33db58976f80788e44c28d5d788dcab5de94fcc`). The row-level disposition
history remains attributed to
director-verified [run #48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014)
at `6dc68f7` (green CI, CLEAN PR status); it added **gawk, irssi, tig, and
perl** with none of the prior 14 positives lost (`gawk`, `irssi`, `tig`, and
`perl` all pass candidate, protected-image, rehydration, and behavioral-oracle
checks with status 0 and equal streams). **Lua** passes candidate,
protected-image, and rehydration and records `BehaviorValidationFailed` at stage
`baseline-target-behavior`
(`behavioral-oracle.json` reports equal stdout and stderr streams with
`baselineStatus: 1` and `targetStatus: 1`, so no stream mismatch is supported).
**Graphviz** records `CandidateUnavailable` / `status=rejected` at stage
`candidate`, with hosted `producerOutcome` `Unknown` /
`ProducerOutcomeUnavailable`; its three `R_AARCH64_GLOB_DAT`
`IndirectTargetUnresolved` diagnostics remain local-only. Keep the historical
**14 validated positives / 20 rejections** record at
[run #48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842)
on `986bec0` and the baseline at
[run #48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
on `a424d30`. Nightly, release, and support promotion remain open; these
PR-tier records do not promote support classifications.

### Elimination Slice 11 — local jump-table guard re-entry replay

The exact policy-locked source members were replayed with the Release CLI and
their selected `dynsym` indices. The source SHA-256 values match
`protection-policy.json`: apache2 `e3e2ccf3248791b8541a0913b16d2ca7ea49bff634d319133225868182a44887`,
neovim `4f350bd91187b9ba4392cb48c8bc8f9d33bdba96e357540c2eb9e2032ff90ba4`,
and nginx `0d4a817a083056083c1edd2e349312820a78f7ea5aa0d14b2e1d5509f34d67fb`.

| Project | Selector | Local `protect` / `protect-image` result |
|---|---|---|
| apache2 | `dynsym:3347` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 260,672. The B.HI route through `apr_getopt` can take `CBNZ W0` at `0x3fa1c` to `0x3fc84` and reach unresolved `BLR X2` at `0x3ffa0` before the repeated compare; the closed-entry inventory is unavailable. |
| neovim | `dynsym:2543` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 554,460. The guard re-entry path is proven through the exact no-return helper; a later dispatch route reaches `RET X30` at `0x88974` without proven entry-X30 restoration. |
| nginx | `dynsym:1073` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 153,140. The B.LS return path passes through the returning log call and exit branch, then reaches `RET X30` at `0x255a8` without proven entry-X30 restoration. |

All three Protected Image producer stages failed with
`publicationComplete=false`; no Protected Image, role, or raw evidence
manifest was emitted. Row-level rehydration was not run because no Protected
Image artifact exists. The retained no-return fixture does pass publication
and source revalidation. These local results do not change the hosted
**18 validated positives / 16 rejections** total, whose row-count evidence
is run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
at exact code/evidence head `f33db58976f80788e44c28d5d788dcab5de94fcc`. Its
artifact records apache2, neovim, and nginx as
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at offsets 260,672,
554,460, and 153,140 respectively. Each stopped at candidate generation with
`CandidateUnavailable`; no candidate, Protected Image, or Native Image exists,
so rehydration and behavior validation did not run. `Unknown` /
`ProducerOutcomeUnavailable` belongs to Graphviz in both the current and
preceding hosted artifacts. No new positive or support promotion is claimed.

Sol re-review 3 found pinned external-table tail revalidation omitted owner
evidence and rejected requests could construct HostContext source proofs. The
rehydrator now carries validated pinned-consumer analysis into tail validation
and gates proof construction on successful artifact identity and source
parsing. Red-first symbol/FDE tail and rejected-request regressions pass after
the fix; the Release test-project build passed with zero warnings/errors and
eight focused direct invocations passed. Run #49504125985 includes these code
changes and the matrix passed; all three Slice 11 rows remained candidate-stage
rejections, so their rehydration-tail paths were not exercised.

Run #49504125985 failed `managed-tests` only because
`LinuxSafeFileInputTests.RejectsFifoPromptlyWithoutAnExternalWriter` timed out
at its two-second bound. This is the known timing flake: the same assertion
failed in runs #47267103195 and #48735300773, while earlier isolated runs
passed three times and 100/100 times. The production open already uses Linux
`O_NONBLOCK`; checkpoint `7c1997a` changes the test to a dedicated long-running
worker so ThreadPool queue latency is outside the timed interval. The Release
test project built, but filtered VSTest could not connect to testhost within
90 seconds. A temporary direct invoker ran the exact test method 100/100 times
successfully; this is focused method evidence, not a VSTest-suite pass. Run
#49515641337 at exact code/evidence head
`f33db58976f80788e44c28d5d788dcab5de94fcc` supersedes that status and verifies
`7c1997a`; all non-skipped jobs passed. The review-4 local code commits
postdate this run and await hosted verification.

Luna re-review 4 found eager HostContext inventory construction before source
profile/snapshot rejection and before selected-entry demand. The rehydrator
now checks profile and canonical snapshot validity before lazily constructing
the inventory for an exact selected HostContext indirect call. Producer
planning resolves and validates selection/ranges before the same demand gate.
Unavailable proof remains fail-closed. Release build passed with zero
warnings/errors, and direct invocation passed all 24 Rehydration-category
cases from 21 methods. VSTest still could not connect to testhost within 90
seconds; no VSTest-suite pass is claimed. Local code checkpoints `daa9fff`,
`1386b1c`, and `631863f` postdate hosted run #49515641337. Slice 11 remains
in progress; its three candidate-stage rows remain unchanged, with no new
positive and no support promotion.
