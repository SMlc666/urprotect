# Phase 2 — Independent Validation on Unmodified Inputs: Scale Plan

**Status:** Scale planned; implementation acceptance remains open. This plan covers RFC #28 slice 3 and the Phase 2 section of the master roadmap.

**Goal:** Measure exact selected-function outcomes and independently validate any produced candidate on unmodified ELF inputs from the complete 100-project real-sample registry.

**Architecture:** Extend the existing real-sample CI runner, per-sample evidence, Protected Image production, rehydration, and native handoff path. Keep the independent evaluator and strict fixture corpus as regression evidence; neither substitutes for the unmodified real-sample measurements.

**Tech Stack:** .NET 8 CLI and workflow; Python evidence producers/checkers; native AArch64 runtime closures; GitHub Actions.

**Source plans and contracts:** [Master roadmap](./2026-12-03-master-roadmap.md) · [RFC #28 staged plan, Task 3](./2026-12-03-rfc28-evidence-driven-protection.md#task-3-add-an-independent-post-transformation-validation-and-measurement-lane) · [Real-sample quality contract](../../engineering/specs/backend/quality-guidelines.md#public-real-sample-ci-corpus) · [Real-sample registry](../../../fixtures/real-samples/manifest.json) · [Protection policy](../../../fixtures/real-samples/protection-policy.json)

## Global Constraints

- The measurement input is the locked package member in the registry, unchanged. Record the package archive digest and the extracted member ELF digest.
- Preserve the 100-project registry count, all current archive locks, the runtime closure, isolation, and cleanup requirements.
- Function selection is explicit. No all-functions policy, automatic name guessing, rewriting, or test-only ELF normalization earns a real-sample measurement.
- Reuse Phase 1 function records. Keep eligible, attempted, candidate-generated, rejected, validated, and actually transformed counts distinct.
- A finite validated row is scoped to its exact input, selected function identity, passes, profile, runtime, and checks. It does not establish universal equivalence or production eligibility.
- Raw package archives, ELFs, extracted roots, and raw command output stay runner-temporary and are not uploaded or cached.

## Review Focus

- Missing or ambiguous selected symbols: report the exact selector failure as ineligible/rejected; never choose a nearby symbol.
- Stripped or otherwise unselectable input: retain the per-input row and reason; do not omit the project.
- Selector aliases: reconcile requested selectors to unique table/index identities and count each function once.
- Producer-only, wrapper-only, or normalized-input results: count zero independently validated function candidates.
- Runtime or isolation unavailable: retain environment failure and keep the lane open; do not call it not-applicable.

## Declared Scale

The current manifest contains exactly 100 projects: 78 glibc, 21 musl, and 1 Bionic. It names one archive-relative executable member per project and locks ELF64, little-endian, AArch64, and ET_DYN invariants. The dynamic fingerprint, including stripped state, is CI-generated. The project selector map in protection-policy.json is empty; only its separate smoke fixture has explicit selectors.

The target is 100 project input rows and 100 independently checked per-input reports on PR, nightly, and release tiers. Each row names the registered member ELF and one explicit policy state. Rows with no unique selected function still receive a report with a reason and zero function candidates; they are not dropped. The number of function candidates and successful transformations is an empirical result, so the plan does not invent those totals.

| Expansion dimension | Locked facts today | Target observations |
| --- | --- | --- |
| Compiler family / producer | 100 project rows; producer annotations group to 95 GCC-family builds, 3 Go, 1 Rust, and 1 Clang. Exact annotation counts: Debian GCC 32, Autotools GCC 24, Alpine musl GCC 17, configure GCC 10, make GCC 4, Alpine musl G++ 4, Debian G++ 3, CMake GCC 1, Go 3, Rust 1, and Termux Clang 1. | 100 producer-family values. Record compiler version/build identity only when supplied by locked provenance or measured evidence. Do not treat a producer label as an exact compiler binary. |
| Optimization level | No project optimization-level field exists in the manifest or policy. | 100 per-input classifications: exact observed level(s) when bound to package build provenance or retained ELF producer data, otherwise explicit unknown/unrecorded. Do not rebuild at invented -O levels: that would change the unmodified input. |
| Language | The producer annotations explicitly identify 3 Go and 1 Rust projects, and 7 G++-annotated projects. The other 89 labels do not prove a C-only source language; mixed-language projects are possible. | 100 per-input classifications with provenance and confidence. Keep ambiguous C/C++ and unknown labels explicit. |
| Linkage and layout | All 100 registry rows are ET_DYN AArch64 executables. PT_LOAD details, PT_INTERP, dynamic dependencies, RELRO, TLS, CFI, and stripped state are CI observations, not registry facts. | 100 bounded CI layout observations and 100 report bindings. Preserve actual values; do not infer static/dynamic linkage from ET_DYN alone. |
| Declared runtime | Exactly 78 glibc, 21 musl, and 1 Bionic project. | 100 runtime-matched observations: 78/21/1. Missing runtime evidence is a gate failure, never a substituted host result. |

The five dimension columns therefore target 100 observations each (500 classification cells over 100 project inputs), not a fabricated Cartesian product of compiler, optimization, language, layout, and runtime values.

## Pilot Candidates and Selector Gate

These are exact project/member rows chosen from the registry to cover GCC, Go, C++, musl, and Bionic inputs. All use the existing policy smoke pass control-flow-flattening as the initial pass. Slice 1 froze the per-project selectors from the locked member inventories where a suitable function was measured and recorded the measured ineligibility otherwise.

| Project | Exact member ELF | Runtime and registered producer | Terminal selector result from locked-member inventory | Passes |
| --- | --- | --- | --- | --- |
| gnu-bash | bin/bash | glibc; autotools-gcc | **selected** `dynsym:2385` → `main`, address `0x32b80`, size 6268; source SHA-256 `f5918390c5b15392ad8835e8368a79c1ee9937fbb19f2349cccf5d4524183299` | control-flow-flattening |
| caddy | usr/bin/caddy | glibc; go | **selected** `dynsym:140` → `main`, address `0x4714f0`, size 32; source SHA-256 `3c8a48498afc65f8d7599a0bce6822d59f95b6bb5503438d4d0f883de565bbe6` | control-flow-flattening |
| alpine-7zip | usr/bin/7z | musl; alpine-musl-g++ | **ineligible**; exactly two defined, sized `STT_FUNC` records were measured: `dynsym:131` `_init` (`0x5998`, size 4) and `dynsym:132` `_fini` (`0x14fbc0`, size 4); no application selector or substitute; source SHA-256 `df4ef5e518b13915f4e0c81bfd87f92660ab7dbff4c529256ea5af32723636e9` | control-flow-flattening |
| nodejs | data/data/com.termux/files/usr/bin/node | bionic; termux-clang | **selected** `dynsym:6681` → `main`, address `0x249a278`, size 8; source SHA-256 `c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37` | control-flow-flattening |

The registry still publishes project/member identities and static metadata, not function symbols. Slice 1 acquired each locked archive in the replacement CNB native AArch64 oracle workspace, verified the downloaded archive digest against the manifest, safely extracted the exact member, and inspected its bounded `readelf -Ws --wide` inventory. The policy records the archive digest, exact member path and digest, runtime, selector identity (or measured ineligibility), and pass list. The inventory retained 1,670 defined, sized functions for gnu-bash, 73 for caddy, 2 for alpine-7zip, and 18,455 for nodejs. Nodejs exceeded the initial 16,384-record cap; the reviewed bound was raised to 32,768 records while retaining the 8 MiB readelf-output, 45-second timeout, and 16 MiB retained-file bounds. Its measured symbols-only JSON projection was 3,925,935 bytes. No selector was inferred from producer annotations. Candidate execution was not started for any row at the Slice 1 checkpoint; later pilot outcomes are recorded under Round 13 below. The existing native `real-sample-matrix` lane carries this inventory. Hosted GitHub CI acceptance is recorded: run #1008 passed for the implementation head, and run #1015 passed for the review fix-round head, including the newly wired focused protection-evidence contract-test step, the real-sample evidence recheck, and the CI quality gate.

The separate protection-symbolized-fixture smoke selectors are useful for contract tests but are not real-sample rows and do not count toward the 100.

## Per-Input Reporting Contract

Each project report must bind:

- project ID, identity key, locked archive URL/version/hash, archive-relative member path, extracted ELF SHA-256, runtime closure ID, and measured loader/runtime identity;
- the exact project policy selectors and ordered passes, the resolved symbol-table/index/name/address/size identities, unique requested-function count, and the Phase 1 per-function attempted/applied pass records;
- producer annotation separately from measured producer/compiler versions; original optimization/language claims separately from observed ELF properties;
- counts for eligible, attempted, candidate-generated, rejected, validated-passed, validated-failed, skipped, and actually transformed unique functions; every count is recomputed from records, not trusted from summary fields;
- each function's first failure stage and stable diagnostic, candidate/product digest where one exists, exact validation checks, assumptions, and known gaps;
- baseline and transformed execution statuses, signals, bounded stdout/stderr, and runtime identity for the same locked input and closure;
- byte-dependent checks before cleanup, raw-input cleanup marker, and a closed checksum inventory for the retained sanitized evidence.

The independent checker must reject duplicate function identities, selector/count disagreement, a validation result without exact source/product hashes, a transformed count inconsistent with Phase 1 records, a checksum-refreshed semantic tamper, and credit from producer-only or wrapper-only evidence. Validated means the independent checks passed for that exact row; only then may its actual transformed-function count contribute.

## Evidence Roots and CI Lanes

- Extend the existing root .artifacts/real-samples/<tier>/<project>/ with a function-protection child report and exact input/selector/outcome bindings. Keep Protected Image and rehydration child roots under .artifacts/protected-image/<tier>/<runtime>/ and retain their complete original publication trees.
- Run the full 100-project matrix in the required real-sample-matrix native AArch64 job on every PR, nightly, and release. The new candidate run must occur before that project's private extraction root is deleted; the final real-sample checker must validate every child and aggregate report.
- Add the checked roots and checker result to ci-quality-gate. Keep protection-and-tls as the existing glibc fixture/control lane, musl-container-smoke as its pinned musl regression, and bionic-native-arm64 / runtime-matrix-native-arm64 as runtime-specific controls. A lane's green result cannot substitute for a per-project row in the full real-sample root.
- Keep the four strict-compatibility-shard jobs and independent-evaluator as the separate 100-unit strict regression; they do not add real-sample rows.
- Preserve RUNNER_TEMP-only acquisition, networkless sample execution, current resource/time/output limits, and the existing never-upload-raw-inputs rule.

## Runtime and Artifact Budget

Bind Phase 2 to the existing `real-sample-matrix` lane on PR, nightly, and release. The current job has a 90-minute timeout and four concurrent workers ([workflow job limits](../../../.github/workflows/ci.yml#L920-L929)). Each isolated sample command is limited to 30 seconds, 536,870,912 bytes of address space, 32 processes, and 1,048,576 output bytes ([runner invocation](../../../scripts/run-real-sample-matrix.sh#L848-L854)). Source archive acquisition is capped at 64 MiB ([schema constant](../../../scripts/real_sample_schema.py#L38), [download limit use](../../../scripts/run-real-sample-matrix.sh#L923-L930)). The evidence checker rejects an individual retained text file over 16 MiB ([file bound](../../../scripts/check-real-sample-evidence.py#L429-L435)); CI uploads the sanitized `.artifacts/real-samples/` tree ([artifact step](../../../.github/workflows/ci.yml#L1051-L1057)). The upload step also enforces the ratified aggregate tier ceiling before upload; the per-file bound remains a distinct file-level contract, not a substitute for that aggregate limit.

These existing controls are hard lane limits, not an invented Phase 2 scale budget. During the pilot, measure each row's elapsed wall time from the project worker's start through its terminal row evidence, and sum regular-file bytes in that project's evidence directory after final sanitization and before upload. Key both values by tier and project. Also publish the tier's full job wall time and total uploaded evidence bytes so setup, parallel work, sanitizer, and aggregate evidence costs remain visible. The runtime budget must fit the existing 90-minute job ceiling at four workers, and the evidence must continue to satisfy the existing per-command, archive, and per-file bounds.

### Ratified pilot budgets — RATIFIED 2026-12-05

The user approved these numeric budgets before Slice 4a. Both hosted observations are recorded below; budget derivations use the maximum observed value, never the average. Node.js elapsed time varied 5.4× across the two runs.

| PR run | Project / declared runtime | Elapsed row time | Sanitized retained evidence |
| --- | --- | ---: | ---: |
| #1093 | gnu-bash / glibc | 13,150 ms | 2,335,238 B |
| #1093 | alpine-7zip / musl | 1,922 ms | 235,673 B |
| #1093 | nodejs / Bionic | 200,204 ms | 9,976,100 B |
| #1095 | gnu-bash / glibc | 13,930 ms | 2,335,238 B |
| #1095 | alpine-7zip / musl | 2,568 ms | 236,022 B |
| #1095 | nodejs / Bionic | 37,041 ms | 9,962,361 B |

Run #1093 reports a 5m03s job wall time and 41,056,191 uncompressed uploaded evidence bytes across 2,310 files (5,169,503-byte ZIP). Per-row byte totals matched retained-file recounts. Run #1095 independently confirmed the row measurements on the review-confirmation head.

1. **Per-row runtime: 600,000 ms (10 minutes).** The slowest observation was nodejs at 200,204 ms in run #1093. Three times that value is 600,612 ms; the approved 600,000 ms limit is the rounded 10-minute value (2.997× the observed maximum).
2. **Per-row sanitized evidence: 16,777,216 bytes (16 MiB).** The largest observation was nodejs at 9,976,100 bytes in run #1093. A 1.68× margin is 16,759,848 bytes; the approved 16 MiB limit is 1.6817× that observation and aligns with the existing per-file bound.
3. **Per-tier job uploaded evidence total: 536,870,912 bytes (512 MiB, uncompressed).** The 100-row estimate is approximately 195 MB; the approved ceiling provides approximately 2.6× headroom over that estimate.

A row over a ratified per-row limit fails that budget check. If any Slice 4 row systematically exceeds a ratified budget, the budget is **RE-NEGOTIATED with the user**; a limit is never silently raised. These ceilings do not relax the existing 90-minute job, four-worker, 30-second isolated-command, 512 MiB address-space, 32-process, 1 MiB command-output, 64 MiB source-archive, or 16 MiB retained-file bounds.

## PR-Sized Slices

### Slice 1 — Lock pilot selectors and prove the reporting contract

**Files:** fixtures/real-samples/protection-policy.json; scripts/run-real-sample-matrix.sh; scripts/run-isolated-real-sample.py; scripts/check-real-sample-evidence.py; scripts/render-real-sample-report.py; tests/test_real_sample_evidence.py; a focused new real-sample protection evidence test module; .github/workflows/ci.yml.

- [x] Add metadata-only tests for the full per-input count contract, exact selector identity reconciliation, and refusal of automatic/all-functions selection.
- [x] Implement the bounded CI symbol inventory and freeze exact unique selectors for the four listed candidate rows, or record their measured ineligibility without selecting a substitute. The raw ELF remains private to the sample runner.
- [x] Pin schema tests for all required counts, first-failure diagnostics, source/product hashes, and root closure. Exercise missing selector, ambiguous selector, alias selector, no candidate, candidate rejected, validation failure, and transformed success.
- [x] Acceptance: policy selectors resolve uniquely against the locked member hash in CI; all four pilot project rows have a terminal selection result; no selector name/index is guessed from registry annotations.

Implementation and selector inventory are complete for the four pilot rows, and the direct metadata report/check path passed on the native AArch64 oracle. The Slice 1 implementation head was verified by exact-head [GitHub Actions run #1008](https://github.com/SMlc666/urprotect/actions/runs/47177534880): `real-sample-matrix` and its retained-evidence recheck passed for all four roots. This closes hosted-CI acceptance for the Slice 1 implementation head. This fix round changes the head, so the fix-round head must be verified by its own CI run.

Verification record: the oracle workspace passed the focused contract module at 20 tests and the existing real-sample evidence suite at 41 tests before the final two focused assertions were added; the final four-row inventory/report/check path passed on that AArch64 workspace. The final local focused module passed 22 tests and the local existing suite passed 41 tests. A final workspace suite rerun could not reconnect: SSH resolved the replacement workspace and opened TCP, then timed out during the SSH banner exchange through the workspace gateway. The implementation head was subsequently verified by GitHub-hosted run #1008 as described above.

### Slice 2 — First glibc real-sample end-to-end row

**Files:** scripts/run-real-sample-matrix.sh; scripts/run-isolated-real-sample.py; scripts/run-protected-image-e2e.sh or a narrowly scoped real-sample caller; scripts/check-real-sample-evidence.py; scripts/check-protected-image-evidence.py; tests/test_real_sample_evidence.py; tests/test_protected_image_evidence.py; .github/workflows/ci.yml.

- [x] Select the first uniquely selectable glibc candidate among the locked gnu-bash/caddy pilot rows only after Slice 1's exact symbol record exists.
  - Selected gnu-bash `bin/bash`, locked `dynsym:2385` → `main`, address `0x32b80`, size 6268, source SHA-256 `f5918390c5b15392ad8835e8368a79c1ee9937fbb19f2349cccf5d4524183299`; Slice 1 marks this selector selected and exact.
- **Slice 2 selector amendment (2026-12-04; additive to the Slice 1 record):** the original frozen `dynsym:2385` `main` selector remains recorded above, with its producer result `PassUnsupported` / `ProtectionUnsupportedInstruction` / “The selected function has no return instruction in its bounded CFG.” The active gnu-bash investigation selector is amended to `dynsym:260` → `test_binop`, address `0x86810`, size 256, from the same locked source hash. The policy stores this as an explicit amendment and the E2E runner now follows the exact selector in policy; this does not recast the Slice 1 selection or count as successful transformation evidence. A retained `test_binop` candidate did transform successfully, but its execution on CNB's Linux 5.4 / glibc 2.36 asserted in `rtld_setup_main_map`: its relocated PHDR table is at file offset `0x150000`, VA `0x170000`, while that kernel derives `AT_PHDR` from `e_phoff=0x150000`; this is a distinct relocated-PHDR defect, not PR #45's load-alignment defect. That runtime issue remains open and is not fixed in this round.
- [ ] Produce and independently check the original input, candidate, Protected Image, rehydrated Native Image, baseline/target behavior, and byte-dependent source checks before cleanup.
- [ ] Retain successful and rejected candidate outcomes with first-failure stage and replayable sanitized diagnostics.
- [x] Record per-row end-to-end elapsed time and the byte total of the sanitized retained evidence for this pilot row; preserve tier and project identity in the measurements.
- [x] PR-tier acceptance: at least one unmodified glibc sample has an independently validated transformed function; any pilot rejection is still reported and does not become a false success. Exact-head hosted run [#47659392847](https://github.com/SMlc666/urprotect/actions/runs/47659392847), head `ea86bb9`, passed the evidence gate for all 100 projects and layers, including validated transformed rows `gnu-bash` `dynsym:260` (`test_binop`) and `python` `dynsym:785` (`Py_BytesMain`). This closes the PR-tier criterion only. Nightly and release evidence remain open.

Fix-round record for hosted CI run [#47242737945](https://github.com/SMlc666/urprotect/actions/runs/47242737945), job 144737360050: the `real-sample-matrix` lane failed after the gnu-bash isolated commands because the row producer raised `RowError: .../protect.stdout is not a bounded regular file`. The candidate command had produced a valid empty regular stdout capture; the ELF-oriented hash helper rejected zero-length files, so the producer stopped before writing a terminal `endToEnd` report. Replaying the retained evidence made the finalizer failure precise: `measurement requires a terminal end-to-end row report`. The finalizer now prints that reason, the row runner prints only sanitized `RowError` details, and bounded regular empty command captures hash as SHA-256(empty) while ELF inputs remain non-empty-only. The original CI aggregate and evidence gate both passed all 100 projects; the finalizer failure was a separate row-stage failure.

The first post-fix oracle run exposed a second measurement issue: finalization ran before `sanitize_evidence` shortened path-bearing logs, so the recorded byte count differed from the retained row by 108 bytes. The matrix now finalizes the gnu-bash measurement after successful evidence sanitization and before aggregation/checking. A test first failed on that ordering, then passed after the change. Local verification: worker contracts 15/15; measurement contracts 8/8; `bash -n scripts/run-real-sample-matrix.sh`; `git diff --check`.

Oracle verification on the isolated branch clone at `cdd3bd9` (AArch64, .NET 8.0.424): a gnu-bash-only matrix run finalized cleanly and printed `real-sample measurement: gnu-bash pr elapsed=19426ms bytes=586044`. The retained row reports tier `pr`, project `gnu-bash`, and the locked source SHA-256. Independent selected-function, first-failure, Protected Image absence, and measurement checks passed; a fresh recount of retained regular files was exactly 586044 bytes. The terminal row is rejected at `candidate` with `CandidateUnavailable` (producer exit 4, empty stdout digest retained); `original-input` passed and Protected Image, rehydration, baseline/target, and byte-dependent source stages are `not-run`. No transformed function is claimed. The filtered one-row matrix exited 1 because unrelated rows such as busybox were omitted and the full aggregate could not be produced; that is not a gnu-bash finalizer failure. The director workspace `/workspace` remains untouched.

Hosted run [#47250891116](https://github.com/SMlc666/urprotect/actions/runs/47250891116) confirms finalization now succeeds for gnu-bash (`elapsed=41440ms`, `sanitizedEvidenceBytes=586078`), and both aggregate and evidence gate pass for all 100 projects and all layers. The lane still exited 1 because the row producer's exit 4 for its recorded candidate rejection was propagated as a project failure. The fix separates process completion from terminal row disposition: a matching terminal result returns success from the row producer, while exceptions without a terminal result still fail; the final independent evidence gate remains authoritative and still fails invalid or missing reports. Local RED/GREEN verification is recorded in the fix-round commits; hosted verification of this change remains pending.

Round 3 local and oracle verification (2026-12-04): the regression suite first reproduced the old exit contract (`rejected` row returned 1) and passed after the terminal-evidence change; non-terminal runner errors still return 1, while the evidence checker continues to reject missing/incomplete end-to-end records. The amended `dynsym:260` gnu-bash row was then run from an isolated branch archive on the CNB AArch64 / .NET 8.0.424 oracle. The candidate stage passed, but Protected Image failed (producer exit 2); rehydration, baseline/target behavior, and byte-dependent source checks were correctly recorded `not-run`. The row runner returned 0 for this terminal rejection, and the standalone measurement finalizer passed with `gnu-bash pr elapsed=4428ms bytes=246779`. This isolated row measurement did not run the full 100-project aggregate/evidence gates or the matrix-wide hosted sanitizer. No transformed-function acceptance is claimed, and the full-chain checkbox below remains open.

Round 4 root-cause and oracle record (2026-12-04):

- The earlier Protected Image stage exit 2 was an artifact-root binding defect, independent of the PHDR layout defect. `run-real-sample-protection-e2e.py` had passed `unit_root.parent` as `PROTECTED_IMAGE_ARTIFACT_ROOT`, while `run-rehydration-e2e.sh` treats that value as its exact unit artifact root ([assignment](../../../scripts/run-real-sample-protection-e2e.py#L852), [root interpretation and producer-parent derivation](../../../scripts/run-rehydration-e2e.sh#L103-L117)). The nested producer then wrote to `protected-image/pr/real-sample.gnu-bash`; rehydration looked under `protected-image/pr/glibc/real-sample.gnu-bash` and emitted `passed producer evidence and retained source image are required before rehydration` ([failure classification](../../../scripts/run-rehydration-e2e.sh#L335-L338)). The row reported that wrapper failure as Protected Image producer exit 2 even though the producer had written a passing stage under the wrong sibling path. The caller now passes the exact unit root, with a focused regression in `tests/test_real_sample_protection_e2e.py`; on the fresh oracle run, Protected Image and rehydrated Native Image both pass.
- The prior transformed output had `e_phoff=0x150000` while its `PT_PHDR` described offset `0x150000` at virtual address `0x170000`. For this Bash image the first `PT_LOAD` bias delta (`p_vaddr - p_offset`) was zero, so Linux 5.4's `AT_PHDR = load_bias + first-load delta + e_phoff` did not identify the table. This is distinct from PR #45's alignment issue. `ElfLayoutPlanner` now places the relocated table at a virtual address derived from the first `PT_LOAD` bias and validates both that kernel-derived address and the `PT_PHDR` fields ([planner placement and checks](../../../src/UrProtect.Core/ElfLayout/ElfLayoutPlanner.cs)). The layout regression asserts the `e_phoff`/`PT_PHDR` relationship ([test](../../../tests/UrProtect.Core.Tests/Layout/ElfLayoutTests.cs)). On the regenerated Bash Native Image, `readelf` reports `e_phoff=0x170000`; `PT_PHDR` has offset and virtual address `0x170000`, size `0x230`, and the first `PT_LOAD` has offset and virtual address 0. Thus this fixed image's kernel `AT_PHDR` points at the actual program-header table. The loads remain 64 KiB aligned/congruent.
- Fresh CNB AArch64 / .NET 8.0.424 row evidence for unmodified gnu-bash `dynsym:260` (`test_binop`, `0x86810`, size 256; source SHA-256 `f5918390c5b15392ad8835e8368a79c1ee9937fbb19f2349cccf5d4524183299`): `original-input=passed`, `candidate=passed` (SHA-256 `9e92cc6e8d84a34761c60c5fe8f124c6e8571122e042d622c42e0cc75fb81232`), `protected-image=passed` (SHA-256 `2416bf2501a6568f37ab537f2a93abd505e209a4d11b9d37ab6a866d9b73aff4`), `rehydrated-native-image=passed` (same SHA as candidate), `baseline-target-behavior=environment-unavailable`, and `byte-dependent-source-checks=not-run`. Both isolated behavior attempts stop before target execution: retained `baseline-isolation.json` has helper status 125 and null target status; `handoff.json` has `execveatInvoked=false`. A separate reproduction captured the precise runner diagnostic `bwrap: Creating new namespace failed: Operation not permitted`; CNB `unshare --user --map-root-user --mount --pid --fork true` is denied the same way. The row therefore records `BehaviorValidationFailed` at `baseline-target-behavior`, not a successful transformed-function validation.
- As a supplementary runtime smoke, the original and regenerated transformed Bash were run as uid 65534 inside a chroot using Debian glibc 2.36, with `-c 'test 7 -gt 4'`; each returned 0 with empty stdout/stderr and no rtld assertion. This verifies that this generated image starts and exercises the selected test logic under glibc 2.36, but it does not replace the unavailable isolated baseline/target handoff or make the row's behavior stage pass.
- The matrix sanitizer completed for the isolated row root (`evidence-sanitized=true`), and the finalizer completed with tier/project preserved: `gnu-bash pr elapsed=9683ms bytes=2333226`. The byte total covers the measured row and its Protected Image evidence roots, including the retained image artifacts. Running the aggregate renderer against the one-row artifact root exited 1 (`busybox: result.json has no layers`); the evidence gate exited 1 because the aggregate was not produced. These full-manifest gates cannot pass on an isolated one-project set: the manifest requires evidence for all 100 projects. No all-project PASS is claimed.

The local focused row tests passed (`test_real_sample_protection_e2e.py`: 16/16; `test_real_sample_measurements.py`: 8/8). The CNB layout suite passed 23/23 `ElfLayoutTests`; its regression was first observed RED on the old output (`PT_PHDR` virtual address differed from the kernel-derived `e_phoff` address) and then GREEN after the planner fix. The row's full-chain and acceptance checkboxes remain open because the official isolated behavior stage could not start and the byte-dependent source checks consequently did not run.

Round 5 PHDR publication finding (2026-12-04; hosted CI run [47267103195](https://github.com/SMlc666/urprotect/actions/runs/47267103195)): `real-sample-matrix` passed, while managed tests reported the rebased-consumer publication case and one FIFO promptness case as failures. The publication fixture's `sourceBaseDelta=0x4000` rebases its first `PT_LOAD` to `p_offset=0`, `p_vaddr=0x4000`, `p_align=0x1000`. The engine explicitly targets 64 KiB. On Linux v5.4 AArch64 with `PAGE_SIZE=0x10000`, `ELF_MIN_ALIGN` is `PAGE_SIZE`, and `elf_map` computes its mmap file offset as `p_offset - ELF_PAGEOFFSET(p_vaddr)`; here that is `0 - 0x4000`, which underflows. Thus this rebased source cannot load on the required 64 KiB target (it is loadable on a 4 KiB target). The relocated-table layout also cannot meet the required 0x10000 alignment while keeping `AT_PHDR` at `e_phoff + first-load bias`, so rejection is correct rather than a publishable layout regression. The test now requires a failed result, no Native Image, and the exact `InvalidAlignment` diagnostic with bias `0x4000` and alignment `0x10000`. Linux v5.4 references: [`fs/binfmt_elf.c` (`ELF_PAGEOFFSET`, `elf_map`, `AT_PHDR`)](https://github.com/torvalds/linux/blob/v5.4/fs/binfmt_elf.c#L74-L85), [`elf_map`](https://github.com/torvalds/linux/blob/v5.4/fs/binfmt_elf.c#L325-L358), [`AT_PHDR`](https://github.com/torvalds/linux/blob/v5.4/fs/binfmt_elf.c#L229-L235), and [AArch64 `ELF_EXEC_PAGESIZE`](https://github.com/torvalds/linux/blob/v5.4/arch/arm64/include/asm/elf.h#L86-L93). The 1 MiB rebased publication case remains passing.

Round 5 local verification (x86-64, .NET 8.0.424): Core, CLI, and managed test projects built with 0 warnings and 0 errors. Direct invocation of all Fact/InlineData methods in `ElfLayoutTests` passed 23/23 cases (19 methods); `ExternalJumpTableProviderPublicationTests` passed 64/64 cases (20 methods). The 16 KiB rejection and 1 MiB publication cases each passed individually, and the Round 4 relocated-PHDR regression passed. The FIFO method passed 100/100 local invocations; hosted CI had one timeout failure, consistent with a timing flake under load, and its semantics were not changed. The local VSTest wrapper could not connect its testhost because the container routed its loopback connection through the egress proxy; the direct test-method runner was used for these local counts. Repeated SSH attempts to the CNB oracle ended with proxy disconnects, so no new AArch64 `test_binop` execution or workspace FIFO repetitions are claimed here. The Round 4 workspace smoke evidence remains recorded above; Slice 2's full-chain and acceptance checkboxes remain open pending fresh workspace verification.

Round 6 formal-review fixes and verification (2026-12-04):

- **P1 evidence binding:** a row claiming `passed` now requires passing `stage.json`, `rehydration.json`, and `behavioral-oracle.json` child evidence, and all retained child stages must pass. The sanitized behavior checker now binds comparison baseline status and stream hashes to `baseline-isolation.json`, including helper/target status. The forged “row passed / child behavior failed” and forged baseline-equality regressions were RED against the old checker and GREEN after the fix. Regressions: [`test_real_sample_measurements.py`](../../../tests/test_real_sample_measurements.py) and [`test_rehydration_evidence.py`](../../../tests/test_rehydration_evidence.py).
- **P2 PHDR placement and taxonomy:** generated `PT_LOAD` alignment is derived from the configured alignment and target page size; an unrelated source load's larger `p_align` no longer over-constrains placement. The 64 KiB target case with first-load delta `0x10000` and a separate source load at `p_align=0x200000` was RED with `InvalidAlignment`, then GREEN with publication and `AT_PHDR` mapped to the actual program-header table. A genuinely unrepresentable PHDR layout is classified `RehydrationLayoutUnavailable`, matching the existing error matrix. [`runtime-compatibility.md`](../../engineering/specs/backend/runtime-compatibility.md) documents the kernel `AT_PHDR = load_bias + e_phoff` invariant, `PT_PHDR` relationship, construction rule, and counterexample.
- **P3 row exit contract:** [`quality-guidelines.md`](../../engineering/specs/backend/quality-guidelines.md) now states that a terminal rejection is retained row evidence and does not alone fail the lane; missing or invalid terminal evidence still fails, while the evidence gates determine lane success. The record also says a passing row must bind to its Protected Image, rehydration, behavior, and baseline-isolation evidence.
- **AArch64 verification:** the initially named oracle `cnb-s70-1k8v2361i-001` was closed. Its replacement `cnb-2oi-1k8vthmch-001` ran the branch at `0a45508` on AArch64 / .NET 8.0.424: locked restore succeeded, Release solution build completed with 0 warnings and 0 errors, and the managed suite passed **804/804, 0 failed, 0 skipped**. The gnu-bash `dynsym:260` `test_binop` row used the locked source SHA-256 and finalized after sanitization: **`pr / gnu-bash`, 60,131 ms, 2,328,027 sanitized bytes**. `original-input`, `candidate`, `protected-image`, and `rehydrated-native-image` passed. The terminal row is `environment-unavailable` at `baseline-target-behavior`; the baseline helper returned 125, target status is null, `execveatInvoked=false`, and `byte-dependent-source-checks=not-run`. Thus this confirms row finalization, not transformed-function acceptance. The full-manifest aggregate and evidence gates were not run on this one-row set because they require all 100 project reports.
- **Page-size-aware negative fixtures:** the AArch64 run exposed two existing mutations in `test_rehydration_evidence.py` that only changed 4 KiB map boundaries. They did not move the synthetic mappings beyond the 64 KiB page-rounded `PT_LOAD` intervals, so the tests reached the checker with unchanged valid evidence. The fixtures now extend each mapping by two host pages while preserving the negative condition. Before the correction those two assertions failed on the 64 KiB workspace; afterward both focused tests passed locally and on AArch64 (2/2 each). The 11-module real-sample Python suite passed locally (**255 run, 3 skipped** before this fixture-only correction) and on replacement `cnb-626-1k8vuh95a-001` AArch64 after the correction (**255 run, 0 skipped**).

Open: Slice 2 still needs a real unmodified glibc candidate that passes the full chain and independent transformed-function validation. The successful-candidate retention and full-chain checklist items remain unchecked; the measured rejected row is retained as evidence and does not count as acceptance.

### Slice 3 — Musl and Bionic pilot rows

**Files:** scripts/run-real-sample-matrix.sh; scripts/finalize-real-sample-measurements.py; scripts/check-real-sample-evidence.py; scripts/check-protected-image-evidence.py; scripts/check-rehydration-evidence.py; tests/test_real_sample_measurements.py; tests/test_real_sample_evidence.py; tests/test_real_sample_worker.py; .github/workflows/ci.yml.

- [x] Run alpine-7zip and nodejs only in their registry-declared musl and Bionic closures with their exact selectors frozen from Slice 1.
- [ ] Bind the musl runtime identity and locked Bionic Termux closure/loader identity; compare unmodified and transformed execution inside the same runtime-specific isolation path.
- [x] Record elapsed time and sanitized retained evidence bytes for every pilot row executed in Slice 2 or Slice 3, keyed by tier and project; publish per-row measurements, per-tier job wall time, and total uploaded evidence bytes, including rows ending in rejection or environment failure.
- [x] Publish the pilot cost measurements and ratify the numeric per-row runtime, per-row evidence-byte, and aggregate evidence-byte budgets before Slice 4 (see Runtime and Artifact Budget above).
- [ ] Acceptance: one independently validated transformed function per declared runtime is recorded, or the exact candidate failure is retained and the affected runtime row remains open. No runtime may borrow another runtime's result.

Round 7 local checkpoint (2026-12-05; implementation only, no pilot execution):

- The measurement record is now schema 2 and binds tier, project, declared runtime, available source digest, row disposition, sanitized regular-file bytes, and the matching runtime-specific Protected Image root. The runner captures both monotonic row start and worker-exit times for `gnu-bash/glibc`, `alpine-7zip/musl`, and `nodejs/bionic`; finalization occurs after sanitization and the independent gate recomputes the retained byte total. Missing or incomplete rows remain explicit and fail the evidence gate when their measurement is absent.
- Local focused verification passed on the task branch: `test_real_sample_measurements.py` 12/12, `test_real_sample_worker.py` 15/15, and `test_real_sample_evidence.py` 45/45; Python compilation, matrix `bash -n`, and `git diff --check` passed. These checks validate the measurement contract only; they are not pilot runtime observations or hosted CI acceptance.
- The prior Slice 2 CNB `pr/gnu-bash` row remains the only observed pilot cost in this record: 60,131 ms and 2,328,027 sanitized bytes. No new musl or Bionic pilot run, per-tier job wall time, or uploaded-evidence total has been recorded yet. Numeric per-row runtime, per-row byte, and aggregate byte budgets remain **open** pending all three rows and the post-upload PR summary.
- Alpine's Slice 1 no-selector status and zero-candidate requirement are unchanged. Node.js remains bound to the frozen `dynsym:20826` `main` selector. The Bionic lock is still `compatibilityStatus=not-established` / `runtimeEvidence=false`; the separate musl 1.2.4 cell remains extended-tier-only and unpromoted.
- Slice 3 acceptance checkboxes remain open until hosted CI verifies the exact branch head and publishes the pilot outcomes and cost summary.

Round 8 local checkpoint (2026-12-05; PR pilot rows wired, no hosted pilot execution yet):

- Alpine 7-Zip's PR baseline and outer-wrapper policies now select only its registry-declared Alpine v3.22 AArch64 musl closure. Its protection policy still has `selectionStatus=ineligible`, an empty selector list, and the measured `_init`/`_fini` reason; the inventory writer and evidence gate retain zero candidate outcomes. No musl 1.2.4 pinned cell was enabled or promoted.
- The Node.js E2E runner now accepts only the reviewed Bionic row and exact `dynsym:20826` selector, runs after the Bionic helper has retained `runtime-closure.json`, and binds its report to that closure's reviewed lock digest, `/system/bin/linker64`, base image/image ID, and exact source digest. The candidate producer's `AddressUnmapped` diagnostic, safe message, and numeric offset are retained with `PassUnsupported`; later transformation-validation stages remain `not-run`. A future Bionic candidate that passes production is stopped before the glibc-only rehydration path because no Bionic transformed-function validation path is qualified.
- The CNB ARM64 direct probe already verified the exact locked Node archive and source-member digests and produced the same terminal producer failure (`PassUnsupported`, `AddressUnmapped`, offset `37810052` / `0x240ef84`); this is candidate-failure evidence, not a transformed-function acceptance or a full measured row. The Bionic lock remains `compatibilityStatus=not-established` / `runtimeEvidence=false`.
- Local focused verification passed: `test_real_sample_protection_e2e.py` 17/17; `test_real_sample_protection_evidence.py` 31/31; `test_real_sample_manifest.py` 27/27; `test_real_sample_evidence.py` 45/45; protection-policy and PR manifest validators; matrix `bash -n`; Python compilation; and `git diff --check`. These checks validate row wiring and gates only.
- No new row elapsed time, sanitized evidence byte count, per-tier job wall time, or uploaded-evidence total is available until hosted CI executes the complete sanitized/upload path. The previous `pr/gnu-bash` observation of 60,131 ms / 2,328,027 bytes remains historical. Numeric row-runtime, row-byte, and aggregate-byte budgets remain **open**, and Slice 3 acceptance checkboxes remain open pending hosted CI evidence.

Round 9 local checkpoint (2026-12-05; cost publication wired, awaiting hosted values):

- The real-sample job starts a monotonic timer before checkout. After the always-run evidence upload step, a second always-run step publishes all three pilot rows' disposition, baseline/outer outcomes, elapsed milliseconds, and sanitized row bytes; absent or malformed rows remain visible as `missing` or `invalid`. It also publishes the interval through evidence-upload completion, upload-step outcome, and the sum of regular-file bytes selected under both uploaded evidence roots. The total is explicitly uncompressed file contents and follows the upload action's default hidden-file exclusion.
- Local focused verification passed: `test_real_sample_measurement_summary.py` 5/5, including rejection/environment/ineligibility visibility, missing-row reporting, exact payload accounting, symlink rejection, and workflow placement; Python compilation and `git diff --check` passed. This verifies the summary contract, not a hosted upload.
- CNB ARM64 verification of checkpoint `a0a2497` passed locked restore, Release solution build (0 warnings/errors), `test_real_sample_protection_e2e.py`, `test_real_sample_protection_evidence.py`, `test_real_sample_manifest.py`, `test_real_sample_evidence.py` (all exit 0), and both registry/policy validators. This was code/test verification only; no Bionic or musl behavior was relabeled from CNB as a hosted result.
- No full PR matrix has executed from this unpushed task branch. Actual Slice 3 row costs, per-tier job wall time, and upload-payload total remain unpublished until hosted CI. Numeric row-runtime, row-byte, and aggregate-byte budgets remain **open**; Slice 3 acceptance remains open.

Round 10 review fix (2026-12-05; exact Bionic producer failure is independently gated):

- Independent review reproduced that a checksum-refreshed Node.js end-to-end report could replace the measured producer result with `InvalidInput` / `DifferentFailure` / offset `7` and still pass the shared evidence projection checker.
- Added a regression that reproduced the acceptance before the checker change, then pinned the candidate-stage Bionic Node.js rejection to the exact reviewed `PassUnsupported` / `AddressUnmapped` diagnostic, message, and offset `37810052` (`0x240ef84`). A changed or missing result now fails the independent gate; the row remains open and receives no transformed-function credit.
- Verification after the change: `test_real_sample_protection_evidence.py` 31/31; `test_real_sample_evidence.py` 45/45; Python compilation and `git diff --check` passed. The regression was observed failing before the checker change and passing afterward. This is local gate verification only, not a hosted runtime observation.
- No pilot row, per-tier job wall time, or uploaded-evidence total was added. Numeric row-runtime, row-byte, and aggregate-byte budgets remain **open**; all Slice 3 acceptance checkboxes remain open pending hosted CI.

Round 11 hosted run #47520509951 diagnosis and musl resolver-lock correction (2026-12-05):

- The downloaded `real-samples-pr-47520509951` artifact (5,163,113 compressed bytes) records Alpine's function selection as `ineligible`, with the exact measured `_init`/`_fini` inventory, no selectors, and zero candidates. Its independent baseline and outer-wrapper expectations remain `accepted-and-runs`. Both execution records say `attempted=false`, `outcome=preflight-environment-unavailable`; `runtime-closure.json` says `environment-unavailable`, and `logs/closure.log` says the SHA-256 of the locked APKINDEX URL mismatched. Thus the gate expectation was not stale, and the runner did not mislabel an attempted baseline: a stale musl resolver-index digest caused the honest preflight failure. Changing the baseline expectation to `ineligible` would conflate function selection with runtime execution and hide a fail-closed closure error.
- The locked musl resolver index expected `1b76ed780dcf5c798c2fc8e47f796a6de7dde4e989f76d7b73d8f19f17dc8798`, while the exact APKINDEX at that URL hashes to `ec53c87c57b5c79b867b13fe70549c62956c719189db9765bb79015ed10500ec`. The resolver lock now pins the observed digest while preserving `registryObservationIndexSha256` and the registry's original Alpine source-index provenance. A local closure build against the refreshed index resolved `7zip-24.09-r0` to the exact archive SHA-256 already frozen in the registry; this qualifies closure assembly only, not baseline execution or the extended musl 1.2.4 cell.
- The same artifact exposed a second measurement-gate defect: final report rendering adds `function-protection/report.json`'s closure digest and `checksums.json` after the pilot measurement is frozen. Alpine's recorded 226,612 bytes therefore differ from the retained regular-file total of 226,977 bytes by 365. The matrix runner now renders and closes aggregate/function-protection evidence before finalizing all pilot row byte counts, then runs the independent gate. Its order regression failed before this change and passes after it.
- The hosted `pr` measurements in this artifact are: `gnu-bash/glibc` rejected, 13,364 ms / 2,335,238 bytes; `alpine-7zip/musl` ineligible, 1,367 ms / 226,612 recorded bytes (stale by 365 as described above); `nodejs/bionic` rejected, 35,518 ms / 9,962,519 bytes. The uploaded evidence tree totals 41,036,999 uncompressed regular-file bytes; the artifact ZIP is 5,163,113 bytes. The workflow timestamps show about 128.4 seconds from job timer start through the post-upload summary step; the exact summary value is not present in the downloaded logs and must be confirmed on the next run.
- Focused local verification for this lock checkpoint passed: the musl lock contract test, all 19 `test_runtime_closures.py` tests, `validate-runtime-closures.py` for all 100 identities, a successful Alpine closure build from the refreshed index, and `git diff --check`. These are local lock/closure checks only; no pilot runtime outcome was accepted from them.
- The new gate regression constructs the retained Alpine terminal records: the ineligible, zero-candidate report remains unchanged while environment-unavailable baseline/wrapper results are rejected against their accepted-and-runs expectations; the corrected accepted runtime records are accepted by the gate. Replaying the checker on the exact downloaded artifact tree at its original absolute path reproduced the two runtime errors and the 365-byte measurement error. Re-finalizing that post-render Alpine row on the artifact copy raised its recorded byte total to 226,974; replay then retained only the two correct runtime rejections. This replay does not turn the old hosted environment failure into a pass.
- Full affected local verification passed: `test_real_sample_evidence.py` 46/46, `test_real_sample_measurements.py` 13/13, `test_real_sample_measurement_summary.py` 5/5, `test_runtime_closures.py` 19/19, and `test_real_sample_manifest.py` 27/27; both real-sample and runtime-closure validators passed, as did Python compilation, matrix `bash -n`, and `git diff --check`. Hosted behavior remains unverified until the next CI run.
- Slice 3 acceptance checkboxes remain open. Numeric per-row runtime, per-row evidence-byte, and aggregate evidence-byte budgets remain **open** until the corrected hosted run publishes consistent row measurements and uploaded totals; no runtime result is borrowed.

Round 12 hosted run #47525008700 byte-order regression correction (2026-12-05):

- `real-sample-matrix` passed with the refreshed musl lock. Its uploaded artifact records `gnu-bash/glibc` at 13,616 ms / 2,335,238 bytes, `alpine-7zip/musl` at 2,275 ms / 235,594 bytes, and `nodejs/bionic` at 45,009 ms / 9,963,467 bytes. Independent file-size recounts matched each measurement exactly, including GNU Bash's retained Protected Image root. The visible uploaded evidence payload totals 41,043,084 uncompressed bytes; the artifact is 5,167,961 bytes.
- The only `build-and-test` failure was a stale assertion in `test_slice2_and_slice3_measurements_run_after_sanitization_for_each_pilot`. The observed string indexes are render=92,601 and finalizer=93,564, so the 963 difference is source-text position, not an evidence-byte discrepancy. Round 11 intentionally moved rendering ahead of measurement finalization; the test still required finalizer-before-render. The runner order and equality invariant were correct. The test now asserts sanitize → render → finalize → evidence gate, and the Alpine gate regression also compares `sanitizedEvidenceBytes` directly with retained file sizes after rendering.
- Focused local verification passed: `test_real_sample_worker.py` 15/15, `test_real_sample_evidence.py` 46/46, `test_real_sample_measurements.py` 13/13, and `test_real_sample_measurement_summary.py` 5/5. This confirms the corrected test expectation and byte-equality regression locally; at the Round 12 checkpoint hosted `build-and-test` and `ci-quality-gate` verification was still pending.
- Slice 3 acceptance remains open pending hosted verification of the corrected head and ratification of exact row-runtime, row-evidence-byte, and aggregate-evidence-byte budgets before Slice 4.

Round 13 hosted checkpoint and current Slice 3 status (2026-12-05):

- Exact-head GitHub run #1093 / run ID `47526241000` passed `real-sample-matrix`, `ci-quality-gate`, and the full required lane set. Its artifact was `real-samples-pr-47526241000`, artifact ID `15935661324`, SHA-256 `b59c89819caaaa5983763f79870e19abebe998f07e78762ee3a288c00f89c339`.
- The run exercised the three Slice 2/3 pilot rows in their declared runtimes. `gnu-bash/glibc` (`dynsym:260`, `test_binop`) generated a candidate that failed independent behavior validation; `alpine-7zip/musl` remained measured-ineligible with zero selectors/candidates while its baseline and wrapper runs passed; `nodejs/bionic` (`dynsym:20826`, `main`) retained the exact producer failure `PassUnsupported` / `AddressUnmapped` at offset `37810052`, with no candidate. `caddy/glibc` candidate execution remains not started. No transformed function is independently validated.
- Published PR-tier row measurements are `gnu-bash/glibc`: 13,150 ms / 2,335,238 bytes; `alpine-7zip/musl`: 1,922 ms / 235,673 bytes; `nodejs/bionic`: 200,204 ms / 9,976,100 bytes. The upload summary reports a 5m03s job wall time and 41,056,191 uploaded payload bytes across 2,310 files; those bytes are uncompressed retained file contents. The artifact ZIP was 5,169,503 bytes. Per-row retained-file recounts equal the recorded byte totals.
- These observations evidence the Slice 3 run and cost-publication checkboxes above. Same-runtime transformed execution and overall acceptance remain open because none of the pilot rows has an independently validated transformed function. Numeric per-row runtime, per-row evidence-byte, and aggregate evidence-byte budgets remain open; this run publishes measurements but does not ratify budget thresholds.
- Review follow-up: the musl closure builder now verifies the separately acquired source APK against its manifest SHA-256 before extraction and records both the full archive SHA-256 and registry pin in the retained package lock. The exact-head artifact above predates this fix; local regression, genuine closure assembly, and artifact replay are recorded with this review-fix checkpoint. At this checkpoint, the next hosted run still needed to retain the `7zip` package lock with `sha256` and `registrySha256` equal to manifest pin `16703475c9f9e9ab8ae85b71fb746fe6217d88b363999ad4fc1bb163ef0dcc73` and pass the evidence gate. The later exact-head PR run #47599849965 at `4c97e3c` accepted 21/21 musl rows with zero omitted and zero environment-unavailable rows, superseding this pending PR-tier check; nightly and release remain open.

### Slice 4 — Expand to all 100 registered projects in runtime tranches

**Files:** fixtures/real-samples/protection-policy.json; scripts/run-real-sample-matrix.sh; scripts/check-real-sample-evidence.py; scripts/render-real-sample-report.py; focused real-sample evidence tests; .github/workflows/ci.yml; docs/engineering/specs/backend/quality-guidelines.md.

- [ ] Add only individually reviewed, exact selectors to the policy. A project with no selectable function still receives an explicit measured report.
- [ ] Keep each runtime tranche independently mergeable and gated on the ratified pilot budgets. Retain actual runtime, compiler-family, optimization, language, linkage/layout, and per-function classifications with unknowns explicit.

#### Slice 4a — glibc tranche (78 projects)

- [ ] Execute the 78 registry-declared glibc project rows on PR, nightly, and release tiers.
- [ ] Acceptance: 78/78 glibc reports independently pass on each tier, with 0 omitted inputs and 0 environment-unavailable rows; every selected function has a reconciled terminal outcome; all child and aggregate checksum roots close; raw inputs are absent from upload; measured cost stays within the ratified budgets.

**Slice 4a implementation record**

- Round 1 fixes GNU readelf inventory parsing discovered by the CNB AArch64 inventory probe. The bounded parser now accepts hexadecimal symbol sizes (including unrelated large OBJECT rows) and both singular `entry` and plural `entries` table headers. RED reproduced both parser failures; GREEN passed `python3 tests/test_real_sample_protection_evidence.py` (33 tests), `python3 -m py_compile scripts/real_sample_symbol_inventory.py tests/test_real_sample_protection_evidence.py`, and `git diff --check`. This repairs metadata collection only; no project selector was added and no Slice 4a row is reported executed.
- Initial probe on the isolated archive found 73/78 inventories complete and five blocked: Python, Redis, and Nmap on hexadecimal object sizes; Micro on the singular table header; and iproute2 in the temporary probe because it rejected the registry-declared symlink. The production matrix already resolves archive symlinks only while confined to the extraction root. These probe counts are diagnostic and do not count as project reports or acceptance evidence; rerun the complete inventory after this parser checkpoint.
- Round 2 reran the locked metadata inventory on CNB AArch64 from isolated source commit `e1e0c03`: all 78/78 archives and declared ELF members matched their registry digests, safe member resolution completed (including iproute2), and bounded readelf inventories completed. Thirty-seven rows had an exact empty defined/sized-function inventory; forty-one had one or more functions. This is symbol-selection input only, not full row execution or a budget measurement. The policy validator now accepts an exact zero-symbol ineligibility record when its count is zero; RED/GREEN in `test_protection_policy_accepts_an_exact_empty_inventory_for_ineligible_row` and the 34-test focused suite passed. No new selectors are frozen in this round.
- Round 3 freezes individually reviewed exact `dynsym` selectors for 29 additional glibc rows, preserving `gnu-bash` `dynsym:260` and `caddy` `dynsym:140`. Added selectors are `perl:289`, `ffmpeg:371`, `nginx:1073`, `redis:4007`, `graphviz:46`, `htop:616`, `nmap:539`, `apache2:3347`, `bind9:372`, `git-lfs:83`, `iproute2:716`, `irssi:483`, `mpv:1382`, `neovim:2543`, `git:262`, `python:785`, `postgresql:221`, `gawk:316`, `gnu-tar:240`, `less:94`, `wget:256`, `lua:107`, `php:2339`, `cpio:141`, `gdb:868`, `aria2:27`, `tig:197`, `traceroute:82`, and `zip:112`. The policy records each selector's observed identity and review reason, bound to the registry-locked member digest.
- Forty-seven glibc rows are explicitly measured-ineligible: `curl`, `openssl`, `sqlite`, `vim`, `nano`, `jq`, `ripgrep`, `findutils`, `gnu-gzip`, `screen`, `tmux`, `rsync`, `strace`, `file`, `bzip2`, `ncdu`, `socat`, `acl`, `attr`, `dos2unix`, `flex`, `imagemagick`, `iperf3`, `kmod`, `logrotate`, `lsof`, `man-db`, `micro`, `minicom`, `pigz`, `squashfs-tools`, `subversion`, `sysstat`, `tcpdump`, `unzip`, `util-linux`, and `whois` have exact empty defined/sized-function inventories. `gnu-coreutils`, `grep`, `sed`, `m4`, and `bison` expose only generic `_obstack_*` support functions; `cmake` and `ninja-build` expose only C++ standard-library support functions; `ruby` exposes only `_start`; `mosh` exposes only Protocol Buffers runtime functions; and `zero-ad` exposes only Boost/C++ standard-library support functions. Their complete observed symbol inventories and per-row reasons are locked in policy.
- RED/GREEN passed `test_policy_selector_review_identity_is_bound_to_its_exact_selector`; the focused protection-evidence suite passed 37 tests, `scripts/validate-protection-policy.py` passed for all 80 tracked rows (78 glibc plus the existing Alpine 7zip and Node.js rows), Python compilation passed, and `git diff --check` passed. This policy round wires inventory and explicit disposition only; candidate execution, per-row measurement, cost gates, and hosted tier verification remain open.
- Round 4 generalizes the selected-function E2E policy resolver to any individually selected glibc row while keeping Bionic limited to the locked Node.js row. It checks one exact selector, row/runtime/member/archive/pass bindings, and refuses measured-ineligible rows. Protected Image and rehydration check invocations now carry the resolved runtime. Focused RED/GREEN passed `test_selected_glibc_rows_are_admitted_without_qualifying_bionic_or_musl`; `test_real_sample_protection_e2e.py` passed 18/18, Python compilation and `git diff --check` passed. The matrix dispatcher was generalized in Round 5; no new full E2E row has run yet.
- Round 5 local checkpoint (2026-12-06; tracked-row runner wiring only): the worker reads each status from the locked `pilotCandidates` map, starts and closes a duration marker for every tracked row, invokes the runtime-bound E2E for selected glibc rows, and leaves ineligible rows on the explicit inventory-report path. After sanitization and aggregate rendering, the matrix finalizes a measurement for all 80 tracked rows (78 glibc plus the existing Alpine and Node.js controls). The worker RED/GREEN suite passed 16/16; `bash -n scripts/run-real-sample-matrix.sh` and `git diff --check` passed. These are wiring and fixture checks only: no full Slice 4a row or tier has executed, and no Slice 4a elapsed-time or sanitized-byte measurement is claimed.
- Round 6 local checkpoint (2026-12-06; independent glibc evidence and budget gates): the evidence checker now requires every tracked row to retain a measurement, requires selected glibc inventories to complete and exact selectors to produce completed terminal function/E2E outcomes, requires ineligible glibc rows to retain their measured disposition, and checks selected glibc Protected Image/rehydration child evidence. It rejects environment-unavailable glibc row, runtime-closure, and layer outcomes. The independent recount enforces the RATIFIED 600,000 ms row runtime, 16,777,216-byte row evidence, and 536,870,912-byte uncompressed tier-upload ceilings. RED/GREEN passed the measurement suite (21/21), full evidence suite (46/46), protection inventory/policy suite (37/37), and E2E policy suite (18/18); the protection-policy validator passed all 80 rows, and Python compilation plus `git diff --check` passed. The passing evidence suite uses synthetic fixtures, not full row execution or cost observations.
- Round 7 local checkpoint (2026-12-06; pre-upload guard and cost publication): CI now measures the visible uncompressed payload before upload and skips the upload action when it exceeds the ratified tier ceiling; the always-run summary lists all 80 tracked rows and shows both row and tier budget status after the upload step. The summary/workflow suite passed 6/6, including over-budget row and sparse-file payload cases; the upload-budget CLI returned failure for a 536,870,913-byte fixture. No full tier run has produced actual Slice 4a costs yet.
- Round 8 CNB ARM64 verification (2026-12-06; isolated snapshot at `610e50b`, .NET SDK 8.0.424): the worker, measurement, measurement-summary, real-sample evidence, protection-evidence, and protection-E2E test scripts all completed successfully; the protection-policy validator passed all 80 tracked rows; matrix shell syntax and Python compilation passed. The snapshot was extracted under `/tmp` on CNB and did not modify its `/workspace` checkout. These are focused implementation checks only: CI has not executed the PR/nightly/release tiers, and no full Slice 4a row runtime or sanitized-byte cost is claimed.
- Round 9 measurement-review fix (2026-12-06; independent elapsed-time reconciliation): a RED test showed that lowering a finalized `elapsedMilliseconds` value passed because finalization removed both monotonic markers. The measurement now retains positive monotonic start/end nanoseconds, and the evidence checker derives elapsed milliseconds from that interval before checking the ratified runtime ceiling. The tamper test failed before the fix and passed after it; `test_real_sample_measurements.py` passed 22/22 and `git diff --check` passed. Full row cost measurement remains open until hosted tier execution.
- Round 10 selector-review fix (2026-12-06; bind all reviewed identity fields to measured inventory): RED tests changed each reviewed glibc selector name, address, and size while preserving its selected table/index; the tranche gate previously accepted all three mutations. The gate now compares each review identity to the unique selected symbol in the completed measured inventory. The tamper test passed for all three fields; `test_real_sample_measurements.py` passed 23/23, `test_real_sample_protection_evidence.py` 37/37, `test_real_sample_evidence.py` 46/46, policy validation for all 80 rows, and Python compilation passed. No full Slice 4a row or tier cost was measured. Final-review minor deferred: the evidence checker still contains duplicate `check_glibc_tranche_function_report` definitions.
- The same artifact's Git inventory and exact selector are complete, but its retained `function-protection-e2e.log` says the candidate failed without a sanitized producer classification/diagnostic; the runner raised before writing `candidateRunStatus=completed` and a per-function outcome. The runner now records an explicit `Unknown` producer classification with the fixed `ProducerOutcomeUnavailable` diagnostic, a candidate-stage replay record, and matching terminal function/E2E failure records. The independent checker accepts only this exact unknown classification/diagnostic pair. RED reproduced the missing report and unsupported-classification rejection; GREEN passed the E2E suite 19/19, the protection-evidence suite 38/38, `py_compile`, and `git diff --check`.
- In the artifact, mpv's retained layer outcomes all match (`static=validated`; baseline, outer-wrapper, and host-context are `not-applicable`), while the matrix runner unconditionally wrote `firstFailureLayer=environment` after runtime-closure failure. The layer checker derives correctly; the runner supplied an unsupported post-layer override. The result writer now honors explicit values only for pre-layer acquisition/fingerprint/model failures, and the closure path clears the override. A regression executes the real embedded writer with mpv's layer values and a stale `environment` override; it failed before the fix and now requires `firstFailureLayer=null`. `test_real_sample_worker.py` passed 17/17.
- The artifact was downloaded again after the VM restart; its ZIP SHA-256 matches GitHub's digest `7c11b03690dde13601448a7c46bc33579dea9529599b86e424144e6d5fea26c3`; safe extraction found 2,739 entries and 52,165,195 uncompressed bytes. Replaying the fixed checker against the immutable PR root still rejects its historical Git/mpv records. The same unclassified-candidate abort is retained for gnu-tar, htop, aria2, cpio, and iproute2; Lua has a separate locked-selector byte-identity mismatch; mpv also retains an environment-unavailable closure from the package-count limit; and gnu-bash/Python have retained child-checker errors. No historical artifact record is rewritten or treated as a passing result. Slice 4a acceptance remains open pending hosted execution and resolution of the remaining row failures.
- Lua's retained policy and inventory both bind `dynsym:107`, address `0x9d34`, size 208, and source hash `d87e5457…`; its report uses GNU readelf's `lua_pushfstring@@LUA_5.4`, while the exact ELF string table stores `lua_pushfstring`. The registry-pinned Debian package SHA and member SHA were verified locally, and the bounded ELF reader reproduced that exact pair. The E2E identity comparison now accepts only a well-formed GNU `@VERSION`/`@@VERSION` display annotation while requiring exact table/index/address/size and the already-locked source hash. RED/GREEN passed the E2E suite 20/20; the reviewed selector and inventory were not changed. The old uploaded Lua record remains nonterminal and rejected on replay; it is an immutable historical artifact. Later hosted run #47725806746 at `a8b6b1c` retains all seven recovered classifications, including Lua's terminal `PassUnsupported` / `ProtectionUnsupportedInstruction` outcome, superseding the pending fresh-row check.
- Round 12 mpv closure diagnosis/fix: the artifact's `Debian dependency closure exceeds the package-count limit` was a live resolver defect, not an over-256-package closure. The resolver counted duplicate dependency edges in its pending list; a canonical unique-package frontier now counts each locked package once. The existing 256-package bound is unchanged and regression-tested with a dependency diamond that succeeds at four packages and rejects at three. Against the registry-locked Debian arm64 index (`2ddb1737…`), mpv resolves to 246 unique packages / 129,293,382 compressed archive bytes; all 246 fetched archives reconcile by SHA-256 and size, and mpv's package digest matches the registry (`7e35a287…`). A full local build assembled the closure. Its clean-cache attempt exceeded the general 120-second operation window, so Debian assembly has a bounded 300-second window (exactly half the ratified 600,000 ms row runtime ceiling); Alpine and musl retain 120 seconds. `test_runtime_closures.py` passed 22/22, `py_compile` and `git diff --check` passed. This validates the builder and checksum binding locally, not mpv row execution or an ARM64 hosted cost; the retained old artifact still records the historical failure.
- Round 13 retained child-path diagnosis/fix: gnu-bash and Python are not candidate-abort rows—their retained reports have `candidateRunStatus=completed`, a generated candidate, and a later `baseline-target-behavior` failure. Their child `stage.json` and role record retained absolute runner paths in `artifactPath`, `rolePath`, `rawEvidenceManifestPath`, and `rawArtifactPath`, which cannot be resolved after artifact relocation. The Protected Image runner now validates those references against its own unit files, rewrites them to the exact relative filenames, and then closes `SHA256SUMS`; foreign references fail closed. The unchanged historical roots still fail replay on their old absolute manifest path. Scratch copies normalized by the new code passed `check-protected-image-evidence.py` for both rows. RED/GREEN passed the path-normalizer regression (3/3), runner workflow tests (13/13), and protected-image checker tests (13 run, 3 skipped). This is a relocation fix verified locally; hosted artifact recheck remains pending.
- Round 14 confirms the other retained blockers against fresh-row code paths: the old Git, gnu-tar, htop, aria2, cpio, and iproute2 logs all carry the same missing sanitized producer classification diagnostic, with `candidateRunStatus=not-started` and no function records. Round 1's generic unknown-producer path already covers this exact abort; the regression now runs all six project rows and requires `candidateRunStatus=completed`, an explicit `Unknown` / `ProducerOutcomeUnavailable` classification, and a terminal selected-function record. Lua's old report remains nonterminal, but the Round 1 GNU version-annotation reconciliation is now covered end-to-end: a fresh `lua_pushfstring@@LUA_5.4` selector resolves against the exact unversioned ELF name, then produces a terminal row report. `test_real_sample_protection_e2e.py` passed 21/21, including both fresh-row regressions; the final protection and matrix evidence suites passed 38/38 and 46/46. The historical artifact remains immutable and will continue to show its old incomplete records.
- Round 15 formal-review corrections: the runtime ceiling is now checked against the exact retained nanosecond interval before any millisecond flooring can hide an overage. The 600,000,000,001 ns fixture failed against the old checker and passed after the fix; the existing 600,001 ms rejection remained green. The duplicate `check_glibc_tranche_function_report` definition was confirmed identical: Python bound the later definition, shadowing the earlier one. The dead earlier copy was removed and an AST regression failed at count 2 before the fix, then passed at count 1. The plan now records the exact PR-only 80-row measurement status and leaves nightly/release pending; the 300-second mpv window is described as exactly half the 600-second row ceiling. README and fixture execution-policy docs describe current Slice 4a scope and row budgets. The backend quality contract was updated because it is in the declared Slice 4 file list and owns normative real-sample CI requirements: it now covers exact runtime enforcement, row/tier upload gates, terminal unknown outcomes, evidence-derived `firstFailureLayer`, and relocatable Protected Image paths. The plan's obsolete statement that no aggregate artifact ceiling existed was removed.
- The formal-review fix is checked against retained hosted run #47556788568 at head `801b6eb`: the independent checker passes 100 projects/all layers, and the uncompressed 52,280,884-byte upload passes the 536,870,912-byte tier budget. Its summary contains measurements and within-budget status for all 80 tracked rows. This evidence applies to the PR tier and that exact head; nightly/release remain pending, and Slice 4a acceptance boxes remain open.
- Local verification for this review round passed `test_real_sample_measurements.py` 24/24, `test_real_sample_evidence.py` 47/47, `test_real_sample_measurement_summary.py` 6/6, `test_runtime_closures.py` 22/22, and `test_real_sample_protection_evidence.py` 38/38; Python compilation and `git diff --check` passed. The runtime-closure suite emitted Python's `tarfile` extraction-filter deprecation warning but completed successfully.
- PR-tier status at hosted run #47556788568 (head `801b6eb`): all 80 tracked policy rows have measurements (78 glibc plus Alpine 7zip and Node.js), all 78 glibc reports independently pass, and the full evidence gate passes all 100 registry projects and layers with no omitted input or environment-unavailable row. All tracked row budgets pass: the largest tracked row is Node.js at 27,603 ms / 9,961,975 bytes; among glibc rows, `mpv` is slowest at 15,085 ms and Python has the largest retained row at 7,956,186 bytes. The uncompressed tier upload is 52,280,884 bytes across 2,744 files, within the 536,870,912-byte ceiling, and raw inputs are absent. Replaying the independent checker and upload-budget checker against this retained artifact passed 100/100 projects/all layers and the upload ceiling.
- Nightly and release execution and evidence remain pending. The Slice 4a acceptance checkboxes above remain open until each hosted tier independently passes all 78 glibc reports and the remaining acceptance conditions. The hosted PR observation is evidence for that tier only and is not borrowed by another tier.
- Round 16 renderer review fix (2026-12-06): the generated aggregate now labels its protection table `Function-protection tracked rows (80 tracked; 78 glibc)`. Its nested function-protection projection is schema version 2 with `trackedProjectCount` and `glibcProjectCount`; it no longer emits the stale `pilotProjectCount` field or pilot wording in the Markdown report and renderer diagnostics. The existing `pilotCandidates` policy input key remains unchanged. The heading regression failed before and passed after; `test_real_sample_aggregate.py` passed 8/8, `test_real_sample_protection_evidence.py` 38/38, `test_real_sample_worker.py` 17/17, and `test_real_sample_evidence.py` 47/47. Python compilation passed. At this local checkpoint, the renderer/schema change still awaited hosted confirmation. The later exact-head PR run #47556788568 at `801b6eb` passed the independent checker for all 100 projects and layers and retained measurements for all 80 tracked rows; this supersedes the pending artifact check without closing nightly/release acceptance.

#### Slice 4b — musl tranche (21 projects)

- [ ] Execute the 21 registry-declared musl project rows on PR, nightly, and release tiers.
- [ ] Acceptance: 21/21 musl reports independently pass on each tier, with 0 omitted inputs and 0 environment-unavailable rows; every selected function has a reconciled terminal outcome; all child and aggregate checksum roots close; raw inputs are absent from upload; measured cost stays within the ratified budgets.

**Slice 4b implementation record**

- Round 1 freezes the complete musl roster from the registry after CNB AArch64 verified all 21 declared source-archive SHA-256/size pairs, safely extracted each declared member, verified its member SHA-256, and completed the bounded symbol inventory. The policy now tracks all 21 musl rows alongside the unchanged 78 glibc and one Bionic rows. Only individually reviewed exact selectors are selected: `alpine-fsarchiver` `dynsym:247` (`main`) and `alpine-dropbear` `dynsym:151` (`sha256_init`); the other 19 rows are explicit measured-ineligible records bound to their complete observed inventories and source digests. Their inventory reasons are: BusyBox exposes only utmp-family compatibility routines; 7-Zip, apk-tools, bc, diffutils, dosfstools, ed, fish, fping, libarchive, mandoc, mc, memcached, OpenSSH, parted, patch, and BlueZ expose only `_init`/`_fini`; patchelf exposes only lifecycle and generic C++ support routines; zstd exposes lifecycle, trace-hook, and thread-pool helper symbols without an application entry point or core compression/decompression function. The existing musl 1.2.4 extended-tier cell and Bionic lock are unchanged.
- RED reproduced three missing contracts: the policy omitted 20 manifest-declared musl rows; the selected-row resolver rejected a correctly locked musl row; and policy validation accepted a selected musl selector whose reviewed identity index disagreed with the exact selector. GREEN passed the roster and selector-review regressions (2/2), the selected-musl resolver regression (1/1), `scripts/validate-protection-policy.py`, Python compilation, and `git diff --check`. This is policy/inventory wiring only: no complete musl row or tier execution, row runtime/evidence cost, or upload total has been measured yet. The 21/21 per-tier acceptance boxes remain open.
- Round 2 wires selected musl rows through their own declared runtime closure and E2E path, requires every selected or ineligible musl row to retain a complete inventory and reconciled disposition, rejects environment-unavailable musl closures/layers, and validates selector identities against the retained inventory. The independently recomputed function-protection aggregate now reports all 100 tracked rows as 78 glibc, 21 musl, and 1 Bionic; the CI summary budget gate consumes all 100 tracked measurements. RED/GREEN passed the aggregate heading regression; focused suites passed: protection evidence 39/39, E2E 22/22, measurements 26/26, aggregate 8/8, worker 17/17, and retained real-sample evidence 47/47. These are local metadata/checker and wiring results, not a complete musl row run or hosted tier observation. Row runtime/evidence and tier-upload measurements remain pending; all Slice 4b acceptance checkboxes remain open.
- Round 3 resume verification (2026-12-06): after the VM restart, the branch remained at `bcb7c5f` with no checkpoint commits; every existing WIP change was rechecked. On CNB workspace `cnb-3d5-1k94hco4a`, AArch64 / .NET SDK 8.0.424, the Release solution build passed with 0 warnings and 0 errors. Both Alpine v3.22/aarch64 index mirrors returned 501,567 bytes with SHA-256 `58e5ad5492759c9df3f7830d5db2512989f42e4b53b2cd9bbceea67de7d57c16`, matching the musl resolver lock while preserving registry observation `1b76ed780dcf5c798c2fc8e47f796a6de7dde4e989f76d7b73d8f19f17dc8798`. Fresh bounded source acquisition, safe extraction, archive/member digest checks, and readelf inventories completed for 21/21 musl rows and matched the policy: two selected rows and 19 measured-ineligible. The 20 APK-based musl runtime closures assembled and their source package hashes matched registry pins; BusyBox uses its locked minirootfs directly. Closure-only assembly ranged from 1,298 ms (`fping`) to 117,673 ms (`mc`, 21 unique packages), below the existing 120-second closure-operation limit; these are not full row runtime measurements. CNB selected-row E2E produced terminal candidate-stage `PassUnsupported` / `ProtectionUnsupportedInstruction` outcomes for fsarchiver (`main`, offset 31,020) and Dropbear (`sha256_init`, offset 136,868); both per-row function and child-evidence checkers passed. CNB denied the runner's bubblewrap namespace setup and `unshare --user --map-root-user` with `Operation not permitted`, so baseline/outer behavior there is environment-unavailable and remains for hosted CI; it is not counted as a pass. Fresh local suites passed: protection evidence 39/39, E2E 22/22, measurements 26/26, aggregate 8/8, worker 17/17, measurement summary 6/6, runtime closures 22/22, and retained real-sample evidence 47/47; protection-policy validation, manifest validation (100 identities), runtime-closure validation (100 identities / 3 runtime families), Python compilation, matrix `bash -n`, and `git diff --check` passed. At this Round 3 checkpoint, full 21-row tier execution, sanitized row-byte totals, and uncompressed tier-upload totals remained pending; see Round 5 for the subsequent PR result. Nightly and release evidence remain pending, and no Slice 4b acceptance checkbox is closed.
- Round 4 review fix (2026-12-06): the whole-branch review found that a policy-ineligible row could pass with an empty `ineligible` inventory after its checksum closure was refreshed, even when policy locked two measured symbols. RED reproduced the acceptance in both the shared report checker and musl tranche gate. The gates now require ineligible inventory status `complete`; the report checker also compares the complete symbol list and retained reason with policy. The regression tampers with the nonempty measured inventory, refreshes `SHA256SUMS`, and requires rejection. GREEN passed `test_real_sample_protection_evidence.py` 39/39, `test_real_sample_measurements.py` 27/27, and `test_real_sample_evidence.py` 47/47. Review's separate minor observation about raw selector-count comparison for aliases is deferred; the current musl roster has one exact selector per selected row. At that checkpoint hosted Slice 4b evidence was still pending; see Round 5 for the PR-tier result. The three-tier acceptance boxes remain open.
- Round 5 exact-head hosted PR result (run #47599849965, head `4c97e3c`): the independent checker accepted 21/21 musl reports, with zero omitted inputs and zero environment-unavailable musl rows; all 21 row measurements are present and within budget. The slowest musl row is `alpine-fsarchiver` at 2,968 ms (exact interval 2,968,819,813 ns); the largest sanitized musl row is `alpine-fish` at 435,525 bytes. The visible full 100-row upload is 52,429,216 uncompressed bytes across 2,830 files, within the 536,870,912-byte tier ceiling. The two selected rows have terminal candidate-stage `PassUnsupported` / `ProtectionUnsupportedInstruction` rejections and no candidate or transformed function. The artifact replay passed all 100 registry projects and layers, checksum roots, and raw-input absence checks. This is PR-tier evidence only; nightly and release have not run, and all three-tier Slice 4b acceptance checkboxes remain open.

#### Slice 4c — Bionic tranche (1 project)

- [ ] Execute the 1 registry-declared Bionic project row on PR, nightly, and release tiers.
- [ ] Acceptance: 1/1 Bionic report independently passes on each tier, with 0 omitted inputs and 0 environment-unavailable rows; every selected function has a reconciled terminal outcome; all child and aggregate checksum roots close; raw inputs are absent from upload; measured cost stays within the ratified budgets.

**Slice 4c implementation record**

- Round 1 wires the existing Bionic Node.js row into the independent tranche gates. The policy retains the frozen `dynsym:20826` → `main` selector and now records its exact reviewed identity; the Bionic lock remains unqualified. The checker requires complete selector inventory, a completed terminal function outcome, a closed end-to-end record, and rejects environment-unavailable Bionic closure, layer, or row-measurement outcomes. The existing runner remains bound to the Bionic Node.js runtime path and retains the prior `PassUnsupported` / `AddressUnmapped` outcome at offset 37,810,052; no candidate or transformed function is claimed.
- RED/GREEN added regressions for unavailable Bionic evidence, a missing terminal outcome, and selector identity mismatch. A full synthetic 100-row evidence fixture with the exact retained Bionic failure passes. Local suites passed: measurements 30/30, retained real-sample evidence 48/48, protection evidence 40/40, E2E 22/22, aggregate 8/8, measurement summary 6/6, and worker 17/17; the policy validator, Python compilation, and `git diff --check` passed.
- At the Round 1 checkpoint, verification covered gate and policy wiring only: the Bionic row had not yet been freshly executed on CNB or hosted CI, and no Slice 4c costs were available. CNB SSH host identity matched the previously trusted fingerprint, but the network proxy disconnected before authentication. See Round 2 for the subsequent hosted PR-tier result; nightly and release acceptance remain open.
- Round 2 exact-head hosted PR result (run [#47617021851](https://github.com/SMlc666/urprotect/actions/runs/47617021851), head `fd0f08f`): the independent checker passed all 100 registry project reports and all layers, with zero omitted inputs and zero environment-unavailable rows. All 100 row measurements were present. The Bionic `nodejs` inventory was complete and resolved the reviewed `dynsym:20826` selector to `main` (`0x240ef80`, size 8); its closed function-protection report retained terminal `PassUnsupported` / `AddressUnmapped` at offset 37,810,052, with no candidate generated or function transformed. Baseline and outer-wrapper both recorded `accepted-and-runs`.
- The exact Bionic monotonic interval was 29,892,725,629 ns (29,892 ms in the summary), and sanitized row evidence was 9,961,975 bytes. The full tier upload contained 52,429,220 uncompressed bytes across 2,830 files, within the 536,870,912-byte tier ceiling. The independent replay verified checksum closure and raw-input absence. This is PR-tier evidence only: nightly and release remain pending, the Bionic lock remains `not-established`/unqualified, and all three-tier Slice 4c acceptance boxes remain open.
- Round 3 exact-head PR #57 diagnosis (run [#47808199893](https://github.com/SMlc666/urprotect/actions/runs/47808199893), code/evidence head `93034ff`): the hosted real-sample gate failed because the retained Bionic candidate outcome no longer matched the reviewed `AddressUnmapped` result. The artifact itself still records `Unknown` / `ProducerOutcomeUnavailable`. Replaying the exact locked Node package/member through the CLI matched both archive and member digests; its raw producer report marks the selected function transformed internally but has `output.published=false`, `firstFailureStage=SemanticPlan`, and exactly one Error diagnostic: `UnwindMetadataMalformed`, “The .eh_frame_hdr contains bytes outside its declared FDE table.”, offset 19,702,912. The remaining 12,931 records are warnings. The row normalizer now retains this unique, well-formed top-level diagnostic as `InvalidInput`; multiple, malformed, unsafe, or otherwise unrecognized diagnostics remain `Unknown`. The reviewed Bionic outcome is updated to that exact classification, code, message, and offset. No candidate file was published, no transformed function is accepted, and the Bionic lock remains unqualified.
- The same run's other four Slice 4 rows were checked against their retained reports and locked CLI replays: `less` now retains `PassUnsupported` / `ProtectionUnsupportedInstruction` at offset 115,548; `htop` and `mpv` generated candidates and passed candidate, Protected Image, and rehydrated-image stages before `BehaviorValidationFailed` at baseline-target behavior; `php` remains `Unknown` / `ProducerOutcomeUnavailable`. The locked PHP CLI report contains two top-level `SemanticPlanMalformed` errors and no per-function diagnostic, so the single-diagnostic projection does not guess which one is the terminal cause. These were PR-tier observations from the failed-gate artifact and exact locked local CLI replays; later exact-head run [#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270) at head `26c4a46` passed the gate and retained the five updated row outcomes recorded below.
- Local verification: the managed architecture checker and its forbidden-dependency self-test passed; the Release Core test-project build passed; and the FDE-owned-range regression method passed when directly invoked. Standard VSTest did not connect to its testhost loopback listener and is not counted as a test pass. Python suites passed: protection E2E 31/31, protection evidence 42/42, and retained real-sample evidence 49/49; Python compilation and `git diff --check` passed. All five locked CLI replays matched their hosted archive and member digests, and projecting the actual Node CLI report yielded the exact reviewed outcome above. The later hosted run #47830336270 confirms the updated PR-tier records; nightly and release evidence remain open.

### Slice 5 — User release-policy decision

- [x] **RATIFIED — measurement-release gate (2026-12-06):** a Phase 2 measurement release requires all 100 project reports to be checker-valid and all selected-function outcomes to be terminal; environment-unavailable, tampered, unbound, or omitted rows block it. Any candidate described as validated must pass the exact independent checks and same-runtime baseline/target oracle above. This is a measurement-completeness gate; it does not require a positive transformation or grant production eligibility.
- [x] **DECIDED — positive-observation production policy (2026-12-06):** the user's decision is: “positive observations — the more the better; negative observations (terminal rejections) are to be avoided as far as possible and are NOT an acceptable resting state. A rejection stands only if proven, with evidence, to be a fundamental theoretical impossibility; without that proof it does not pass. The "cannot do it now" cases must be solved until they can be done.” Automatic production eligibility is built on positive observations, keeping exploratory and validated observations separate. A positive observation means a candidate that satisfies the exact independent checks and same-runtime baseline/target oracle in the per-input contract. Every terminal rejection remains unresolved engineering debt until it has a path to a validated positive or evidence proves a fundamental theoretical impossibility. “Cannot do it now” is not an accepted terminal state. No numeric or per-stratum minimum was set; none is inferred here.
- [ ] Keep support claims scoped to the observed compiler/provenance, optimization evidence, language evidence, layout, pass set, profile, and runtime. A finite corpus result creates no general claim.

#### Slice 5 retained-rejection debt inventory

**Evidence scope.** This inventory is from exact-head hosted PR run [#47617021851](https://github.com/SMlc666/urprotect/actions/runs/47617021851), head `fd0f08f`. The downloaded artifact replay passed the independent evidence gate for all 100 registry projects and all layers; the uncompressed upload-budget checker also passed. The policy's exact selectors and reviewed identities are in `fixtures/real-samples/protection-policy.json`. Per-function outcomes below are read from each artifact row's `function-protection/report.json` (`endToEnd.producerOutcome`, `endToEnd.firstFailure`, and `functions[]`). The two late validation failures also have `protected-image/pr/glibc/real-sample.<project>/handoff.json` records. The uploaded artifact intentionally has no raw input ELF; offset-level investigation must reacquire the registry-locked input and verify its digests before disassembly. This is a PR-tier snapshot, not evidence for nightly/release or for a later head.

**Counts.** The policy has 34 selected functions: 31 glibc, 2 musl, and 1 Bionic. The retained terminal classifications are 20 `PassUnsupported`, 5 `CandidateNeedsValidation`, 7 `Unknown`, and 2 `BehaviorValidationFailed`; 32 first fail at the candidate stage and 2 at `baseline-target-behavior`. All 34 have `candidateGenerated=0` except the two behavior-validation rows; those two candidates were generated and transformed, then failed validation. No selected function passed validation; the aggregate `actuallyTransformed` count is 0. The two failed-validation rows have `phase1Transformed=true` but are not validated positives. `CandidateNeedsValidation` is the producer's terminal classification for the three jump-table and two BLR cases; it does not mean a candidate artifact was produced.

**Groups by exact retained classification and diagnostic.** Project/function identities below are the policy selector and the corresponding retained selector identity. The three `AddressUnmapped` message variants are separate groups because the retained diagnostic includes the selected function name.

1. **7 — `Unknown` / `ProducerOutcomeUnavailable`: “No sanitized producer classification was retained.”** `aria2` `dynsym:27` (`_ZN5aria210OutputFile6printfEPKcz`); `cpio` `dynsym:141` (`argp_parse`); `git` `dynsym:262` (`error`); `gnu-tar` `dynsym:240` (`argp_parse`); `htop` `dynsym:616` (`main`); `iproute2` `dynsym:716` (`main`); `lua` `dynsym:107` (`lua_pushfstring@@LUA_5.4`). **Blocker:** other — retained producer-classification/diagnostic gap; the underlying pass, selector, or pipeline cause is unknown. A fresh sanitized producer outcome is required before choosing a remediation. **Impossibility proof:** not a candidate from this evidence; an absent cause cannot establish impossibility.
2. **3 — `CandidateNeedsValidation` / `IndirectTargetUnresolved`: “The selected instruction does not match the promoted relative jump-table family.”** `apache2` `dynsym:3347` (`main`, offset 260,672); `neovim` `dynsym:2543` (`main`, offset 554,460); `nginx` `dynsym:1073` (`main`, offset 153,140). **Blocker:** pass capability limit or selector choice; the current producer does not handle this selected instruction family, and no candidate was emitted. Investigate support for the exact family and individually reviewed alternative selectors, then independently validate any candidate. **Impossibility proof:** none; it would require the locked instruction bytes, table/relocation and control-flow semantics, relevant reviewed selector alternatives, and proof that every permitted rewrite violates the transformation contract.
3. **2 — `CandidateNeedsValidation` / `IndirectTargetUnresolved`: “BLR target is not loaded from a guarded HostContext callback field or a uniquely owned dynamic import GOT slot.”** `caddy` `dynsym:140` (`main`, offset 4,658,424); `git-lfs` `dynsym:83` (`main`, offset 4,621,480). **Blocker:** pass capability/data-flow provenance limit or selector choice; the producer could not establish a permitted BLR target provenance and emitted no candidate. **Impossibility proof:** none; it would require locked-byte disassembly and complete target data-flow/ownership evidence, an account of all reviewed alternatives, and proof that no permitted guarded representation can preserve the function's behavior.
4. **11 — `PassUnsupported` / `ProtectionUnsupportedInstruction`: “The selected function contains a call, indirect branch, or PC-relative instruction outside the initial rewrite subset.”** `alpine-dropbear` `dynsym:151` (`sha256_init`, offset 136,868); `alpine-fsarchiver` `dynsym:247` (`main`, offset 31,020); `bind9` `dynsym:372` (`main`, offset 31,476); `gawk` `dynsym:316` (`error`, offset 419,820); `graphviz` `dynsym:46` (`main`, offset 4,932); `irssi` `dynsym:483` (`main`, offset 132,612); `nmap` `dynsym:539` (`main`, offset 214,724); `postgresql` `dynsym:221` (`pg_encoding_to_char`, offset 456,472); `redis` `dynsym:4007` (`main`, offset 400,772); `tig` `dynsym:197` (`warn`, offset 61,732); `wget` `dynsym:256` (`locale_charset`, offset 301,304). **Blocker:** pass capability limit. The common retained diagnostic groups calls, indirect branches, and PC-relative instructions together; it does not prove these 11 rows share one implementable fix. Split by exact instruction and control-flow evidence before changing the pass. **Impossibility proof:** none; first acquire each locked input and record the exact instruction, relocation/target, and CFG. A proof would need to show that all contract-permitted rewrites for a specific semantic family are impossible, not merely unsupported by the initial subset.
5. **4 — `PassUnsupported` / `ProtectionUnsupportedInstruction`: “The selected function has no return instruction in its bounded CFG.”** `ffmpeg` `dynsym:371` (`main`, offset 49,728); `perl` `dynsym:289` (`main`, offset 306,176); `traceroute` `dynsym:82` (`error`, offset 30,020); `zip` `dynsym:112` (`error`, offset 60,208). **Blocker:** pass/CFG-modeling limit or selector choice. The evidence is explicitly bounded-CFG evidence; it does not establish that the complete function has no return or cannot be transformed. **Impossibility proof:** none; it would require the complete locked-function CFG and termination/ABI semantics, reviewed selector alternatives, and a proof that no valid transformation can meet the contract.
6. **1 — `PassUnsupported` / `ProtectionUnsupportedInstruction`: “The direct call does not have one in-function fallthrough successor.”** `gdb` `dynsym:868` (`xrealloc`, offset 1,295,492). **Blocker:** pass CFG/direct-call modeling limit; the record does not explain why this call lacks a unique in-function successor. **Impossibility proof:** none; it would require the exact call and successor/relocation graph plus proof that no legal call/return-preserving rewrite can satisfy the contract.
7. **1 — `PassUnsupported` / `AddressUnmapped`: “Function 'error' has a branch target outside its symbol range.”** `less` `dynsym:94` (`error`, offset 116,080). **Blocker:** other — target mapping/symbol extent is unresolved; the retained report does not distinguish an alternate-selector opportunity from a cross-symbol target or a pass address-mapping limit. **Impossibility proof:** none; it would require locked-byte branch decoding, exact target ownership and symbol/section boundaries, full relevant CFG, reviewed alternatives, and proof that no permitted mapping or rewrite can preserve behavior.
8. **2 — `PassUnsupported` / `AddressUnmapped`: “Function 'main' has a branch target outside its symbol range.”** `mpv` `dynsym:1382` (`main`, offset 419,264); `nodejs` `dynsym:20826` (`main`, offset 37,810,052). **Blocker:** other — target mapping/symbol extent is unresolved; the retained report does not distinguish an alternate-selector opportunity from a cross-symbol target or a pass address-mapping limit. **Impossibility proof:** none; it would require locked-byte branch decoding, exact target ownership and symbol/section boundaries, full relevant CFG, reviewed alternatives, and proof that no permitted mapping or rewrite can preserve behavior.
9. **1 — `PassUnsupported` / `AddressUnmapped`: “Function 'sapi_startup' has a branch target outside its symbol range.”** `php` `dynsym:2339` (`sapi_startup`, offset 2,665,376). **Blocker:** other — target mapping/symbol extent is unresolved; the retained report does not distinguish an alternate-selector opportunity from a cross-symbol target or a pass address-mapping limit. **Impossibility proof:** none; it would require locked-byte branch decoding, exact target ownership and symbol/section boundaries, full relevant CFG, reviewed alternatives, and proof that no permitted mapping or rewrite can preserve behavior.
10. **2 — `BehaviorValidationFailed` / `BehaviorValidationFailed`: “Baseline and rehydrated target behavior did not both pass.”** `gnu-bash` `dynsym:260` (`test_binop`); `python` `dynsym:785` (`Py_BytesMain`). Both generated and transformed a candidate; candidate, Protected Image, and rehydrated-image stages passed before `baseline-target-behavior` failed. In both retained `handoff-isolation.json` records, root-mode selection passed, `attempted=true`, `readinessSeen=true`, and the isolated command's `targetStatus=1`. The corresponding `handoff.json` files are schema-v1 synthetic records emitted because no structured handoff JSON was retained; their “native handoff helper returned status 1” diagnostic and `helperStatus=not-run` are not the original process diagnostic. In particular, their `memfdCreated=false` and `execveatInvoked=false` values are synthetic defaults, not syscall observations. The artifact omits the handoff isolation stdout/stderr, so it cannot distinguish a helper startup/loader problem, a different launched executable, or another process-level failure. **Blocker:** confirmed pipeline diagnostic-retention defect; underlying process failure remains unclassified pending a fresh same-runtime replay. **Impossibility proof:** not a candidate; no target behavior or transformation limitation was established.

**Elimination slice 1 follow-up (2026-12-06):** the process status in the retained protocol is an isolated-command `targetStatus`, not the native helper's structured `helperExitCode`. The checked-in `native_image_handoff.c` `main` returns only 0 or 64–68 on its normal paths; the x86-64 `make -C native/urprotect-runtime native-handoff-test` passes, but that does not identify what happened in the hosted AArch64 run. The runner now retains `handoff-process-diagnostic.json` for a nonzero post-readiness handoff command, with bounded sanitized process streams, path/readiness-token/digest redaction, and hashes bound through `handoff-command.json`. The nested target's stdout/stderr remain in the separate private capture files and are not included. The independent checker requires this sidecar and rejects the old gnu-bash and Python artifact roots for lacking it. When the runner must synthesize `handoff.json`, syscall and helper outcomes are now marked unobserved instead of being reported as false observations. Local evidence is `test_rehydration_evidence.py` 109/109, `test_isolated_real_sample.py` 23/23, `test_real_sample_protection_e2e.py` 22/22, native handoff self-test passed, and shell/Python syntax plus `git diff --check` passed. The CNB AArch64 hostname resolved, but this session's SSH proxy disconnected before authentication; the local host is x86-64 and has no .NET SDK. Therefore the original exit-1 reason remains unknown, and the same-runtime baseline/target checks were not rerun. Both rows remain `BehaviorValidationFailed`, no positive is counted, and neither is relabeled environment-unavailable or a behavior mismatch. Elimination step 1 remains open until fresh locked-input, same-runtime replays capture the process diagnostic and complete the full independent validation contract.

**Elimination slice 1 CNB continuation (2026-12-06):** the replacement CNB workspace was reachable and the branch's five initial source files were copied into an isolated `/workspace-native-handoff` worktree. The .NET 8.0.424 CLI built with zero warnings/errors. Fresh locked acquisitions matched GNU Bash archive `fdb470b5ec1773b90014138bfc1deda4505c1c23e7f5731e8b527c636ac03385` and ELF `f5918390c5b15392ad8835e8368a79c1ee9937fbb19f2349cccf5d4524183299`, and Python archive `6a07dd571f1a15af2f855d64571766fe44b73a57cc3b5ca79502bc89156a5e12` and ELF `304aa87a76ebb13fd22d253ac157f14980ff2cdb23e6274f3b045571405e07dc`; both registry-bound glibc closures assembled, and each candidate, Protected Image, and native rehydration stage passed. The baseline/target behavior stage could not start on this CNB host: both the baseline and handoff root-mode probes recorded Bubblewrap `Creating new namespace failed: Operation not permitted`, helper status 125, `attempted=false`, and `readinessSeen=false`. The retained `handoff-isolation-diagnostic.json` binds that failure. This proves a CNB namespace restriction only; it does not reclassify the hosted status-1 outcome.

The exact-base hosted nightly artifact from [run #47646893644](https://github.com/SMlc666/urprotect/actions/runs/47646893644), head `4eb1ca7`, independently reproduces both selected rows' old failure: baseline status 0, handoff isolated-command status 1 after readiness, and no target stdout/stderr. Its `handoff.json` remains synthetic and has no syscall observations; its artifact predates the new process diagnostic sidecar. The current checker replay rejects both historical roots for the missing sanitized handoff diagnostic. The hosted failure's underlying cause therefore remains unclassified; neither row is a validated positive.

The CNB evidence check exposed a separate bug in the new baseline-helper retention path: `run-rehydration-e2e.sh` copies `baseline-isolation-result.json` before the diagnostic writer creates the same file with exclusive creation. Commit `81c801a` makes that writer accept only an existing byte-identical result; differing or unsafe preexisting files still fail closed. The first regression reproduced the collision before the fix and the suite passed 110/110. Commit `c5cabde` adds the mismatched-copy rejection regression; it failed before the fix and passes after it, and the full evidence suite now passes 111/111. These follow-up commits could not be synced to CNB and the checker could not be rerun there: retrying the unchanged SSH endpoint offered the available ED25519 key, but the endpoint returned no accepted authentication methods and denied access. The prior CNB row reports remain environment-unavailable at the namespace boundary. No behavior or isolation contract was changed. Elimination step 1 remains open pending a successful same-runtime behavior run with the sanitized sidecar on hosted CI; no positive is counted for either selector.

**Elimination slice 1 fresh hosted diagnosis and repair (2026-12-06):** PR #54 run [#47649077312](https://github.com/SMlc666/urprotect/actions/runs/47649077312), head `623f3ae`, completed green (30 pass / 15 skipping). Its retained `handoff-process-diagnostic.json` for both `gnu-bash` and `python` proves root-mode selection, `attempted=true`, `readinessSeen=true`, and isolated-command exit status 1. The sanitized stderr is ``<path>: <path>: version `GLIBC_2.38' not found (required by <path>\n``. Both registry-bound runtime closures retain Debian `libc6` `2.36-9+deb12u14`. The helper was dynamically linked against the hosted runner's newer glibc and its loader rejected it before the helper's `main`; therefore it created no memfd, did not invoke `execveat`, and never launched either target. The synthetic `handoff.json` syscall fields remain unobserved. This is a handoff packaging/loader compatibility defect, not a target behavior mismatch and not environment-unavailable evidence.

The hosted artifact kept that sanitized sidecar only in the Protected Image tree; each `real-samples/pr/<project>/function-protection/report.json` exposed replay stream hashes but not the diagnostic text. The runner now publishes a faithful projection in `endToEnd.firstFailure.processDiagnostic`, containing the sanitized outer isolation streams and failure status/mode while excluding filesystem paths, readiness tokens, digest fields, and nested target stdout/stderr. The evidence gate binds it to the retained sidecar and handoff command, rejects changes, and requires the diagnostic when an attempted post-readiness handoff exits nonzero. The real-sample matrix now builds and smoke-tests one static musl handoff helper before starting parallel workers; selected rows use that no-`PT_INTERP` helper inside their own runtime closure. The generic dynamic helper keeps its full `LD_PRELOAD` fault-injection suite, and only the static build uses the direct `execveat` syscall needed by musl's headers.

Local verification passed: the affected Python suites ran **208/208**; dynamic and static native handoff tests passed; shell syntax, Python compilation, and `git diff --check` passed. Replaying the downloaded original artifact with the updated checker fails only because the two reports lack the projection. A temporary copy was then given projections derived directly from those retained sidecars, with its child checksums, measurements, and aggregate regenerated; the checker passed all **100** project rows. That temporary replay is schema/gate verification, not new runtime evidence. The supplied CNB SSH endpoint again denied authentication, so no same-runtime AArch64 rerun was possible. At head `623f3ae`, both rows remained terminal `BehaviorValidationFailed` rejections and neither was a validated positive; elimination step 1 was still open pending a hosted static-helper run and full independent validation. The subsequent hosted run and resolution of the loader-digest blocker are recorded below. No impossibility claim is supported.

**Elimination slice 1 hosted loader-identity gap and producer fix (2026-12-06):** hosted run [#47655012919](https://github.com/SMlc666/urprotect/actions/runs/47655012919), head `c42db40`, retained 100 reports. Among the 34 selected-function reports, `gnu-bash` `dynsym:260` (`test_binop`) and `python` `dynsym:785` (`Py_BytesMain`) were the only rows whose `endToEnd.status` and selected-function `validationStatus` were `passed`; each retained all six stages as passed, including same-runtime baseline/target behavior with status 0. The matrix and retained-evidence recheck rejected both at that head because `runtimeIdentity.loaderSha256` was null. Their row measurements were 12,999 ms / 2,337,521 sanitized bytes and 13,942 ms / 7,958,760 bytes, respectively, within the ratified per-row budgets. The other 32 selected-function E2E reports remained rejected. The artifact replay against the unchanged gate reproduced exactly the two loader-digest errors. The producer fix described above addressed this blocker; the subsequent hosted result is recorded below.

The producer skipped hashing `/lib/ld-linux-aarch64.so.1` because it is a symlink in the Debian runtime closure. It now resolves the declared loader through bounded, descriptor-based traversal confined to that row's closure, hashes the actual regular-file bytes, and fails closed for a missing, escaping, unstable, or over-bound loader; the evidence gate is unchanged. Local verification passed `test_real_sample_protection_e2e` and `test_real_sample_evidence` **76/76**. At head `c42db40`, these were hosted E2E passes but not checker-accepted validated positives.

**Elimination slice 1 PR-tier acceptance of the first two positives (2026-12-06):** exact-head run [#47659392847](https://github.com/SMlc666/urprotect/actions/runs/47659392847), head `ea86bb9`, passed the real-sample matrix and retained-evidence replay; the independent checker replay of the downloaded artifact passed all 100 projects and layers. Of 34 selected functions, `gnu-bash` `dynsym:260` (`test_binop`) and `python` `dynsym:785` (`Py_BytesMain`) are validated transformed rows; the other 32 remain terminal rejections. Both passing rows retain non-null measured loader SHA-256 values. Their measurements were 13,866 ms / 2,337,583 sanitized bytes and 13,229 ms / 7,958,901 bytes, respectively. This closes the loader-digest blocker for these PR-tier observations only; nightly and release remain open, and no broader production-eligibility or support claim is made. The Slice 5 debt inventory above is the historical #47617021851 snapshot; these two rows are no longer among the current terminal rejections.

**PR #54 formal-review follow-up — schema-v1 synthetic handoff claims:** `check-rehydration-evidence.py` now requires the exact synthetic schema-v1 field set and unobserved helper/syscall sentinels in both the process-diagnostic and handoff-validation paths. Missing fields, changed syscall sentinels such as `sealsApplied`, and extra schema-2/3 syscall fields such as errno and fallback claims fail closed. The regression reproduced 21 accepted or incorrectly diagnosed syscall mutations before the fix. Verification passed `tests.test_rehydration_evidence` **111/111**, `tests.test_real_sample_evidence` **49/49**, and the retained run #47659392847 evidence replay (**100/100 projects and layers**).

No group currently has evidence proving, or supporting a claim of, fundamental theoretical impossibility. The complete 100-project/layer replay shows no omitted input or environment-unavailable row in this snapshot; none of these 34 outcomes is attributed by its retained record to a fixture or runtime-closure failure. That does not establish the absence of other defects. Any future impossibility claim must bind to the exact registry archive/member digest, selector identity and full relevant function semantics; state the transformation/runtime contract; rule out individually reviewed selector alternatives when making a project-level claim; prove that every permitted approach violates a stated invariant or observable behavior; and include independent reproduction/review. A current pass rejection, missing diagnostic, bounded-analysis limit, symbol-boundary report, or helper failure alone is insufficient.

**Proposed elimination sequence (investigation priority, not a prediction of success):**

1. **Completed for PR-tier evidence:** the two native-handoff candidates, `gnu-bash` `dynsym:260` and `python` `dynsym:785`, passed the full contract in run #47659392847. The other 32 selected-function rejections remain open engineering debt.
2. **PR-tier producer outcomes verified in hosted evidence.** Exact-head hosted run [#47725806746](https://github.com/SMlc666/urprotect/actions/runs/47725806746), head `a8b6b1c`, completed green. Its downloaded artifact passed an independent replay of all 100 project reports and layers. All seven previously unavailable outcomes carry their specific retained classification and sanitized diagnostic; the artifact has zero `ProducerOutcomeUnavailable` rows. Across 34 selected functions, 2 are validated positives and 32 remain terminal rejections. The earlier run [#47721606257](https://github.com/SMlc666/urprotect/actions/runs/47721606257) is bound to head `05745fb` and independently replays to the same counts. This confirms PR-tier evidence only; nightly and release remain open. The older #476170 artifact remains immutable and still records its historical `Unknown` outcomes.
   - `aria2` `dynsym:27`: `CandidateNeedsValidation` / `IndirectTargetUnresolved`, offset 4,740; sanitized summary: `BLR X3 target provenance is missing or conflicts across control-flow paths, register writes, stack slots, or AAPCS call clobbers`.
   - `cpio` `dynsym:141`: the same classification/code and sanitized `BLR X3` summary, offset 92,644.
   - `gnu-tar` `dynsym:240`: the same classification/code and sanitized `BLR X3` summary, offset 262,292. Its direct producer diagnostic matches cpio's family and register-state categories, but the shared old stderr digest alone does not establish a shared implementation root.
   - `git` `dynsym:262`: `CandidateNeedsValidation` / `IndirectTargetUnresolved`, offset 2,599,656; sanitized summary has `BLR X2` with the same producer explanation.
   - `htop` `dynsym:616`: `PassUnsupported` / `AddressUnmapped`, offset 69,008; `main` has a branch target outside its symbol range.
   - `iproute2` `dynsym:716`: `PassUnsupported` / `ProtectionUnsupportedInstruction`, offset 60,868; the selected function contains a call, indirect branch, or PC-relative instruction outside the initial rewrite subset.
   - `lua` `dynsym:107`: `PassUnsupported` / `ProtectionUnsupportedInstruction`, offset 40,256, with the same unsupported-instruction explanation. The exact ELF symbol string is `lua_pushfstring`; the policy keeps `lua_pushfstring@@LUA_5.4`. Matching now uses the raw exact ELF identity only after table/index/address/size and version-annotation reconciliation succeed, while the retained report preserves the reviewed policy identity.
   The four `IndirectTargetUnresolved` records were previously lost because `SAFE_MESSAGE` rejected `=` in the analyzer's bounded register-state suffix and the Git message exceeded its 256-character limit. A strict diagnostic-family grammar now retains only the stable `BLR Xn` summary and the producer's own code and offset; register-state details and all unrecognized forms remain omitted, and malformed/unsafe records still map to `Unknown` / `ProducerOutcomeUnavailable`. The htop/iproute2 selectors were previously beyond the GNU-hash-derived count: a fully bound `.dynsym` section now supplies its complete count when its address, linked string table, file mapping, and entry sizing match the dynamic tags. The same replay exposed an ordinary-parser GNU-hash chain offset bug affecting aria2/Git; chain traversal now begins after the bucket array in both bounded and ordinary parses. Regression tests pin trailing un-hashed symbols, a mismatched/unbound section, and sectionless GNU-hash chain traversal.

   **Local implementation verification:** `dotnet build tests/UrProtect.Core.Tests/UrProtect.Core.Tests.csproj` succeeded with zero warnings/errors, and all 45 `ElfParserTests` fact methods passed through a temporary direct invoker. The standard VSTest host started but did not connect to its loopback listener after more than two minutes; it was interrupted and is not counted as a pass. At implementation time, `tests/test_real_sample_protection_e2e.py` passed 30/30, `tests/test_real_sample_protection_evidence.py` 42/42, and `tests/test_real_sample_evidence.py` 49/49; Python compilation and `git diff --check` passed. These local checks establish parser behavior and sanitized report retention; the hosted PR-tier result is recorded above.
3. **ADRP support implemented; exact-head CLI run confirms retention.** The 13 retained `ProtectionUnsupportedInstruction` reports in earlier exact-head run [#47725806746](https://github.com/SMlc666/urprotect/actions/runs/47725806746) (head `a8b6b1c`) all stop first at an `ADRP` page-relative address producer. The input archives and selected-member SHA-256 values were rechecked against policy before disassembly; ELF load mappings reconcile each file offset to the listed selected-function-relative offset. The opcode word is included to pin the decoded instruction identity.

   | Project | Selector / function | First blocker in selected function |
   | --- | --- | --- |
   | `alpine-dropbear` | `dynsym:151` `sha256_init` | `ADRP` +0x08 (`0xd00000a1`) |
   | `alpine-fsarchiver` | `dynsym:247` `main` | `ADRP` +0x4c (`0xd00000e6`) |
   | `bind9` | `dynsym:372` `main` | `ADRP` +0x34 (`0x90000140`) |
   | `gawk` | `dynsym:316` `error` | `ADRP` +0x0c (`0xb00002c8`) |
   | `graphviz` | `dynsym:46` `main` | `ADRP` +0x04 (`0xd00000e2`) |
   | `irssi` | `dynsym:483` `main` | `ADRP` +0x04 (`0xf00007e2`) |
   | `nmap` | `dynsym:539` `main` | `ADRP` +0x04 (`0xf0000842`) |
   | `postgresql` | `dynsym:221` `pg_encoding_to_char` | `ADRP` +0x08 (`0xb00000c0`) |
   | `redis` | `dynsym:4007` `main` | `ADRP` +0x04 (`0xd0000d62`) |
   | `tig` | `dynsym:197` `warn` | `ADRP` +0x04 (`0xd0000508`) |
   | `wget` | `dynsym:256` `locale_charset` | `ADRP` +0x18 (`0x900000a1`) |
   | `iproute2` | `dynsym:716` `main` | `ADRP` +0x04 (`0xb0000582`) |
   | `lua` | `dynsym:107` `lua_pushfstring@@LUA_5.4` | `ADRP` +0x0c (`0xd0000229`) |

   The analyzer previously returned before its bounded CFG dataflow whenever a selected function had no indirect call. It now runs that same bounded analysis for a function containing `ADRP`, retains only file-backed address references after convergence, and otherwise preserves the existing mapped-range/conflict checks. A synthetic `ADRP`/`LDR` case verifies exact page and load references and flattening; an unmapped-page counterpart remains rejected. Focused regressions passed by direct invocation, and `dotnet build tests/UrProtect.Core.Tests/UrProtect.Core.Tests.csproj --no-restore` succeeded with zero warnings/errors. The standard VSTest host stalled after startup and is not counted as a test pass.

   Replaying the 13 locked members through `ProtectionWorkflow.ExecuteFinal` generated candidates for `alpine-dropbear`, `alpine-fsarchiver`, `postgresql`, and `wget`. A second replay used the Release CLI command consumed by the matrix, `urprotect protect --function-id <reviewed-selector> --pass control-flow-flattening`, after rechecking each archive and selected-member digest and reconciling each CLI function identity to policy. All 13 selected identities matched. The CLI produced the same four candidates and the same nine later blockers, confirming that the CLI does not bypass the ADRP analyzer: `CliApplication.RunProtect` calls `FunctionProtectionWorkflow.Execute`, which calls `ProtectionWorkflow.ExecuteFinal`. The new `ProtectCliRetainsFileBackedAdrpReferencesForCallFreeFunction` regression exercises this entry path with a file-backed ADRP/LDR fixture and verifies the published transformed output.

   The nine later blockers are not one failure family. `gawk` `error` `BL` +0xcc; `graphviz` `main` `BL` +0x2e0; `irssi` `main` `BL` +0x554; `nmap` `main` `BL` +0x200; `tig` `warn` `BL` +0xec; and `lua` `lua_pushfstring@@LUA_5.4` `BL` +0xcc have no in-function fallthrough successor at the end of the selected symbol. `redis` `main` has `B.cond` +0x278 whose NZCV state is not produced in its block. The CLI reports these seven as function-level `ProtectionUnsupportedInstruction` diagnostics. `bind9` `main` and `iproute2` `main` reach `R_AARCH64_RELATIVE` owners (type 1027) without a typed `B + A` semantic relocation binding; `iproute2` additionally reaches `R_AARCH64_GLOB_DAT` data imports for `__stack_chk_guard` and `stderr`, which have no validated object-data owner in the current import proof. Their CLI JSON contains these precise errors as top-level diagnostics, but not on the selected function result; the matrix normalizer consumes function-level producer diagnostics only, so the hosted rows remain `Unknown` / `ProducerOutcomeUnavailable`. They are not mislabeled as pass failures. These remain separate engineering debt, not evidence of impossibility. A safe follow-up for the call rows needs a proved in-symbol successor or a separately reviewed complete-function selector; the NZCV case needs bounded flag-state propagation across the relevant CFG edges; relative relocations need exact slot/addend and loader-semantics binding; and the object imports need a typed symbol/size/visibility and writable-slot proof.

   Exact-head hosted PR run [#47753481165](https://github.com/SMlc666/urprotect/actions/runs/47753481165) is bound to head `72d2469`; its run-named artifact independently passes all 100 project rows and layers. It supersedes the earlier 13-row ADRP-only result: `postgresql` and `wget` pass the complete function-protection end-to-end contract; `alpine-dropbear` and `alpine-fsarchiver` pass candidate production but fail at independent Protected Image validation; the other nine stop at the downstream blockers above (with the two top-level-only diagnostics retained as `Unknown` in the matrix projection). Across all 34 selected functions, 4 have validated-positive end-to-end outcomes and 30 have end-to-end status `rejected`; two of those 30 (`bind9` and `iproute2`) retain `Unknown` / `ProducerOutcomeUnavailable`, so their precise producer classification remains unresolved. The download also contained an older unscoped `real-samples/pr` tree with the earlier ADRP-only records; the run-named exact-head tree is the artifact that matches run `47753481165`. This is an artifact-selection discrepancy, not a CLI/workflow divergence. Nightly and release evidence remain open. The local x86_64 replay is candidate/blocker evidence only and contributes no validated positives.
4. **AddressUnmapped target ownership resolved in the local producer; PR-tier hosted outcomes recorded.** Historical exact-head run [#47753481165](https://github.com/SMlc666/urprotect/actions/runs/47753481165), code/evidence head `72d2469`, retains five `PassUnsupported` / `AddressUnmapped` rows. Rechecked locked inputs show that each instruction is an unconditional AArch64 `B` inside the selected symbol and targets a distinct code extent:

   | Project / selected symbol extent | Branch word and file offset (= VA) → target | Retained owner and exact extent | Release CLI result |
   | --- | --- | --- | --- |
   | `less` `dynsym:94` `error`, `0x1c350..0x1c580` | `B` `0x17fffcf0` at `0x1c570` → `0x1b930` | Unique `.eh_frame` FDE `0x1b930..0x1b9ec`; no `STT_FUNC` symbol | 2,826 ms; now reaches a separate `ProtectionUnsupportedInstruction` at file offset 115,548 (`0x1c35c`); no output |
   | `htop` `dynsym:616` `main`, `0x10d80..0x10d94` | `B` `0x14001050` at `0x10d90` → `0x14ed0` | Exact `STT_FUNC` `CommandLine_run`, size 2,316 bytes | 2,760 ms; CLI transforms and publishes output |
   | `mpv` `dynsym:1382` `main`, `0x665c0..0x665c4` | `B` `0x1401fec5` at `0x665c0` → `0xe60d4` | Exact `STT_FUNC` `mpv_main`, size 332 bytes | 3,522 ms; CLI transforms and publishes output |
   | `nodejs` `dynsym:20826` `main`, `0x240ef80..0x240ef88` | `B` `0x17d41577` at `0x240ef84` → `0x1914560` | Exact `STT_FUNC` `_ZN4node5StartEiPPc`, size 684 bytes | 76,748 ms; function candidate is produced, but publication fails closed because `.eh_frame_hdr` has 24 trailing zero bytes after its declared 214,730 entries (malformed at file offset 19,702,912 / `0x12ca480`) |
   | `php` `dynsym:2339` `sapi_startup`, `0x28ab44..0x28aba4` | `B` `0x14000fb4` at `0x28aba0` → `0x28ea70` | Unique `.eh_frame` FDE `0x28ea70..0x28ea90`; no `STT_FUNC` symbol | 3,145 ms; function candidate is produced, but publication fails closed on `R_AARCH64_RELATIVE` relocation-owner type 1027 at file offsets 5,633,208 and 5,635,064 |

   Every target is aligned and lies in exactly one executable load mapping and executable section. Symbol-backed targets start at their exact unique `STT_FUNC` extent; the two symbol-less targets start at a unique, nonoverlapping FDE extent. The selected symbol sizes are unchanged. The analyzer records only a terminal external tail transfer after this ownership proof; the emitter restores the original register mapping when needed and re-encodes the direct branch to the same target, failing closed if it cannot encode it.

   The large Node input exposed repeated linear FDE-to-CIE and header-FDE lookups in the unwind parser. Both now use exact-offset dictionaries; header entries must still point to a parsed FDE whose initial location matches the table entry, and unconsumed header bytes remain an error. The Node replay produced 12,931 warnings for preserved opaque CFI opcode `0x2D`; these are warnings, while the 24-byte header trailer is the blocking error. No row exceeded the 600,000 ms runtime ceiling in this local CLI replay. These CLI runs do not provide sanitized row-evidence measurements or independent end-to-end validation.

   Local verification passed the Release CLI build (0 warnings/errors) and 20/20 focused unwind-parser, unwind-rewriter, and protection facts through a temporary direct invoker. The standard VSTest host did not connect to its loopback listener and is not counted. The Slice 3 hosted artifact is historical for these five rows; its five `AddressUnmapped` outcomes are superseded by the exact-head row records below. None of the five became a validated positive. Nightly and release remain open, and the Bionic lock remains unqualified.

   **PR #57 retained-child follow-up.** Hosted run [#47818890534](https://github.com/SMlc666/urprotect/actions/runs/47818890534), code/evidence head `e07d7ec`, records htop and mpv baselines exiting 0 while each transformed target terminates with signal 11. Their sanitized records also show different baseline and target stdout digests. The child runner attempted to convert a null target exit status to an integer and stopped before writing the behavior comparison, behavioral oracle, or benchmark; the independent checker separately rejected the explicit signal outcome as malformed. The code now retains schema-2 exit-or-signal comparisons and checks them against the baseline, handoff, target-loader, and stream-digest records. Reconstructing those records from the hosted artifact's retained statuses and digests makes the child checker pass with `firstFailureStage=behavioral-oracle`; this forensic replay is not a rewrite of that historical artifact. The later exact-head hosted run [#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270), code/evidence head `26c4a46`, passed and retains the signal-aware records. It records htop and mpv rejected at `baseline-target-behavior` (baseline exit 0, target signal 11), less as `PassUnsupported` / `ProtectionUnsupportedInstruction` at offset 115,548, nodejs as `InvalidInput` / `UnwindMetadataMalformed` at offset 19,702,912, and php as `Unknown` / `ProducerOutcomeUnavailable`. Across the selected functions, totals remain four validated positives and 30 terminal rejections. This is PR-tier evidence only; nightly and release remain open, and the Bionic lock remains unqualified.
5. **Local CFG investigation and producer support completed; hosted acceptance remains open.** The four current bounded-CFG no-return rows and gdb's direct-call-successor row were replayed through the CLI using the run #47830336270 locked members. Exact symbol/FDE and import evidence showed closed non-return paths, not dropped CFG edges. The CLI now accepts only bounded recursive proofs with exact function/FDE ownership or exact versioned PLT ownership. See the Elimination Slice 5 bounded-CFG follow-up below for per-row outcomes. These local candidate results do not update hosted classifications or count as validated positives.
6. The 14/20 Slice 7 row totals and classifications remain attributed to run [#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886), code/evidence head `a424d30`. It records apache2 `Unknown` / `ProducerOutcomeUnavailable`, neovim `CandidateNeedsValidation` / `IndirectTargetUnresolved`, and nginx `CandidateNeedsValidation` / `IndirectTargetUnresolved` matching the local post-cycle-fix classification. Run `#48332112597` at `9ebc3ac` and `#48311229433` at `b2d5fca` are historical. Run [#48439680256](https://github.com/SMlc666/urprotect/actions/runs/48439680256) evaluated code/PR head `927bf35`: the real-sample matrix and CI quality gate succeeded, managed tests passed after the FIFO-flake rerun, and the director-verified rerun result was 845/845. This confirms the guard-proof change `0935d00` on that head. Hosted run #48450635664 at code/PR head `9630112` completed successfully and confirms the call-target modeling in `26ea809`; the 14/20 totals remain attributed to #48424666886 at `a424d30`. Hosted run [#48459205407](https://github.com/SMlc666/urprotect/actions/runs/48459205407) completed successfully at code/PR head `584ada6`: the real-sample matrix, managed tests, and CI quality gate passed, with the director-verified summary of 18 passed / 24 skipped. It confirms the operand-specific `RET Xn` fix in `3627a3c`. Hosted run [#48467640742](https://github.com/SMlc666/urprotect/actions/runs/48467640742) completed successfully at code/PR head `6ab9dc5`: the real-sample matrix, managed tests, and CI quality gate passed, with a director-verified summary of 18 passed / 24 skipped. It confirms the X30-value tracking and bounded-fallthrough changes in `d4d11bd`. Hosted run [#48477332570](https://github.com/SMlc666/urprotect/actions/runs/48477332570) at `853eefb`, #48487358297 at `c8ae262`, and #48493967394 at `d4da65e` confirm the subsequent exit-aware proof fixes. Run #48567233394 at code/evidence head `c5c51ba` is historical pre-review Slice 8 evidence. Run [#48644979423](https://github.com/SMlc666/urprotect/actions/runs/48644979423) at code/evidence head `85d092e` is the historical projection-gap record. Hosted run [#48652766223](https://github.com/SMlc666/urprotect/actions/runs/48652766223), code/evidence head `1821236`, is the prior green 14/20 confirmation. At that point, the latest hosted confirmation for code at `66331ea` was run [#48691042833](https://github.com/SMlc666/urprotect/actions/runs/48691042833), also green at 14/20 with all six Slice 8 outcomes projected as `CandidateNeedsValidation` / `IndirectTargetUnresolved`; the original totals baseline remains attributed to #48424666886 at `a424d30`. At that checkpoint, round-3 fixes after `66331ea` needed a fresh hosted matrix run; later hosted records below, including run #48896046842 at code/evidence head `986bec0`, supersede that pending status. Exact row outcomes and attribution are recorded below. No selector change was made.

**Elimination Slice 5 bounded-CFG follow-up (local CLI evidence):** the active selectors in hosted run [#47830336270](https://github.com/SMlc666/urprotect/actions/runs/47830336270), code/evidence head `26c4a46`, are `ffmpeg` `dynsym:371` (`main`), `perl` `dynsym:289` (`main`), `traceroute` `dynsym:82` (`error`), `zip` `dynsym:112` (`error`), and `gdb` `dynsym:868` (`xrealloc`). Their previous hosted classifications are the four “no return instruction in its bounded CFG” reports and the one “direct call does not have one in-function fallthrough successor” report. The exact locked archive and member hashes matched the retained records before local CLI replay.

The first four selected extents contain no `RET`, and their complete decoded control flow explains that result:

| Project / selector | Locked extent and retained diagnostic offset | Why the bounded CFG has no return | Local Release CLI replay |
| --- | --- | --- | --- |
| `ffmpeg` `dynsym:371` `main` | `0xc240..0xc4a8`; offset `49,728` | The normal path loops from `0xc4a4` to `0xc37c`; error branches call a bounded helper whose paths end at the exact `exit@GLIBC_2.17` PLT import. No CFG edge is missing. | 2,611 ms; function transformed, then publication failed on two unowned GLOB_DAT imports and ten `R_AARCH64_RELATIVE` relocation-owner diagnostics (type 1027). |
| `perl` `dynsym:289` `main` | `0x4ac00..0x4ad5c`; offset `306,176` | The run/parse path loops to `0x4aca8`; terminal branches call the exact `exit@GLIBC_2.17` PLT import at `0x4ad3c` or `0x4ad58`. No CFG edge is missing. | 2,269 ms; function transformed, then publication failed on seven unsupported `R_AARCH64_RELATIVE` relocation owners (type 1027). |
| `traceroute` `dynsym:82` `error` | `0x7544..0x7578`; offset `30,020` | The final instruction is `BL exit@plt` at `0x7574`, bound to the unique `exit@GLIBC_2.17` JUMP_SLOT. | 1,774 ms; function transformed, then publication failed on a GLOB_DAT import without a validated dynamic-symbol owner at file offset `131,024`. |
| `zip` `dynsym:112` `error` | `0xeb30..0xeb44`; offset `60,208` | It calls `0xe2d4`, whose exact unique FDE extent is `0xe2d4..0xe648`; that helper's reachable paths loop internally or call the exact `exit@GLIBC_2.17` PLT import. No CFG edge is missing. | 3,069 ms; candidate published by the CLI; no independent end-to-end validation was run. |
| `gdb` `dynsym:868` `xrealloc` | `0x13c444..0x13c488`; call offset `1,295,492` (`0x13c484`) | The successful realloc path returns at `0x13c470`. The failure path calls `0x4e8340`; its FDE-owned call chain ends at `_Unwind_Resume@GCC_3.0` through the unique `libgcc_s.so.1` JUMP_SLOT. The call's sequential address `0x13c488` is exactly the end of `xrealloc`, so it has no in-symbol fallthrough. | 5,131 ms; candidate published by the CLI; no independent end-to-end validation was run. |

The gdb chain had exact nonoverlapping FDE extents at `0x4e8340..0x4e839c`, `0x6928b0..0x692914`, `0x4ec150..0x4ec194`, `0x68fce0..0x68fd48`, and `0xf10e0..0xf1158`; the last extent reaches `_Unwind_Resume@GCC_3.0`. The original parser discarded these FDEs because it rejected the valid CIE `zPR` personality encoding `0x9b` (`indirect | pcrel | sdata4`). It now retains those bytes and validates the encoded scalar at its actual section-relative address without dereferencing the indirect pointer. The parser remains bounded and malformed/unsupported encodings still fail closed.

The new `NonReturningCallEvidenceProvider` accepts a no-return edge only after exact version/provider, symbol, JUMP_SLOT, writable-slot, and PLT-stub ownership, or recursive complete-CFG analysis over one exact function-symbol/FDE extent. Recursion and function counts are bounded; all reachable edges must remain within the exact owned extent or end at a separately proven no-return call. Names alone are never evidence. CLI regressions accept the exact imported `exit`, accept an FDE-owned helper without an `STT_FUNC` symbol, and continue rejecting an unapproved import or a PLT stub that does not own its relocation slot.

Local verification passed the Release test-project build (zero warnings/errors), 85 directly invoked facts across unwind parsing/rewriting, function protection, and CLI tests (5 parameterized cases were skipped by the temporary direct invoker), the production architecture boundary checker, its 4 Python unit tests, and `git diff --check`. A fresh CLI replay revalidated all five locked ELF member hashes and produced the outcomes/timings in the table. The local machine is x86_64; no hosted row evidence, sanitized row-size measurement, tier-upload measurement, or independent same-runtime baseline/target result was produced in this step. The VSTest host result is not counted here.

These five local CLI attempts all advanced past their original CFG diagnostic; only `zip` and `gdb` published candidates. None completed the independent baseline/target validation contract, so none is recorded as a validated positive. The local CLI wall times are not sanitized row runtime measurements; row evidence bytes and the tier upload total were not measured. At this local checkpoint, run #47830336270 remained the hosted evidence of record until a fresh hosted run validated changed producer outcomes. The older `gnu-bash` `dynsym:2385` (`main`) outcome is historical: the plan's selector amendment and the cited artifact bind the active row to `dynsym:260` (`test_binop`), which is already a validated PR-tier positive. It is not one of these five active selected rows and was not substituted into this replay.

**PR #58 gdb retained-evidence follow-up (historical local fix; hosted status superseded by run #48087701714 at code/evidence head `bfaf0db`).** Run [#47951106791](https://github.com/SMlc666/urprotect/actions/runs/47951106791), code head `e7f162a`, retained a gdb `rehydration.json` of 1,306,517 bytes. Its two `UnwindMetadata` edits embed complete rewritten `.eh_frame` and `.eh_frame_hdr` sections, not per-FDE records: 830,152 bytes at output offset 8,622,632 and 146,092 bytes at output offset 8,476,540. Both byte arrays exactly match the corresponding ranges in the retained Native Image. The 1 MiB independent JSON-record limit remains unchanged. Rehydration publication now emits nested layout-evidence schema 4 unwind summaries (offset, kind, byte length, SHA-256); the independent checker verifies each digest against the exact Native Image range and rejects raw-byte fields, invalid ranges, mismatches, and overlaps. Independent checker failures now occupy a separate `independent-retained-evidence-checks` stage; the failed checker and sanitized reason are retained in that check and match `firstFailure`, while the source-byte checks stay passed.

For local replay, the retained gdb record's exact edit bytes were projected into the schema-4 summary form, the child role/checksum bindings were closed again, and the independent rehydration checker passed the complete child evidence chain with a 5,053-byte record. This is a forensic projection of the retained artifact, not a fresh runner-produced row or hosted acceptance. Local verification passed 33 runner tests, 43 protection-evidence tests, 30 measurement tests, 49 sample-evidence tests, and the compact-checker regression; Python compilation and `git diff --check` also passed. The C# test project built with SDK 8.0.424, and direct invocation passed the publisher regression that serializes a 1.1 MiB synthetic edit below the JSON bound without a raw `bytes` field and rejects an edit whose bytes do not match the Native Image. The standard VSTest host did not complete its loopback startup handshake and is not counted as a passing suite. At this local checkpoint, the next hosted run still needed to retain a rehydration record under 1 MiB and either pass the gdb independent evidence checks or retain a consistent named checker failure and reason; no failed stage may have all checks passing. Later hosted run #48087701714 at code/evidence head `bfaf0db` records gdb among six validated positives and supersedes the pending row-gate status. The separate nodejs HTTP 404 was external at this checkpoint; the approved lock refresh and later runtime result are recorded below.

**Schema-v4 consumer compatibility follow-up (historical local fix; pending CI status superseded by green run #48896046842 at code/evidence head `986bec0`).** Run [#47966641098](https://github.com/SMlc666/urprotect/actions/runs/47966641098), code head `452dcaa`, showed `protection-and-tls` failing the ordinary jump-table checker with “jump-table layout evidence lacks the current schema v3 clone-preserving contract”; its external-provider checker separately said `rehydration.layoutEvidence.schemaVersion is unsupported`. The `musl-container-smoke` and `bionic-native-arm64` jobs fail at the same indirect-control layout-version guard. In each case the child rehydration checker had already passed the same schema-v4 record; the producer retained the clone fields, but these consumers hard-coded schema 3. The real-sample matrix failure is separate: its nodejs/Bionic row retained `archive download failed` and `firstFailureLayer=acquisition` after the locked archive request returned HTTP 404. Acquisition was not changed. The rehydration, ordinary indirect-control, shared-jump-table, and external-provider checkers now admit only schema 3 or schema 4; schema 4 keeps the schema-v3 clone-preserving fields and independently checks each compact unwind summary's exact fields, bounds, non-overlap, and SHA-256 against the retained Native Image range. Local replay against the run's retained glibc, musl, and Bionic jump-table roots passes both the child rehydration checker and outer indirect-control checker. The provider summary validator has positive and tampering unit coverage; its full host-bound artifact replay cannot run on this x86_64 host and remains for native AArch64 CI. Those checks were pending at this checkpoint; later green CI run #48896046842 at code/evidence head `986bec0` supersedes that pending CI status. The nodejs archive acquisition was separately resolved in the approved refresh recorded below; final PR-tier matrix evidence is run #48087701714 at `bfaf0db` and passes all 100 project rows and layers.

**Provider CLI record-binding follow-up (historical local fix; pending CI status superseded by green run #48896046842 at code/evidence head `986bec0`).** Run [#47973782384](https://github.com/SMlc666/urprotect/actions/runs/47973782384), code head `2c5dcc7`, passed jump-table, CFI, musl, and Bionic steps but the external-provider checker rejected `rehydration-command.json`: its successful stdout record had layout schema 3 while retained `rehydration.json` had schema 4. All other fields matched. The CLI had serialized the raw record model independently of the publisher's schema-v4 projection. The report now uses the same publisher projection as the retained file; no checker or binding condition was relaxed and compact summaries remain intact. A provider CLI regression requires field equality with the retained record at schema 4, and the large-unwind regression compares that projection with the retained compact schema-v4 record. Local `protect-image`/`rehydrate-image --json -` replay on the external-provider fixture passes with matching records; the hosted AArch64 artifact checker itself remains blocked locally by its direct-host AArch64 identity requirement. The focused Python consumer suites passed 200 tests with 3 skips; the managed projects build with zero warnings/errors. The standard VSTest testhost could not complete its loopback handshake and is not counted as a passing suite; both focused C# test bodies passed when directly invoked by a temporary harness. At this local checkpoint, the external-provider stdout/record binding still awaited hosted confirmation; later green CI run #48896046842 at code/evidence head `986bec0` supersedes that pending status. The final PR-tier matrix record is run #48087701714 at `bfaf0db`, whose artifact passes all 100 rows and layers. The nodejs archive failure was external at the earlier checkpoint and was resolved through the approved refresh recorded below.

This ordering favors the already-transformed candidates, then investigates the remaining instruction/CFG families. The retained PR-tier counts at head `a8b6b1c` comprise 13 unsupported-instruction, 5 `AddressUnmapped`, 6 BLR-provenance, 3 relative jump-table, 4 bounded-CFG no-return, and 1 direct-call-successor outcomes. These are hosted snapshot counts and are not changed by local candidate generation; they do not estimate how many positives a change will produce. No Slice 2 row became a validated positive; all seven remain terminal rejections. Nightly and release evidence remain open.

## Elimination Slice 6: RELATIVE / GLOB_DAT ownership (PR-tier hosted evidence; nightly/release pending)

The exact locked archive and selected ELF-member hashes for `bind9`, `iproute2`, `php`, `ffmpeg`, `perl`, and `traceroute` matched `protection-policy.json` before replay. The worktree CLI replay then resolved 25 selected-function `R_AARCH64_RELATIVE` owners and five selected-function object `GLOB_DAT` imports. The earlier planner had a typed owner path for imported BLR call targets but no owner contract for same-image RELATIVE data or versioned `STT_OBJECT` GLOB_DAT references. Each RELATIVE relocation is a unique non-PLT, symbol-index-zero, aligned 64-bit dynamic RELA row in one writable file-backed `.got` range; its slot has one writable allocated file-backed section owner and one writable PT_LOAD. Its addend resolves to exactly one allocated section and PT_LOAD. No symbol extent or target range was widened. The five object imports are undefined global default-visible `STT_OBJECT` symbols with exact `DT_VERSYM` / `DT_VERNEED` identities: `stderr@GLIBC_2.17` requires `libc.so.6`, while `__stack_chk_guard@GLIBC_2.17` requires `ld-linux-aarch64.so.1`. The locked glibc `libc6` package (SHA-256 `01f4330719fd4f65580e16ea5a0527f372fca750e8f588d26deaf09f2d3b1cf4`) supplies those provider symbols. The semantic plan retains a source-derived import identity, and rehydration re-derives the version requirement, writable slot section, and source map; malformed or mismatched version ownership remains rejected.

| Project / selector | Exact selected-source relocation ownership | Fresh Release CLI result |
| --- | --- | --- |
| `bind9` `dynsym:372` | RELATIVE `0x2ffb0` → `0x3148c` (`.bss`) | Candidate published; selected `main` transformed |
| `iproute2` `dynsym:716` | RELATIVE `0xbff30` → `0x10ad08` (`.bss`), `0xbff40` → `0xc5c70` (`.data`), `0xbff50` → `0x10ab40` (`.bss`), `0xbff88` → `0xc13f8` (`.data`), `0xbffd0` → `0x10ab3c` (`.bss`), `0xbffd8` → `0x10ab44` (`.bss`); GLOB_DAT `0xbfef0` `stderr` dynsym 45 / version index 3, and `0xbff80` `__stack_chk_guard` dynsym 107 / version index 13 | Candidate published; selected `main` transformed |
| `php` `dynsym:2339` | RELATIVE `0x55f4b8` → `0x578270` (`.bss`) and `0x55fbf8` → `0x578388` (`.bss`); source reanalysis also resolves the selected tail transfer through the unique FDE owner | Candidate published; selected `sapi_startup` transformed |
| `ffmpeg` `dynsym:371` | RELATIVE `0x5fe08` → `0x60360` (`.bss`), `0x5fe40` → `0x60028` (`.data`), `0x5fe48` → `0x60368` (`.bss`), `0x5fe78` → `0x60174` (`.bss`), `0x5fec8` → `0x3cbe8` (`.rodata`), `0x5fef8` → `0x60108` (`.data`), `0x5ff88` → `0x6034c` (`.bss`), `0x5ff98` → `0x5d310` (`.data.rel.ro`), `0x5ffb0` → `0x60380` (`.bss`); GLOB_DAT `0x5ff10` `stderr` dynsym 212 / version index 6, and `0x5ffc8` `__stack_chk_guard` dynsym 334 / version index 13 | Candidate published; selected `main` transformed |
| `perl` `dynsym:289` | RELATIVE `0x37fc18` → `0x344fd0` (`.rodata`), `0x37fc38` → `0xeb3e0` (`.text`), `0x37fd68` → `0xeb370` (`.text`), `0x37fde8` → `0x380b78` (`.data`), `0x37fed8` → `0x37e690` (`.data.rel.ro`), `0x37ff38` → `0x388860` (`.bss`), `0x37ff80` → `0x380a50` (`.data`) | Function transforms, but candidate publication still fails on `UnwindAddressMapMissing` at `3,458,019` and `UnwindMetadataUnsupported` at `3,457,980` |
| `traceroute` `dynsym:82` | GLOB_DAT `0x1ffd0` `stderr` dynsym 22 / version index 2 requires `libc.so.6`. The neighboring `__stack_chk_guard` slot `0x1ffe8` is not referenced by selected `error`. | Candidate published; selected `error` transformed |

These are local producer results, not independent same-runtime baseline/target validation. Five rows publish candidates; Perl still fails closed at unwind publication. At that earlier checkpoint, the latest hosted evidence was run [#48087701714](https://github.com/SMlc666/urprotect/actions/runs/48087701714) at code/evidence head `bfaf0db`, with six validated positives and 28 terminal rejections across 34 selected functions. It was later superseded by the PR #59 exact-head evidence recorded below. Nightly and release remain open; the Bionic lock remains unqualified.

**Verification:** the Release test project built with zero warnings/errors; twelve focused owner, tamper-rejection, fail-closed, mixed-import-edge, external-provider, FDE-provider, and CLI test methods passed by direct invocation. The standard VSTest runner started but did not connect to its testhost within 30 seconds and is not counted as passing. The architecture-boundary check passed, and the real-sample E2E Python outcome suite passed 37/37. All six fresh CLI reports used archive/member hashes matching the locked policy. The host is x86_64, so these CLI runs did not execute the selected AArch64 programs or produce independent behavior evidence.

**PR #59 CFI/unwind revalidation regression (historical local fix; hosted status superseded by run #48233350534 at code/evidence head `edf2e9d`).** Runs [#48204794213](https://github.com/SMlc666/urprotect/actions/runs/48204794213) and [#48204814521](https://github.com/SMlc666/urprotect/actions/runs/48204814521), both at code head `301ce9c`, retain the same CFI source SHA-256 and fail at rehydration with `IndirectTargetUnresolved` for `BLR X3` plus `SemanticPlanMalformed` from RELATIVE-owner revalidation. The retained source ELF has no dynamic relocations. The Slice 6 owner validators nevertheless reanalyzed every selected function, so an unrelated host-context callback exceeded generic indirect-target analysis even though neither relocation-owner contract had a source row to inspect. Both validators now skip selected-function reanalysis only when the source has no row of that relocation family and the snapshot makes no matching owner claim; a claim without a source relocation remains a fail-closed `SemanticPlanMalformed`. A regression uses the host-context indirect-callback fixture with an empty RELA table, requires both clean owner contracts to pass, and requires forged RELATIVE and GLOB_DAT claims to fail.

The final Release test-project build passed with zero warnings/errors. Five directly invoked C# facts passed: the new host-context owner-contract regression, the versioned GLOB_DAT owner positive, forged-version rejection, missing-VERNEED rejection, and static-callback owner revalidation. The standard local VSTest host did not complete startup and is not counted as a passing suite. Three Python real-sample evidence modules passed 130 tests; CFI evidence and architecture-boundary modules passed 31 tests. Replaying the exact archived CFI rehydration command against both run-named Protected Images now exits 0 with `status=passed`, zero diagnostics, two retained unwind edits, and identical Native Image SHA-256 `1da54129ecd4cd08a7b683a4a91fdca64239f2d5ecb617403d0434352407c889`. The local host is x86_64, so the native AArch64 unwind/backtrace harness was not executed. Fresh locked CLI replays still pass candidate publication for bind9, iproute2, php, ffmpeg, and traceroute; Perl still fails closed at candidate publication with `UnwindAddressMapMissing` at 3,458,019 and `UnwindMetadataUnsupported` at 3,457,980. No Slice 6 row outcome or hosted count is revised by this fix. At this checkpoint, hosted verification remained open. The final PR #59 hosted run #48233350534 at code/evidence head `edf2e9d` later completed green, superseding this pending status; it recorded 14 validated positives / 20 rejections and the corrected rows described below. Nightly and release remain open.

**PR #59 interim hosted evidence.** Hosted run [#48213475610](https://github.com/SMlc666/urprotect/actions/runs/48213475610), bound to code/evidence head `11563be` (then the PR head), recorded 8 validated positives and 26 terminal rejections among all 34 selected rows. It is superseded by the final hosted result below; the following paragraphs preserve the diagnosis from that interim artifact.

The `nmap` `dynsym:539` positive in run `48213475610` was a same-PR-tier transition across code snapshots. The earlier plan's `BL` +0x200/no-fallthrough note was a local diagnosis, not the prior hosted classification. Run `48087701714` at `bfaf0db` retained `CandidateUnavailable` / `Unknown` for the same selector and source; that record has no specific producer diagnostic. The retained before/after records do not establish that the earlier local BL diagnosis was the cause. This is not a tier difference.

The four Slice 6 behavior-stage failures in run `48213475610` are distinct. `bind9` (`dynsym:372`), `iproute2` (`dynsym:716`), and `ffmpeg` (`dynsym:371`) have PR project-baseline policy `not-applicable`, while the selected-function runner still used the manifest's invalid `--version` argv and required status zero. Their baseline and target invocations returned equal statuses/streams—`bind9` status 1, `iproute2` status 255, and `ffmpeg` status 1—while the runtime-closure lock instead specifies `/usr/bin/dig -v`, `/sbin/ip -V`, and `/usr/bin/ffmpeg -version`. Those rows are invalid behavior oracles on that artifact, not demonstrated transformation mismatches. `php` (`dynsym:2339`) is different: its baseline exited 0 and transformed target received SIGSEGV (signal 11) after the handoff successfully launched it.

The PHP trace identifies the stale external tail branch in `sapi_startup`: source `B` at `0x28aba0` targets `0x28ea70`, whose function extent is owned by the retained FDE; after rehydration moved the selected code, `Branch26` was not rebound to that source-owned target. Rehydration now re-derives the exact external-function/FDE owner and re-encodes the branch without widening the target extent. A regression checks the final relocated executable branch target and the conflicting-extent fail-closed cases. The refreshed locked CLI replay publishes a transformed PHP candidate; the subsequent hosted result below confirms PHP behavior passes. This x86_64 host itself cannot execute the AArch64 target.

The three invalid behavior probes now have explicit selected-function tier applicability and use the same argv in `manifest.json`, `protection-policy.json`, and `runtime-closures.json`; the ordinary PR project-baseline layer remains `not-applicable`. The runner rejects a probe missing a tier or disagreeing with either lock. The GLOB_DAT owner validator now rejects source-present claims unless they match either the exact object-owner contract or a typed dynamic-import owner that is independently validated; a new rehydration regression for an unaccounted claim passes alongside the existing object-import and function-import cases.

Final locked Release CLI replay before hosted confirmation matched all six selected member hashes to policy. `bind9`, `iproute2`, `php`, `ffmpeg`, and `traceroute` published transformed candidates; `perl` transformed `main` but failed candidate publication closed with `UnwindAddressMapMissing` at `3,458,019` and `UnwindMetadataUnsupported` at `3,457,980`. These were producer results only; the x86_64 host could not claim same-runtime positives. Run `48233350534` below now supplies the hosted confirmation.

**Review-fix verification:** Release test-project build passed with zero warnings/errors. Direct invocation passed four C# external-tail/owner tests and seven GLOB_DAT import-owner tests. Python suites passed: protection E2E 39/39, protection evidence 44/44, registry manifest 27/27, and retained sample evidence 49/49. The production architecture-boundary check and protection-policy, PR manifest, and runtime-closure validators passed. The six local CLI outcomes above used inputs whose source SHA-256 matched `protection-policy.json`. Because the host is x86_64, these replays do not establish AArch64 baseline/target behavior; run `48233350534` supplies that hosted behavior evidence.

**Final PR #59 hosted evidence.** The director-verified artifact for run [#48233350534](https://github.com/SMlc666/urprotect/actions/runs/48233350534) is fully green and bound to code/evidence head `edf2e9d`. It records **14 validated positives and 20 rejections among the 34 selected rows**: `bind9`, `ffmpeg`, `gdb`, `gnu-bash`, `htop`, `iproute2`, `mpv`, `nmap`, `php`, `postgresql`, `python`, `traceroute`, `wget`, and `zip` are validated positives. This remains the PR #59 evidence of record at `edf2e9d`; the later PR #60 result is recorded separately below.

The external `Branch26` rebind resolved the stale-branch behavior failures for `php`, `htop`, and `mpv`; all three now pass behavior. The corrected locked probes validate `bind9`, `iproute2`, and `ffmpeg`. Perl remains a rejection whose hosted projection is `Unknown`; the local CLI retains its precise unwind blockers, `UnwindAddressMapMissing` at `3,458,019` and `UnwindMetadataUnsupported` at `3,457,980`. The hosted totals are PR-tier only. Nightly and release remain open, and the Bionic lock remains unqualified.

### Elimination Slice 7 — jump-table target resolution (14/20 at a424d30; guard CI at 927bf35; call-target CI at 9630112; RET-Xn CI at 584ada6; X30-value/fallthrough CI at 6ab9dc5; external-exit/continuation CI at 853eefb; entry-prefix/dominance X30 CI at c8ae262; call/clobber traversal CI at d4da65e)

**Rows and source binding.** The three selected rows are `apache2` `dynsym:3347` (`main`, `0x3f7c0`, size 2,848), `neovim` `dynsym:2543` (`main`, `0x86e40`, size 12,780), and `nginx` `dynsym:1073` (`main`, `0x25540`, size 2,904). Their row source hashes are respectively `e3e2ccf3248791b8541a0913b16d2ca7ea49bff634d319133225868182a44887`, `4f350bd91187b9ba4392cb48c8bc8f9d33bdba96e357540c2eb9e2032ff90ba4`, and `0d4a817a083056083c1edd2e349312820a78f7ea5aa0d14b2e1d5509f34d67fb`. Run [#48311229433](https://github.com/SMlc666/urprotect/actions/runs/48311229433) at code head `b2d5fca` and run [#48332112597](https://github.com/SMlc666/urprotect/actions/runs/48332112597) at `9ebc3ac` are historical. The 14/20 row record is run [#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886), bound to code/evidence head `a424d30`; its artifact reports apache2 `Unknown` / `ProducerOutcomeUnavailable` without an offset, neovim `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 554,460, and nginx `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 153,140. The later CI run #48439680256 confirms the prior guard fix on code/PR head `927bf35`; it does not change which run owns the 14/20 totals. The locked archives and ELF members used for the local replays match these row source hashes.

The implementation is limited to the observed dispatch shape: a file-backed table of signed 16-bit entries scaled by four, an exact checked index range, and in-function destinations. The resolver proves the selected ADRP/ADD producer dominates each dependent step and indexed load, including across dispatch cycles. Guard validation also starts from every resolved table destination: conditional-guard re-entry must execute a fresh CMP and the in-range guard, or the compared index and NZCV must be proven to survive the route; otherwise it fails closed. Calls, writes to the produced register or tracked stack slot, and unresolved indirect edges invalidate the proof. For this proof, `RET X30` is terminal only when the path proves X30 still holds the external return address; explicit X30 writes, calls, and unresolved incoming control flow remove that proof. The shared CFG-exit check also treats clobbered-X30 `RET X30` and owned external branches as unknown in the function-entry/prefix and table-base-dominance walks; the producer call/register/stack hazard walk uses the same check with entry-derived X30 state. An owned external direct branch is terminal only while X30 provenance remains; owner identity does not prove the target is non-returning. A bounded final fallthrough is marked unresolved, and a direct call at the end of the decoded range is unresolved unless a non-returning proof is available (none is currently modeled). Where ownership remains `Ambiguous`, the existing clone-and-retarget route keeps the claim `ValidatedWithinScope`; the resolver does not scan the whole code image to enumerate owners. `child.general-ownership` remains open. No range is widened and no unobserved target is guessed.

| Project / selected indirect branch | Locked table and index evidence | Hosted outcome in run #48424666886 at a424d30 | Current local CLI outcome after shared CFG-exit propagation |
| --- | --- | --- | --- |
| `apache2` `dynsym:3347` | `BR X0` at `0x3fa40` (function offset 640). `LDRH` at `0x3fa34` reads 56 signed 16-bit entries `[0,55]` from `0x8f90c`, scaled by four and based at `ADR 0x3fa44`; the locked bytes decode to 18 distinct in-function destinations. The index is a byte loaded from `[SP,#0x6b]`, reduced by `0x3f`, and checked against `0x37`; the `B.HI` edge loops through index generation and bounds checking. | `Unknown` / `ProducerOutcomeUnavailable`; no diagnostic offset is retained. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at offset 260,672: a resolved dispatch destination can reach the indexed load without a fresh bounds guard. This precise local result is not the hosted `Unknown` projection. |
| `neovim` `dynsym:2543` | `BR X0` at `0x875dc` (function offset 1,948). `LDRH` at `0x875d0` reads 120 signed 16-bit entries `[0,119]` from `0x3b72b0`, scaled by four and based at `ADR 0x875e0`; the locked bytes decode to 29 in-function destinations. The index is byte-loaded from `[X3,W4,SXTW]`; `CMP #0x77` and `B.LS` admit the in-range path. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at offset 554,460: the out-of-range `B.LS` path can reach the indexed load without a proven branch, return, or revalidated guard. | Same classification and offset 554,460; candidate remains unpublished. |
| `nginx` `dynsym:1073` | `BR X3` at `0x25634` (function offset 244). `LDRH` at `0x25628` reads 56 signed 16-bit entries `[0,55]` from `0xd89e8`, scaled by four and based at `ADR 0x25638`; the locked bytes decode to 12 destinations in `main`. The index is a byte at `[X19+1]`, reduced by `0x3f`, and checked against `0x37`; the out-of-range handler calls its error path then branches away from the indexed load. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at offset 153,140. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at offset 153,140: a resolved dispatch destination can reach the indexed load without a fresh bounds guard; candidate remains unpublished. |

The test-project build completed with zero warnings/errors. The direct-invocation harness passed 20/20 jump-table facts, including the prior dispatch, bounds-guard, producer-dominance, backedge, and call-target facts, plus regressions for X30 overwrite/call routes, ordinary and conditional end fallthrough, an external owned branch after X30 is set to the indexed-load address, both entry-prefix X30 exit shapes, the external-tail call case, and a final BL to an in-function loop. Before the prefix-walk fix, both new prefix facts reached their expected red assertion because analysis reported the unsafe fixture complete; after the fix, both fail closed before publication. In a counterfactual build with only the final-call continuation marker removed, the harness ran 19/20: only the loop-target regression failed, at its `analysis.IsComplete` assertion, confirming that it isolates the marker. Restoring the marker returned the harness to 20/20. No separate public-workflow test isolates `HasCallOrClobberOnPath`: the earlier entry-provenance, dispatch-route, and base-dominance walks reject the same relevant clobbered-X30 exits before this helper runs. The existing prefix-RET and prefix-external-branch workflow facts are the strongest available publication regressions; the helper's code comment records that ordering and its independent exit-aware obligation. The focused VSTest run of the three prefix/call facts in the previous round aborted because vstest did not connect to the testhost after 90 seconds; a prior focused attempt also aborted after 120 seconds, and earlier full/focused attempts timed out after 90 and 240 seconds. The harness invocation is direct regression execution, not a passing VSTest run.

Fresh local CLI replays of the locked ELF members after the shared CFG-exit propagation change verified their source hashes against the hosted rows. Apache2 exited 4 with no candidate and `IndirectTargetUnresolved` at 260,672 because a resolved destination can reach the load without a fresh guard; nginx exited 4 with no candidate and the same classification at 153,140 for that guard failure; neovim exited 4 with no candidate and `IndirectTargetUnresolved` at 554,460 because the out-of-range B.LS fallthrough reaches the indexed load before an explicit branch, return, or revalidated guard. All three reports have `output.published=false`, each expected output file is absent, and the helper change did not change these local outcomes.

Run #48439680256 evaluated code/PR head `927bf35`; its real-sample matrix and CI quality gate succeeded, and managed tests passed after the FIFO-flake rerun. This confirms commit `0935d00` on that head. Hosted run #48450635664 completed successfully at code/PR head `9630112`: real-sample-matrix, managed-tests, and the CI quality gate passed, with artifacts bound to that SHA; the director-verified summary was 18 passing / 24 skipped with no rerun. This confirms the call-target extension in `26ea809`. Hosted run #48459205407 completed successfully at code/PR head `584ada6`: real-sample-matrix, managed-tests, and the CI quality gate passed, with a director-verified summary of 18 passed / 24 skipped. It confirms the operand-specific `RET Xn` fail-closed change in `3627a3c`. Hosted run #48467640742 completed successfully at code/PR head `6ab9dc5`: real-sample-matrix, managed-tests, and the CI quality gate passed, with a director-verified summary of 18 passed / 24 skipped. It confirms the X30-value and bounded-fallthrough changes in `d4d11bd`. Hosted run [#48477332570](https://github.com/SMlc666/urprotect/actions/runs/48477332570) completed successfully at code/PR head `853eefb`, with the real-sample matrix, managed tests, and CI quality gate passing (18 passed / 24 skipped); it confirms commit `227b0e6`'s external-branch LR and missing-call-continuation checks. Hosted run [#48487358297](https://github.com/SMlc666/urprotect/actions/runs/48487358297) completed successfully at code/PR head `c8ae262`, with the real-sample matrix, managed tests, and CI quality gate passing (18 passed / 24 skipped); it confirms the entry-prefix and base-dominance X30 propagation in `c1787de`. Hosted run [#48493967394](https://github.com/SMlc666/urprotect/actions/runs/48493967394) completed successfully at code/PR head `d4da65e`, with the real-sample matrix, managed tests, and CI quality gate passing (18 passed / 24 skipped); it confirms `f163cef`'s producer hazard walk exit-awareness update. Run #48424666886 at code/evidence head `a424d30` remains the source of the 14/20 totals and hosted row classifications. This docs-only commit is the PR head; CI on it confirms documentation only, not a new evidence run. Runs #48332112597 at `9ebc3ac` and #48311229433 at `b2d5fca` are historical. Nightly and release remain open.

## Elimination Slice 8 — BLR target provenance

**Historical pre-review PR-tier confirmation.** The director-verified
run-named artifact for [#48567233394](https://github.com/SMlc666/urprotect/actions/runs/48567233394)
is bound to code/evidence head `c5c51ba`. It passed with 18 passed / 24
skipped and recorded 14 validated positives / 20 rejections among the 34
selected rows. Its six Slice 8 classifications matched local CLI replays at
that same code head. Run [#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at `a424d30` remains the historical source of the original 14/20 baseline.
Run #48567233394 is historical evidence for the pre-review implementation.

**Prior hosted evidence record (round 2 before run #48691042833).** The director-verified PR-tier artifact for
run [#48652766223](https://github.com/SMlc666/urprotect/actions/runs/48652766223)
is bound to code/evidence head `1821236`; CI is green and the artifact records
14 validated positives / 20 rejections across all 34 selected rows. All six
Slice 8 rows project as `CandidateNeedsValidation` / `IndirectTargetUnresolved`,
matching the locked local CLI outcomes. Run #48644979423 at `85d092e` is the
historical projection-gap record; #48567233394 at `c5c51ba` is historical
pre-review evidence. The original 14/20 baseline remains attributed to run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at `a424d30`.

| Row | Hosted outcome in #48652766223 / `1821236` | Locked local CLI at that round-2 checkpoint |
| --- | --- | --- |
| `aria2` `dynsym:27` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 4,740. | Same classification and offset; no candidate. |
| `cpio` `dynsym:141` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 92,644. | Same classification and offset; no candidate. |
| `gnu-tar` `dynsym:240` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 262,292. | Same classification and offset; no candidate. |
| `git` `dynsym:262` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 2,599,656. | Same classification and offset; no candidate; slot also fails RELRO. |
| `caddy` `dynsym:140` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at `0x4714f8`. | Same classification and offset; no candidate. |
| `git-lfs` `dynsym:83` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at `0x4684a8`. | Same classification and offset; no candidate. |

Run #48652766223 confirmed the producer-outcome projection at code head
`1821236`. At the time, later inventory and publication-boundary changes still
awaited hosted confirmation; run #48691042833 below superseded that status for
code through `66331ea`. The later run #48896046842 at `986bec0`, recorded in
the current Slice 8 status below, supersedes the remaining pending status. This
remains PR-tier evidence only; nightly and release remain open.

The locked local CLI producer reports carry the diagnostic in the selected-
function result. The runner normalizer recognized only the older BLR register-
state message family; the exact closed-entry message did not match that
grammar, and its slash was outside the generic safe-message grammar. The
hosted artifact's normalized product report therefore contains no producer
diagnostic and its end-to-end report fell back to `Unknown`. The runner now
accepts only this exact `IndirectTargetUnresolved` message when the selected-
function error is uniquely bound to the matching top-level `SemanticPlan`
failure, with `success=false` and unpublished output. It retains a fixed safe
summary and the producer offset. Malformed, conflicting, or unbound records
remain `Unknown`; the independent checker contract is unchanged.

The six exact rows and hosted outcomes at `c5c51ba` are:

| Row | Source-derived BLR target | Hosted outcome in #48567233394 |
| --- | --- | --- |
| `aria2` `dynsym:27`, X3 at 4,740 | X0 object → vtable load → slot at `+32`; selected-function bytes do not bound the object class or virtual-slot targets. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 4,740. |
| `cpio` `dynsym:141`, X3 at 92,644 | X28 parser state → callback load from malloc-backed descriptor state; no bounded callback set. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 92,644. |
| `gnu-tar` `dynsym:240`, X3 at 262,292 | Its own locked bytes show X28 parser state → callback load; no bounded callback set. | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 262,292. |
| `git` `dynsym:262`, X2 at 2,599,656 | RELATIVE slot `0x3a13f0` points to `0x27a360`, an executable FDE start. | `PassUnsupported` / `ProtectionUnsupportedInstruction` at 2,599,704, the bounded-end `__stack_chk_fail@plt` call. |
| `caddy` `dynsym:140`, X2 at `0x4714f8` | ADRP/ADD forms Go pclntab entry `runtime.rt0_go` at `0x46e090`. | `CandidateNeedsValidation` / `FunctionAnalysisIncomplete` at `0x47150c`. |
| `git-lfs` `dynsym:83`, X2 at `0x4684a8` | ADRP/ADD forms Go pclntab entry `runtime.rt0_go` at `0x465050`. | `CandidateNeedsValidation` / `FunctionAnalysisIncomplete` at `0x4684bc`. |

**First formal-review fixes present at hosted code/evidence head `1821236`.**

1. A RELATIVE slot can represent a constant function pointer only when its
   file-backed slot is covered by PT_GNU_RELRO, which the dynamic loader makes
   read-only after relocation under the documented glibc semantics. The
   positive fixture now places the slot in PT_GNU_RELRO; the writable-slot
   regression rejects it. In the locked Git ELF, PT_GNU_RELRO spans
   `[0x38c7e0, 0x390000)`, while its slot `0x3a13f0` is outside that range.
   Git's previous owner claim is therefore not accepted under the new rule.
2. W-register arithmetic zero-extends into Xn. The analysis now discards
   64-bit ELF-address provenance after 32-bit arithmetic; the regression uses
   `ADRP Xn; ADD Wn,Wn,#imm; BLR Xn` and rejects the untruncated-owner claim.
3. Go ABIInternal has no AAPCS callee-saved X19–X29. Go-owned callees, and
   callees with unknown ABI, now invalidate those register facts across calls.
   A Go pclntab-backed fixture verifies an X19 owner fact cannot survive a Go
   BLR.
4. A BLR target proof requires source-digest-bound closed-entry evidence for
   the exact selected extent. A HostContext-specific production inventory is
   now available; exact symbol/FDE and relocation evidence alone still cannot
   establish that inventory for the six generic locked rows, which remain
   fail-closed. The exact route checks and publication-boundary revalidation
   added after this hosted code head are recorded in the round-2 addendum below.
5. Go pclntab parsing requires ARM64 quantum 4 and 4-byte-aligned text start,
   function entries, and function ranges. The positive fixture now uses
   quantum 4; regressions reject quantum 1 and misaligned start, entry, and
   range-end metadata.

After these stricter proofs, all six fresh Release CLI runs of the exact locked
ELF members exit 4 with `CandidateNeedsValidation` /
`IndirectTargetUnresolved` at the selected BLR, no candidate file, and
`output.published=false`: `aria2` at 4,740; `cpio` at 92,644; `gnu-tar` at
262,292; `git` at 2,599,656; `caddy` at `0x4714f8`; and `git-lfs` at
`0x4684a8`. The common blocker is the missing production closed-entry
inventory. Git also independently fails the RELRO requirement. None of these
six rows is a validated positive under the stricter proof. The three callback
or virtual-dispatch target sets remain unresolved engineering debt, not proven
impossible; `child.general-ownership` remains open and no full-code scan or
selector broadening was introduced.

Verification: all six archives and extracted ELF members were fetched again
and matched their locked archive and source SHA-256 values. The Release CLI
build succeeded with zero warnings/errors. The test project build succeeded
with zero warnings/errors; a direct harness invoked 34 focused regression test
bodies with 34 passes, including RELRO coverage, W arithmetic, Go-call
clobbers, closed-entry, host-context workflow fail-closed behavior, and
pclntab alignment. A normal filtered VSTest invocation timed out after 90
seconds without returning results; it is not counted as a pass. The six CLI
runs published no candidate. These x86_64-host replays are static CLI
observations and do not execute the AArch64 target behavior.

**PR #61 formal re-review round 2 (local fix; hosted matrix confirmation
pending).** The review report found three remaining P1 soundness gaps. Commit
`f74697e` added the route regressions before the implementation. The fixes are
checkpointed as `5c3aea1` and `151461d`.

1. **Closed-entry route inventory.** The inventory rejects every external
   direct `B`, conditional `B`, or `BL` whose target is any byte in the selected
   extent, including its entry. A selected direct call into its own extent is
   also rejected because recursive re-entry is not represented by the ordinary
   call fallthrough CFG; internal direct branches remain modeled by that CFG.
   The executable instruction immediately before the selected entry is checked
   for fallthrough; if it can continue into the entry, inventory fails. A call
   whose continuation is within the selected extent is an instruction in that
   selected extent and is handled by its selected CFG. Indirect branches in
   selected or non-selected code are not accepted as unbounded entry routes;
   selected BLR calls are handled by the per-call proof plus publication-time
   inventory rederivation. Non-default `RET Xn` targets are rejected; only the
   ordinary default/`RET X30` form is accepted as an ABI return. `SVC` anywhere
   in the executable image is rejected because a signal frame can restore PC
   and registers. In-range dynamic/section `R_AARCH64_IRELATIVE` resolver
   addends and defined GNU IFUNC resolver symbol values are rejected. Unwind
   entry routes are excluded either when no unwind table is present or when
   present metadata provides one exact selected FDE and no LSDA, personality
   augmentation, ARM exidx/extab, or FDE augmentation. Advertised-but-missing,
   malformed, duplicate, inconsistent, or unsupported unwind records fail
   closed. The bounded proof does not claim general child ownership or scan
   beyond file-backed executable loads.
2. **Executable-byte coverage.** Runtime execute permission comes from program
   headers, so the inventory now decodes every aligned four-byte word in every
   file-backed `PF_X PT_LOAD`, including words in sections without
   `SHF_EXECINSTR`. Undecodable words, overlapping/misaligned/over-bound loads,
   and executable memory tails without file-backed bytes fail closed. A
   regression puts a live direct branch in an allocated, non-executable-flag
   section inside a `PF_X` segment and requires rejection; the fixture first
   proves its unmodified inventory is accepted. The CFI fixture build was also
   changed so unwind metadata maps in a separate R segment from RX text.
3. **Publication-boundary rederivation.** Before Native Image publication,
   rehydration scans every selected source instruction in its retained emit
   regions, checks every BLR (except a separately and fully revalidated TLSDESC
   call), resolves the exact snapshot function range and source symbols, and
   independently asks the production provider to derive the closed-entry
   inventory from source bytes. Source digest/range and all matching symbol
   alias identities must agree. Missing or inconsistent evidence stops
   publication. Production-default regressions cover dynamic-import,
   HostContext callback, in-image, and static function-pointer claim paths,
   including omitted-owner snapshots; these rehydration tests do not inject a
   test inventory provider.

The round-2 Release CLI rechecked all six exact locked rows after verifying
archive and extracted-member hashes against policy. Each exits 4 with
`CandidateNeedsValidation` / `IndirectTargetUnresolved`, and no candidate is
published: `aria2` `dynsym:27` at 4,740; `cpio` `dynsym:141` at 92,644;
`gnu-tar` `dynsym:240` at 262,292; `git` `dynsym:262` at 2,599,656; `caddy`
`dynsym:140` at `0x4714f8`; and `git-lfs` `dynsym:83` at `0x4684a8`. Git's
RELATIVE slot `0x3a13f0` also remains outside PT_GNU_RELRO. These are local
producer classifications only and match the hosted classifications at run
the hosted result at run #48652766223 / code head `1821236`; they are not new behavior-validation
evidence. The managed test assembly and Release CLI build with zero warnings
and errors, the direct focused regression harness passed 23/23 methods at that checkpoint, the
architecture-boundary self-test passes, the AArch64 encoding checks pass 3/3,
and the cross-built CFI fixture shows separate R, RX, and R loads. The host is
x86_64, so native AArch64 behavior was not run locally. Run #48691042833 at code
head `66331ea` supersedes #48652766223 as the hosted confirmation for round 2.
At that historical checkpoint, the round-3 changes after `66331ea` still
needed a fresh hosted matrix run; the later run #48896046842 at code/evidence
head `986bec0`, recorded below, supersedes that pending status. Nightly and
release remain open.

**PR #61 workflow regression follow-up (historical failure and correction record).**
Run [#48600158950](https://github.com/SMlc666/urprotect/actions/runs/48600158950)
at code head `20af83e` passed the real-sample matrix with the 14/20 row totals
unchanged, but `managed-tests` and `protection-and-tls` failed. The dynamic-import
and static-function-pointer BLR proof paths share the Slice 8 single-entry hole:
the provenance analysis seeds the selected function at instruction zero, while
the production owner provider at that code head could not prove that direct
branches or unwind landing pads do not enter the selected extent after the
producer. Both paths retained the source-digest-bound closed-entry requirement
and failed closed. Workflow tests then injected a test-only inventory provider
that scanned each complete executable section, rejected unresolved external
indirect transfers and direct edges into the selected interior, rejected unwind
metadata it could not enumerate, and bound the inventory to the source digest.
The static fixture's original unselected observer contains an unbounded
`BLR X0`; its raw inventory is explicitly tested to reject, and only the
workflow test variant replaces that observer instruction with `NOP` before
attesting its bounded source. Round 2 adds production-default rederivation at
the Native Image publication boundary; see the current local fix record above.

The TLS failure is related to the same broad generic-BLR gate but is a distinct
contract path, not a closed-entry exception: a fully marker-validated TLSDESC
resolver call has exact ordered relocation identity and is not a generic
function-owner BLR. Only calls with the complete TLSDESC marker are excluded
from generic call-owner analysis; ordinary BLRs still require closed-entry
evidence. The TLS regression now proves call ownership and reaches its intended
layout rejection. Tampered dynamic-import and static-function-pointer owner
records continue to assert that no Native Image is published. Local verification
built the test project with zero warnings/errors and directly invoked 55 focused
test cases with 55 passes. VSTest itself failed to connect to its testhost after
90 seconds and is not counted as passing. Run #48652766223 at code/evidence
head `1821236` is green and confirms the workflow/CFI fixes present at that
head. Run #48691042833 at `66331ea` later confirmed the round-2 inventory and
publication-boundary changes, with the 14/20 matrix result and projected Slice
8 outcomes recorded above. At this historical checkpoint, the round-3 changes
after `66331ea` still needed a fresh hosted matrix run. That pending status was
superseded by current hosted run #48896046842 at code/evidence head `986bec0`,
recorded in the Slice 8 status below; it reports 14 validated positives / 20
rejections and the six precise Slice 8 producer outcomes.

**PR #61 follow-up on CFI and architecture boundaries (run #48621908649 at
code head `20d3735`; fixes through code head `1821236` are hosted-confirmed).** The managed
architecture check identified two direct dependencies in
`SemanticStaticFunctionPointerCallContract`: `UnwindMetadata` and
`Application.Protection`. The fix is `ea10a88`: the Application-owned
`GenericRehydrationEngine` now composes the `IAarch64UnwindFdeOwnerEvidenceProvider`
and `IAarch64IndirectCallFunctionOwnerEvidenceProvider` implementations and
passes both through the AArch64-owned interfaces. No architecture rule or
checker was changed. The production architecture check and Release build pass.

The `protection-and-tls` log retains `producer.json` with
`success=false`, `firstFailureStage=protected-image-producer`, and
`IndirectTargetUnresolved` at the CFI callback BLR (offset 572): the generic
closed-entry gate correctly rejected symbol/FDE/relocation evidence without an
incoming-edge inventory. The checked-in CFI fixture can provide one: local
AArch64 cross-compilation confirms its selected function is exactly one
64-byte `.text` extent (`0x20c..0x24c`) with one matching FDE, `zR` CIE
augmentation, empty FDE augmentation, and no LSDA section. The CFI linker now
places metadata in R loads and `.text` in an RX load. The bounded source-image
scanner attaches inventory only to the exact HostContext entry after decoding
every word in every file-backed `PF_X PT_LOAD`, checking direct-edge targets
and relocations, rejecting unbounded transfers and nonlocal entry routes, and
requiring unwind records to exclude landing-pad targets. The context remains
bound to the source digest. Unknown or unsupported inputs leave the closed-entry
proof unavailable and the producer fail-closed. This is not a symbol/FDE-only
exception and does not make the generic owner provider claim closure for the
six Slice 8 rows.

Locally, the CFI `protect-image` producer and the following `rehydrate-image`
command both succeed on the cross-compiled AArch64 fixture with no diagnostics;
the pre-fix CLI replay exited 4 with the retained closed-entry diagnostic at
offset 572. The CFI native execution script reports
`environment-unavailable: CFI requires AArch64` on this x86_64 host, so the
native unwind/handoff oracle was not run locally. The test assembly builds with
zero warnings/errors. Focused VSTest cannot connect to the testhost after the
configured 180-second loopback wait and provides no suite result; an out-of-tree
direct-method invoker independently ran the two new CFI inventory regressions
and the updated HostContext producer test (3/3 passed at that point). The full
native HostContext handoff was not run locally because this host is x86_64 and
the check requires AArch64. The later green hosted run #48896046842 at
code/evidence head `986bec0` supersedes the pending hosted status for this
implementation; the current Slice 8 hosted record is below.

**PR #61 CFI malformed-metadata negative correction (run #48636229704 at code
head `72035f7`; its pending status at that point was superseded by run
#48691042833 at `66331ea`).** The run
confirms the architecture check and positive CFI lane, but the evidence checker
fails the malformed-metadata negative: the retained `producer.stdout` and
`stage.json` contain `IndirectTargetUnresolved` at the callback BLR instead of
`UnwindMetadataMalformed`. The negative does reach the producer: it copies the
valid fixture and changes the initial `.eh_frame` record length to `0xffff`.
`HostContextClosedEntryInventory` parsed that section, then discarded the
parser's error when it returned no inventory; the generic closed-entry failure
therefore replaced the precise malformed-metadata diagnosis. The checker was
right to reject the artifact.

The correction retains the parser's `UnwindMetadataMalformed` diagnostic in
the HostContext proof context, bound to the exact source digest and entry
symbol, and carries that diagnostic through function analysis to the producer
stage. Unsupported or incomplete inventories still fail closed with the
closed-entry diagnostic; no checker assertion or malformed-negative
expectation was relaxed. The malformed-record-length workflow regression now
asserts `UnwindMetadataMalformed` and no publication. The separate malformed
CIE augmentation regression also asserts the parser diagnosis. Locally, the
exact hosted negative source exits 4 with `UnwindMetadataMalformed` and no
artifact publication; four focused CFI methods pass through the direct-method
harness, `tests.test_cfi_evidence` passes 27 tests, the Release test assembly
builds with zero warnings/errors, and the architecture check passes. The
run-named artifact's retained positive tree also passes both CFI and
rehydration checkers after a local exact-source producer/stage replay replaces
the malformed-negative records and the local root manifest is reclosed. This
hybrid replay confirms checker/producer agreement but is not hosted evidence.
The full CFI handoff script was unavailable locally on this x86_64 host because
it requires native AArch64. At this historical checkpoint, hosted confirmation
for both CFI evidence checks was still pending; green hosted run #48896046842
at code/evidence head `986bec0` supersedes that pending status. The current
hosted record is in the Slice 8 section below.

## Plan End State

The measurement scale is 100 complete per-project report rows: 100 checker-validated reports, 0 silently excluded rows, and 0 rows remaining. This is not a target of 100 successful transformations. The ratified measurement-release gate establishes complete, checker-valid measurement with terminal selected outcomes; it does not itself establish production eligibility. Under the decided policy, automatic production eligibility is based on positive observations, and terminal rejections remain debt unless resolved to validated positives or supported by evidence of fundamental theoretical impossibility. Function-level eligible, attempted, candidate, rejection, validation, and transformation counts are measured from the locked inputs and remain empirical. No numeric minimum for positives or stratum coverage is set by this plan.

## PR #58 hosted snapshot and Node.js lock refresh

**Final refreshed-binary PR-tier evidence:** hosted run [#48087701714](https://github.com/SMlc666/urprotect/actions/runs/48087701714), bound to code/evidence head `bfaf0db`, records six validated positives (`gnu-bash`, `python`, `postgresql`, `wget`, `zip`, and `gdb`) and 28 terminal rejections across all 34 selected functions. The run-named artifact replays through the independent evidence gate with all 100 project rows and layers passing. Node.js baseline and outer-wrapper both record `accepted-and-runs`. Its selected Bionic function `dynsym:6681` (`main`) remains rejected at candidate generation with producer outcome `InvalidInput` / `UnwindMetadataMalformed` at offset `20,016,920`; no candidate was published. This is PR-tier evidence only: nightly and release remain open, and the Bionic lock remains unqualified (`runtimeEvidence=false`, `compatibilityStatus=not-established`).

**Historical pre-refresh snapshot:** the run-named artifact for hosted run [#47981487618](https://github.com/SMlc666/urprotect/actions/runs/47981487618), bound to code/evidence head `500a007` before this refresh, records six validated positive function outcomes: `gnu-bash`, `python`, `postgresql`, `wget`, `zip`, and `gdb`. `zip` and `gdb` were new positives at that head. That snapshot has 27 terminal rejections among the 33 function rows it could execute; the Bionic `nodejs` function row did not execute because source acquisition still referenced the removed 26.4.0-1 archive. Its retained static, baseline, and outer-wrapper outcomes are `environment-unavailable`, so it is not evidence for the refreshed binary. The bounded-CFG no-return blocker is eliminated as a category. `ffmpeg`, `perl`, and `traceroute` fail at candidate publication in the `RELATIVE` / `GLOB_DAT` relocation-owner family. These are PR-tier results only; nightly and release remain open.

The user-approved Node.js lock refresh replaces the removed Termux archive with `nodejs_26.14.0_aarch64.deb` from the locked `mirror.iscas.ac.cn` Termux main pool. The downloaded archive is 10,598,752 bytes with SHA-256 `04d8939b6fc4ff3d7c42d46c9700a214813e51e1385451eb2d52725bf269618c`; the extracted ELF SHA-256 is `c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37`. The exact `.dynsym` identity is index `6681`, name `main`, address `0x249a278`, size 8. The lock, source registry provenance, candidate provenance, closure digest, policy, and frozen test identities now bind those values. The lock remains metadata-only: `runtimeEvidence=false`, `compatibilityStatus=not-established`.

The rebuilt Release CLI `validate` succeeded on the refreshed ELF with no diagnostics, re-establishing the static result locally. `urprotect protect --function-id dynsym:6681 --pass control-flow-flattening` selected and transformed `main` in its internal plan but exited 4 at `SemanticPlan` with `InvalidInput` / `UnwindMetadataMalformed`: `.eh_frame_hdr` contains bytes outside its declared FDE table at file offset `20,016,920`. The report contains 13,965 `UnwindMetadataUnsupported` warnings and this single Error; it reports `success=false` and `output.published=false`. There is no candidate or validated positive.

Hosted run [#48051287790](https://github.com/SMlc666/urprotect/actions/runs/48051287790), at head `927253a`, acquired the refreshed Node.js archive and passed static validation. Both Bionic baseline and outer-wrapper target invocations failed in the linker before application startup and exited 1 with empty stdout; the retained loader diagnostic is `CANNOT LINK EXECUTABLE: library "libicui18n.so.79" not found`. The wrapper pack step itself passed. The new Node.js ELF has `DT_NEEDED` entries for `libicui18n.so.79` and `libicuuc.so.79`, while this run's closure still pinned `libicu` 78.3. This identifies a stale closure package pin, not a demonstrated inability of Node.js 26.14.0 to run in the Bionic image. The function-protection report separately retained candidate-stage `CandidateUnavailable` / `Unknown` / `ProducerOutcomeUnavailable`; the local CLI's `UnwindMetadataMalformed` finding remains a separate function-row blocker.

The Bionic lock now pins the exact Termux `libicu_79.1_aarch64.deb`: package metadata reports `Depends: libc++`, size 10,312,036, and SHA-256 `83c980a010e957738e3567127801d66a1b9bd7e404a4fda98788048ee57d606c`. The archive's `libicui18n.so.79` and `libicuuc.so.79` SONAMEs match the Node.js `DT_NEEDED`; the package also supplies `libicudata.so.79` for ICU's transitive dependency, and its `libc++` dependency is present in the locked base image. All package bytes were checked against the current Termux Packages index. The lock digest in `runtime-closures.json` and the independent `EXPECTED_PACKAGES` anchor are updated together. At this checkpoint, baseline and outer-wrapper review was `pending-hosted-rerun`; round 8 below records the subsequent PR-tier runtime pass. This x86_64 host has no Docker runtime, so it cannot execute the native Bionic target locally; local verification is limited to the exact archive metadata, package contents/SONAMEs, lock validation, and tests. Bionic qualification remains `not-established` / `runtimeEvidence=false`.

### PR #58 round 7 — complete Node.js loader-closure refresh

Run [#48059085142](https://github.com/SMlc666/urprotect/actions/runs/48059085142) at code/evidence head `d078ebb` recorded the post-ICU closure runtime failure before the libc++ 30 overlay. The retained baseline and outer target statuses are both 1 (`runtime-failure`), with empty stdout. Baseline stderr is exactly 374 bytes and outer stderr is 290 bytes. Both contain the linker diagnostic `cannot locate symbol "_ZNSt6__ndk113__hash_memoryEPKvm"`; the baseline references `/data/data/com.termux/files/usr/bin/node`, and the outer invocation references `/memfd:urprotect-payload (deleted)`. Package setup exited 0 and outer wrapper packing passed. This was a missing runtime symbol, not an ICU SONAME failure or an environment-unavailable row.

The retained `readelf.txt` and a freshly downloaded copy of the hash-bound Node.js 26.14.0 archive agree on ELF SHA-256 `c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37`. Its 12 direct `DT_NEEDED` entries are `libz.so.1`, `libcares.so`, `libsqlite3.so`, `libffi.so`, `libcrypto.so.3`, `libssl.so.3`, `libicui18n.so.79`, `libicuuc.so.79`, `libc.so`, `libm.so`, `libdl.so`, and `libc++_shared.so`. The GNU version-needs section requires `LIBFFI_BASE_8.0` and `LIBFFI_CLOSURE_8.0` from `libffi.so`; `OPENSSL_3.0.0`, `.3.2.0`, `.3.4.0`, and `.3.5.0` from `libcrypto.so.3`; `OPENSSL_3.0.0` and `.3.2.0` from `libssl.so.3`; `LIBC` and `LIBC_N` from `libc.so`; and `LIBC` from each of `libm.so` and `libdl.so`. All 12 names map to either the immutable Bionic image, an exact base package, or a locked archive. The current base OpenSSL 3.6.3, libffi 3.8.0, and zlib 1.3.2 pins cover the recorded direct SONAME/version needs; no evidence supports changing those base-image pins.

The linker failure identifies the libc++ base package as stale for this Node binary: the image inventory contains libc++ 29, while the undefined symbol is present in the dynamic symbol table of Termux libc++ 30. The round-7 Termux mirror index no longer listed the then-pinned c-ares 1.34.8, libsqlite 3.53.4, or npm 11.20.0 archives; requests for those three old archive URLs returned HTTP 404. That captured AArch64 `Packages.gz` index was 737,617 bytes, SHA-256 `0ec4e20104bdf9b54ae413c7a609acf4de10c30d3f08a9d183fe2ba1ac77bde3`. The round-7 lock snapshot recorded these archive replacements:

| Package | Previous pin | Round-7 archive pin | Bytes | SHA-256 |
|---|---|---|---:|---|
| `libc++` | image inventory 29 | 30 overlay | 341,604 | `53d0b84a7ba7459024257cb94d5b136fe13ef858567f65a8064b35950799f2ca` |
| `c-ares` | 1.34.8 | 1.34.9 | 200,208 | `623d84855e176f3f2a415d24c0e1d2f529356f4b5439bb3313e6d7ff0da4585c` |
| `libsqlite` | 3.53.4 | 3.54.1-2 (historical; later rotated out of CF pool) | 679,588 | `3f6368dbaa1faf4d6edf2844f6312d5eea25ebf1aea5912bd5cf622f7cb0083c` |
| `npm` | 11.20.0 | 12.2.3 | 2,072,908 | `b867b6d931c1e6e44e3d038332dd85a0cb7b181690bc82b7f63b5f91e2b95e17` |

The libc++ 30 archive is extracted as a data-only overlay of the exact base `libc++` 29 package; the immutable image identity and base inventory remain unchanged. ICU 79.1 and Node.js 26.14.0 already matched the current index and remain pinned. Lock schema 2 records the mirror-index digest, every direct SONAME provider, all six version-needs groups, and the libc++ override evidence. A new bounded runner preflight checks `readelf -dW` and `readelf -VW` output against that lock before the Bionic target is invoked. The dependency review also followed package ELF dependencies: c-ares resolves to libc; libsqlite resolves through zlib, libc, libm, and libdl; ICU's `libicui18n` resolves through `libicuuc` and `libicudata`, with libc, libm, libc++, and libdl supplied by the locked package set or image; and libc++ resolves through libc, libm, and libdl. The direct Node.js dependency validator rejects any DT_NEEDED SONAME without a locked image/package provider and rejects version-needs changes. The combined lock, runner, manifest, runtime-closure, retained-evidence, and E2E suites passed 232/232. The exact downloaded Node ELF and the retained hosted `readelf.txt` both passed the dependency validator. Registry validation passed for 100 identities, runtime-closure validation passed for 100 identities / 3 runtime families, the Bionic lock validator passed, and `git diff --check` passed. Native target execution remains unavailable on this x86_64/no-Docker workspace. At this snapshot, a fresh hosted native run was still required; round 8 below records the subsequent PR-tier result. Bionic qualification remains `not-established` / `runtimeEvidence=false`.

### PR #58 round 8 — retain the Node.js producer result after noisy diagnostics

Hosted run [#48070954614](https://github.com/SMlc666/urprotect/actions/runs/48070954614), bound to code/evidence head `b7de5c6`, confirms that the refreshed Node.js 26.14.0 closure now passes both runtime layers: baseline and outer-wrapper each exited 0, printed `v26.14.0` (9 bytes), and the runner recorded `behaviorEquivalent=true`. This closes the PR-tier runtime rerun only; nightly and release remain open, `runtimeEvidence=false`, and Bionic compatibility remains `not-established`.

The same artifact's function-protection row for locked `dynsym:6681` (`main`) still fails at candidate generation. Its producer replay records status 125, non-empty stdout, and empty stderr, but only the stream hashes are retained; a valid producer JSON report was unavailable to the normalizer, so projection fell back to `Unknown` / `ProducerOutcomeUnavailable` and the gate correctly rejected it against the reviewed outcome. This is not Bionic isolation, container execution, or a target resource-limit result: the candidate `dotnet urprotect protect` command runs through the local row runner. The row runner's `_bounded_process` had a 1 MiB per-stream capture limit and returns status 125 when that limit is exceeded, killing the process. UrProtect's product exit codes are 0, 2, 3, 4, 5, and 10; candidate CLI output renders every warning before it atomically writes `--json` output. Thus the output-capture sentinel terminated the verbose producer before its classification report was available. The uploaded artifact retains only the SHA-256, not the capture byte count or marker; the exit-code mapping and product exit-code set establish the output-limit cause for this producer invocation.

The candidate subprocess now has a separate 16 MiB output bound, equal to the producer JSON report bound; other subprocesses keep the existing 1 MiB cap, and output over the new hard bound still terminates fail-closed. The replay retains a digest of the complete bounded stdout/stderr, while the temporary raw streams remain outside the upload. Regression coverage sends more than 1 MiB through the bounded producer process, verifies it exits with its actual product status, preserves the report, and confirms the Node.js E2E projection preserves `InvalidInput` / `UnwindMetadataMalformed` at offset `20,016,920`; a separate regression confirms output above 16 MiB still stops with the output-limit sentinel. Local suites passed: producer E2E 35/35, protection evidence 43/43, retained real-sample evidence 49/49, and the updated Bionic runtime-lock test 1/1. Registry validation passed for 100 identities, runtime-closure validation passed for 100 identities / 3 runtime families, protection-policy validation passed, Python compilation passed, and `git diff --check` passed. `dotnet` is unavailable in this workspace, so no local CLI replay of the ARM64 binary was possible. The `InvalidInput` / `UnwindMetadataMalformed` outcome remains the reviewed local producer result; it has not been replaced by the broken hosted projection. At this local checkpoint, that hosted classification was still pending; run #48087701714 at code/evidence head `bfaf0db` later retained `InvalidInput` / `UnwindMetadataMalformed` at offset `20,016,920` with the candidate gate passing. The row remains rejected; no transformed-function acceptance is claimed.

### PR #58 round 9 — align the Bionic gate with the refreshed binary

Hosted run [#48080107831](https://github.com/SMlc666/urprotect/actions/runs/48080107831) retains the Node.js 26.14.0 candidate producer's exit status 4 and a sanitized `producerOutcome` of `InvalidInput` / `UnwindMetadataMalformed` at offset `20,016,920`; no candidate was published. The generic stage `firstFailure` is `CandidateUnavailable` because candidate generation did not publish an artifact, while the separate producer outcome carries the unique product diagnostic. The normalizer already enforces the semantic-plan failure shape and exactly one safe top-level Error; ambiguous, malformed, or unsafe diagnostics remain `Unknown` / `ProducerOutcomeUnavailable`.

The hosted gate failed because `NODEJS_BIONIC_CANDIDATE_FAILURE` still expected offset `19,702,912` from the removed 26.4.0-1 binary. The checker constant and current-binary fixtures now use `20,016,920`; the regression includes producer exit 4, retained stderr digest, no candidate, generic stage failure, and the specific producer outcome, and also confirms the old offset is rejected. Local suites passed: producer E2E 35/35, protection evidence 43/43, and retained real-sample evidence 49/49. The fixed checker replayed the retained run #48080107831 tree successfully: 100 projects and all layers passed. Protection-policy validation passed, runtime-closure validation passed for 100 identities / 3 runtime families, Python compilation passed, and `git diff --check` passed. The subsequent run #48087701714, recorded above, accepted the current-binary outcome. No transformed-function acceptance is claimed; nightly/release remain open and Bionic remains unqualified.

### PR #58 formal-review corrections (2026-12-09)

Schema-v4 unwind-summary validators now validate every record field and bounded range, reject all overlaps before hashing any summary range, and hash disjoint ranges through `memoryview` slices. The independent checker now records bounded supervisor statuses 124, 125, and 127 as `unavailable` with the exact supervisor status; the end-to-end stage is `environment-unavailable` and selected-function validation remains `not-run`, distinct from a completed evidence rejection. These outcomes remain non-passing and fail closed. Local verification passed: range and rehydration suites 122/122, compact rehydration 1/1, shared jump-table 28/28, external-provider 5 run (2 skipped), CFI 27/27, protection E2E 36/36, protection evidence 44/44, and aggregate real-sample gate 49/49. The final PR-tier evidence snapshot remains run #48087701714 at code/evidence head `bfaf0db`, as recorded above.

### PR #60 user-approved libsqlite archive refresh (PR-tier runtime confirmed)

The previous libsqlite 3.54.1-2 package is historical: the exact filename `pool/main/libs/libsqlite/libsqlite_3.54.1-2_aarch64.deb` is absent from the current Termux CF AArch64 package index, and its CF URL returns 404. Hosted run [#48349192649](https://github.com/SMlc666/urprotect/actions/runs/48349192649), including its rerun, reported Bionic `nodejs` baseline and outer-wrapper as `environment-unavailable` because preflight could not acquire that locked dependency archive. The failure was at archive acquisition, before either Node.js target invocation. Run [#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886), bound to code/evidence head `a424d30`, confirms both layers now report `accepted-and-runs` with the refreshed 3.55.0 archive.

The user-approved lock now pins `libsqlite` 3.55.0 at `pool/main/libs/libsqlite/libsqlite_3.55.0_aarch64.deb`: 691,112 bytes, SHA-256 `0c8374c392f60b43eb61437dae1b30d1a45807960a6b80f356a398b6b722ea3a`. The downloaded `.deb` size and digest match the stanza in current CF `Packages.gz` (745,372 bytes, SHA-256 `34b373c05d7e0a7ad84216fcddb21b8bbe51e0321168e2303afc8deb5d865709`). Package metadata retains `Depends: zlib`. The archive contains `libsqlite3.so -> libsqlite3.so.3.55.0`; the Node.js ELF still has `DT_NEEDED libsqlite3.so`, and its exact ELF SHA-256 remains `c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37`. The Node.js 12 direct `DT_NEEDED` entries and six GNU version-needs groups are unchanged. The new SQLite ELF's transitive `DT_NEEDED` entries (`libz.so.1`, `libm.so`, `libdl.so`, `libc.so`) remain covered by existing locked/base providers; the ELF has no `DT_SONAME` tag, so the `libsqlite3.so` package symlink is the loader-name binding.

The full current-index sweep found c-ares 1.34.9, libc++ 30, libicu 79.1, Node.js 26.14.0, and npm 12.2.3 with exact locked filename, size, and SHA-256 entries; each archive URL returned HTTP 200. The only missing locked filename was the old libsqlite 3.54.1-2 archive; its replacement is indexed and returned HTTP 200. Run #48424666886 confirms the refreshed closure at PR tier; nightly and release remain open. The target Node.js archive and selected function are unchanged: run #48349192649's retained function-protection report has source SHA-256 `c5583b41fc658e14f928d7623fc584c415b95dc0b9a9b7c5fee9f79d81461c37` and the reviewed outcome `InvalidInput` / `UnwindMetadataMalformed` at offset 20,016,920, with no candidate publication. It matches the existing gate expectation; the baseline/outer-wrapper acquisition failure in the earlier run does not conflict with it. The hosted runtime pass does not qualify the Bionic lock (`runtimeEvidence=false`, `compatibilityStatus=not-established`).


## PR #61 confirmation re-review 6 — memory-effect completeness and stack-pointer escape tracking

**Hosted evidence at the confirmation re-review 6 checkpoint.** Run [#48855581996](https://github.com/SMlc666/urprotect/actions/runs/48855581996) was green and PR-clean at code/evidence head `6c760e5`. Its PR-tier artifact recorded 14 validated positives / 20 rejections across the 34 selected rows; all six Slice 8 rows were `CandidateNeedsValidation` / `IndirectTargetUnresolved`, with no candidate. Run [#48868451575](https://github.com/SMlc666/urprotect/actions/runs/48868451575), bound to code/evidence head `b0bd7db`, later confirmed pair-lane correction `9d61c87`; run [#48880649018](https://github.com/SMlc666/urprotect/actions/runs/48880649018) at code/evidence head `4e54397` subsequently confirmed duplicate-destination correction `28cc428`. The current confirmation at that checkpoint was run [#48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842), green and PR-clean at code/evidence head `986bec0` (later superseded by Slice 9 run [#48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014) at `6dc68f7`); it confirms re-review 9 code fix `de2561b` with 14 validated positives / 20 rejections and all six Slice 8 classifications `CandidateNeedsValidation` / `IndirectTargetUnresolved`, matching local outcomes. The original 14/20 baseline remains attributed to run [#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886) at `a424d30`; #48880649018, #48868451575, #48855581996, #48838658504 at `b9aaa68`, #48816010838 at `0268b8b`, #48784099591 at `1c0d14d`, #48742594466 at `ee66049`, #48691042833 at `66331ea`, and #48652766223 at `1821236` are historical hosted records. Nightly and release remain open. This documentation commit becomes the PR head; its CI is documentation confirmation and does not re-verify the matrix.

The fresh Release CLI replay used the locked archives and extracted members after checking their digests against policy. Each row exited 4, published no candidate, and retained the exact source-bound producer result:

| Project / selector | Local CLI outcome after confirmation re-review 6 |
| --- | --- |
| `aria2` `dynsym:27` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 4,740; no candidate. |
| `cpio` `dynsym:141` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 92,644; no candidate. |
| `gnu-tar` `dynsym:240` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 262,292; no candidate. |
| `git` `dynsym:262` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at 2,599,656; no candidate; RELATIVE slot `0x3a13f0` is outside PT_GNU_RELRO. |
| `caddy` `dynsym:140` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at `0x4714f8`; no candidate. |
| `git-lfs` `dynsym:83` | `CandidateNeedsValidation` / `IndirectTargetUnresolved` at `0x4684a8`; no candidate. |

The review fixes are addressed as follows. **(1) X30 route tracking:** `HostContextLinkRegisterRouteInventory` propagates link-register values across image-local CFG edges and selected-call continuations, tracks explicit stack saves/restores, and rejects unknown, selected-interior, or still-selected-call-continuation return routes. Recognized stores invalidate every overlapping tracked slot, unknown aliases clear stack facts, and Go/unknown-ABI calls invalidate X19–X29 address facts. Regressions include `OverlappingStackStoreWidthInvalidatesSavedX30`, `OverlappingStoreThroughStackAliasInvalidatesSavedX30`, `NonOverlappingStackStorePreservesSavedX30`, `StackPairX30SaveUsesSecondElementSlotForReload`, and `UnknownAbiCallCannotPreserveCalleeSavedRegisterProvenance`. **(2) self-recursive BLR:** static-pointer and function-owner paths reject a BLR target equal to the selected function because the provenance CFG does not merge callee-entry state; `RelativeFunctionPointerBlrRejectsSelfRecursionThatTheCfgDoesNotModel` covers this. A GLOB_DAT import whose loader-visible name duplicates a defined export is rejected during analysis and source revalidation; `SameNameDefinedDynamicExportCannotBeProvenAsImportOwner` and `SourceRevalidationRejectsSameNameDefinedDynamicExport` pin both boundaries. **(3) loader lifecycle/resolver entries:** DT_INIT/DT_FINI and preinit/init/fini arrays are checked from dynamic metadata, section metadata, and RELATIVE slot contents; selected targets or unbounded/mutable arrays fail closed. Image-local IRELATIVE relocations and defined GNU IFUNCs invalidate inventory because resolver return values are not modeled. Lifecycle scans have a 1 MiB / 131,072-slot aggregate limit per scan phase and skip exact duplicate `(address,size)` ranges; `LifecycleArrayBudgetDeduplicatesRangesAndCapsAggregateBytesAndSlots` pins duplicate and cap behavior. **(4) publication rederivation:** `HostContextCallbackOwnerValidator` re-runs source X0 field, target, and guard analysis. Common BLR dispatch is exhaustive: exact targets require the static-pointer contract; runtime targets require a source-revalidated HostContext, in-image, or uniquely bound ELF-import contract; TLSDESC is accepted only through its exact validated contract; every other BLR owner binding rejects before Native Image publication. `ProductionDefaultRehydrationRejectsUnownedBlrOnSelectedHelperWhenEntryIsUnselected` exercises production-default tampering. The X30 route walk caps aggregate stack-slot clone/merge/invalidation work at 1,048,576 charged slot operations and at most 4,096 live slots; `StraightLineStackSlotStateWorkExhaustsAggregateInventoryBudget` pins fail-closed behavior on a straight-line path without relying on a merge.

The confirmation re-review 4 fixes close three additional soundness/work gaps. `HostContextLinkRegisterRouteInventory` now uses decoder memory-effect classification, invalidates saved slots when an unknown callee receives a stack-derived pointer, and accepts only exact 64-bit X30 restores; regressions cover CAS, LDADD, SWP, passed-slot calls, LDR W30, and LDP W29/W30. The semantic and source publication scans now include BLRAA, BLRAB, BLRAAZ, and BLRABZ in the indirect-call inventory; because no authenticated-call owner contract exists, those forms fail closed. Decoder/projector cases cover all four encodings, and `RetainedOwnerDispatchRejectsPointerAuthenticatedIndirectCallForms` pins dispatch rejection. Relocation rows are now built once into a shared offset index capped at 262,144 examined dynamic/section rows and reused by loader, lifecycle-array, instruction-relocation, and LR-route lookups; repeated per-instruction table scans are removed. Its regression verifies source enumeration occurs once across 4,096 repeated lookups, ambiguity is rejected, and over-budget input fails closed.

### Entry-route enumeration and disposition

| Route into the selected extent | Disposition | Evidence and boundary |
| --- | --- | --- |
| ELF `e_entry`, dynamic/static function symbols, or symbol aliases | Closed by scan or fail-closed. | `e_entry` inside the extent is rejected. Every function symbol is a route-analysis root; any distinct symbol start inside the selected extent and any second defined non-local dynamic symbol at the exact entry reject the inventory. Only the selected dynamic-symbol row supplies the HostContext ABI seed. |
| Direct `B`, conditional branch, or `BL` from another in-image address, including transfer to the selected entry itself | Closed by scan. | Every word of every file-backed `PF_X PT_LOAD` is decoded. Any direct target from outside the selected extent into any selected byte rejects; a direct call from the selected function back into its own extent rejects. Local non-call CFG edges remain modeled. |
| Fallthrough from the preceding executable instruction into selected entry | Closed by scan. | The preceding word is checked across the full executable load, including section-boundary cases; a possible fallthrough rejects. |
| `BR`, indirect calls (including BLRAA/BLRAB/BLRAAZ/BLRABZ), `RET Xn`, and return gadgets | Closed by fail-closed/source proof. | Every decoded indirect call is inventoried at analysis and publication. Only canonical BLR can use a recognized source-rederived owner contract; authenticated call forms reject. Unselected computed transfers and selected non-call computed transfers reject. Self-target BLR rejects. Non-X30 `RET` rejects. X30 address/continuation state is followed across decoded direct flow and modeled calls; returns with unknown or selected-interior X30 reject, and an external exit is accepted only when X30 is proven external to the selected extent. |
| Returns through saved X30 in a local stack frame | Closed for modeled stack transfers; unknown cases fail closed at the eventual return. | Decoder memory-effect classifications drive stack-slot updates, including CAS/SWP conditional writes and LDADD-style read/modify/write instructions. A call with an escaped stack-derived pointer invalidates saved-slot facts because the callee memory effect is unknown. Only an exact full-width 64-bit X30 reload restores saved provenance; W30 loads/pair loads make it unknown. |
| `DT_INIT`, `DT_FINI`, `DT_PREINIT_ARRAY`, `DT_INIT_ARRAY`, `DT_FINI_ARRAY`, section-backed constructor/destructor arrays, and RELATIVE relocations into arrays | Closed by loader metadata inspection and route roots. | Array extents and slots must be bounded/file-backed and loader-stable; writable arrays require exact PT_GNU_RELRO coverage plus a runtime-loader profile (one PT_INTERP, or an ET_DYN shared object loaded by another image's linker). Static PIE writable RELRO is not stable. Dynamic and section relocation rows are indexed once under a 262,144 examined-row cap; slot lookups do not rescan the tables. RELATIVE destinations are resolved. A selected target, unsupported relocation, duplicate/incomplete tag pair, or unbounded array rejects. Other in-image lifecycle functions become route-analysis roots. |
| IRELATIVE and GNU IFUNC resolver-return pointers | Fail closed. | All image-local IRELATIVE relocations and defined GNU IFUNC symbols invalidate this inventory until the dynamic resolver's returned function pointer is modeled. |
| Relocation-backed data pointers, RELR slots, raw aligned data words, and vtable/function-pointer entries | Closed for image-local consumers; fail closed for selected-range references where resolved. | Relocation targets into the selected extent and raw aligned non-executable-load pointers into its interior reject. A bare exact-entry pointer is not itself execution; any in-image unbounded indirect consumer rejects, while selected BLR consumers require the rederived exact-owner proof. External consumers are outside scope. |
| Personality routines, LSDA landing pads, ARM exidx/extab, exception-return instructions | Fail closed. | CIE augmentation is limited to empty or `zR`, FDE augmentation payload and landing-pad sections reject, and in-image `SVC`, `ERET`, `DRPS`, `HVC`, `SMC`, `BRK`, and `HLT` transfers reject. Exactly one FDE must cover the selected extent. |
| PLT/PLT0 lazy-binding transfers | Fail closed in-image. | PLT stubs are scanned as executable load bytes; an unselected indirect `BR` rejects the inventory. Dynamic-loader code outside this ELF is outside the image scan. |
| TLS descriptor resolver | Source call is revalidated; external resolver is outside image scope. | The in-image TLSDESC sequence remains bound to its exact relocation and source instructions. The dynamic-linker resolver itself is not in the source ELF; a host callback from it back into the selected entry is outside the declared image-local observation scope. |
| `setjmp` buffers, `longjmp`, `setcontext`, or other external context restoration | In-image computed forms fail closed; external implementation is out of scope. | An in-image `BR`/unbounded transfer is rejected. The inventory does not inspect external libc/runtime implementations that restore a saved PC into this image. |
| Signal delivery and signal-return trampolines | In-image exception/sigreturn forms fail closed; external context edits are out of scope. | In-image `SVC` and exception-return instructions reject. Kernel/vDSO signal delivery and an external handler that rewrites saved PC/registers are outside this image-local scan. |
| Calls from external DSOs or host code, including callback re-entry | Outside declared observation scope. | The proof is not a process-wide call graph. It assumes the exact selected HostContext entry's documented ABI, with X0 as its HostContext argument; it does not validate callers that violate that API or external callbacks that re-enter the entry. |

The scope is deliberately image-local. It does not claim `child.general-ownership` closure, arbitrary jump-table ownership, or process-wide absence of external callbacks. A route class not represented by bounded source evidence leaves the proof unavailable; it does not become an implicit safe exit.

Local verification for confirmation re-review 6: the test-project Release build completed with zero warnings/errors. The direct-invocation harness passed 17/17 focused cases, including generated decoder memory-write families, FMOV stack-pointer escape, repeated RELATIVE-owner lookup, and shared owner/inventory relocation indexing. The relative-owner enumeration regression was red before the cache (eight calls re-enumerated both source lists) and now observes each list once. The filtered VSTest build completed, but VSTest could not connect to its testhost within 90 seconds; no suite pass is claimed. All six locked member digests matched policy. Their fresh Release CLI runs each exited 4, published no candidate, and retained `CandidateNeedsValidation` / `IndirectTargetUnresolved`: `aria2` dynsym:27 at 4,740; `cpio` dynsym:141 at 92,644; `gnu-tar` dynsym:240 at 262,292; `git` dynsym:262 at 2,599,656; `caddy` dynsym:140 at 4,658,424; and `git-lfs` dynsym:83 at 4,621,480. Each says the source-digest-bound closed-entry inventory is not established. These x86_64 replays do not execute AArch64 target behavior. Run #48838658504 confirms hosted evidence through code head `b9aaa68`; at the review-6 checkpoint, run #48855581996 was the later hosted confirmation through `6c760e5`, superseded by #48868451575 at `b0bd7db`.

## PR #61 confirmation re-review 7 — generated pair-transfer lane identity

The route inventory now handles every generated-table GPR pair form that the
decoder classifies: STP/LDP W and X offset, pre-index, and post-index forms;
STNP/LDNP W and X offset forms. It preserves both ordered lanes, including
XZR/WZR placeholders, so a zero lane cannot shift the stack-slot identity.
Unknown or malformed pair shapes clear the affected saved-X30 and stack-base
facts rather than falling through to scalar `AccessSize` handling. The exact
forms are enumerated in the regression-test comment against
`A64GeneratedInstructionTable.cs`; non-GPR pair forms remain unclassified and
fail closed.

Regressions `LdnpWithZeroFirstLaneCannotRestoreX30FromFirstSlot`,
`StnpSecondLaneStackBaseSpillSurvivesFirstLaneOverwriteAndInvalidatesAtCall`,
and `StpLdpZeroLanePositionsCannotShiftX30SlotIdentity` were red before the
fix and pass after it. Existing positive coverage
`StackPairX30SaveUsesSecondElementSlotForReload` still passes. The Release test
project build succeeded with zero warnings/errors. A direct-invocation harness
passed these four pair-lane cases; filtered VSTest again failed to connect to
testhost within 90 seconds, so no VSTest suite pass is claimed.

After the fix, all six locked Release CLI replays still exit 4 without
publishing candidates and retain `CandidateNeedsValidation` /
`IndirectTargetUnresolved`: `aria2` dynsym:27 at 4,740; `cpio` dynsym:141 at
92,644; `gnu-tar` dynsym:240 at 262,292; `git` dynsym:262 at 2,599,656;
`caddy` dynsym:140 at 4,658,424; and `git-lfs` dynsym:83 at 4,621,480. At
the review-7 checkpoint, the latest hosted artifact was run #48855581996,
bound to code/evidence head `6c760e5`, and predated pair-lane fix `9d61c87`.
Run #48868451575 at `b0bd7db` later confirmed that fix. The local x86_64
replays do not execute AArch64 target behavior.

## PR #61 confirmation re-review 8 — duplicate pair destinations

The bounded register-provenance transfer now rejects pair loads whose two
destination lanes alias, and does not restore trusted provenance from other
multi-destination loads unless the written destination is unique. The audit
covers modeled LDP/LDNP pair reads, LDPSW's two GPR outputs, and LDXP/LDAXP
read-modify-write outputs; writeback loads whose base aliases a destination
also fail closed. Regression coverage includes duplicate LDP, LDNP, LDPSW,
LDXP, and LDAXP destinations plus LDP/scalar writeback aliases. Four of the
seven review regression cases were red before the fix; RMW pair forms and the
scalar writeback load were already fail-closed.

The Slice 8 hosted PR-tier record at that checkpoint was run
[#48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842),
green and PR-clean at code/evidence head `986bec0` (superseded by Slice 9 run
[#48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014)
at `6dc68f7`). It recorded 14 validated
positives / 20 rejections across 34 selected rows and confirmed re-review 9
code fix `de2561b`. The six Slice 8 rows remain
`CandidateNeedsValidation` / `IndirectTargetUnresolved` with no candidate:
aria2 dynsym:27 at 4,740; cpio dynsym:141 at 92,644; gnu-tar dynsym:240 at
262,292; git dynsym:262 at 2,599,656; caddy dynsym:140 at 0x4714f8; and
git-lfs dynsym:83 at 0x4684a8. The 14/20 baseline remains attributed to run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at code/evidence head `a424d30`; run #48880649018 at `4e54397`, #48868451575
at `b0bd7db`, and #48855581996 at `6c760e5` are historical hosted records.
Nightly and release remain open. This docs-only commit becomes the PR head;
its CI confirms documentation only and does not re-verify the matrix.

Local verification after `28cc428`: the Release test-project build completed
with zero warnings/errors, and the direct-invocation focused harness passed
11/11 cases. `DuplicatePairDestinationsCannotRetainTrustedRegisterProvenance`
covers LDP, LDNP, LDPSW, LDXP, and LDAXP duplicate destinations;
`WritebackLoadCannotAliasItsDataDestination` covers pair and scalar writeback
aliases; the existing positive `StackPairX30SaveUsesSecondElementSlotForReload`
and three review-7 lane regressions remain green. Four of the seven new
review-8 cases were red before the fix. The filtered VSTest host did not
connect within 180 seconds, so no VSTest suite pass is claimed.

The six locked ELF members matched policy hashes before fresh local Release
CLI replays. All six exited 4 without candidate publication and retained
`CandidateNeedsValidation` / `IndirectTargetUnresolved`: aria2 dynsym:27 at
4,740; cpio dynsym:141 at 92,644; gnu-tar dynsym:240 at 262,292; git
dynsym:262 at 2,599,656; caddy dynsym:140 at 4,658,424; and git-lfs dynsym:83
at 4,621,480. These x86_64 runs do not execute AArch64 target behavior.

## PR #61 confirmation re-review 9 — X30 loads and writeback provenance

The inventory now clears X30 stack-base facts when a handled scalar or pair
load restores the independent saved-link value. BL/BLR writes also clear the
prior X30 stack-base value; an unmodeled writeback base is invalidated after
all decoded destinations have been processed, and a writeback data destination
that aliases its base is compared by architectural register identity across
W/X views. Exact supported writeback updates retain only the newly derived
base value and clear stale code-address facts. Regressions
`HandledX30LoadCannotReuseItsOldStackBaseForAnotherLoad`,
`CallLinkRegisterWriteCannotRetainOldStackBaseProvenance`,
`PairWritebackRejectsWViewDestinationAliasingXViewBase`, and
`UnclassifiedScalarWritebackCannotRetainOldStackBaseProvenance` cover these
paths. The call regression was red before the fix: stale X30 provenance let a
post-call load recover a stack spill and reach an external return; it now
rejects. The other three regressions were also red before their corresponding
restore/writeback fixes.

The Slice 8 hosted PR-tier record at that checkpoint was run
[#48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842),
green and PR-clean at code/evidence head `986bec0` (superseded by Slice 9 run
[#48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014)
at `6dc68f7`). It recorded 14 validated
positives / 20 rejections across 34 selected rows; all six Slice 8 rows remained
`CandidateNeedsValidation` / `IndirectTargetUnresolved`, matching local
outcomes, with no candidate.
The original 14/20 baseline remains attributed to run
[#48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886)
at `a424d30`. Run #48880649018 at `4e54397` and #48868451575 at `b0bd7db` are
historical hosted records. Nightly and release remain open. This docs-only
commit becomes the PR head; its CI confirms documentation only and does not
re-verify the matrix.

Local verification: the Release CLI build passed with zero warnings/errors.
A direct-invocation harness passed 10/10 focused checks, including the four
new regressions, the existing positive stack-pair restore, three lane-order
regressions, and two scalar/pair writeback-alias cases. The filtered VSTest
run again failed to connect to its testhost within 90 seconds; no VSTest suite
pass is claimed. The six locked ELF digests matched policy. Fresh Release CLI
replays all exited 4 without candidate publication and retained
`CandidateNeedsValidation` / `IndirectTargetUnresolved`: aria2 dynsym:27 at
4,740; cpio dynsym:141 at 92,644; gnu-tar dynsym:240 at 262,292; git
dynsym:262 at 2,599,656; caddy dynsym:140 at 4,658,424; and git-lfs
dynsym:83 at 4,621,480. These x86_64 runs do not execute AArch64 target
behavior.

## PR #61 CI regression — HostContext callback revalidation scope

Hosted run [#48725987218](https://github.com/SMlc666/urprotect/actions/runs/48725987218), code head `8b733b6`, failed managed tests (13 dynamic-import owner, 4 static-function-pointer owner, 21 shared-jump-table cases), `protection-and-tls`, `musl-container-smoke`, and `bionic-native-arm64`. The common first failure was `HostContextCallbackOwnerValidator` returning `SemanticPlanMalformed` because it required a HostContext-specific closed-entry proof whenever the publication profile was `HostContextEntry`, even when the selected helper did not use the HostContext X0 callback ABI. Retained `urp_entry`/selected-function bytes in the failing protection, musl, and Bionic records had no BLR for the selected jump-table/helper path; the producers completed, then rehydration failed. The Bionic native runtime itself passed. The later artifact/checksum complaints were consequences of that rehydration failure.

This was an over-scoped callback check, not evidence that the fixtures violated the route inventory. Dynamic-import and static-function-pointer BLR proofs do **not** receive an exemption from the round-3 single-entry discipline: the common publication gate still identifies every selected non-TLSDESC BLR's exact source function and requires source-digest-bound closed-entry evidence, and the corresponding owner contracts independently rederive their source claims. The TLSDESC path remains covered by its separate validated contract. The shared-jump-table path is not a BLR callback proof; it continues through its own source-derived jump-table owner validator. The failed managed assertions still reject forged owner evidence and accept valid publication after the callback check is scoped; their tamper expectations were not relaxed.

The callback validator now runs source X0/callback rederivation when a typed HostContext callback claim exists, or when the exact selected `urp_entry` contains a BLR that is not accepted by the complete source-bound TLSDESC validator—even if the retained callback set is empty, so omitted callback claims still reject. An exact marker-validated TLSDESC call is not a HostContext callback: its binding, descriptor ownership, relocation markers, decoded source instructions, and retained snapshot projection are already revalidated by the separate TLSDESC contract. A malformed or mismatched marker receives no bypass. An exact selected entry with no applicable BLR or an unrelated helper selected under the HostContext loader profile does not require callback inventory. Undecodable exact-entry bytes fail closed. The publication-boundary validator uses the same source-bound function-owner evidence provider as the common BLR gate. This leaves dynamic-import, static-function-pointer, and jump-table validators active and independent.

Local verification for the prior scope change: Release build passed with 0 warnings/errors. A direct invocation harness passed 41/41 affected cases: the HostContext scope/omission regressions plus HostContext tamper coverage, all 13 previously failing dynamic-import cases, all 4 static-function-pointer cases, and all 21 shared-jump-table cases. The standard VSTest host could not connect to its testhost, including for one filtered test; no VSTest-suite pass is claimed. In run #48735300773 the musl and Bionic lanes pass; managed-tests has only the previously identified FIFO flake for director rerun.

### PR #61 CI follow-up — TLSDESC HostContext-entry rehydration

Hosted run [#48735300773](https://github.com/SMlc666/urprotect/actions/runs/48735300773), code head `b0a2fd9`, did not emit `native-image.bin` for `tlsdesc.host-context-entry.glibc.current-thread`. Its retained `stage.json` shows the protected-image producer passed and completed; the retained rehydration record failed with `SemanticPlanMalformed: HostContext callback claims require a source-derived closed-entry HostContext proof context.` The failure was in callback applicability, not the closed-entry route inventory, X30 tracking, lifecycle inventory, alias checks, or producer. The selected source entry contains the marker-bound TLSDESC resolver BLR and has no HostContext callback claim.

The applicability scan had treated every decoded BLR as a possible HostContext callback. It now excludes only a BLR accepted by the same complete `IsValidatedTlsDescCall` source/snapshot check already used by the common publication gate. That validator binds the unique TLSDESC relocation and descriptor owner, validates the ordered static relocation markers, re-decodes and re-projects source instructions, and compares them with the retained snapshot. A changed or ambiguous BLR still enters callback revalidation and receives no general BLR exemption. Regression `HostContextCallbackApplicabilitySkipsOnlyTheValidatedTlsDescBlr` pins the exact valid fixture and a source-mutated BLR X2 case; it failed with the prior unconditional BLR rule and passes with the narrow predicate.

Local verification: Release test-project and direct-regression-runner builds passed with zero warnings/errors; the focused regression plus two existing TLSDESC integration methods passed by direct invocation. Replaying the retained run inputs through the rebuilt CLI produced a passed rehydration record and a 131,480-byte Native Image. The architecture-boundary check passed. This x86_64 host did not execute the AArch64 HostContext image. Hosted run [#48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842) at code/evidence head `986bec0` was the Slice 8 confirmation at that checkpoint (later superseded by Slice 9 run [#48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014) at `6dc68f7`); this documentation commit's CI verifies documentation and does not re-verify the matrix.

### Elimination slice 9 — terminal BL inventory before implementation (ced1f1e)

The policy archive and member digests matched on local replay. Each exact control-flow-flattening request failed with ProtectionUnsupportedInstruction at the last word, “The direct call does not have one in-function fallthrough successor.” The BL destinations are PLT stubs for a zero-addend JUMP_SLOT for __stack_chk_fail@GLIBC_2.17. A disassembler label alone cannot authorize this edge.

| Project | dynsym and reviewed identity | VA + size (hex) | BL VA → PLT VA | Diagnostic file offset |
|---|---|---|---|---|
| gawk | 316 error | 4667e0 + d0 | 4668ac → 4057e0 | 420012 |
| graphviz | 46 main | 1340 + 2e4 | 1620 → 1300 | 5664 |
| irssi | 483 main | 20600 + 558 | 20b54 → 1eda0 | 133972 |
| tig | 197 warn | f120 + f0 | f20c → c290 | 61964 |
| lua | 107 lua_pushfstring@@LUA_5.4 | 9d34 + d0 | 9e00 → 6ee0 | 40448 |

| Walk or entry route | Disposition and acceptance boundary |
|---|---|
| protect, protect-image, service Plan and PlanWithExternalProvider, normal and HostContext profiles, all selectors and pass combinations | Covered through PlanCore → SelectedFunctionProtectionPlanner. Validate-only observations grant no emission authority. |
| FunctionAnalysis block starts, target validation and successor construction | Covered. Preserve BL call edge and nullable continuation at exact end. Ordinary sequential, taken/untaken conditional and returning call edges require real local successors. No synthesized next word. |
| Planner terminal selection, FunctionProtectionCodeEmitter.HasClosedBoundedControlFlow and block emission | Gap. Reconcile source, exact end, edge pair, decoded target and nonempty proof through shared checks, including functions with an ordinary RET elsewhere. Stable direct encoding remains mandatory. |
| NonReturningCallEvidenceProvider target recursion and reachable block worklist | Gap. Share BL shape and exact import proof, including uniqueness before contract filtering. Preserve depth, count, cycle, STT_FUNC/FDE extent, return and reachable successor checks. |
| Slice 4 external B, recursive tail edge, local B and RET | Covered by separate tail owner and target proof or local block checks. A tail transfer alone cannot prove a caller terminal. |
| Jump-table unsigned guards, out-of-range continuation, unexpected entry and CanReachOnlyAfterRechecking | Separate proof. Audit local BL targets and missing continuations alongside direct/conditional entry into CMP, conditional, intervening instructions and load. No exemption for unknown calls. |
| Jump-table graph, base dominance, reachability, call/clobber, fresh guard and X30 walks | Covered by conservative unresolved edges, local call target plus continuation, call invalidation, function entry and dispatch target seeds. Keep indirect BR, alternate table targets, out-of-range re-entry and unknown exits fail-closed. |
| BLR successor/predecessor graph, merged ownership, TLSLD/TLSDESC, static pointers, dynamic imports and callbacks | Separate returning-call proofs. Audit local BL entry bypassing producer state. No terminal BLR authority. |
| HostContextClosedEntryInventory and HostContextLinkRegisterRouteInventory | Out of scope for relaxation. Preserve direct branches/calls, fallthrough, entry aliases, lifecycle, pointer/relocation routes and LR return tracking. No global scan or child.general-ownership closure. |
| Independent GenericRehydrationEngine publication, both profiles and provider path | Gap. Start from selected source extents even if retained claims disappear. Re-decode terminal BL, re-prove owner and compare retained semantics before publication. |

Ordered checkpoints are inventory with five locked failures, test-first proof and publication checks with isolated negative controls, then locked replay, full checks and documentation. Keep each later blocker explicit. Only behavior evidence can promote candidates.

#### Slice 9 local results at code head `ce9e1d9`

All five exact selectors passed the terminal BL check. The import contract adds only `__stack_chk_fail@GLIBC_2.17` from `libc.so.6`. The binding requires an undefined global default-visible function, unique version need and provider, canonical ADRP/LDR/ADD/BR stub, and one writable file-backed zero-addend JUMP_SLOT. Competing writes to the slot or stub, including partial overlaps, fail closed. The policy, symbol extents and version annotation for Lua are unchanged.

The pre-implementation inventory above records the original gaps. Their dispositions after implementation are as follows.

- **Covered across producer paths.** Planner, recursive no-return walk, bounded closure and both emission modes check the decoded BL, its call edge and its exact continuation. Only the final word can have a null continuation. A RET or external B in another block grants no exemption. The FDE/STT_FUNC recursion budgets and separate external B owner checks remain in effect.
- **Covered for local guard entry.** A BL to the conditional, any intervening producer or the indexed load bypasses the comparison. The guard inventory rejects it even before the dispatch walk. The out-of-range walk considers the local callee and returning continuation, rejects missing continuations and unknown callees, and permits a fresh comparison. The B.LS default prefix cannot skip a call. The existing dispatch graph still follows table destinations, default and back edges, invalidates flags/index and tracks X30. The BLR predecessor and provenance walks include local BL targets with unknown incoming facts. TLS and runtime BLRs retain their returning-call requirements. General indirect entry ownership and `child.general-ownership` remain open.
- **Covered at independent publication.** Both profiles use the selected source regions to rediscover terminal calls. A fresh provider rederives the proof. The instruction projection, CALL26 fixup, function and instruction map, zero-based template and final placed call must agree. Re-encoded tamper cases replace the source owner with an updated digest, edit the template or original fixup encoding, remove the exact extent, or omit the instruction alone or with the fixup. No new snapshot format or whole-code scan is required.
- **Additional bounded unwind work discovered on replay.** At gawk, tig and Lua's last word the four-byte block and instruction maps coincide. The CFI lookup accepts exactly those two matching ranges within the FDE and its output, leaving general ambiguous lookups unchanged. Irssi's advance from `0x20968` to `0x20a5c` grew from 244 to 296 bytes (61 to 74 code-alignment units). With no CFI effects, a compact advance may widen to `DW_CFA_advance_loc1` using one decoded trailing `DW_CFA_nop`. An interior NOP, zero operand or insufficient padding cannot fund a wider encoding. The record length stays fixed.

| Project | Layer and local oracle | Local replay and hosted status (`#48914386014` at `6dc68f7`) |
|---|---|---|
| gawk | Native image, BL `0x4d0314` → `0x4057e0`, slot `0x4c04d0` | Hosted `validatedPassed=1` (`behavioral-oracle` passed, status `0`, equal streams); local post-fix native SHA-256 matches hosted `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` |
| graphviz | Semantic plan, PLT slot `0x200b8` | Hosted `CandidateUnavailable` / `status=rejected` with `producerOutcome` `Unknown` / `ProducerOutcomeUnavailable`. Locally `IndirectTargetUnresolved` for `GLOB_DAT` objects `Agdirected` (130976 / `0x1ffa0`), `GvExitOnUsage` (131016 / `0x1ffc8`), `MemTest` (131024 / `0x1ffd0`) because each lacks the required non-global `DT_VERSYM` and exact `DT_VERNEED` provider/version (local-only diagnostics; open object-owner gap). |
| irssi | Native image, BL `0x130914` → `0x1eda0`, slot `0x11ef98` | Hosted `validatedPassed=1` (`behavioral-oracle` passed, status `0`, equal streams); local post-fix native SHA-256 matches hosted `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` |
| tig | Native image, BL `0xd0334` → `0xc290`, slot `0xb22b8` | Hosted `validatedPassed=1` (`behavioral-oracle` passed, status `0`, equal streams); local post-fix native SHA-256 matches hosted `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` |
| lua | Native image, BL `0x60324` → `0x6ee0`, slot `0x50178` | Hosted candidate/protected-image/rehydration passed (same native SHA-256 `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696`), `validatedFailed=1` with `BehaviorValidationFailed` at `baseline-target-behavior` (`behavioral-oracle.json` reports equal stdout/stderr streams and `baselineStatus=1`, `targetStatus=1`; a stream mismatch is unsupported) |

Local verification used matching archive and member digests, Release `protect`, `protect-image` and a separate `rehydrate-image` invocation for each emitted artifact. The four native hashes and artifact hashes matched their records. Independent instruction decoding confirmed the targets above. GNU readelf confirmed the selected FDE lengths and ordered non-location unwind rules. Release solution build passed with zero warnings/errors. The xUnit assembly runner passed 1,026 tests with zero skips after the VSTest host connection timed out. Architecture self-test, PR registry and runtime closure checks passed.

The current hosted PR-tier evidence of record is director-verified [run #48914386014](https://github.com/SMlc666/urprotect/actions/runs/48914386014) at `6dc68f7` (green CI and CLEAN PR status). Summing `validatedPassed` across the 100 function reports gives **18 validated positives / 16 rejections** among the 34 selected rows: **gawk, irssi, tig, and perl** are added as validated positives (`perl` passed `behavioral-oracle` with status `0` and equal streams), with none of the prior 14 positives lost. Keep **14 validated positives / 20 rejections** as historical at [run #48896046842](https://github.com/SMlc666/urprotect/actions/runs/48896046842) (`986bec0`) and the original baseline at [run #48424666886](https://github.com/SMlc666/urprotect/actions/runs/48424666886) (`a424d30`). Nightly, release, and automatic support promotion remain open, and the post-`6dc68f7` PR #62 round-1 fixes (`H1`, `H2`, `M1`, `M2`) verified locally await a fresh hosted CI run.

#### PR #62 formal review follow-up — inventory and acceptance

At `6dc68f7`, address H1, H2, M1, M2, then M3. Reproduce each independently before changing its guard. Retain the five policy identities, existing recursion limits, and the distinction between managed publication and hosted behavior.

| Decision | Scope and required result |
|---|---|
| Ordinary reachability versus recursive no-return | FunctionAnalysis follows syntactic continuations and skips call edges. It permits trailing alignment padding, resolves contiguous move-wide BR suffixes and enumerates resolved dispatch destinations. None proves a local callee cannot restore LR. H1 must reject recursive local BL for both exact STT_FUNC and FDE paths, including an epilogue past a terminal call. |
| Selected versus unselected entry | Stable emission excludes targets in any selection. The selected semantic map also rejects local calls. Neither protects an unselected recursive body. Direct entry into a producer suffix invalidates the corresponding proof. BLR predecessor merging must discard continuation facts on local call entry. Ordinary BR ends that graph, so general indirect-entry ownership remains open. |
| PLT and version owners | TLS resolver discovery and terminal imports share canonical stub recognition. H2 must separate the approved write from the executable stub, including both aligned halves. M1 must check normalized need and definition indices, raw aliases and the auxiliary ELF hash. |
| Artifact and native publication | The zero-based encoder and logical map are distinct producers. ProtectionPlan and ProtectedImageCommandWorkflow publish the artifact. FunctionProtectionWorkflow publishes final bytes after ExecuteFinal. RehydrationCommandWorkflow handles native publication and failure records. Independently check source owners, retained projection, fixup presence, template, physical map, FDE edits, materialized native layout and placed BL before downstream pointer, provider and profile checks. |
| CFI and behavior | M2 must contain ordinary, coincident and exact-end transitions before selecting compact width or consuming decoded padding. Preserve record length and effect boundaries. M3 must separate the five local replays from the hosted behavior oracle and retain historical run attribution. |

#### PR #62 round 5 — loader-effective relocation writers and `DT_RELACOUNT`

**Scope:** Close the remaining high ownership-proof finding at `0b96ee0` on
`feat/bl-no-fallthrough`. Keep the public APIs and snapshot formats unchanged.
The shared gate is `TlsStructuralAdapter.HasExclusiveRelocationOwnership`,
used for terminal PLT imports, `__tls_get_addr` PLT calls, and TLSDESC
descriptor ownership.

**Loader-effective writer inventory (complete for this proof):**

1. `DT_RELA` / `DT_RELASZ` / `DT_RELAENT` selects the ordinary bounded RELA
   table. The parser/guard require a unique complete mapped tuple and reconcile
   its declared row count with parsed rows.
2. `DT_RELACOUNT` independently selects a prefix of that `DT_RELA` table for
   glibc's relative-relocation handler. The prefix handler writes a 64-bit word
   at every row's `r_offset` without first requiring `R_AARCH64_RELATIVE`;
   therefore even an `R_AARCH64_NONE` row can write. The current proof does not
   account for this tag. Validate that it is unique, no larger than the bounded
   `DT_RELA` row count, and that every selected row is `R_AARCH64_RELATIVE`;
   otherwise reject the ownership proof. This preserves valid relative-prefix
   inputs such as the existing locked terminal-import fixture.
3. `DT_JMPREL` / `DT_PLTRELSZ` / `DT_PLTREL` selects the separate PLT table.
   The supported tuple is bounded RELA; its rows are still scanned by type.
4. `DT_RELR` / `DT_RELRSZ` / `DT_RELRENT` selects compact relative writes.
   The proof validates unique complete metadata, derives slots from exact mapped
   table bytes, and checks every expanded 64-bit target. Android RELR tags are
   rejected by the ownership proof.
5. Android packed `DT_ANDROID_REL` / `DT_ANDROID_RELA` tables are parsed as
   metadata but rejected by the proof because their encoded writer set is not
   modeled.
6. RELA row handlers write according to relocation kind: `RELATIVE`,
   `GLOB_DAT`, `JUMP_SLOT`, and `IRELATIVE` write 8 bytes; `TLSDESC` owns a
   16-byte descriptor; `COPY` uses the referenced dynamic symbol's `st_size`;
   known instruction relocations use their modeled 4-byte/8-byte width; unknown
   or zero-width rows fail closed. `NONE` is skipped as a no-write row only
   after the unmodeled `DT_RELACOUNT` prefix is excluded.

The glibc behavior is described in [`do-rel.h`](https://codebrowser.dev/glibc/glibc/elf/do-rel.h.html),
the [dynamic relocation table setup](https://codebrowser.dev/glibc/glibc/elf/dynamic-link.h.html),
and the [AArch64 relative handler](https://codebrowser.dev/glibc/glibc/sysdeps/aarch64/dl-machine.h.html).

**Implementation and acceptance:**

- [x] Add isolated NONE-prefix, duplicate-count, and overlarge-count cases.
      The malformed sources must parse successfully, then fail the owner proof,
      protection planning, and rehydration without a Native Image. Exercise all
      three shared-proof entry paths: terminal imports, dynamic TLS PLT calls,
      and TLSDESC descriptors; retain a valid relative-prefix positive control.
- [x] Run the three focused ownership workflow methods and confirm their new
      cases fail for the missing ownership rejection before changing production
      code.
- [x] Validate `DT_RELACOUNT` at the shared dynamic-table proof boundary.
      Reject duplicate tags, values exceeding the bounded RELA row count, and
      any counted row whose type is not `R_AARCH64_RELATIVE`. Keep the parser's
      bounded table read and normal valid-prefix behavior intact.
- [x] Rerun the three focused ownership methods and Release builds. Direct
      invocation passed all 93 cases across the three methods; test-project and
      CLI Release builds completed with zero warnings or errors. The filtered
      VSTest attempts could not connect to testhost within 90 seconds, so no
      conventional VSTest suite pass is claimed.
- [x] Replay the five locked rows locally (`gawk`, `graphviz`, `irssi`, `tig`,
      `lua`) and bind each run to its policy-locked archive/member digests.
- [x] Record actual local outcomes separately from the existing hosted behavior
      record. This round does not promote or revise row support claims.

**Round 5 local verification (2026-12-12):** Release CLI `protect` and
`protect-image` runs used the locked Debian archives and selected members; all
five archive and member SHA-256 values matched `fixtures/real-samples/protection-policy.json`.
The four emitted Protected Images were separately rehydrated with the role's
source/request/producer bindings and the Release Core build digest. Candidate
and Native Image hashes for gawk, irssi, tig and lua match their preceding local
records. Graphviz stays a local rejection at `IndirectTargetUnresolved` for
`Agdirected`, `GvExitOnUsage`, and `MemTest`; no candidate or Protected Image
was published, so rehydration was not run for that row.

| Locked row | `protect` | Protected Image | Separate rehydration Native Image |
|---|---|---|---|
| gawk `dynsym:316` | passed; `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; `d0ae8cb926ace5608e1573cd5f2ec2c7824540f4f69f60f2ec75b6d5eed37bc8` | passed; `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` |
| graphviz `dynsym:46` | rejected; `IndirectTargetUnresolved` for the three object imports | failed; no artifact | not run; no artifact |
| irssi `dynsym:483` | passed; `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; `490251bdd8d82df59c4ee82c593188f73f1ee5bb562bb8410d7b1e852642ea95` | passed; `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` |
| tig `dynsym:197` | passed; `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; `9be3a3a540ff9d7b9db019cf718fc9527f7cdb04305b02d3554af094f326bd89` | passed; `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` |
| lua `dynsym:107` | passed; `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; `2e05f365fc0b5dde48ec66b093e3dbb58e6b21dca082d04949b029783b1ae235` | passed; `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` |

These are local managed observations on the current host. The AArch64 targets
were not executed, and the hosted behavior record and support claims are
unchanged.

**Acceptance:** Ownership succeeds only when each loader-selected RELACOUNT
prefix row is a modeled `R_AARCH64_RELATIVE` write; the NONE-prefix regression
is observed red before the fix and green after it; malformed counts fail in all
three planning and rehydration paths without publication; the valid relative
prefix stays accepted; and the five locked local replays and focused checks are
recorded with their actual status.

#### PR #62 round 6 — dynamic-tag uniqueness, PLTGOT header ownership, hosted record, sibling owners

**Scope:** Resolve findings 1–4 from `elim9-rereview5-agy-out.txt` against
`816e2bd` on `feat/bl-no-fallthrough`. Keep public APIs, artifact formats,
historical evidence, and support-promotion boundaries unchanged.

**Implementation and acceptance:**

- [x] Reject duplicate `DT_SYMTAB`, `DT_SYMENT`, `DT_STRTAB`, `DT_STRSZ`,
      `DT_HASH`, `DT_GNU_HASH`, `DT_VERSYM`, `DT_VERNEED`, `DT_VERNEEDNUM`,
      `DT_VERDEF`, and `DT_VERDEFNUM` before any first-match table selection;
      add one regression per tag and verify the duplicate diagnostic before
      changing parser or proof code. The 11 cases were red before the parser
      change and pass after it; bounded version-table and GNU-hash parser
      controls pass as well.
- [x] Treat `DT_PLTGOT` as the complete three-word loader-owned header range
      `[DT_PLTGOT, DT_PLTGOT + 3 * sizeof(ulong))` in PLT-import and TLSDESC
      ownership, descriptor projection, and retained-owner disjointness.
      Regressions cover GOT[1]/GOT[2] aliases and competing RELA/RELR writers
      at GOT[2]. The PLT alias cases and the TLSDESC header-word/competing-
      writer cases were red before the change; afterward the focused PLT and
      TLSDESC matrices passed 3/3, 18/18, and 27/27. Local-dynamic resolver
      writer/stub and existing TLS owner controls passed 19/19.
- [x] Update `README.md` and `fixtures/real-samples/README.md` with the hosted
      PR-tier record attributed to run `#48981502183`, full head SHA
      `816e2bdccc2279421026656c22cf99ec9ef52089`, PR #62, and branch
      `feat/bl-no-fallthrough`; preserve the `6dc68f7`, `986bec0`, and
      `a424d30` historical records and keep hosted observations separate from
      local replays and support claims. Recorded success, 18 successful / 0
      failing / 24 skipped PR checks, 1216/1216 managed tests, and the PR-tier
      100-project/all-layers matrix result. The older 18-positive/16-rejection
      behavior result remains attributed to run `#48914386014` at `6dc68f7`.
- [x] Route `SemanticGlobDatObjectImportOwnerContract` and
      `SemanticRelativeRelocationOwnerContract` through the same bounded,
      width-aware loader-writer ownership check used by TLS/PLT contracts.
      Regressions cover a writer beginning before an approved 8-byte slot.
      Both tests failed before the change and pass afterward; relative-owner
      positive controls passed 2/2, versioned object-import workflow and
      revalidation controls passed, and the eight-row version-ownership matrix
      passed.
- [x] Run the focused parser, PLT/TLSDESC, object-import, and relative-owner
      suites; then replay all five locked rows (`gawk`, `graphviz`, `irssi`,
      `tig`, `lua`) against the policy-locked archive/member digests and record
      actual local outcomes without changing support classifications. The
      focused direct-invocation matrices passed 96/96 cases; Release CLI and
      test-project builds completed with zero warnings or errors.

**Round 6 local verification (2026-12-13):** Each Debian archive and selected
ELF member matched the SHA-256 values in `protection-policy.json`. Release CLI
`protect`, `protect-image`, and separate `rehydrate-image` commands used the
locked symbol-table selectors and control-flow-flattening pass. Candidate and
rehydrated Native Image hashes match for the four rows that produced artifacts.

| Locked row | Archive SHA-256 / member SHA-256 | `protect` | Protected Image | Separate rehydration |
|---|---|---|---|---|
| gawk `dynsym:316` | `38f1cfc73847954dd2a0a94e414472a0d6ea0d1bb0c399d1f6e1948e15ff5880` / `8c1047d2cba2bc915c7c6ae3a1f1bc756c20c8c3d00238759f8353bba6ba2c43` | passed; candidate `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; artifact `7d76394948ca61b029a57414e051e75a0f34d6c478dbd43b63eda28921b9dc57` | passed; Native Image `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` |
| graphviz `dynsym:46` | `74f3147ffdf33c58ee70189b350d6f719c387806aff6c6786c7975bb0b6f91d4` / `da7bcc5d49d04c60337091f3cd4a9279b0455c1dfa1af6763caf42c7678c3512` | rejected; three `IndirectTargetUnresolved` object imports at `0x1ffa0`, `0x1ffc8`, and `0x1ffd0`; no candidate | rejected; same diagnostics; no artifact | not run; no artifact |
| irssi `dynsym:483` | `a9102e9427142472a171e989ea8eb7353d086532580cbc93c369570ec0af6c44` / `13b2602f60066a35318d2dc451250f650970c30309ccdce2b0113e5f8d147db5` | passed; candidate `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; artifact `f1dfddb37a7c78f6534c2c6645ab4fcdd60a1b5f1a698ff083d090cbadc427a1` | passed; Native Image `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` |
| tig `dynsym:197` | `d36b018e87b56f3eb8b0012a101340b36e9550b3f58453c852c1a07318fb6530` / `3eb43ddbeff2694ecfde5bb2f4aaeff3c691639097e921574779971d9aa53321` | passed; candidate `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; artifact `ad713421456b0f283866807d08baaa3bcdfb6614527c863b3c74e0c960779fdc` | passed; Native Image `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` |
| lua `dynsym:107` | `fbcf06f6b3b6c61f7dad18ddbbd1e4c01f96a676554165fd6a96d77683e8381b` / `d87e5457eff445c700882d6c37d5fcd151ed722e4f518523310f2680c28a158f` | passed; candidate `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; artifact `4d961a0f7d422f6293c488e441b0375da7a99f6b23e6177d8407d95ba0487a73` | passed; Native Image `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` |

The Release `UrProtect.Core.dll` digest used as producer/consumer build binding
was `0182078839f663fe8831995acdf2c4ea944a693cb9d24f89aeca835066c6b34c`.
Focused test methods were directly invoked after the filtered VSTest attempt
timed out while connecting to testhost at 90 seconds. These local managed runs
did not execute the AArch64 targets; no behavior or support classification is
claimed or changed.

Run `#48981502183` is a hosted observation at the pre-fix `816e2bd` head and
does not verify this round 6 work. Findings 1–4 are checkpointed in commits
`b8c4cdf`, `022f86b`, `86ef808`, and `1b91286`; the local verification above
applies to those commits and does not promote support claims.

#### Round 6 hosted-regression follow-up — 2026-12-13 (run #48996086741 at `f1b2b3d`)

Hosted run [#48996086741](https://github.com/SMlc666/urprotect/actions/runs/48996086741)
reported two managed failures: the accepted `unrelated-single-relr` row in
`TerminalImportRejectsDuplicateAndPartialRelrAndAndroidRelrMetadata` and the
same row in `TlsDescRejectsDuplicateAndPartialRelrAndAndroidRelrMetadata`.
The `protection-and-tls` runner stopped at its managed TLS semantic gate; its
later missing-matrix and evidence errors followed from that early stop.

These were stale accepted-control fixtures. In the terminal fixture,
`DT_PLTGOT=0x1ffa0`; the old target `0x1ffb0` was GOT[2] in the protected
three-word header. The replacement target `0x1ffd8` is the file-backed
writable `.got` gap after the final PLT slot and before the first `.rela.dyn`
GLOB_DAT slot. The RELR test words moved to post-`DT_NULL` dynamic padding at
`0x1ff90` and `0x1ff98`, clear of the PLTGOT header. In the TLSDESC fixture,
`DT_PLTGOT=0x1030` and old target `0x1040` was also GOT[2]; the accepted
control now targets writable address `0x1050`, after the header end at
`0x1048`. No ownership check or rejecting mutation was relaxed. The
local-dynamic accepted control passed without a fixture change.

The two affected controls were reproduced red before the fixture correction.
Afterward, direct invocation passed all 31 rows in each of the terminal,
TLSDESC, and local-dynamic RELR metadata matrices (93/93 total). Debug and
Release test-project builds succeeded with zero warnings or errors. The exact
Release managed semantic-gate filter was also attempted with VSTest; this
container again timed out connecting to testhost after 90 seconds, so that
filtered VSTest run has no pass result. The affected full theory matrices
provide the local regression result for the reported failures.

The five locked archive/member digest pairs were rechecked against
`protection-policy.json`. Release CLI `protect`, Protected Image production,
and separate `rehydrate-image` replay produced these outcomes:

| Locked row | `protect` | Protected Image | Separate rehydration |
|---|---|---|---|
| gawk `dynsym:316` | passed; candidate `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; artifact `c9962e9cb1b7722cda14541c49dd2cad8dfd0d0b861d3e97e25b2cab585b44af` | passed; Native Image matches candidate |
| graphviz `dynsym:46` | rejected; three `IndirectTargetUnresolved` object imports; no candidate | rejected; no artifact | not run; no artifact |
| irssi `dynsym:483` | passed; candidate `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; artifact `b5b47431f0bd7ad5aeb89607ea9b91ba4baafb77dff5cee2386bac1c5b43ec09` | passed; Native Image matches candidate |
| tig `dynsym:197` | passed; candidate `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; artifact `f951be1ddfea3574e11189a3ce0849bff00ac9633e7fbd40acd0c309d7234787` | passed; Native Image matches candidate |
| lua `dynsym:107` | passed; candidate `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; artifact `1eb1109ed012f9588fa5a5e76bbf5ae2a3ab03c4537492e8899f95ce29472b45` | passed; Native Image matches candidate |

The current Release `UrProtect.Core.dll` binding is
`52c2e5a8ee45901641c1086080e1d5c48c10c99050155d4ee21dc475dbe4fd82`.
These local replays did not execute the AArch64 targets. They do not change
hosted attribution, behavior evidence, or support classifications; the
fixture correction is not present in hosted run #48996086741.

#### Round 6 TLSDESC GOT[2] regression correction — 2026-12-13 (run #49001250985 at `c13275f`)

Hosted run [#49001250985](https://github.com/SMlc666/urprotect/actions/runs/49001250985)
passed managed tests but failed the native `protection-and-tls` lane because
`tlsdesc.host-context-entry.glibc.current-thread` did not publish
`protected-image.bin`. The retained producer report failed at source offset
596 after the guard rejected the TLSDESC resolver slot. The fixture has
`DT_PLTGOT=0x1ffd0`, `DT_TLSDESC_GOT=0x1ffe0` (exactly PLTGOT[2]), and its
16-byte descriptor starts at `0x1ffe8`, immediately after the 24-byte PLTGOT
header. Its source SHA-256 is
`15005cfb08f9780f361496e69d2fbd6f2ab8242ae631d70115508411a75ded37`; the
successful hosted run #48981502183 retained the identical source digest and
passed this row with one transformed function. This identifies the fixture as
valid and the new ownership guard as over-restrictive. The AArch64 ABI reserves
`.got.plt` entries one and two for dynamic-linker use, and the TLSDESC resolver
sequence consumes its resolver slot through the paired GOT metadata
([AArch64 ELF ABI](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst)).

The regression was reproduced red before the code correction:
`TlsDescResolverCannotOverlapDescriptorOrGotSlots` rejected the valid
`resolver-got-is-pltgot-got2` control. The range predicate now permits only the
exact `DT_PLTGOT + 2 * sizeof(ulong)` resolver-slot alias; it still requires the
descriptor and resolver PLT to be pairwise disjoint from the full 24-byte
header, requires the resolver GOT slot to be disjoint from the descriptor and
resolver PLT, rejects GOT[0], GOT[1], and partial aliases, and leaves the full
header in the competing RELA/RELR writer exclusion. The predicate is applied
to both virtual-address and file-offset projections. No relocation-writer or
header exclusion was relaxed.

After the correction, the direct focused managed invocation passed 80/80 cases:
the TLSDESC snapshot/producer flow, the 18-case range matrix, the 27-case
competing-writer/addend matrix, the 31-case duplicate/partial RELR and Android
RELR matrix (including the unrelated-single-RELR accepted control), and the
three PLT-import full-header cases. Debug test-project and Release CLI builds
completed with zero warnings or errors. Replaying the exact failed hosted
Source Image with the Release producer passed and published a Protected Image:
source SHA-256
`15005cfb08f9780f361496e69d2fbd6f2ab8242ae631d70115508411a75ded37`, artifact
SHA-256
`55424bc983495d32dc93f513c74422c1274d742623592ba9b92b49e7afbe4462`, one
transformed function. This is a local producer replay, not a new hosted
observation or AArch64 runtime result.

All five policy-locked archive/member digest pairs were rechecked, and the
Release CLI `protect`, Protected Image, and separate rehydration commands were
replayed with the locked selectors and `outer-execveat` profile:

| Locked row | `protect` candidate | Protected Image | Separate rehydration |
|---|---|---|---|
| gawk `dynsym:316` | passed; `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; `69aca787b1780d23ae9216c1ed1ba060e5aa13f1d028d69972cbe074c83a8a07` | passed; Native Image matches candidate |
| graphviz `dynsym:46` | rejected; three `IndirectTargetUnresolved` object imports; no candidate | rejected; no artifact | not run; no artifact |
| irssi `dynsym:483` | passed; `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; `8906b0388b19361dc1261b197a713c5b3d87509fb46154ac2b1a84c1407408e5` | passed; Native Image matches candidate |
| tig `dynsym:197` | passed; `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; `3a037cbc3dd5726000d806d1b2b9d27fa80af1041bef0a841c67277a521b6196` | passed; Native Image matches candidate |
| lua `dynsym:107` | passed; `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; `b5ac47ee3cc6714dd49d481e4d6858e6adbf1003849d1a86a5c129bbbe10214b` | passed; Native Image matches candidate |

The four accepted locked rows produced candidate and rehydrated Native Image
files with matching SHA-256 values. Graphviz remains an expected local
`IndirectTargetUnresolved` rejection. These x86-64 local replays do not execute
the AArch64 targets, establish runtime behavior, or change support
classifications. Hosted run #49001250985 remains the recorded pre-fix failure;
no push or new hosted run was made for this correction.

#### PR #62 round 7 — complete loader-writer ownership and entry-route closure

**Scope:** Resolve the agy confirmation re-review findings in
`elim9-rereview6-agy-out.txt` against `e1572f2` on
`feat/bl-no-fallthrough`. Keep ownership proofs fail-closed across planning,
semantic revalidation, emission, Protected Image publication, and rehydration.
Enumerate all sibling proof routes before changing implementation.

**Pre-implementation ownership and entry-route inventory (dispositions):**

| Owner/proof | Entry routes and current revalidation boundary | Disposition |
|---|---|---|
| Shared loader-writer proof: `TlsStructuralAdapter.HasExclusiveRelocationOwnership` / `HasExclusiveRelocationWriteRange` | Object-import and RELATIVE source-owner contracts use the range helper; its forbidden-range list omits optional `DT_PLTGOT`. | Derive checked widths for bounded dynamic RELA writers, validate RELR/packed metadata, reserve a uniquely mapped writable 24-byte PLTGOT header when present, and expose a no-writer form for raw slots. The bounded relocation index separately checks width and disjointness across dynamic and section RELA rows. |
| Dynamic `GLOB_DAT` import owner | `Aarch64IndirectCallProofAnalyzer.TryResolveImportOwner` feeds selected indirect-call analysis and non-object `BLR` planning; object imports additionally use `SemanticGlobDatObjectImportOwnerContract`; `SemanticDynamicImportCallContract.ValidateSourceElf` rechecks non-object owners. | Require the shared proof both when creating import evidence and when independently revalidating the source row. Retain stricter object/version policy. |
| External-provider table consumer `GLOB_DAT` | `Aarch64JumpTableResolver.TryProveExternalProviderTableConsumer` builds the `BR` proof and calls `TryResolveImportOwner`; `TryValidateExternalProviderDependency` bounds consumer metadata; `SemanticExternalJumpTablePublicationValidator.ValidateFinalGotOwner` rechecks final consumer output. `SemanticExternalJumpTableProviderReader` separately proves provider table data is relocation-free. | Route proof and final recheck through the same consumer GOT owner check. Retain dependency and provider-table checks; do not weaken the provider reader's relocation-free condition. |
| Same-image `R_AARCH64_RELATIVE` pointer owner | `IndirectCallFunctionOwnerEvidenceProvider.TryResolveRelativeFunctionPointerOwner` is called from analyzer address-reference, call-target, and revalidation paths; `SemanticRelativeRelocationOwnerContract` also runs during planning and generic rehydration. | Apply shared full-width/metadata/RELR/PLTGOT ownership at the direct evidence boundary and retain contract revalidation. |
| Initial-exec TLS GOT (`TLS_TPREL64`) | `TlsStructuralAdapter.ProjectGotEntry` and `ElfLayoutMaterializer.ValidateInitialExecGotEntryPreserved`; planning recognizes TLSIE sequences, while generic rehydration validates carried semantic bindings. | Apply shared ownership at source projection and against both source and output during layout revalidation. |
| Local-dynamic TLS module GOT (`TLS_DTPMOD64`) | `ProjectModuleOwner`; `ValidateLocalDynamicModuleOwnerPreserved` exists but has no caller in `ValidateTlsFixupOutput`. | Apply shared ownership at projection and source/output revalidation, and wire the LD revalidation for every LD materialized fixup. |
| General-dynamic TLS module/symbol GOT pair (`TLS_DTPMOD64` / `TLS_DTPREL64`) | `ProjectGeneralDynamicOwners`; `ValidateDynamicOwnerPairPreserved` checks source/output relocation identity and bytes but not competing writers. | Apply the shared proof independently to both 8-byte owners during projection and source/output revalidation; retain adjacency and pair identity. |
| HostContext relocated pointer slots and raw bytes | `HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer` uses exact-offset `BoundedRelocationOffsetIndex.TryGetUnique`; `HostContextClosedEntryInventory` uses `BoundedRelocationOffsetIndex.TryResolve` for lifecycle-array entries. Both can fall back to raw slot bytes. | Add a width-aware unique-range query for indexed RELA records and run shared exclusive/no-writer checks before resolving a relocation or trusting raw bytes. Preserve bounded indexing and exact target requirements. |
| PLT `JUMP_SLOT` | `TlsStructuralAdapter.HasExclusivePltImportBinding` serves PLT imports and the local-dynamic `__tls_get_addr` resolver; `NonReturningCallEvidenceProvider` uses the same check. | Retain the full-header proof and add isolated GOT[0], GOT[1], and GOT[2] slot/stub regressions. |
| TLSDESC 16-byte descriptor and resolver GOT | `ProjectDescriptorOwner`, `HasExclusiveTlsDescBinding`, snapshot shape validation, source re-projection in `GenericRehydrationEngine`, and output validation in `ElfLayoutMaterializer`; exact `DT_TLSDESC_GOT == DT_PLTGOT + 16` is an intentional ABI alias. | Preserve only this exact alias. Additionally reject it when lazy `DT_JMPREL` `JUMP_SLOT` setup can also initialize GOT[2]; allow no-lazy-PLT and explicit BIND_NOW controls. |

**Implementation and acceptance:**

- [x] Add isolated regressions for each ownership guard and entry route:
      exact and unaligned/spanning RELA writes (including variable-width
      `R_AARCH64_COPY`), exact/partial/unrelated RELR slots, malformed or
      unsupported dynamic relocation metadata, full PLTGOT GOT[0..2]
      overlaps, source revalidation, final external-provider publication,
      raw HostContext slots, lifecycle arrays, each non-TLSDESC TLS GOT family,
      TLSDESC GOT[2] plus lazy JUMP_SLOT, and accepted controls. Keep the
      unrelated-single-RELR and clean TLS writer controls accepted.
- [x] Make each ownership/proof route above call the shared range-aware check
      or its shared no-writer form. The shared range calculation must be used
      by both the bounded relocation index and the loader-writer proof; unknown
      non-NONE relocation widths fail closed. Header-overlap exceptions remain
      limited to the explicitly paired TLSDESC GOT[2] owner.
- [x] Wire local-dynamic module-owner output revalidation and validate source
      and output records for initial-exec and general-dynamic owners.
- [x] Keep the AArch64 lazy PLT/GOT[2] loader-write case out of TLSDESC
      acceptance; add positive controls for a GOT[2] TLSDESC alias with no
      lazy JUMP_SLOT and with an explicit BIND_NOW contract.
- [x] Update `README.md` and `fixtures/real-samples/README.md` to attribute the
      latest hosted PR-tier observation to run `#49007590738`, full head
      `e1572f2cc31fcb46c5b751c852ec6dbf67091aff`, branch
      `feat/bl-no-fallthrough`, and its exact reported checks and managed-test
      count. State that this hosted observation verifies `e1572f2`, not later
      round 7 local commits; preserve historical hosted records and support
      promotion boundaries.
- [x] Run focused managed suites for imports, external-provider proof and
      publication, relative function pointers, HostContext routes/index,
      TLSIE/LD/GD/TLSDESC, and PLT ownership. Then replay the five locked rows
      (`gawk`, `graphviz`, `irssi`, `tig`, `lua`) with policy-verified archive
      and member digests and record actual local results.
- [x] Checkpoint-commit each independently verified fix group on
      `feat/bl-no-fallthrough`; do not push or modify `main`.

**Round 7 implementation and verification:**

- The shared dynamic-RELA proof now computes bounded write widths (including
  `R_AARCH64_COPY` from its dynamic symbol size), rejects unknown non-NONE
  widths, reserves the complete writable/file-backed `DT_PLTGOT` header, and
  checks competing RELA, RELR, and unsupported packed metadata. Its no-writer
  form gates raw pointer bytes. `BoundedRelocationOffsetIndex` now resolves
  whole 8-byte ranges across both dynamic and section RELA rows; section-only
  TLSIE metadata is checked against the same dynamic no-writer proof.
- Non-object `GLOB_DAT`, external-provider consumer publication, relative
  function-pointer evidence, TLSIE/LD/GD owners, source/output layout
  revalidation, and both HostContext raw-pointer routes now use those checks.
  LD output revalidation is called from TLS fixup validation. Rehydration
  reprojects carried TLSIE, TLSLD, and TLSGD owners against the source.
- The round-7 red checks established three failure causes: removing the shared
  GLOB_DAT range check made the PLTGOT-overlap owner resolve; restoring the
  old TLSIE dynamic-only condition made the valid section-owned TPREL64 fixture
  fail projection; bypassing PLT JUMP_SLOT/header overlap made the new TLSDESC
  GOT[2] plus lazy JUMP_SLOT row pass (19/20 TLSDESC alias cases passed, with
  the lazy-writer case failing its expected rejection). With the guards
  restored, the relevant GLOB_DAT, TLSIE/LD/GD, and TLSDESC regressions pass.
- Debug managed-test build and Release CLI build succeeded with zero warnings
  or errors. Focused direct managed invocations passed: external consumer proof
  30/30; final external-provider publication forgery checks 15/15; PLT
  GOT[0..2] reservation 5/5; terminal-import RELR/Android RELR 31/31; TLS
  descriptor range/alias 20/20; TLS descriptor competing-writer/addend 27/27;
  TLS descriptor RELR/Android RELR 31/31; initial-exec/local-dynamic/general-
  dynamic owner flows and PLTGOT/competing-writer regressions; both HostContext
  raw/lifecycle pointer routes; variable-width COPY and unknown-width rejection;
  and relative-owner/RELRO checks. The unrelated-single-RELR control remains
  accepted.
- For the TLS hosted regression at run `#49001250985`, the guard incorrectly
  rejected a legitimate section-owned `R_AARCH64_TLS_TPREL64` GOT owner. That
  fixture is valid: the TPREL64 record is retained in the section TLS facts,
  while the loader writer scan must still find no dynamic writer, RELR/packed
  metadata, or PLTGOT overlap. The static owner now counts as semantic owner
  evidence while the shared no-writer check validates the loader-visible
  range. The transformed initial-exec fixture passes local planning,
  Protected Image production, and rehydration checks. This does not claim a new
  hosted TLS runtime result.
- All five archive and member digests below were rechecked against
  `protection-policy.json`. Local Release CLI `protect`, Protected Image
  production, and separate rehydration used the exact locked selectors and
  `outer-execveat` profile. The four accepted Native Image hashes match their
  candidate hashes; Graphviz remains an expected rejection with no artifact.
  These x86-64 local replays did not execute AArch64 targets or change support
  classifications.

| Locked row | Archive SHA-256 / member SHA-256 | `protect` candidate | Protected Image SHA-256 | Separate rehydration |
|---|---|---|---|---|
| gawk `dynsym:316` | `38f1cfc73847954dd2a0a94e414472a0d6ea0d1bb0c399d1f6e1948e15ff5880` / `8c1047d2cba2bc915c7c6ae3a1f1bc756c20c8c3d00238759f8353bba6ba2c43` | passed; `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; `caf61d19c3d7bdd3037f7addcd9ef4b8b673f68ad32bb7ae943f5c8bd24ced56` | passed; Native Image matches candidate |
| graphviz `dynsym:46` | `74f3147ffdf33c58ee70189b350d6f719c387806aff6c6786c7975bb0b6f91d4` / `da7bcc5d49d04c60337091f3cd4a9279b0455c1dfa1af6763caf42c7678c3512` | rejected; three `IndirectTargetUnresolved` object imports at `0x1ffa0`, `0x1ffc8`, and `0x1ffd0`; no candidate | rejected; no artifact | not run; no artifact |
| irssi `dynsym:483` | `a9102e9427142472a171e989ea8eb7353d086532580cbc93c369570ec0af6c44` / `13b2602f60066a35318d2dc451250f650970c30309ccdce2b0113e5f8d147db5` | passed; `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; `9833a7678e08164ef738361241e5468929ea37642cc1cbacd39a7d61bc430e80` | passed; Native Image matches candidate |
| tig `dynsym:197` | `d36b018e87b56f3eb8b0012a101340b36e9550b3f58453c852c1a07318fb6530` / `3eb43ddbeff2694ecfde5bb2f4aaeff3c691639097e921574779971d9aa53321` | passed; `bd483c01de8a54a0d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; `b2fc042ce347c04712db3fe85fcd1aef0127b3f78b64a3105e71eebd60ebb121` | passed; Native Image matches candidate |
| lua `dynsym:107` | `fbcf06f6b3b6c61f7dad18ddbbd1e4c01f96a676554165fd6a96d77683e8381b` / `d87e5457eff445c700882d6c37d5fcd151ed722e4f518523310f2680c28a158f` | passed; `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; `86737b36994fdfc51d3033351479eace300f0d28f67d631f60bec46fbc0b1f39` | passed; Native Image matches candidate |

At the round 7 checkpoint, the latest hosted observation was run [#49007590738](https://github.com/SMlc666/urprotect/actions/runs/49007590738) at full head `e1572f2cc31fcb46c5b751c852ec6dbf67091aff`, branch `feat/bl-no-fallthrough`, PR `pull_request`, conclusion `success`. It reported 18 successful checks, 0 failing, and 24 skipped; `managed-tests` passed 1236/1236; `protection-and-tls` passed with 60 transformed TLS runtime rows (10 accepted, 15 profile-inapplicable, 35 open, and 0 outer environment-unavailable); and the PR-tier real-sample gate checked 100 projects and all layers. That run verifies `e1572f2` only, not subsequent local commits.

**Follow-up for hosted run #49024295557 — repeated relative-owner enumeration and architecture boundary:**

- Hosted run [#49024295557](https://github.com/SMlc666/urprotect/actions/runs/49024295557) is PR #62 `pull_request`, branch `feat/bl-no-fallthrough`, full head `b02df2805f17982e6907d8560e6a4569b1fee260`, conclusion `failure`. The managed build succeeded, then `managed-tests` passed 1248/1249; `RepeatedRelativeOwnerLookupsEnumerateRelocationTablesOnce` observed 17 dynamic-table enumerations instead of 1. The 8 lookups each reran both the unsupported-metadata count scan and the exclusive-writer scan after the bounded index had already enumerated the source table. `build-and-test` separately failed the architecture check because `Aarch64IndirectCallProofAnalyzer` imported `SemanticPlanning`. `protection-and-tls` passed, and `real-sample-matrix` checked 100 projects and all layers.
- The index now retains the ordered dynamic RELA snapshot and captured dynamic PLT/non-PLT counts from its bounded pass. The shared `StructuralElf` writer proof consumes that snapshot for row-count and `DT_RELACOUNT` prefix validation and for width-aware overlap checks, so repeated queries do not re-enumerate `ElfFile.RelaRelocations`. The repeated-lookup regression includes a valid `DT_RELACOUNT=1` prefix. `TlsStructuralAdapter` delegates to this proof; the AArch64 analyzer uses the lower-layer helper directly, removing the forbidden architecture dependency. The proof still rejects malformed widths, duplicate/overlapping writers, RELR collisions, unsupported relocation metadata, and any collision with the full `DT_PLTGOT` header.
- The hosted test was red before this correction at 17/1 and the hosted architecture checker identified the `Aarch64Semantics -> SemanticPlanning` edge. After the correction, the repeated-lookup test passed 1/1; relative-owner PLTGOT, partial-writer, and RELRO controls passed; `check-architecture-boundaries.py --self-test`, `check-aarch64-encoding-boundary.py`, and the AArch64 encoding boundary tests passed. Debug managed-test and Release CLI builds completed with zero warnings or errors.
- Focused direct managed invocations passed: repeated relative-owner lookup 1/1; relative-owner PLTGOT and partial-writer checks; RELRO controls 2/2; external-provider consumer proof 30/30; final publication forgeries 15/15; PLT GOT[0..2] reservation 5/5; terminal-import RELR/Android RELR 31/31; TLSDESC alias/range 20/20; TLSDESC competing-writer/addend 27/27; TLSDESC RELR/Android RELR 31/31; TLSIE, TLSLD, TLSGD, and TLSDESC workflows; and HostContext raw/lifecycle ownership.
- The five policy-locked archive and member digests were rechecked; local Release CLI `protect`, Protected Image production, and separate rehydration were rerun. Gawk, irssi, tig, and lua passed all three stages, and each Native Image hash matched its candidate hash. Graphviz remained an expected `IndirectTargetUnresolved` rejection with no candidate or Protected Image. These x86-64 local replays do not execute the AArch64 targets or establish runtime behavior. No new hosted run was started and no push was made.

| Locked row | `protect` candidate | Protected Image SHA-256 | Separate rehydration |
|---|---|---|---|
| gawk `dynsym:316` | passed; `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; `60013512aea7186ef0db9b68e9405c0936d87c744ed6d62f2d4d977c448f6038` | passed; Native Image matches candidate |
| graphviz `dynsym:46` | rejected; `IndirectTargetUnresolved`; no candidate | rejected; no artifact | not run; no artifact |
| irssi `dynsym:483` | passed; `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; `8dd08611ddb2b4a7add4d22969527521fb330ab1b01b48c747e4398095b2e7ab` | passed; Native Image matches candidate |
| tig `dynsym:197` | passed; `bd483c01de8a54d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; `b29ed433a2fd96f2af2a6371a2070586d9653ef322bcde25882fb66292b6adb6` | passed; Native Image matches candidate |
| lua `dynsym:107` | passed; `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; `262d6a4bc6552392e7cec52df87f7821b86419bf823f0d47f8a13904e618d8c3` | passed; Native Image matches candidate |

#### PR #62 round 8 — TLSDESC lazy GOT[2] and shared owner-proof closure

**Scope:** Resolve the agy confirmation re-review at `3d58203` in
`elim9-rereview7-agy-out.txt`. Keep loader ownership fail-closed across every
proof, publication, revalidation, and HostContext entry route. Run isolated
regressions before each production guard and checkpoint-commit each verified
fix group.

**Whole sibling ownership/proof and entry-route inventory (before code changes):**

| Proof family | Entry routes and current revalidation boundary | Round-8 disposition |
|---|---|---|
| Shared relocation-width and exclusive-writer proof | `ElfParserUtilities.HasExclusiveRelocationWriteRange` is consumed by non-object `GLOB_DAT`, relative-pointer ownership, and TLSIE/LD/GD; `TlsStructuralAdapter.HasExclusiveRelocationOwnership` duplicates the RELA/RELR/packed-metadata/PLTGOT scan. `BoundedRelocationOffsetIndex.TryGetUniqueForRange` separately derives widths. | Consolidate into one range-based implementation with approved and no-writer forms, forbidden ranges, and optional bounded dynamic snapshots/counts. Unknown non-`NONE` widths and out-of-range arithmetic remain hard failures. |
| Object and non-object dynamic imports | `Aarch64IndirectCallProofAnalyzer.TryResolveImportOwner` feeds indirect-call analysis; `SemanticDynamicImportCallContract` revalidates non-object owners; `SemanticGlobDatObjectImportOwnerContract` enforces stricter object/version rules. | Keep existing provenance/version rules and route both production and revalidation through the same complete 8-byte exclusive proof. |
| External-provider jump-table consumer | `Aarch64JumpTableResolver.TryProveExternalProviderTableConsumer` uses a consumer `GLOB_DAT`; `SemanticExternalJumpTablePublicationValidator` validates final GOT ownership. `SemanticExternalJumpTableProviderReader` separately requires provider table data to be relocation-free. | Preserve provider-table and dependency checks; ensure consumer and published-owner paths share the complete width/metadata/RELR/PLTGOT check. |
| Same-image RELATIVE pointer owner | `IndirectCallFunctionOwnerEvidenceProvider.TryResolveRelativeFunctionPointerOwner` serves analyzer and target-revalidation queries; `SemanticRelativeRelocationOwnerContract` runs during planning and generic rehydration. | Keep the cached bounded snapshot/counts on every repeated lookup; preserve width, RELR, unsupported-metadata, and header checks. |
| TLSIE `TLS_TPREL64` GOT owner | `TlsStructuralAdapter.ProjectGotEntry` supplies sequence planning; `ValidateInitialExecGotEntryPreserved` checks source and output; `GenericRehydrationEngine` reprojects source bindings. | Require exact dynamic-or-section semantic owner identity, 8-byte write width, non-PLT status, aligned virtual and file offsets, and shared exclusive/no-writer proof; keep source and output checks. |
| TLSLD `TLS_DTPMOD64` module owner | `ProjectModuleOwner` feeds function planning and rehydration; `ValidateLocalDynamicModuleOwnerPreserved` checks source/output when called from TLS fixup validation. | Require the expected null-symbol module relocation, non-PLT status, exact 8-byte width, aligned virtual/file offsets, and shared exclusive proof at projection and revalidation. |
| TLSGD `TLS_DTPMOD64` / `TLS_DTPREL64` pair | `ProjectGeneralDynamicOwners` feeds planning and rehydration; `ValidateDynamicOwnerPreserved` checks each source/output writer and adjacency. | Match full relocation-symbol identity, reject PLT rows and non-8-byte facts, require virtual/file alignment, adjacency, and shared exclusive proof on both words. |
| PLT `JUMP_SLOT` ownership | `HasExclusivePltImportBinding` serves ordinary imports, `__tls_get_addr`, and non-returning-call proof; PLTGOT GOT[0..2] are loader-owned. | Preserve full 24-byte header reservation and positive PLT/import controls; feed the same shared proof. |
| TLSDESC descriptor, resolver stub, and resolver GOT | `ProjectDescriptorOwner` / `HasExclusiveTlsDescBinding` validates source; `GenericRehydrationEngine` reprojects the source; `ElfLayoutMaterializer.ValidateTlsDescriptorOwnerPreserved` currently preserves ranges and bytes without re-running the exclusive proof. `DT_TLSDESC_GOT == DT_PLTGOT+16` intentionally aliases GOT[2]. | Reject the exact GOT[2] alias when a validated lazy `DT_JMPREL` table has any `JUMP_SLOT`; accept only no-lazy-PLT or one of the three explicit BIND_NOW signals. Reproject and prove the final output owner. Test GOT[3] as the separate lazy slot so overlap cannot mask the guard. |
| HostContext relocated pointer and raw slot | `HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer` and `TryReadLifecycleArrayPointer` use the bounded index, then resolve relative or raw bytes. | Pass the index snapshot/counts to all shared owner/no-writer checks; keep complete 8-byte overlap and PLTGOT checks for both routes. |
| HostContext executable mutation and instruction entry | `HostContextClosedEntryInventory.HasUnmodeledLoaderMutationOrInterposition` tests relocation start points against executable segments; `HasRelocationAt` asks `HasAny(address)` for a 4-byte instruction. | Intersect full loader write ranges with executable segments; fail closed on unknown width; use `[instruction, instruction+4)` and reject width/partial overlap. |
| Dynamic relocation metadata and RELR | Every dynamic writer proof validates RELA table metadata and RELR; TLSDESC JUMP_SLOT inspection depends on the validated PLT table and BIND_NOW metadata. | Keep duplicate/partial/malformed table metadata fail-closed; validate singleton BIND_NOW signal tags before interpreting their bits; retain unrelated RELR acceptance. |

**Pre-fix evidence:** Corrected the old lazy-JUMP_SLOT fixture so the resolver
still aliases GOT[2] at `0x1040` while the ordinary PLT relocation writes GOT[3]
at `0x1048`. The focused direct invocation now fails as required before the
guard exists: expected projection failure, observed success (`0 passed, 1
failed`). The standard VSTest host compiled the test project but did not return
after test-host startup; it was interrupted and is not counted as a test
result. The project's direct invoker is available in the test output and is
used for bounded fact-level red/green checks. Before the other guards landed,
isolated TLSIE/LD/GD width, symbol-identity, alignment, RELR and PLTGOT cases;
TLSIE/LD/GD output-writer checks; and HostContext spanning-write, partial
instruction-write, and repeated-owner-enumeration checks also reproduced the
reviewed gaps. The corrected suite keeps the unrelated-single-RELR accepted
control green. During final range-index verification, the synthetic `R_NONE`
case confirmed that the no-op row claims no intersecting range; its deliberately
mismatched dynamic-table count remains unresolved by full resolution.

**Acceptance and checkpoints:**

- [x] Add isolated TLSDESC GOT[3] lazy-JUMP_SLOT rejection and accepted controls for no JUMP_SLOT, `DT_BIND_NOW`, `DT_FLAGS & DF_BIND_NOW`, and `DT_FLAGS_1 & DF_1_NOW`.
- [x] Add separate red-before-fix regressions for TLSIE, TLSLD, TLSGD symbol identity, PLT-row, virtual/file alignment, competing GOT[0..2] writers, RELR, spanning COPY, and TLSDESC final-output revalidation.
- [x] Add shared-range regressions for HostContext executable segment spans and 4-byte instruction-range partial writes; retain repeated relative-owner enumeration at one scan and its existing row bound.
- [x] Centralize ownership implementation and pass the bounded relocation snapshot/counts through all repeated owner and no-writer routes.
- [x] Run each focused suite, architecture checks, required Python validators, and the five policy-locked rows (`gawk`, `graphviz`, `irssi`, `tig`, `lua`). Record the exact outcomes and hashes below.
- [x] Update `README.md`, `fixtures/real-samples/README.md`, and the TLS rewrite specification with the final hosted attribution. Preserve older run records and avoid attributing local commits to hosted evidence.
- [x] Checkpoint-commit the verified code and regression group (`5f5dc8f`) and the final docs/evidence update; never push or touch `main`.

**Round 8 implementation and verification:**

- `ElfParserUtilities.HasExclusiveRelocationOwnership` is now the shared
  width-aware writer/no-writer proof. TLS, import, relative-pointer, and
  external-provider routes use it; the duplicate TLS writer scan is removed.
  The bounded index supplies its ordered RELA snapshot and row counts to
  repeated proofs, skips `R_NONE` as a no-op for range queries, and retains the
  262,144-row budget. HostContext raw pointer routes use those cached facts;
  executable mutation checks intersect full relocation widths and compare
  complete 4-byte instruction ranges.
- TLSIE, TLSLD, and TLSGD owners require exact relocation facts, 8-byte widths,
  correct symbol identity where applicable, non-PLT rows, virtual and mapped
  file alignment, and disjoint RELA/RELR/PLTGOT ownership. Source and output
  materializers revalidate the same proof. TLSDESC GOT[2] is accepted with no
  lazy `JUMP_SLOT` or an explicit BIND_NOW signal, and rejected when validated
  `DT_JMPREL` contains a lazy `JUMP_SLOT`; output reprojects the owner before
  publication.
- Red-before-fix checks failed for the corrected GOT[3] lazy-writer case
  (unexpected projection success) and TLSDESC output revalidation (unexpected
  preservation). TLS owner fact and output-writer fixtures also failed before
  their guards. The green TLSDESC matrices passed resolver alias 22/22,
  competing writers/addend 27/27, duplicate/partial RELR metadata 31/31, and
  output revalidation 1/1. TLSIE/LD/GD checks passed: PLTGOT header isolation
  1/1; LD alignment/owner cases 4/4; GD identity/width cases 6/6; IE
  alignment/identity/width 4/4 and file alignment 1/1; RELR 3/3; spanning
  `COPY` writers 3/3; output writers 3/3; and valid IE/LD flow controls 2/2.
- Import, provider, index, and HostContext direct-invoker regressions passed:
  dynamic `GLOB_DAT` source/rehydration checks 2/2; typed provider baseline
  1/1, provider-owner tampering 3/3, and final-output forgeries 15/15; terminal
  PLT stub overlap 3/3, PLTGOT header reservation 5/5, and RELR metadata 31/31;
  six bounded-index facts 6/6; relative-owner RELRO 2/2, PLTGOT 1/1, and
  repeated enumeration 1/1; HostContext full-range, partial-instruction, exec
  load, and RELR checks 4/4. `R_NONE` has no range ownership, while a supplied
  index inconsistent with the fixture's dynamic table fails full resolution.
  The unrelated-single-RELR controls remained accepted.
- Debug managed-test and final Release CLI builds succeeded with zero warnings
  or errors. Architecture boundary self-test and AArch64 encoding boundary
  check passed; protection policy validation passed; the metadata-only
  registry check passed for 100 projects; runtime closure validation passed
  for 100 identities across three runtime families; and the encoding-boundary
  Python tests passed 3/3. `git diff --check` passed.
- All five policy-locked archive/member digest pairs were rechecked. Final
  Release `protect`, `protect-image`, and separate `rehydrate-image` replay
  used the exact selectors below. Four Native Images match their candidate
  hashes. Graphviz remains a producer rejection for three object-import
  `IndirectTargetUnresolved` diagnostics and has no Protected Image or Native
  Image. These local x86_64 materialization checks do not execute AArch64
  behavior or change support classifications.

| Locked row and selector | Archive SHA-256 / ELF member SHA-256 | Final candidate | Protected Image | Separate rehydration |
|---|---|---|---|---|
| gawk `dynsym:316` | `38f1cfc73847954dd2a0a94e414472a0d6ea0d1bb0c399d1f6e1948e15ff5880` / `8c1047d2cba2bc915c7c6ae3a1f1bc756c20c8c3d00238759f8353bba6ba2c43` | passed; `050d21d0cf15995a99236ce151810997a53cf4af6420e3661bdd74d9414e93a8` | passed; `48edd79a6ab1875671731b6d6a0c7dc564af4d9f68d53222da4d1556116dbfee` | passed; Native Image matches candidate |
| graphviz `dynsym:46` | `74f3147ffdf33c58ee70189b350d6f719c387806aff6c6786c7975bb0b6f91d4` / `da7bcc5d49d04c60337091f3cd4a9279b0455c1dfa1af6763caf42c7678c3512` | rejected; three object-import `IndirectTargetUnresolved` diagnostics; no candidate | producer rejected; no artifact | not run; no artifact |
| irssi `dynsym:483` | `a9102e9427142472a171e989ea8eb7353d086532580cbc93c369570ec0af6c44` / `13b2602f60066a35318d2dc451250f650970c30309ccdce2b0113e5f8d147db5` | passed; `5f629302bcd389c51a1a183f863bf3242bd3d5b7a0b652df8b373b6114bcd868` | passed; `04564e0701a0ef50a91b1d5064a607466ec7ae0905fee4aea73102bc83926c80` | passed; Native Image matches candidate |
| tig `dynsym:197` | `d36b018e87b56f3eb8b0012a101340b36e9550b3f58453c852c1a07318fb6530` / `3eb43ddbeff2694ecfde5bb2f4aaeff3c691639097e921574779971d9aa53321` | passed; `bd483c01de8a54d80cb5bd89c5fbb59242aa3662ad52c41198bb4fc655e3a7` | passed; `93eacb5bb80eb3cf264f2413c8b37ee5bf105251808c2e67a8681766178ff4b2` | passed; Native Image matches candidate |
| lua `dynsym:107` | `fbcf06f6b3b6c61f7dad18ddbbd1e4c01f96a676554165fd6a96d77683e8381b` / `d87e5457eff445c700882d6c37d5fcd151ed722e4f518523310f2680c28a158f` | passed; `bd4e3e2a06e2417be87038cd72847457525284fb8ad1ea5cdb2946f8cc6ea696` | passed; `845aa8d11cd2ec39c96a38d1ee846d535771edd0c37981cf346ed98a5f069049` | passed; Native Image matches candidate |

At the prior PR #62 documentation checkpoint, the latest hosted observation was run
[#49029356127](https://github.com/SMlc666/urprotect/actions/runs/49029356127),
PR #62 `pull_request`, branch `feat/bl-no-fallthrough`, full head
`3d58203fab9b3b14e0516f52d83e674e2150aa8a`, conclusion `success`: 18
successful checks, 0 failing, 24 skipped; managed tests 1249/1249;
`protection-and-tls` 60 rows (10 accepted, 15 profile-inapplicable, 35 open,
0 outer environment-unavailable), including four promoted glibc current-thread
HostContext tuples; and the real-sample gate checked 100 projects and all
layers. This run predates round-8 local edits. Run #49024295557 remains
historical and records the previous enumeration and architecture failures.
The code checkpoint is `5f5dc8f`; the docs/evidence checkpoint follows it.

## Elimination slice 10 — bounded closed-entry inventory producer for six BLR rows

**Scope.** Establish source-digest-bound closed-entry evidence for the exact
locked rows below, using bounded production evidence. Keep the existing
selected-call owner contracts and publication-time source rederivation. This
slice does not enumerate every BLR owner in an image, broaden selectors, close
`child.general-ownership`, or claim impossibility for an unresolved callback.

**Locked source and call facts before changes:**

| Row | Source SHA-256 | Selected extent | Selected BLR fact | Existing disposition |
|---|---|---|---|---|
| aria2 `dynsym:27` | `208b455e3d64bb505877a6baed3a3778be51dcbdc6520e03c23a26fe8b9d06f2` | `0x1200+0xb0` | X3 at file offset 4,740; X0 object → vtable → slot `+32` | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; object class and virtual-slot target set are unbounded by retained source evidence. |
| cpio `dynsym:141` | `e5762e8c23a05bdb78a7e3c1cbf2308c31d30d7801e513905ca1ddfdb93620b3` | `0x166e0+0xd70` | X3 at 92,644; X28 parser state → callback loaded from malloc-backed descriptor state | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; descriptor callback set is not source-bound. |
| gnu-tar `dynsym:240` | `fa2df5eddc2295398bf869b103818b45184cfaa99ec66ae1af7ed3bdf4c94423` | `0x3fd90+0xd68` | X3 at 262,292; its own parser-state callback load from X28 | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; descriptor callback set is not source-bound. |
| git `dynsym:262` | `54af380ba6ca1b36305358e99427a31ae4b0af5dc5cb6d0198c6f2f16e97651d` | `0x27aa60+0xbc` | X2 at 2,599,656; RELATIVE slot `0x3a13f0` contains `0x27a360`, an exact executable FDE start | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; the slot is outside `PT_GNU_RELRO` and cannot be treated as immutable. |
| caddy `dynsym:140` | `3c8a48498afc65f8d7599a0bce6822d59f95b6bb5503438d4d0f883de565bbe6` | `0x4714f0+0x20` | X2 at `0x4714f8`; exact Go pclntab owner `runtime.rt0_go` at `0x46e090` | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; exact owner exists, but production closed-entry evidence is absent. |
| git-lfs `dynsym:83` | `6a21bba71cee1c3cfab6ab0bc3c94e4d72d9d82d5440e3c1d68f8faf6d7ddd1c` | `0x4684a0+0x20` | X2 at `0x4684a8`; exact Go pclntab owner `runtime.rt0_go` at `0x465050` | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; exact owner exists, but production closed-entry evidence is absent. |

All six exact archive hashes and extracted-member hashes were rechecked before
this slice's investigation. Fresh Release `protect` replays exited 4 for all
six with the existing closed-entry `IndirectTargetUnresolved` diagnostic and
published no candidate. These are static x86-64-host observations, not target
runtime evidence.

The generic producer now limits source files to 16 MiB, allocated executable
section bytes to 4 MiB total, route facts to 1,000,000, route-identity material
to 8 MiB, and the X30 route graph to 1,048,576 instructions. Its executable-
data probe is capped at 4 MiB. The Go path limits sources to 64 MiB, executable
sections to 32 MiB, pclntab to 64 MiB, functions to 2,000,000, route facts to
1,000,000, route material to 32 MiB, LR-route instructions to 1,048,576, and
its executable-data probe to 32 MiB. Both paths bound raw pointer scans by the
source-size cap. The generic path decodes every word only in bounded allocated
executable sections mapped by a unique `PF_X PT_LOAD`. Each executable load
must be file-backed without a memory tail, aligned, non-overlapping, and
contain a mapped allocated executable section; a data-only load leaves
inventory unavailable. Allocated non-`SHF_EXEC` sections in `PF_X` loads are
bounded-probed for control-transfer and exception encodings. Raw aligned
pointer checks cover non-code bytes and gaps in `PF_X` loads as well as
non-executable loads. Non-allocated metadata is skipped because it is not
runtime-mapped. These probes do not decode data sections as functions or build
a general BLR owner set. `PT_LOAD` flags remain the memory-permission
authority. Uncovered roots, direct targets, fallthroughs, required routes into
section gaps, ambiguous mappings, probe-budget exhaustion, and unsupported
unwind sections leave the inventory unavailable.
The locked Git image has 3,756,992 source bytes and 3,612,792
executable bytes; Git LFS has 10,502,464 source bytes and 10,074,448 executable
bytes; Caddy has 35,359,864 source bytes and 34,711,428 executable bytes, so
the Go-specific path is needed for the latter two. GNU tar's 507,088 executable
bytes fit the new instruction cap. These bounds do not establish absence of
computed routes. The raw executable-byte probe also found direct calls from
outside cpio, GNU tar, and Git into the exact selected entry; entry-start calls
are distinct from interior bypasses.

**Whole sibling surface enumerated before patching; current dispositions after review fixes:**

The full route, lifecycle, and memory-effect surface was enumerated before the
producer changes. The table below retains that coverage and records the
fail-closed dispositions after review-fix checkpoints `1270131`, `eb16965`,
`fad9575`, `7a2ffa6`, `adab292`, `01aac5b`, `3938c14`, `2bab8eb`, `578e792`,
`44ab92d`, `e648618`, `51db36e`, `d90dd1c`, `5996ae3`, `a10a27d`,
`bd80f01`, `e738763`, `06ebdec`, `f6e2e6a`, `5f7ad7f`, `b09dbce`,
`7ca5ab7`, `f054b1e`, `40e9745`, `4516620`, `d17f7ec`, `c8557a5`,
`50ca779`, `0ae6f5d`, `a67cc38`, and `63a1c7b`.

| Shared entry/transfer surface | Disposition |
|---|---|
| ELF `e_entry`; dynamic/static symbols and aliases | `e_entry` is a root for executable ELF kinds; a `SharedObject`'s header entry is not a dynamic-loader transfer. Every defined non-local dynamic symbol is an entry root regardless of type or size when it maps executable code; non-executable data values are not treated as code roots, and uncovered executable roots fail closed. Defined function and lifecycle roots remain bounded. Every `GetEntryRoots.AddRoot` source, including symbols, FDEs, lifecycle arrays, IRELATIVE, and IFUNC, rejects an address in a PLT code range. A selected-range interior alias rejects. An exact entry alias is accepted only when identity and root seeding remain unambiguous; the selected dynamic row remains the sole HostContext ABI seed. Go protected-range ingress also checks every defined non-local dynsym root, including NOTYPE and zero-size rows. |
| Executable `PT_LOAD` bytes outside a mapped allocated executable section | Treat `PT_LOAD` flags as runtime memory-permission authority. Every executable load must be file-backed without a memory tail, aligned, non-overlapping, and contain a mapped allocated executable section; isolated data-only loads fail closed. Require every executable section to map exactly once to a load, every word to decode, and `e_entry`, defined-function/lifecycle/FDE roots, direct targets, and fallthroughs into executable memory to resolve to an exact decoded instruction. Aligned direct or validated-table targets in data, executable gaps, or unmapped space fail closed. Allocated non-`SHF_EXEC` sections sharing `PF_X` loads are bounded-probed for control-transfer/exception encodings. Raw aligned data-pointer checks include non-code regions and gaps in `PF_X` loads; non-allocated metadata is skipped because it is not runtime mapped. These bounded scans do not treat data as functions or create a general BLR-owner set. |
| Direct `B`, conditional `B`, `BL`, compare/test branches, and direct tail transfers | Enumerate source targets across bounded executable loads. Every direct or validated-table target must be aligned, lie in an executable `PT_LOAD`, and name an exact decoded instruction; data, gaps, and unmapped targets leave the inventory unavailable, including a selected `BL` destination. A source-derived edge into a selected interior rejects; an edge to the exact function start is a modeled entry root with its LR/call disposition retained. Selected-local edges remain in the selected CFG. A direct PLT call retains its separate exact validated-stub-entry contract. |
| Fallthrough from the preceding executable word | Keep the word-boundary check across section boundaries. A fallthrough to the exact selected start is represented as an entry route only when the producer can model it; otherwise the inventory stays unavailable. A route into the interior rejects. Fallthrough from outside a PLT code range into it rejects; internal PLT fallthrough remains modeled. |
| `BR`, `BLR`, authenticated `BLRAA/BLRAB/BLRAAZ/BLRABZ`, and other computed transfers | The selected BLR uses its exact source owner proof. Authenticated forms have no owner contract and fail closed. Nonselected computed transfers fail closed except exact executable PLT `BR X17` stubs, the strict undefined weak-function `GLOB_DAT` `ADRP/LDR/CBZ/MOV/BR X16` hook, and Go's validated bounded read-only indexed `BR X27` table routes. An admitted direct call may target PLT code only at a validated exact stub entry; roots and outside fallthrough into PLT code reject. Go indexed-table destinations exclude every PLT code address, including exact stub starts, across direct, constant-index, CFG-guarded, and validated relocation-backed table paths. Weak-hook routes require exact hook entry, no mid-sequence ingress, the expected mnemonic/register and complete sequence, and exclusive RELA/RELR writer proof; weak-GOT additionally requires one `PT_INTERP`, an exact writable file-backed slot covered by one `PT_GNU_RELRO` with matching file offset, and no same-name loader-visible definition in dynamic symbols or the at-most-2,000,000 bounded `SHT_SYMTAB` rows, including non-function symbols; malformed or over-budget tables fail closed. Go table routes require the exact guard/base/load chain, immutable table bytes, and validated destinations. The bounded Go CFG follows intra-owner BL targets and validated sibling B.HI/constant-index `BR X27` edges; a reachable unmodeled sibling indirect branch or out-of-range index fails closed. An FDE bounds the call site's source only, never its BLR destination. Git's observed sibling BLR at `0x207c4` (`LDR X3,[X19,#8]; BLR X3`) reads from 141 RELATIVE pointer slots in writable `.data` outside RELRO; initial values do not prove runtime immutability. Do not collect a general image-wide BLR owner set. |
| Go `runtime.asyncPreempt` saved-PC restore, runtime callbacks, and indexed `BR X27` transfers | PCLN/FDE membership does not bound a saved PC or callback destination. Runtime `BLR`, authenticated branches, `SVC`, resume/callback branches, and other computed transfers fail closed unless they match an exact supported route; the former startup-main/no-return waiver is removed. A bounded read-only indexed X27 table is accepted only after exact compare/guard, ADRP/ADD base, indexed-load, immutability, and destination checks. The owner-bounded CFG includes reachable intra-function BL targets and validated sibling B.HI/constant-index X27 table edges; reachable unmodeled sibling indirect branches reject. Observed Caddy/Git-LFS tables have 13 entries at `0x405624`/`0x4046e4` and 10 at `0x406afc`/`0x405bbc`; these addresses describe the prior locked-image evidence, not a generalized table-owner claim. |
| `RET X30`, non-default `RET Xn`, X30 values, saved-link slots, and call continuations | Model ordinary X30 returns only. Run LR route closure over generic decoded roots and across sibling Go functions plus modeled call targets. Propagate state only over modeled roots/reachable edges; every decoded word is still checked for unsupported computed transfers and structural direct/fallthrough routes. Joins preserve a known X30 address unless each incoming address is independently safe; undecoded `PF_X` addresses cannot merge to `SafeExit`, except an authentic BL/BLR continuation at the exact start of a source-validated Go terminal-undefined suffix. Returns and external exits reject other X30 destinations in undecoded executable memory, PLT/weak-hook entries or interiors, and guarded Go-transfer interiors. Unknown, selected-interior, unmapped-executable, and unmodeled call-continuation values reject. Restore only exact full-width X30 provenance from the exact slot/lane; W30, duplicate destinations, pair/writeback ambiguity, or uncertain memory effects make provenance unknown. X30 pointer loads additionally require a unique file-backed loader-stable slot: read-only slots, or writable exact-RELRO slots when a runtime linker applies relocations and seals them (one `PT_INTERP`, or an `ET_DYN` shared object loaded by another image's linker). Static PIE writable RELRO is not stable. Dynamic RELATIVE slots require symbol index zero, nonnegative addend, and exclusive writer ownership; section-backed pointers require ABS64, a valid ordinary in-range section index or `SHN_ABS`, and checked signed `S+A`; reserved indices fail closed. Plain 64-bit LDR offset/pre-index uses base plus offset, post-index uses the pre-update base, and unsupported addressing modes fail closed. |
| `DT_INIT`, `DT_FINI`, dynamic preinit/init/fini arrays, and section-backed `.preinit_array`, `.init_array`, `.fini_array`, `.ctors`, and `.dtors` | Require unique bounded tags, file-backed aligned slots, exact loader-stable ownership, and exact relocation resolution under the existing aggregate byte/slot budget. Writable arrays require exact RELRO plus a runtime-loader profile: one `PT_INTERP`, or an `ET_DYN` shared object loaded by another image's linker. Static PIE writable RELRO is not stable. Every resolved in-image target is a root; a selected target or unsupported slot rejects. |
| Dynamic and section relocations, RELR/Android RELR, data pointers, raw aligned words, vtables, and function-pointer entries | Reuse the shared bounded relocation index and full write-range checks, including RELR writers. Classify relocation targets by type: only supported absolute pointer kinds resolve as pointer values; defined symbols must use `SHN_ABS` or a valid ordinary in-range section index; reserved indices including `SHN_COMMON` and unresolved `SHN_XINDEX` fail closed. Unresolved imports keep only the narrow `GLOB_DAT`/`JUMP_SLOT` disposition. Known PC-relative/instruction/TLS kinds do not use a generic `S + A` rule, and unknown or unsupported write kinds fail closed. Lifecycle arrays keep their own bounded reader and root checks; weak-GOT slots keep exact RELRO and writer proofs; Go tables keep read-only program-range validation. A pointer alone is not execution; unknown computed consumers remain unresolved. No table-owner enumeration is inferred. |
| IRELATIVE and defined GNU IFUNC resolver results | Reject until the loader's returned target is modeled. Do not infer a target from resolver body bytes or an FDE. |
| PLT/PLT0 lazy binding and `JUMP_SLOT` transfers | Keep exact PLTGOT header, whole-stub-entry, ingress, instruction, RELA/RELR writer, and relocation ownership checks. Entry roots and outside fallthrough into PLT code reject; a source-validated transfer may enter only a canonical exact stub start, while PLT-internal flow is retained. An unresolved in-image computed transfer remains a closed failure; the dynamic loader itself is outside the source-image inventory. |
| `.eh_frame`, FDEs, CIE augmentation, personality/LSDA, `.gcc_except_table`, ARM exidx/extab, `SVC`, `ERET`, `DRPS`, `HVC`, `SMC`, `BRK`, and `HLT` | Require exactly one source-derived selected FDE when unwind metadata is present and no unmodeled landing-pad/exception route. Go `SVC` and exception returns have no blanket function-name waiver. Malformed or unsupported metadata retains its precise diagnostic; otherwise the inventory is unavailable. |
| `setjmp` buffers, `longjmp`, `setcontext`, kernel signal delivery, vDSO return, external handlers, and external DSO/host callback re-entry | In-image computed/exception routes remain fail-closed. External implementations and process-wide callers remain outside the declared image-local claim; no process-wide closure is claimed. |

**Memory effects shared by the entry-route proof:**

| Effect family | Required handling |
|---|---|
| Scalar stores and GPR `STP`/`STNP` offset, pre-index, and post-index forms | Invalidate every overlapping saved-X30 and stack-base spill slot using the complete byte footprint and ordered lanes. Preserve zero-register placeholders. |
| Conditional and read/modify/write memory effects, including CAS/CASP, SWP, LDADD, and STXP families | Treat each conditional or atomic effect as a write for overlap invalidation. Unknown width, alias, or multi-lane footprint clears affected facts. |
| Scalar loads and GPR `LDP`/`LDNP` forms | Restore only exact full-width X30 provenance from the exact slot/lane. Stack-base alias checks use the complete two-lane read footprint for LDP/LDNP/LDPSW and supported exclusive pair forms, including separately projected register lanes; unknown lane counts fail closed. W30, duplicate destinations, unmodeled second outputs, lane ambiguity, malformed pair shape, or writeback/data alias makes provenance unknown. |
| SP updates, W/X register aliases, stack-derived address copies, and writeback bases | Track checked 64-bit ADD/SUB-immediate operations from a tracked SP-derived base, including its displacement, and pure 64-bit MOV aliases. Unsupported SP writes, including masks and unmodeled arithmetic, clear the SP offset. Track `SUB`-from-SP escapes, MOVZ halfword shifts using unsigned wide values before bounded-index checks, and architectural register identity. Apply writeback invalidation after data outputs so same-instruction outputs cannot restore stale state. Every W-register write clears address provenance instead of retaining a truncated X-register fact. `ABS64` addend magnitude handles `long.MinValue` without throwing and returns `Unsupported` for an unrepresentable target. |
| Calls and escaped stack pointers | Set X30 to the call continuation. Bounded exact-local summaries join all returning paths and retain old caller-slot facts only when unchanged on each path. New stack-base spills propagate only when identical across every return; X0-X29 stack-base facts are conservatively merged, with disagreement represented as unknown and returned to the caller. Consistent new spills remain tracked at every caller-relative offset, including below callee-entry SP. A divergent spill, escaped alias, missing return, or over-budget summary fails closed. Unresolved BLR and unknown-ABI calls invalidate caller slots. A source-proved canonical BLR owner callsite or exact validated AAPCS stub retains caller facts only with known SP, no stack-base spills or X0-X29 aliases, and no saved-X30 or address spill below SP. Preserve X19-X29 provenance only across those exact AAPCS routes; Go and unknown-ABI calls clear it. The indirect-call owner prepass lacks a bounded callee memory-write summary, so every direct or indirect call clears stack-stored owner facts. Only selected exact-owner canonical BLR proofs create validated AAPCS callsites; authenticated calls remain inventoried but fail the owner gate, and the shared LR consumer independently checks canonical BLR. Decoder outputs and condition-flag effects include extended arithmetic and conditional compare forms. |
| Unknown memory effects, non-GPR destinations, opaque side effects, and unclassified decoder families | Fail closed or invalidate all facts they can affect; never retain a saved return because a decoder omitted an output. |

Review 6 adds three shared producer guards. The LR route analyzer used by both
Generic and Go inventories snapshots every GPR output's address and stack-base
facts from the pre-instruction state before the memory-effect transfer. Every
LDP/LDNP lane therefore uses the same pre-state, even when SP or a destination
register aliases the memory base; writeback and lane ordering cannot shift a
subsequent slot lookup. Its sibling paths include scalar loads, pair loads,
X30 slot restoration, pair stores, stack-base spills, output invalidation, and
writeback-base invalidation.

The Go indexed-X27 CFG clears X30 range facts on the intra-function callee
edge, and clears X0–X30 range facts on the post-call continuation edge. XZR
(register 31) remains untracked. Guard evaluation, all indexed-load sources,
validated sibling table edges, and the independent selected-function LR walk
retain their existing fail-closed boundaries. Lifecycle stability,
HostContext relocated-pointer and weak-GOT routes, and relative-owner paths
now require exactly one `PT_GNU_RELRO` header in the whole image when they
rely on writable RELRO; a read-only
file-backed range does not use this rule. A shared helper enforces the total
header count for all three consumers.

Relocation source provenance is explicit at both resolution layers:
`BoundedRelocationOffsetIndex.TryResolve` and `TryGetRelocationTarget`. Only a
dynamic `R_AARCH64_RELATIVE` row with symbol index zero and nonnegative addend
resolves. A section-only RELATIVE row is unsupported. Dynamic symbols are read
from `.dynsym`; section-only rows use their linked symbol table; a section
symbol with `SHN_UNDEF` is unsupported and never falls back to a dynamic row.
Exclusive dynamic writer checks and reserved-section-index checks remain in
force.

**Sibling proof/publication routes in scope:**

- CLI/service planning reaches `Aarch64IndirectCallProofAnalyzer` through
  `IndirectCallFunctionOwnerEvidenceProvider`; generic function owners,
  Go-pclntab owners, RELATIVE slots, and the closed-entry evidence all remain
  separate facts.
- `HostContextProofContextFactory` remains exact-entry and HostContext-X0
  specific. Planning and publication require that exact source-bound closed-
  entry evidence; generic function-owner evidence cannot substitute for a
  missing HostContext inventory or create a HostContext callback claim.
- `GenericRehydrationEngine.ValidateClosedEntryForSelectedIndirectCalls`
  independently rederives each retained selected BLR inventory from the source
  before Native Image publication. Static-pointer, dynamic-import, RELATIVE,
  HostContext callback, and exact TLSDESC validators keep their own contracts;
  TLSDESC is not a generic-BLR bypass.
- The bounded relocation index, lifecycle pointer reader, X30 route analyzer,
  decoder memory-effect classifications, selected-function CFG, and publication
  revalidation share the same source digest and must keep their existing row and
  work budgets explicit.

**Last verified six-row replay before review-follow-up fixes.** A fresh Release
CLI build succeeded with zero warnings/errors. The six exact locked ELF inputs
were replayed with `dynsym:<index>` selectors; each exited 4 at
`firstFailureStage=SemanticPlan` with `output.published=false`. The reported
producer reason is digest-bound diagnostic context only; it does not validate
the inventory or authorize a BLR target. These outcomes predate review-fix
checkpoints `1270131` and `eb16965`. The sanitized evidence no longer retains
the raw locked members and
the repository's acquisition/execution path is CI-only, so there is no fresh
six-row replay claim for the review-follow-up code.

| Row | Source SHA-256 | Selected BLR offset | Last local disposition before review-follow-up | First closed-entry disposition |
|---|---|---:|---|---|
| aria2 `dynsym:27` | `208b455e3d64bb505877a6baed3a3778be51dcbdc6520e03c23a26fe8b9d06f2` | 4,740 | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; no candidate | `function-owner-unmodeled-unwind-section:.gcc_except_table` |
| cpio `dynsym:141` | `e5762e8c23a05bdb78a7e3c1cbf2308c31d30d7801e513905ca1ddfdb93620b3` | 92,644 | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; no candidate | `function-owner-unbounded-computed-transfer:43C0:blr` |
| gnu-tar `dynsym:240` | `fa2df5eddc2295398bf869b103818b45184cfaa99ec66ae1af7ed3bdf4c94423` | 262,292 | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; no candidate | `function-owner-unbounded-computed-transfer:B560:blr` |
| git `dynsym:262` | `54af380ba6ca1b36305358e99427a31ae4b0af5dc5cb6d0198c6f2f16e97651d` | 2,599,656 | `CandidateNeedsValidation` / `IndirectTargetUnresolved`; no candidate | `function-owner-unbounded-computed-transfer:207C4:blr` (`LDR X3,[X19,#8]; BLR X3`) through a 141-slot RELATIVE pointer table at `0x3907f8..0x391530`; writable `.data` outside RELRO leaves runtime target mutability unproven. Selected RELATIVE slot `0x3a13f0` points to `0x27a360` but is outside `PT_GNU_RELRO`, and inventory stops before that separate slot check |
| caddy `dynsym:140` | `3c8a48498afc65f8d7599a0bce6822d59f95b6bb5503438d4d0f883de565bbe6` | `0x4714f8` | `CandidateNeedsValidation` / `FunctionAnalysisIncomplete` at 4,658,444; no candidate | Closed-entry inventory and exact `runtime.rt0_go` owner passed before later function-analysis rejection |
| git-lfs `dynsym:83` | `6a21bba71cee1c3cfab6ab0bc3c94e4d72d9d82d5440e3c1d68f8faf6d7ddd1c` | `0x4684a8` | `CandidateNeedsValidation` / `FunctionAnalysisIncomplete` at 4,621,500; no candidate | Closed-entry inventory and exact `runtime.rt0_go` owner passed before later function-analysis rejection |

These are source-image observations from the pinned members, not target-runtime
results. The cpio, GNU tar, and Git computed-transfer dispositions identify
observed unknown BLRs; they do not prove that their runtime target sets are
impossible. For Git, X3 is loaded from one of 141 pointer fields in a bounded
table at `0x3907f8..0x391530`; each has an exact RELATIVE relocation, but the
table sits in writable `.data` outside `PT_GNU_RELRO`, so those initial values
do not establish runtime immutability. Its exact selected RELATIVE slot also
fails RELRO, though inventory stops before that separate check. The selected
cpio/tar parser callbacks and aria2 virtual-call target remain unbounded by
this evidence.

**Hosted managed-test failure review.** Run
[#49123234798](https://github.com/SMlc666/urprotect/actions/runs/49123234798)
at head `314eeda` failed 3 of 1,362 managed tests. The CLI test expected the
pre-producer diagnostic text and was a stale assertion; it now checks the
source-digest-bound producer disposition. The two rehydration failures were a
real regression: the shared fixture adds an allocated non-`SHF_EXEC` section
in a standalone file-backed `PF_X PT_LOAD` with no executable code section, and
the producer had accepted that load. The producer now rejects that structural
gap as `function-owner-executable-load-without-code-section:<index>`; it does
not decode `.eh_frame` or `.rodata` as code. The three failing methods pass in
the focused local run. The failure is assertion-driven, not the known FIFO
flake. The independent-evaluator failure was downstream: its merge step could
not find strict shard 2 after the validation job failed.

**AGY formal review follow-up — root fixes checkpointed in `1270131` and
`eb16965`.** The
review was read in full at
`/home/hatch/workspace/codex-phases234/elim10-agy-review.txt`. Findings and
root dispositions:

| Review finding | Root disposition |
|---|---|
| Critical 1: HostContext exact-entry guard bypassed by generic owner-provider fallback during planning and publication | Planning and publication now require the exact source-validated HostContext closed-entry context. Generic function-owner evidence cannot supply a missing HostContext context or authorize HostContext X0 callback claims. |
| Critical 2: Go FDE/pclntab membership accepted arbitrary nonselected BLR/BLRAA destinations and Go LR checking was selected-function-only | Nonselected BLR/authenticated transfers are unresolved unless a narrow exact route applies. The LR inventory includes sibling Go code and modeled direct-call targets, with unknown, interior, and unmapped executable returns rejected. |
| High 3: generic raw-pointer scan skipped PF_X loads | Raw aligned pointer checks cover non-code bytes and gaps within PF_X loads as well as non-executable loads. Allocated non-code sections in PF_X are bounded-probed; non-allocated metadata is skipped as non-runtime-mapped. |
| High 4: non-SHF_EXEC executable bytes, gaps, Go load tails/overlaps, and return targets were not closed | Both generic and Go paths require bounded non-overlapping executable loads without memory tails. Roots, direct routes, fallthroughs, and LR destinations must resolve to decoded executable sections; transfer encodings in allocated non-code PF_X sections reject. |
| High 5: PLT/weak-GOT mid-entry, SP/XZR aliases, authenticated branches, missing RELR writers, and same-name definitions | Accepted routes require exact stub entry and branch instruction/register, reject ingress into the middle of a sequence, reject architectural register 31 aliases, check complete RELA and RELR writers, and reject same-name loader-visible definitions from dynamic symbols or bounded `SHT_SYMTAB` rows (including `STT_OBJECT`) for weak imports. The static-symbol-table regression was added and fixed at `eb16965`. |
| High 6: Go SVC and runtime BR/X27 callback waivers overclaimed closure | Removed blanket SVC, startup-main, async-preemption, reflectcall, systemstack, gogo, and cgo callback waivers. Only the exact bounded immutable indexed-X27 table route remains; all other unbounded Go computed routes fail closed. |
| High 7: Go CFG MOVZ/SP/call-clobber/store/flags/destination decoding gaps | Transfer state now models MOVZ shifts, checked SP arithmetic/aliases and escapes, Go/unknown-ABI caller clobbers, complete atomic/pair write footprints, condition flags, and all relevant destination registers. Exact full-width X30 slot restoration remains required. Review 5 narrows SP facts to checked 64-bit ADD/SUB-immediate from tracked bases and pure 64-bit MOV copies; other SP writes clear the offset. |
| Medium 8: relocation type used a generic `S + A` pointer formula | Pointer targets are resolved only for supported absolute pointer relocation kinds. Known PC-relative/instruction/TLS kinds are not treated as absolute pointers; unknown or unsupported writes fail closed. |

Focused verification at `1270131` passed: DirectInvoker review
filters 290/290; `FunctionProtectionTests` 90/90; closed-entry inventory and
generic rehydration 7/7; write/provenance filters 10/10; Go computed-transfer
filters 21/21; and terminal-range positive/negative cases 7/7. These suites
cover targeted regressions and do not establish a new locked-row replay or a
hosted result. The additional weak-GOT symbol/route regression filter passed
15/15 after `eb16965`. On the current checkout, the test assembly compiled;
the filtered VSTest attempt then aborted before executing cases because the
testhost did not connect within 90 seconds. A temporary direct-invocation
harness ran 17 weak-GOT cases successfully, including the static `STT_OBJECT`
collision, dynamic collision, RELA/RELR writer, RELRO, alias, and ingress
negatives. This is focused local evidence, not a VSTest-suite or hosted result.

**Earlier hosted evidence before the review follow-up.** Run
[#49129630165](https://github.com/SMlc666/urprotect/actions/runs/49129630165)
was green at full code/evidence head
`e70956d5e1476ecd9e348bde75f88f27058d3246`; its artifact verifies 18 existing
positives and no new positives. This run predates `1270131` and `eb16965`, so
it does not verify the review fixes or this docs update. No fresh six-row local
replay is claimed for either checkpoint because the raw locked members were
removed from sanitized evidence and the repository confines acquisition and
execution to CI.

**Implementation checkpoints:**

1. **Verified:** Add regressions for FDE-backed unknown BLR destinations,
   missing/partial RELRO, and missing interpreter evidence. The FDE negative
   was red before its acceptance path was removed; a mutation removing the
   RELRO predicate made all three new generic negatives fail (0/3), then the
   restored producer passed the owner-evidence suite (88/88).
2. **Verified:** Implement the bounded allocated-executable-section producer,
   exact PLT and weak-GOT hook routes, root/target checks, route/fact budgets,
   digest-bound inventory identity, and source-digest-bound failure records.
   Unknown computed transfers and unsupported unwind sections remain closed.
3. **Verified for the pre-review producer evidence:** Preserve distinct source-bound first
   dispositions for aria2, cpio, GNU tar, and Git; caddy/Git LFS pass the exact
   Go `runtime.rt0_go` owner and inventory checks. No target-set impossibility
   claim is made.
4. **Verified at the earlier producer checkpoint only:** The six exact locked
   Release CLI row replays are listed above. Git's selected RELATIVE slot was
   outside RELRO, and caddy/Git LFS next stopped at `FunctionAnalysisIncomplete`
   at that checkpoint. These outcomes are not fresh replays of review-fix
   checkpoints `1270131` and `eb16965`; sanitized evidence removed the raw
   inputs and the repository's acquisition/execution path is CI-only.
5. **Verified before the formal review follow-up:** The owner/inventory/review
   suites passed 175/175; the three hosted failure methods passed 3/3 after the
   fix; the non-`SHF_EXEC` direct-ingress matrix passed 5/5; architecture checks
   passed; the source-diagnostic normalizer and sanitized evidence checker
   passed targeted tests; and the Release CLI build completed with zero
   warnings/errors. Review checkpoint `1270131` then passed the focused local
   filters enumerated above; the weak-GOT symbol/route filter passed 15/15 after
   `eb16965`. On the current checkout, a filtered VSTest attempt did not reach
   test execution because its testhost failed to connect; direct invocation
   passed 17/17 weak-GOT cases. No hosted success or fresh locked-row replay is
   claimed for either code checkpoint.
6. **Checkpointed locally:** Producer and review-fix code is in `1270131`, with
   the static-symbol weak-GOT closure in `eb16965`. Hosted run `49129630165` is
   green at `e70956d` and its artifact
   verifies 18 existing positives with no new positives, but it predates
   both checkpoints. The docs record this evidence boundary. PR #63 is already open;
   never push, and leave publication of the follow-up to the director.

**Acceptance remains open until:** a source-digest-bound production inventory
is emitted and independently rederived for each row that reaches an exact
owner; the three unbounded target rows retain distinct source-bound unresolved
reasons; all nearest route/memory-effect negatives reject; all six locked CLI
replays are repeated or otherwise verified against the final code and match
their documented dispositions; hosted CI validates the review-follow-up head;
and user-facing docs match the evidence. `child.general-ownership` remains open.

**Later hosted managed-test failure and local root fix.** Run
[#49157854152](https://github.com/SMlc666/urprotect/actions/runs/49157854152)
at head `4bdf01971eff68bc0058c818e50e803e0772695b` failed 38/1,387 managed
tests. The log contains assertion failures at producer creation, not FIFO
timeouts or queue symptoms. The common planning guard was the exact
HostContext closed-entry inventory; generic fixture evidence was correctly
refused as a fallback. Two fixture assumptions made otherwise valid positive
cases unavailable:

1. The dynamic-import DSO has `e_entry == 0`, which lies in a `PF_X` load that
   starts at file offset zero, but a shared object's `e_entry` is not a loader
   entry route. `GetEntryRoots` now seeds it only for executable ELF kinds;
   defined functions, lifecycle arrays, relocation resolvers, direct edges,
   computed-transfer checks, and X30 memory effects are unchanged. An ET_EXEC
   with zero `e_entry` still rejects when address zero has no decoded
   instruction.
2. The static-pointer positive test variant had `.gnu.hash` metadata and
   `.text` in one `PF_X` load; the byte at `0x178` decodes as a branch and the
   production executable-data probe correctly rejected it. The test-only
   variant now puts the metadata prefix in an R-only load and `.text` in a
   separate executable load. It extends the fixture program-header table so
   `PT_GNU_STACK` and `PT_GNU_RELRO` stay present. The memory-only callback
   negative now removes the code load's file-backed range as well, keeping its
   unmapped-target assertion meaningful.

The two generic rehydration tests were also aligned to the review-fixed
contract: planning rejects an unavailable exact HostContext inventory before
artifact creation, while the publication validator is separately exercised
with a retained callback claim and a source whose inventory cannot be
rederived. The dynamic-import workflow now tests default rehydration success
for the valid production inventory and still rejects a checksum-refreshed
artifact after its dynamic owner claim is removed. A same-name undefined
import is rejected earlier by the exact loader-mutation inventory with
`function-owner-data-pointer-or-loader-mutation`; the dedicated source-owner
revalidation test still checks its `same-name` diagnostic.

The Release test-project build completed with zero warnings/errors. A direct
invocation of 90 relevant xUnit test methods/theory cases passed across dynamic
imports, static function pointers, fixture inventories, HostContext, and
generic rehydration. The normal focused `dotnet test` attempt aborted before
test execution because VSTest did not connect to testhost within 90 seconds;
this is a local runner limitation, not the hosted failure cause. Run
#49129630165 at `e70956d` was the baseline recorded at that checkpoint, with
18 existing positives and no new positives. It was superseded by run
#49166608113 at `a25a9a9`, which was green and verified those 18 positives
with no new positives, confirming the earlier root correction. That run
predates the current local re-review fixes; no hosted result for this round,
fresh locked-row replay claim, or support-promotion change is available.
`child.general-ownership` remains open.

**Formal re-review 2 findings and local fixes.** The full re-review at
`elim10-agy-review2.txt` identified PLT entry-root ingress, missed Go CFG
successors, an X30 external-exit gap, and stale fixture currency. Before
patching, the shared inventory routes were enumerated: function symbols,
`e_entry`, `DT_INIT`/`DT_FINI`, dynamic and section lifecycle arrays,
IRELATIVE, IFUNC, and FDE entries all reach `GetEntryRoots.AddRoot`; direct
branches/calls use their separate target validation; outside fallthrough is
handled in route construction; X30 returns use `IsUnsafeReturn`; and all
unknown indirect exits, external direct targets, known indirect targets
outside the decoded slice, and external fallthroughs share `IsUnsafeExit`.

1. **Checkpoint `fad9575` — PLT roots and fallthrough.** PLT code ranges now
   reject every ELF/static/lifecycle/FDE/resolver root. Fallthrough from
   outside a PLT range into it rejects, while internal PLT flow remains
   modeled. Direct targets continue to allow only the separately validated
   exact PLT stub route. Four root variants and an outside-fallthrough
   regression were red before the fix; the exact-stub baseline remains a
   positive.
2. **Checkpoint `7a2ffa6` — Go CFG successor closure.** The bounded
   intra-owner CFG now enqueues reachable BL targets with X30/flags cleared
   and keeps the existing call-return successor with caller clobbers. Every
   reachable sibling `BR X27` is either connected through a separately
   validated B.HI or constant-index read-only table, or fails closed as an
   unmodeled sibling branch. Out-of-range target indexes retain a precise
   source-bound reason. The intra-function BL mutation, sibling constant-table
   back-edge, and diagnostic assertions were red before the change. This is
   bounded to the pclntab owner; it is not a full-code owner scan.
3. **Checkpoint `adab292` — X30 external exits.** Return and external-exit
   checks now share the predicate that rejects X30 addresses inside PF_X loads
   when the address is absent from the decoded route inventory. The regression
   drove a root LR into an executable load gap before a BR X16 external tail;
   it was red before the guard and green after it. The separate RET path stays
   covered by the same predicate.

After the fixes, the Release direct-invocation harness passed 30 focused
cases: PLT root/fallthrough negatives; exact guarded-table positives; Go CFG,
out-of-range, and transfer negatives; Go reflectcall unresolved cases; and
the executable-gap exit negative. The sibling-table failure reports
`go-intra-function-cfg:cfg-index-out-of-range:122C:x2`. `git diff --check`
passed. The focused VSTest runner remains unable to connect to testhost within
90 seconds; no VSTest suite pass is claimed.

At the re-review 2 checkpoint, the latest hosted baseline was run
[#49166608113](https://github.com/SMlc666/urprotect/actions/runs/49166608113)
at code head `a25a9a99ae975cfde75c5cfed83bfeebc8a46964`: CI was green and its
artifact verifies the 18 existing positives with no new positives. It
predated `fad9575`, `7a2ffa6`, and `adab292`; it did not verify that local
review round.

## PR #63 formal re-review 3 — X30 joins, bounded arithmetic, and Go ingress

The full read-only review `elim10-agy-review3.txt` found five findings and a documentation currency gap. Before editing, the sibling surfaces sharing these guards were enumerated:

| Surface | Enumerated routes and disposition |
|---|---|
| Entry roots | Executable-kind `e_entry`; defined function symbols; every defined non-local dynamic symbol regardless of type/size; `DT_INIT`/`DT_FINI`; dynamic-tag and section-backed preinit/init/fini arrays; FDE starts; IRELATIVE and IFUNC resolvers. All flow through root validation; PLT roots and roots inside protected Go sequences reject. Dynamic symbols resolving to non-executable data are not code roots; uncovered executable roots fail closed. |
| Direct transfers and fallthrough | Direct B/conditional B/BL targets retain their own target checks; outside fallthrough into PLT remains rejected and internal PLT flow remains modeled. Go protected-range ingress separately checks direct branches, checked X27 table edges, and decoded entry roots. |
| Computed transfers | Generic exact PLT `BR X17` and weak-GOT `BR X16` contracts remain narrow. Go `BR X27` target validation is shared by straight-line B.HI tables, constant-index tables, the intra-owner CFG's guarded and constant-index siblings, and relocation-backed table reads. Every Go table target in PLT code rejects, including exact stub starts; direct calls to an exact validated PLT stub remain their separate permitted route. Reachable unmodeled computed siblings still reject. |
| X30 returns and exits | Direct ADR/ADRP values, BL/BLR continuations, saved stack slots and reloads, register joins, and stack-slot joins all use the shared unsafe-destination rule. Both `RET` and external exits reject undecoded executable addresses and PLT/weak-hook/Go guarded-sequence destinations. A merge to `SafeExit` is permitted only after both address facts independently pass that rule. Authentic modeled call continuations inside a Go owner retain their specific provenance. |
| Lifecycle and loader roots | Both dynamic-tag and section-backed lifecycle-array readers remain bounded and converge on `GetEntryRoots.AddRoot`; slot bounds, file backing, relocation ownership, RELRO stability, and selected-range target checks are unchanged. IRELATIVE/IFUNC remain unavailable until resolver-return targets are modeled. |
| Memory effects and arithmetic | Scalar/pair/atomic stores, stack aliases, escaped pointers across calls, and exact X30 reloads continue through the decoder memory-effect classifier and bounded stack-slot work budget. Go MOVZ index values now use unsigned-wide arithmetic before the limit check. ABS64 negative-addend magnitude handles `long.MinValue` without negation overflow and reports `Unsupported` if the target cannot be represented. |
| Publication | Planning and rehydration still rederive the source-digest-bound inventory; no producer-side evidence substitutes for the publication check. These fixes do not create an image-wide BLR-owner set or alter selectors. |

1. **Checkpoint `01aac5b` — preserve unsafe X30 addresses across joins.** The common link-value safety context now checks undecoded `PF_X`, PLT/weak-hook forbidden ranges, no-interior-entry ranges, and Go guarded/intra-owner ranges at returns, external exits, and before `SafeExit` merging. The direct branch-around-gap join, weak-GOT mid-sequence return, and Go guarded-midsequence return regressions were red before the fix. The focused post-fix direct harness passed 12 cases, including the preserved exact-call-continuation paths.
2. **Checkpoint `3938c14` — make bounded arithmetic fail closed.** Go MOVZ values are unsigned before shift and index-limit validation. ABS64 target derivation no longer negates `long.MinValue`; unrepresentable targets return `Unsupported`. The MOVZ LSL #48 and long-min addend regressions reproduced the overflow before the fix; 9 focused direct cases passed after it.
3. **Checkpoint `2bab8eb` — include all defined dynamic symbols as roots.** Root enumeration now includes every defined non-local dynsym row, including STT_NOTYPE and zero-size STT_FUNC, while ignoring non-executable data as code. Both symbol-form regressions were red before the change; 7 focused cases passed after it.
4. **Checkpoint `578e792` — close Go table-to-PLT and protected-root ingress.** The shared Go table-target validator rejects all PLT code ranges in every sibling table path. `HasGoProtectedRangeIngress` now checks FDE starts and defined non-local dynsym starts against guarded ranges. The exact-stub-start table, FDE ingress, and dynamic-symbol ingress negatives reproduced acceptance before the fix; after it, 8 focused cases passed, including five nearby guarded-table positives.

The Release test assembly built successfully. The normal focused VSTest invocation could not connect to testhost within 90 seconds, so no VSTest pass is claimed; direct focused invocations above are the local regression evidence. `git diff --check` passed after code checkpoints. No fresh replay of the six locked rows is claimed because the sanitized local evidence did not retain their raw members and acquisition/replay is CI-only. Their earlier source-bounded dispositions remain observations, not impossibility findings. No selector was broadened, no new positive or support promotion is claimed, and `child.general-ownership` remains open.

At the review-3 checkpoint, the last fully green hosted observation was run
[#49179042360](https://github.com/SMlc666/urprotect/actions/runs/49179042360)
at code head `727bace5fe6c4bbb98614ac45a4b2e4edc9f6134`; the pull-request run
completed successfully with green CI. Its artifact verifies the 18 existing
positives and records no new positives. It predates local checkpoints
`01aac5b`, `3938c14`, `2bab8eb`, and `578e792`, so it does not verify those
changes.

## PR #63 managed-test regression — exact Go terminal call continuation

Read-only inspection of hosted run
[#49191836168](https://github.com/SMlc666/urprotect/actions/runs/49191836168)
shows PR head `5c7c7db` tested in the merge checkout `1ceecf1`. The Release
build succeeded with zero warnings and errors. `managed-tests` passed 1,407 of
1,409 tests; `ci-quality-gate` failed because that required job failed. All
other validation jobs, including `real-sample-matrix`, succeeded.

The first failure was a genuine regression in
`GoFunctionOwnerClosedEntryInventoryAcceptsExactMorestackUndefinedReturnGuard`:
`go-image-link-register-route-closure:unsafe-return`. The producer validates a
`runtime.morestack` BL immediately before a known terminal-undefined suffix.
Its authentic BL continuation is exactly the suffix start, which is omitted
from the decoded instruction map. The re-review 3 X30 join guard therefore
treated that exact call continuation like an arbitrary X30 address into
undecoded `PF_X` and failed closed. This is a valid source-proved terminal
continuation, so the positive fixture must remain accepted.

Before changing the guard, the sibling paths sharing terminal-range treatment
were enumerated:

| Sibling path | Disposition |
|---|---|
| Go terminal-range producers | The bounded validators recognize only the exact `runtime.systemstack_switch`, `runtime.morestack`, and `runtime.abort` suffix forms; their starts and extents are source-derived. The Morestack form additionally requires the immediately preceding same-owner `BL`. |
| ELF, function, dynsym, FDE, and lifecycle roots | These flow through Go protected-range ingress checks; terminal suffix roots reject. Dynamic and section-backed lifecycle readers remain bounded and feed the same entry-root checks. |
| Direct B/conditional B/BL and validated X27 table edges | All target paths are checked against strict protected terminal ranges; an edge into the suffix rejects. |
| ADR/ADRP offset targets, relocations, and raw data pointers | Source-derived address targets and data-pointer scans are checked against protected terminal ranges; they do not inherit call-continuation authority. |
| Fallthrough | Only a fallthrough whose next address is the exact start of a recognized terminal suffix is modeled as the existing terminal sink. Other missing or interior destinations remain unresolved or rejected. |
| X30 register and stack-slot flow | BL/BLR alone creates `IsCallContinuation`; saves/restores retain that value. `SafeExit` joins, `RET`, and external-exit checks share the safety predicate. The narrow exception applies only to an authentic call continuation at an exact recognized suffix start; arbitrary ADR values, roots, and suffix interiors remain unsafe. |

Checkpoint `44ab92d` adds the recognized terminal starts to the bounded X30
safety context and preserves the call-continuation bit through merge decisions.
The existing exact-Morestack positive was red before the code fix. The
Morestack near-miss set now also includes ADR X30 into the terminal suffix;
existing direct-branch suffix ingress remains covered. The Release direct
harness passed 14 route checks after the fix, including Morestack/Systemstack/
abort terminal positives, X30 undecoded and weak-GOT negatives, the PLT/FDE/
dynsym Go-table negatives, and nearby guarded X27 positives. It also passed
the FIFO test in an isolated local invocation. `git diff --check` passed.

The other hosted failure was
`LinuxSafeFileInputTests.RejectsFifoPromptlyWithoutAnExternalWriter`: its
two-second wait assertion expired at exactly the bound. This is the known
intermittent FIFO promptness flake, previously observed and isolated in
[`2026-10-26-runtime-evidence-followup-pr.md`](2026-10-26-runtime-evidence-followup-pr.md);
the FIFO implementation and test were not changed. The isolated case passed
after the route checks.

Run `49191836168` predates `44ab92d`; it does not verify the local fix. At the
review-3 checkpoint, the last green hosted run was `49179042360` at `727bace`,
whose artifact verifies 18 existing positives and no new positives. It is
superseded as the latest hosted observation by the run below. No new positive,
fresh six-row replay, selector broadening, or support promotion is claimed, and
`child.general-ownership` remains open.

## PR #63 formal re-review 4 — bounded X30 pointer provenance and direct targets

The full review `elim10-agy-review4.txt` identified two code findings and a
documentation currency/contract finding. Before patching, the sibling
surfaces sharing these assumptions were enumerated:

| Sibling surface | Enumerated routes and disposition |
|---|---|
| X30 pointer sources | Generic and Go link-register route analysis share `TryReadRelocatedPointer` and accept only plain 64-bit LDR sources. Raw file bytes, dynamic RELA, section RELA, offset/pre-index/post-index addressing, and W/X register writes were covered. Reads require a unique file-backed loader-stable slot; writable exact-RELRO slots additionally require a runtime-loader profile. Dynamic RELATIVE requires symbol zero, nonnegative addend, and exclusive writer ownership. Section-backed reads require ABS64, a valid ordinary in-range section index or `SHN_ABS`, and checked signed `S+A`; unsupported forms fail closed. Post-index reads use the pre-update base, and every W-register write clears the address fact. |
| Other pointer consumers | Lifecycle arrays retain their bounded metadata/slot/RELRO/root checks. Weak-GOT retains its exact RELRO and relocation-writer proof. Go indexed tables retain read-only program-range validation. Raw pointer probes remain bounded discovery/rejection checks and do not grant function ownership. No sibling consumer inherits the X30 reader's authority. |
| Direct transfers and selected CFG | Generic and Go direct B/B.cond/BL scans, selected-function CFG edges, and the shared LR graph all converge on exact target validation. Direct and validated-table destinations must be aligned exact decoded instructions in executable `PT_LOAD` memory. Data, executable gaps, missing mappings, and unmapped destinations fail closed, including a selected BL. Exact validated PLT stub calls remain their bounded exception. |
| Other route sinks | Unknown indirect exits without a statically validated destination remain distinct from malformed direct targets. The source-validated Go terminal-undefined fallthrough sink remains narrow. Neither sink converts data/unmapped addresses into accepted direct targets. |
| Entry/lifecycle/publication | ELF symbols, FDEs, lifecycle arrays, IRELATIVE/IFUNC, PLT/weak-GOT ingress, Go tables, and source-digest rehydration keep their existing independent guards. No full-code owner scan, selector widening, or general-ownership claim was added; `child.general-ownership` remains open. |

Checkpoint `e648618` bounds X30 pointer facts to loader-stable slots, validates
relocation kind/addend/writer details, models plain LDR addressing modes, and
clears address facts after every W-register write. The mutable-slot, signed
ABS64, unsupported relocation, post-index, and W-register regressions were red
before the fix; the focused Release pointer runner passed 7/7 cases.
Checkpoint `51db36e` rejects every direct or validated-table destination that
does not name an aligned exact decoded executable instruction. Data and
unmapped target regressions cover low-level B/B.cond/BL paths and both generic
and Go producers, including selected BL. The focused Release direct-target
runner passed 26 cases, retaining exact validated PLT, Go table, and terminal
sink controls. These are local focused checks; no VSTest suite or six-row
replay is claimed for these checkpoints. The final combined Release
direct-invocation probe then passed 28/28 cases across the pointer, transfer,
terminal-continuation, and accepted-control regressions.

At the review-4 checkpoint, the latest fully green hosted observation was run
[#49197408262](https://github.com/SMlc666/urprotect/actions/runs/49197408262)
at head `d87812704df1b728efae66cb22e0e48e6908017e`; all required CI jobs were
green and its artifact verifies the 18 existing positives with no new
positives. It predates local checkpoints `e648618` and `51db36e` and does not
verify the review-4 fixes. The later review-5 hosted and local evidence is
recorded below.

## PR #63 formal re-review 5 — SP aliases, loader RELRO, and ELF section indices

The full review `elim10-agy-review5.txt` identified two high-severity proof
gaps and one low-severity relocation edge case plus contract/documentation
drift. The shared paths were enumerated before each implementation change:

| Finding | Sibling paths and disposition |
|---|---|
| SP derived from a tracked GPR | `TransferStackPointer` feeds the shared LR route analyzer used by both Generic and Go closed-entry producers. Its stack offset keys X30 spills/reloads and memory writeback slots, so an incorrect SP fact can make a later X30 load appear to restore `SafeExit`. `ADD`/`SUB` immediate transfers from any tracked SP-derived GPR now use the full base-plus-displacement expression; pure 64-bit `MOV` aliases remain modeled. Unsupported SP writes clear the SP offset. Go's separate stack-pointer escape handling, pair/writeback handlers, and writeback-base invalidation remain independent and fail closed. |
| Writable RELRO | `IsLoaderStableFileBackedRange` is shared by dynamic metadata/lifecycle-array checks and raw/relocated X30 pointer slots for Generic and Go owners. Writable exact-RELRO bytes are stable only with a runtime-loader profile: exactly one `PT_INTERP`, or an `ET_DYN` `SharedObject` loaded by another image's linker. `StaticPieExecutable` and static executables without an interpreter are rejected. Weak-GOT retains its separate exact-one-`PT_INTERP` guard; read-only file-backed ranges remain eligible. |
| Relocation symbol section indices | `TryGetRelocationTarget` feeds lifecycle relocation checks and X30 pointer reads and has separate section-symbol and dynamic-symbol branches. Defined symbols now require `SHN_ABS` or an ordinary nonzero section index below `SHN_LORESERVE` and below the parsed section-table count. `SHN_COMMON`, `SHN_XINDEX` (not resolved by these parsers), other reserved values, and out-of-range indices are unsupported. Undefined dynamic imports retain only the existing bounded `GLOB_DAT`/`JUMP_SLOT` non-pointer case; parser preservation of the raw u16 field is unchanged. Other nonzero `SectionIndex` predicates are root/completeness guards or conservative collision checks and were not broadened. |
| Documentation and scope | README, fixture README, quality guidelines, and this plan now state the exact SP facts, runtime-loader requirement for writable RELRO, reserved-index rule, and current hosted baseline. The weak-GOT rule and `child.general-ownership` boundary remain separate. No selector or owner set was broadened. |

The regressions were red against the pre-fix code: both tracked-register SP
ADD/SUB cases accepted the selected-interior return; lifecycle and X30 tests
treated writable static-PIE RELRO as stable; and section/dynamic relocation
tests resolved reserved and out-of-range indices as pointers. Checkpoints:

1. **`d90dd1c` — tracked SP aliases.** Only checked 64-bit ADD/SUB immediate
   transfers from tracked bases and pure 64-bit MOV aliases retain SP facts;
   unsupported writes clear the offset. The direct Release SP probe passed
   four cases, including exact pair reload and call invalidation controls.
2. **`5996ae3` — runtime-loader RELRO gate.** Static PIE no longer treats
   writable RELRO as relocated or sealed. The static-PIE lifecycle-array and
   X30 pointer regressions passed; exact RELRO and read-only pointer controls
   also passed.
3. **`a10a27d` — symbol section-index validation.** The resolver accepts
   ordinary in-range indices and `SHN_ABS`, rejects reserved and out-of-range
   values in both symbol-source paths, and preserves the unresolved-import
   disposition. Both section-index regression methods passed, including
   ordinary/absolute controls.
4. **`bd80f01` — shared-object RELRO control.** A no-interpreter ET_DYN shared
   object remains eligible for exact RELRO when its runtime loader owns
   relocation and sealing. The focused static-PIE/shared-object test passed.

The final focused Release direct-invocation groups passed: SP alias cases 4/4,
X30 pointer/control cases 7/7, static-PIE lifecycle/pointer cases 2/2, and
section-index cases 2/2. A local VSTest attempt did not connect to the test host
within 90 seconds, so no full VSTest-suite pass is claimed. No fresh six-row
CLI replay or impossibility finding is claimed for the six locked rows.

The preceding green hosted observation is run
[#49212101732](https://github.com/SMlc666/urprotect/actions/runs/49212101732)
at code head `28ee228ed168eef018e7b85ca002dca77d4d369f`; `gh` reports completed
success and all required CI jobs green. The real-samples artifact verifies 18
existing positives and no new positives. It predates local checkpoints
`d90dd1c`, `5996ae3`, `a10a27d`, and `bd80f01`, so it does not verify these
review-5 fixes. No new positive, selector broadening, or support promotion is
claimed; `child.general-ownership` remains open.

## PR #63 formal re-review 6 — pair-load provenance, Go call clobbers, RELRO, and relocations

The full re-review identified two high-severity route-proof gaps and several
low-severity RELRO/relocation edge cases. Sibling surfaces were enumerated
before implementation:

| Finding | Shared siblings and root fix |
|---|---|
| Pair-load state ordering | `HostContextLinkRegisterRouteInventory.Transfer` serves Generic and Go producers. Its sibling effects include scalar and pair loads, pair stores, X30 save/restore slots, stack-base spills, output facts, and writeback-base invalidation. Transfer now snapshots every GPR output's address and stack-base facts from the pre-instruction state before the memory handler mutates SP or a base register. All pair lanes use that same state. |
| Go `AfterCall` X30 clobber | `TryProveGoIntraFunctionCfgIndexedX27Bound` has separate intra-function callee and post-call continuation successors. Both now invalidate X30 range facts; the continuation clears X0–X30, while register 31 remains untracked. Guard evaluation, indexed table loads, selected-function LR analysis, and sibling table destinations retain their own checks. |
| Multiple `PT_GNU_RELRO` headers | Lifecycle and writable loader-stable ranges, HostContext relocated-pointer reads and weak-GOT routes, and the relative-function-owner provider all consume RELRO evidence. The shared cardinality helper requires exactly one header in the whole image before any writable RELRO proof; read-only file-backed ranges remain independent of RELRO. |
| RELATIVE and linked-symbol provenance | `BoundedRelocationOffsetIndex.TryResolve` is the lifecycle route; `TryGetRelocationTarget` is shared by the closed-entry relocation scan and section-backed X30 pointer route. Both now require dynamic provenance, symbol index zero, and a nonnegative addend for RELATIVE. Dynamic symbols resolve only through `.dynsym`; section-only rows resolve only through their linked table, and a section-linked `SHN_UNDEF` is unsupported with no dynamic-table fallback. |

Checkpoint commits:

1. **`e738763` — snapshot pair-load output facts.** The pre-index writeback
   and same-register-base lane-alias regressions were red first: inventory
   creation returned evidence for the selected-interior return. Both pass
   after the pre-state snapshot.
2. **`06ebdec` — clear Go X30 range facts after calls.** The X30-indexed
   `BR X27` regression was red first: the provider accepted the dispatch
   because `AfterCall` retained the bounded zero value. The post-call state
   now clears X0–X30; the rejection and existing valid guarded-table control
   pass.
3. **`f6e2e6a` — reject multiple RELRO headers.** The disjoint-header
   lifecycle/HostContext range and relative-owner regressions were red first.
   The shared helper closes all three consumers. Exact single-header pointer,
   relative-owner, and weak-GOT positives continue to pass.
4. **`5f7ad7f` — require dynamic RELATIVE provenance.** The dynamic
   nonzero-symbol RELATIVE case and section-linked undefined-symbol fallback
   were red first. Lifecycle resolution now rejects section-only RELATIVE rows
   and dynamic RELATIVE rows with nonzero symbol indices; section `SHN_UNDEF`
   never resolves through `.dynsym`.
5. **`b09dbce` — strengthen the section-only RELATIVE regression.** Its
   dynamic snapshot now matches the fixture metadata, so the test reaches the
   source-classification decision instead of failing for a mismatched dynamic
   relocation snapshot.
6. **`7ca5ab7` — cover duplicate RELRO through weak-GOT routing.** The test
   extends a writable load with a second, disjoint RELRO interval and verifies
   that the Generic weak-hook inventory rejects it.

The focused Release direct-invocation runner passed **20/20 xUnit methods**
across the new regressions and existing positive controls. Local VSTest reached
test discovery, stalled while starting execution, and was canceled; no full
VSTest-suite pass is claimed.

Hosted run
[#49225824438](https://github.com/SMlc666/urprotect/actions/runs/49225824438)
completed successfully at code head `3fac3f3910a535e3350598d25b3452263bd80b55`.
Its real-samples artifact verifies the 18 existing positives and no new
positives. It predates local review-6 checkpoints `e738763`, `06ebdec`,
`f6e2e6a`, `5f7ad7f`, `b09dbce`, and `7ca5ab7`; it does not verify these fixes.
No fresh six-row CLI replay, selector broadening, new positive, or support
promotion is claimed. The six locked rows retain their prior fail-closed
observations; the unbounded aria2/cpio/gnu-tar routes are not declared
impossible. `child.general-ownership` remains open.

## PR #63 formal re-review 7 — caller stack effects and spill provenance

The full review identified two shared LR-route proof gaps, one decoder effect
gap, and documentation drift. The sibling surfaces were enumerated before
patching:

| Finding | Sibling routes and disposition |
|---|---|
| Caller stack writes across calls | At review-7 checkpoint `40e9745`, the shared `HostContextLinkRegisterRouteInventory.Transfer` handled direct BL and indirect BLR for Generic and Go inventory paths, their call-target and continuation states, plus X30 stack slots and stack-base spills. `CreateCalleeEntry` remained its separate clean callee seed. That checkpoint had no per-callee stack-write summary, so every BL/BLR cleared all caller `StackSlots` and `StackBaseSpills` and made `StackBaseEscaped` sticky. This covered positive offsets from entry SP and reuse of deallocated caller slots below entry SP after frame allocation; no register alias observation was used. The later bounded local call-effect correction is recorded below. |
| Stack-base spill reload laundering | The shared transfer examines explicit GPR inputs and memory Base/Index inputs before scalar and pair memory effects mutate facts. Exact unindexed 64-bit LDR/LDUR and LDP/LDNP reloads from a known spill may restore it. Indexed, unknown-address, non-GPR destination, and unmodeled forms retain unknown/escape state; overlapping stores invalidate the spill. Generic and Go paths share this rule. |
| Section-only ABS64 raw pointer | `TryReadRelocatedPointer` is the Generic/Go X30 pointer route. Since the runtime loader does not apply section relocations, section-only ABS64 is accepted only when raw file bytes equal checked `S+A`. Dynamic RELATIVE remains tied to its dynamic row, symbol-zero, nonnegative-addend, and loader-stability proof. Lifecycle-array resolution and `BoundedRelocationOffsetIndex` use separate resolvers and were not granted X30 pointer authority. |
| Pair writeback alias | Decoder memory-effect classification covers STP/STNP stores and LDP/LDNP loads, including 32/64-bit lanes. A writeback base alias with either data lane is unclassified for loads and stores; existing load duplicate-destination rejection remains. Such a shape cannot create trusted stack or X30 spill facts. |

Checkpoint commits:

1. **`f054b1e` — preserve stack-base provenance across reload forms.** The
   indexed-LDR and non-GPR-destination regressions were red before the guard;
   indexed, unknown-address, and non-GPR reload paths now preserve fail-closed
   escape state. The combined focused probe includes all four reload variants.
2. **`40e9745` — invalidate caller spill facts across calls.** Positive-offset
   writes and frame reuse below the caller entry SP were red before the call
   boundary change. Direct BL and indirect BLR now clear caller stack facts
   unconditionally in the shared analyzer.
3. **`4516620` — require raw section ABS64 value.** A section relocation whose
   raw bytes did not equal resolved `S+A` was red before the change; the exact
   raw-value control still passes.
4. **`d17f7ec` — reject pair writeback base aliases.** `STP X19,X20,[X19,#16]!`
   was classified as a plain write before the guard and is now unclassified;
   pair-load alias rejection remains covered.

The Release test-project build completed with zero warnings and errors. The
focused Release direct-invocation probe passed 28/28 xUnit methods across the
review-7 regressions and existing positive controls. This is not a full VSTest
suite result.

Hosted run
[#49238731294](https://github.com/SMlc666/urprotect/actions/runs/49238731294)
completed successfully at code head `bbb62a3866b17e369243fa22f09303c97d5a1dba`;
the real-samples artifact verifies 18 existing positives and no new positives.
It predates review-7 checkpoints `f054b1e`, `40e9745`, `4516620`, and `d17f7ec`,
so it does not verify these fixes. No fresh six-row replay, new positive,
selector broadening, or support promotion is claimed. The six rows retain their
prior fail-closed observations, the unbounded aria2/cpio/gnu-tar routes are not
declared impossible, and `child.general-ownership` remains open.

## Hosted run 49255219819 — bounded local call-effect correction

Hosted run [#49255219819](https://github.com/SMlc666/urprotect/actions/runs/49255219819)
at `8158acc7a07dcf2d8cbd86adc75b54e08673c0eb` failed `managed-tests` and
`protection-and-tls`. Managed tests reported 47 failures and 1,411 passes;
the failures included closed-entry owner and fixture routes ending in
`IndirectTargetUnresolved` or `unsafe-return`. In `protection-and-tls`, the
transformed TLS matrix step passed, then the CFI/unwind evidence producer
failed at `urp_entry` (`0x10000`), BLR `0x10030`, with
`function-owner-link-register-route-inventory:unsafe-return` and zero
transformed functions. Neither failed log contains a FIFO failure.

The route analyzer could not recover the exact static callback target after
the production ADRP/ADD value was stored and reloaded through `[SP,#40]`. It
treated the call as opaque, retaining the caller's saved-X30 slot under the
Generic owner AAPCS boundary even when the local callback body overwrote that
slot. The regression first restored the fixture's BLR and confirmed its benign
callback still proves closed entry, then changed the exact local callback to
overwrite `[SP,#8]` and observed the unsafe inventory be accepted. Checkpoint
`c8557a5` tracks exact 64-bit GPR address spills across scalar and pair
SP-relative stores/reloads, overlapping and unbounded writes, route joins, and
bounded local-call returns. Exact local target simulation then observes the
saved-X30 overwrite and fails closed. No owner selector or six-row disposition
was broadened.

The Debug test-project build passed with zero warnings/errors. Focused direct
invocations passed 16/16 cases, including local callee safe/unsafe controls,
stack-spilled static target, the unselected computed-transfer negative,
existing stack invalidation regressions, CFI fixture inventory, static and
dynamic owner workflows, HostContext callback publication, and relocation
enumeration. This is not a full VSTest pass. The
latest fully green hosted artifact remains run #49238731294, which verified 18
existing positives and no new positives. Checkpoint `c8557a5` has no hosted
verification at this checkpoint; there is no fresh six-row CLI replay,
support promotion, or impossibility finding. `child.general-ownership` remains
open.

## Hosted run 49278194334 — direct-entry expectation update

Hosted run [#49278194334](https://github.com/SMlc666/urprotect/actions/runs/49278194334)
tested head `db746e5e4e390e6e5e7e5482003736c83c47c764`. The managed-test log
reports 1,461 passed and one failed assertion:
`GenericClosedEntryInventorySeparatesDirectBranchFromCallStackEffects`
expected `false` for a direct BL to the exact selected entry, but the bounded
local call summary returned `true`. This is an outdated expectation: the
selected entry has an exact bounded body, and the proof is scoped to the
selected function's route closure; it does not assert that the observer
preserves its own X30 after the call. The direct B case was already accepted.

Sibling dispositions remain explicit: malicious exact local callees that
overwrite saved X30, stack-alias escapes, recursive or unmodeled calls, and
unbounded targets remain fail-closed; unselected computed BLR remains rejected;
Go opaque indirect calls receive no unresolved AAPCS assumption. No owner
selector or entry range changed. Checkpoint `50ca779` replaces the stale theory
expectation with separately named direct-call and direct-branch positive
facts. Its Debug test-project build passed with zero warnings/errors; focused
direct invocations passed 10/10 cases, including those positives and the
malicious-callee, recursive, unselected-transfer, and stack invalidation
negatives.

`protection-and-tls`, `real-sample-matrix`, and every validation job except
`managed-tests` passed in run `49278194334`; `ci-quality-gate` failed only
because the managed lane failed. No FIFO failure appears in the log. The run
exercised the prior implementation checkpoint in its successful lanes but is
not fully green and does not verify `50ca779`. At that checkpoint, the latest
fully green row-count artifact was run `49238731294` (18 existing positives,
no new positives).
No fresh six-row CLI replay, new positive, selector broadening, support
promotion, or impossibility finding is claimed; `child.general-ownership`
remains open.

## PR #63 formal re-review 8 — local root fixes and current evidence

The review-8 findings were enumerated across their sibling routes before
patching:

| Finding | Sibling routes and disposition |
|---|---|
| Bounded call-summary worklist | Conditional and unconditional edges, calls and continuations, loops/backedges, joins, all return states, recursion, and the instruction/state budgets share `TrySimulateCallTarget`. `RouteState.MergeFrom` reports whether state changed, so only changed joins re-enter the queue; unchanged backedges terminate. Each reachable return still contributes to the merged call result, and a missing return or exhausted budget fails closed. |
| Call-boundary stack and register effects | Exact local direct/BLR targets use bounded body summaries; recursive, ambiguous, unmodeled, and unresolved targets fail closed. Returned stack-base spills at or above the callee entry SP become sticky escape because the summary does not propagate new caller memory facts. Existing stack-base spills, X0-X29 stack-base aliases, unknown SP, saved-X30/address spills below current SP, and register-address spills below SP prevent an exact validated AAPCS boundary from retaining caller slots. X19-X29 provenance survives only that exact validated AAPCS target; Go and unknown-ABI calls clear it. `CreateCalleeEntry` remains a separate clean seed. |
| Generic unresolved-call effect exception | `HostContextClosedEntryInventory` passed `allowUnresolvedAapcsIndirectCalls` into the shared `TryApply` call-effect path. That let an unresolved BLR preserve caller stack facts at any selected or nonselected call site reached by the Generic/Go route walk; it did not establish the target owner or computed-transfer closure. The flag is removed from the producer and analyzer. Exact bounded local bodies and the source-validated exact PLT-stub target set remain; unresolved BLR calls invalidate caller facts, and nonselected computed transfers still need their separate exact route contract. No owner selector or destination set changed. |
| Pair memory-input overlap | Scalar accesses and pair loads/stores share `HasStackBaseRegisterOrMemoryInput`. Pair footprints count both lanes for LDP, LDNP, LDPSW, and supported exclusive pair forms, whether lanes are projected as a `RegisterPair` or separate registers. This covers aligned, partial, and unaligned second-lane overlap; unknown or malformed lane counts fail closed. Scalar addressing, base/index provenance, writeback, and the separate pair spill/LR transfer keep their existing checks. |
| Documentation and hosted attribution | README, the real-samples fixture README, quality guidelines, and this plan distinguish local review-8 verification from the last hosted artifact. The hosted positive count remains 18 with no new positives. The six row dispositions are unchanged; no fresh row replay or impossibility claim is made. |

Checkpoint `0ae6f5d` fixes these shared producers and adds the review
regressions. The changed-state call-join regression reproduced the worklist
inversion before its fix, and a separate safe-loop control confirms unchanged
joins now terminate. RED also reproduced caller and returned stack-spill loss,
unsafe SP/address-spill AAPCS boundaries, lost X19-X29 target provenance,
unresolved computed BLR acceptance, and pair-lane overlap. In particular,
before the pair-width fix the route with
`LDP W0,W1,[SP,#12]` and lane 1 overlapping a spilled stack pointer remained
closed; the same regression now rejects it. Exact local safe callees remain a
positive control, malicious local callees remain negative, and exact validated
AAPCS calls retain only their callee-saved X19-X29 facts.

The Debug test-project build completed with zero warnings and errors. Focused
direct invocation passed 27/27 cases across 19 review and neighboring
regression methods. The ordinary VSTest invocation timed out after 90 seconds
while connecting to testhost, before producing a test result, and is not
counted. `git diff --check` passed. The sanitized checkout has no retained raw
members for the six locked rows and the acquisition/replay path is CI-only, so
no fresh local six-row replay is claimed.

Hosted run
[#49284984963](https://github.com/SMlc666/urprotect/actions/runs/49284984963)
completed successfully at code head
`2f166acc0953fee6c587cf102434b31a1416f68b`; its real-samples artifact verifies
the 18 existing positives and no new positives. This hosted run predates
`0ae6f5d` and does not verify the review-8 changes. The Git RELATIVE slot
remains outside `PT_GNU_RELRO`; aria2's vtable and cpio/gnu-tar parser callback
sets remain unbounded by retained evidence, with no impossibility claim.
Caddy and Git-LFS retain their exact `runtime.rt0_go` owners. No selector was
broadened, no positive or support promotion is claimed, and
`child.general-ownership` remains open. Hosted verification of `0ae6f5d` and
the six locked-row replay remain open acceptance work.

## Hosted run 49309668740 — exact selected call effects in closed-entry inventory

Hosted run [#49309668740](https://github.com/SMlc666/urprotect/actions/runs/49309668740)
tested head `3f56ec9465f7708365846998b6388d76d1c398ca`. `managed-tests` failed
37 cases and passed 1,441; `protection-and-tls` passed its transformed TLS
matrix, then failed the transformed CFI producer. The CFI report identifies
`urp_entry` BLR at `0x10030` and
`function-owner-link-register-route-inventory:unsafe-return`. The managed
failures include the same HostContext route, exact dynamic-import call owners,
and dependent publication/revalidation cases. Neither failed log contains a
FIFO failure; this is a producer regression, not the known timing flake.

Review-8 correctly removed the blanket unresolved-BLR AAPCS fallback. The
closed-entry producer nevertheless needs stack effects for a selected call
whose owner has been proved exactly; before this fix it tried to derive those
effects before producing the inventory that the normal owner proof requires.
Checkpoint `a67cc38` runs a bounded call-owner proof over the exact selected
function extent before the X30 route walk. It records AAPCS call-site facts
only after the ordinary exact owner proof succeeds. HostContext callback
proofs use a provisional context that already matches the exact source and
profile entry; exact imported `STT_NOTYPE` GLOB_DAT owners get AAPCS treatment
only after the existing undefined-symbol, relocation, slot, version, and
source-use checks succeed. Unknown-ABI and unselected computed calls still
invalidate caller facts and remain fail-closed.

The prepass's sibling relocation reads were enumerated before patching: dynamic
GOT-owner lookup and section-linked ADRP/ADD owner lookup, including its
uniqueness recheck. `BoundedRelocationOffsetIndex` now exposes captured
snapshots of both tables. Dynamic import owner resolution uses the dynamic
snapshot and captured relocation counts; static function-pointer proof uses
the section snapshot for both producer rows and uniqueness checks. The
counting-list regression verifies one enumeration of each source table.
Publication-time closed-entry revalidation
also receives the expected profile and symbol; the exact HostContext entry is
checked through `HostContextProofContextFactory` instead of a generic owner
provider, while other exact function entries retain the generic path. The
HostContext missing-inventory and tampered-callback tests continue to reject.

Verification: the Debug test-project build passed with zero warnings/errors.
Focused direct invocation passed all 37 cases that failed in hosted
`managed-tests`, including all import-owner version and tamper mutations. The
new exact `STT_NOTYPE` owner regression and the relocation enumeration test
also passed. Unknown-ABI calls, unselected computed BLR, unselected
vtable/setjmp dispatch, and selected non-call computed branches remain rejected.
The filtered VSTest invocation aborted after 90 seconds because it could not
connect to testhost; it is not counted as a suite result. `git diff --check`
passed. At this historical checkpoint, `a67cc38` had not yet received hosted
verification; run `49330170336` below later verified its ancestor at `c7a0a9f`.

At the time of hosted failure `49309668740`, the latest fully green hosted
row-count artifact was run
[#49284984963](https://github.com/SMlc666/urprotect/actions/runs/49284984963):
18 existing positives and no new positives. Run `49309668740` predates
`a67cc38`. No fresh six-row replay, selector broadening, positive or support
promotion, or impossibility finding is claimed. The Git RELATIVE slot remains
outside `PT_GNU_RELRO`; aria2's vtable and cpio/gnu-tar parser callback sets
remain unbounded by retained evidence. Caddy and Git-LFS retain their exact
`runtime.rt0_go` owners, and `child.general-ownership` remains open. The
review-9 record below updates hosted currency; the six locked-row replay
remains open acceptance work.

## PR #63 formal re-review 9 — call-return facts and owner-call boundaries

The review-9 sibling routes were enumerated before patching. Each finding
crossed shared producers or proof boundaries, so the corrections apply at
those boundaries:

| Finding | Sibling routes and disposition |
|---|---|
| Local call return facts were lost | The shared Generic/Go `Transfer` and exact-local call summary cover direct calls, proved indirect callsites, call continuations, all bounded callee return paths, and caller-side X0-X29 state. A successful exact summary now propagates the conservatively merged returned stack-base known/unknown facts for X0-X29; disagreement becomes unknown. Other call boundaries retain their ABI clobbers. |
| New stack-base spills below callee entry SP were dropped | The same call summary covers scalar and pair stores, writeback and overlapping writes, SP-relative LDR/LDUR and LDP/LDNP reloads, and changed SP allocation. It copies back only spill facts consistent across every return, including offsets below the entry SP; work-limit exhaustion or ambiguous joins reject. |
| Stack-stored owner facts survived an unmodeled direct call | `Aarch64IndirectCallProofAnalyzer` owner facts include imported-function and in-image ELF-address resolutions loaded from scalar or pair spill slots. With no bounded callee memory-write summary, every direct or indirect call clears all stack-stored owner facts before later reload, owner proof, or section-linked uniqueness checks. |
| Authenticated calls could enter the validated AAPCS callsite set | The complete indirect-call inventory continues to include canonical and authenticated forms, across HostContext and GLOB_DAT sources. Only canonical `BLR` can be proved by the selected exact-owner call proof. Before accepting a site, the shared LR consumer independently checks both the indirect-call classification and `BLR` mnemonic; authenticated calls remain inventoried and fail closed. |
| Documentation and hosted attribution | README, fixture README, quality guidelines, and this plan now distinguish local review-9 verification from hosted run `49330170336`; 18 existing positives and no new positives remain the hosted artifact facts. The six row dispositions and selectors are unchanged. |

Checkpoint `63a1c7b` contains the code fix and regressions. The Debug
test-project build passed with zero warnings and errors. Focused direct
invocation passed 16 cases across 12 methods, covering returned register
aliases, local-call spills above/below entry SP, stale imported and in-image
owners across direct BL, authenticated HostContext/GLOB_DAT calls, and
neighboring unknown-ABI, unselected-transfer, exact-owner positive, and
publication/rehydration controls. These are local focused results; the
sanitized checkout does not retain the raw six locked row inputs for replay.

Hosted run
[#49330170336](https://github.com/SMlc666/urprotect/actions/runs/49330170336)
completed with CI green at code head `c7a0a9f`; its real-samples artifact
verifies 18 existing positives and no new positives. It is the latest fully
green hosted row-count observation recorded here. Its head includes predecessor
checkpoint `a67cc38` but predates `63a1c7b`, so it does not verify the local
review-9 correction. The Git
RELATIVE slot remains outside `PT_GNU_RELRO`; aria2's vtable and cpio/gnu-tar
parser callback sets remain unbounded by retained evidence, with no
impossibility claim. Caddy and Git-LFS retain their exact `runtime.rt0_go`
owners. No fresh six-row replay, selector broadening, new positive, or support
promotion is claimed, and `child.general-ownership` remains open.

## Elimination Slice 11 — jump-table guard re-entry edges

**Status:** in progress (2026-12-15). Scope is the three existing glibc
`main` jump-table rows: apache2 `dynsym:3347` (BR file offset 260,672),
neovim `dynsym:2543` (BR file offset 554,460), and nginx `dynsym:1073` (BR
file offset 153,140). The Debian package bytes were reacquired and matched the
locked archive SHA-256 values in `fixtures/real-samples/protection-policy.json`.
The local source inspection is diagnostic evidence only; it does not change the
hosted 18 validated positives / 16 rejections or claim row-level validation.

### Locked guard-edge diagnosis

| Row | Guard and selected BR | Exact out-of-range edge | Proof needed |
|---|---|---|---|
| apache2 | `CMP` `0x3fa28`; `B.HI` `0x3fa2c`; selected `BR` `0x3fa40` | The taken `B.HI` edge reaches loop head `0x3fa08`, calls `apr_getopt@plt` at `0x3fa18`, and returns to `CBNZ W0` at `0x3fa1c`. Its taken edge to `0x3fc84` bypasses the option reload and repeated `CMP/B.HI`; that route can reach unresolved `BLR X2` at `0x3ffa0`. Only the zero-return edge reloads at `0x3fa20` and rechecks at `0x3fa28/0x3fa2c` before `LDRH` `0x3fa34`. | The resolver follows the external call continuation and explores both `CBNZ` routes. It cannot prove the indirect-call route safe because the source-bound closed-entry inventory is unavailable (`function-owner-data-pointer-or-loader-mutation`); preserve `IndirectTargetUnresolved`. |
| neovim | `CMP` `0x875b0`; `B.LS` `0x875b4`; selected `BR` `0x875dc` | The in-range taken edge reaches table-base setup at `0x875c8`. The out-of-range fallthrough calls `0x1eeb00` at `0x875c4`; that uniquely owned bounded helper reaches `os_exit` and has no normal return. Separately, `CBNZ` at `0x89fe8` branches directly to `0x875b8`, the start of the B.LS fallthrough interval, and reaches that same terminal call. The indexed `LDRH` is at `0x875d0`. | The exact source-bound no-return proof discharges both guard paths. The later dispatch-return route still fails closed at `RET X30` `0x88974`; the bounded jump-table proof does not establish the stack restore after `ADD SP,SP,#0x410`. |
| nginx | `CMP` `0x255fc`; `B.LS` `0x25600`; selected `BR` `0x25634` | The in-range taken edge reaches the indexed `LDRH` at `0x25628`. The out-of-range fallthrough calls returning `ngx_log_stderr` at `0x25610`, then branches at `0x25624` to `0x25578`, the function's stack-check/return path. | Continue through the returning external call and direct branch. The route reaches `RET X30` `0x255a8` after stack adjustment and `LDP X29,X30`; the current bounded proof cannot establish restored entry-X30 provenance and preserves `IndirectTargetUnresolved`. |

### Enumerated sibling proof surface

Before implementation, the related surface was enumerated across the complete
bounded signed32 and signed-16x4 relative jump-table resolver:

- `TryGetBoundedRelativeJumpTable` distinguishes taken out-of-range `B.HI`
  from taken in-range `B.LS`, constrains the successful straight-line edge,
  and binds the table-base producer to the appropriate side of the guard.
- `TryFindOutOfRangeContinuation` is bounded to 16 instructions; it follows
  returning external direct calls through their exact in-function continuation,
  and accepts a call site as a terminal default only after exact no-return
  evidence. A local call without that evidence remains unresolved.
- `CanReachOnlyAfterRechecking` explores local direct-call targets and their
  continuations, follows external direct calls only through the continuation,
  and removes the continuation only for an exact no-return proof. Reaching the
  conditional without its compare or encountering an unresolved indirect edge
  is rejected.
- `HasUnexpectedJumpTableEntry` permits an interior direct-branch entry only
  when the bounded route terminates or reaches the exact compare before the
  load; direct calls into the guarded interval and direct re-entry at the
  conditional remain rejected.
- `TryBuildJumpTableControlFlowGraph` models an external direct call through
  its in-function continuation and keeps both the local call target and
  continuation for local calls. `EveryDispatchRoutePassesFreshBoundsGuard`,
  `TryGetExternalLinkRegisterStateAtFunctionInstructions`, and producer-
  dominance checks cover every decoded table target and default target, call
  clobbers, NZCV and index invalidation, unknown edges, returns through non-X30,
  table-base rebuilding, and cycles back to the indexed load.
- Existing regressions in `DirectCallRouteTests` and
  `FunctionProtectionTests` cover call-entry bypass, direct load bypass,
  flag clobber, missing continuation, indexed-load fallthrough, dispatch
  cycles, and no-publication on rejected proofs. Keep these negatives intact.

### Rehydration source-analysis siblings

Formal review 1 traced every source re-analysis that can encounter a bounded
jump table. The exact sibling paths are RELATIVE relocation-owner validation
(triggered by any `R_AARCH64_RELATIVE` row), GLOB_DAT object-owner validation
(any `R_AARCH64_GLOB_DAT` row), external `Branch26` tail-fixup validation,
static function-pointer owner reconstruction, static-call ownership
completeness, in-image indirect-call owner reconstruction, and HostContext
callback owner reconstruction. Rehydration now creates one source-bound
`IAarch64NonReturningCallEvidenceProvider` and passes it through all seven
paths, as well as jump-table owner-reference and terminal-call revalidation.
The static-call completeness path was found by enumerating all analyzer
factories; it was an additional sibling beyond the six listed in the review.

Two provider-free analyses remain intentional: `NonReturningCallEvidenceProvider`
does not pass itself into its own bounded target analysis, and the external
jump-table publication validator retains its strict straight-line provider
consumer. Neither path participates in production Slice 11 jump-table
`Analyze()` rehydration.

The retained fixture includes both dynamic relocation triggers and a selected
external `Branch26` tail fixup. Its red-first publication test failed before
the provider plumbing with `IndirectTargetUnresolved` followed by
`SemanticPlanMalformed` at RELATIVE-owner revalidation; it passes after the
fix. A source-mutation rehydration regression changes the helper loop to `RET`
and confirms the no-return fact is rederived and rejected. The standalone
`CanReachOnlyAfterRechecking` contract is documented as guard-recurrence only;
full resolver acceptance still depends on dispatch-route and entry-X30 checks.

The latest hosted run
[#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
passed at `b6edb07`; `managed-tests`, `real-sample-matrix`, and every
non-skipped job passed. Its artifact retains **18 validated positives / 16
rejections** among 34 selected projects, with the other 66 ineligible; the
retained-evidence checker passed all 100 projects, and no new positive was
added. This run includes the formal-review-2 changes and records all three
Slice 11 rows as `CandidateNeedsValidation` / `IndirectTargetUnresolved` at
candidate generation. No Protected Image or rehydration stage ran for these
rows. `Unknown` / `ProducerOutcomeUnavailable` is the Graphviz result, not
apache2. The local review-3 changes below postdate this hosted run.

### Acceptance and steps

The extension must keep bounded decoding and fail closed: ordinary direct calls
have only their decoded in-function continuation in this proof; local call
targets remain separately explored; an exact source-bound no-return proof may
terminate a call edge; unknown indirect calls, missing continuations, unproved
no-return claims, stale NZCV, changed index, and paths to the indexed load
without a fresh guard remain rejected. Source rehydration must independently
rederive the same guard and no-return facts.

### Post-extension local replay

Release `protect` and `protect-image` replay used the exact selected dynamic
symbol indices and source bytes whose SHA-256 values match the policy:
apache2 `e3e2ccf3248791b8541a0913b16d2ca7ea49bff634d319133225868182a44887`,
neovim `4f350bd91187b9ba4392cb48c8bc8f9d33bdba96e357540c2eb9e2032ff90ba4`,
and nginx `0d4a817a083056083c1edd2e349312820a78f7ea5aa0d14b2e1d5509f34d67fb`.
All three remain local
`CandidateNeedsValidation` / `IndirectTargetUnresolved` rows:

| Row | Local diagnostic offset | Terminal proof blocker |
|---|---:|---|
| apache2 `dynsym:3347` | 260,672 | The B.HI proof rejects the alternate `apr_getopt` return route through `CBNZ W0` and unresolved `BLR X2` `0x3ffa0`; closed-entry inventory is unavailable. |
| neovim `dynsym:2543` | 554,460 | Dispatch route reaches `RET X30` `0x88974` without proven entry-X30 restoration. |
| nginx `dynsym:1073` | 153,140 | Dispatch route reaches `RET X30` `0x255a8` without proven entry-X30 restoration. |

Each `protect-image` stage failed at `protected-image-producer` with
`publicationComplete=false`; no Protected Image, role, or evidence manifest
was emitted. Rehydration was not run because there is no Protected Image
artifact to consume. The retained no-return fixture workflow independently
passes Protected Image publication and source revalidation. These local
results do not alter the hosted total of 18 validated positives / 16
rejections. Hosted run #49472328039 at `b6edb07` records apache2, neovim, and
nginx as `CandidateNeedsValidation` / `IndirectTargetUnresolved` at their
reviewed offsets; each stopped at candidate generation with
`CandidateUnavailable`, and Protected Image, rehydration, and behavior stages
are `not-run`. In both the current and preceding artifacts, `Unknown` /
`ProducerOutcomeUnavailable` belongs to Graphviz. No new positive or support
claim is made.

- [x] Reacquire the three locked Debian packages, verify their locked archive
  digests, disassemble the exact selected `main` BR and predecessor guard, and
  enumerate the resolver/test sibling surface above.
- [x] Add red-first regressions for a returning external call followed by a
  fresh compare (`B.HI` re-entry), a proved no-return `B.LS` fallthrough, and a
  returning call followed by a branch to the function exit. Preserve negatives
  for an unproved call-to-load edge, a local call bypass, and call/index/NZCV
  clobbers. The two returning-call positives and the fixture-level no-return
  publication case were run red against the current resolver; the call-to-load,
  local-call-bypass, missing-continuation, and existing clobber negatives were
  observed passing. The test-project build passed with zero warnings/errors.
  VSTest did not connect to its testhost before discovery; these focused methods
  were invoked directly as the existing plan workaround.
  The fixture source and linked AArch64 ELF are retained under
  `tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/`. Commit the
  verified test-only checkpoint. A follow-up fixture edge reproduces neovim's
  `CBNZ` entry at `0x89fe8 -> 0x875b8`; direct focused invocation observed the
  publication regression fail at `IndirectTargetUnresolved @0x1c0` because
  that branch enters the B.LS interval before its exact no-return helper. The
  exploratory fixture that saved/restored X30 around a returning local
  helper failed later at `IndirectTargetUnresolved @0x1c4`: the bounded proof
  cannot establish that stack restore, and extending it would require broader
  stack-write/effect evidence. That trial is removed from the retained fixture;
  nginx remains fail-closed at its corresponding return-provenance gate. The
  retained fixture exercises only the proved no-return branch-entry shape and
  has SHA-256
  `1abcc003ec3ae68b7d42024bbb227c337bd1f6a042f9b84fbc87131145e4d132`.
- [x] Extend the resolver through an explicit source-bound no-return provider;
  model ordinary external calls only through their in-function continuation,
  retain local call-target exploration, and terminate only calls independently
  proved non-returning. Source rehydration independently constructs the same
  evidence provider and reruns jump-table resolution. Formal review 1 then
  threaded one source-bound provider through every sibling source-reanalysis
  path, including relocation owners, tail fixups, static and runtime call
  owners, and HostContext callbacks. Core and test projects
  build with zero warnings/errors. Direct focused invocation passes the two
  returning-call positives, fail-closed call/continuation negatives, and the
  no-return fixture publication/revalidation workflow. VSTest remains blocked
  before discovery because its testhost connection does not complete. The
  verified implementation checkpoint is commit `9c6eeb9`, separate from docs.
- [x] Replay the three exact locked rows locally through the Release CLI and
  Protected Image producer boundary. Record each terminal classification and
  diagnostic above. All three fail before publication, so a row-level
  rehydration invocation is inapplicable; the accepted fixture separately
  passes source revalidation. These local checks do not count as hosted
  behavior validation.
- [x] Update root README, `fixtures/real-samples/README.md`, backend quality
  guidelines, and this plan with exact local/hosted provenance and unchanged
  hosted totals until complete row-level validation is retained. The new local
  outcomes remain separate from run #48914386014's hosted 18/16 totals. The
  retained fixture digest matches its README/plan record, focused source-
  revalidation coverage passes, and `git diff --check` is clean. Commit the
  verified documentation checkpoint.
- [x] Broad managed and real-sample verification of formal-review-1 fix
  `ff214e1` completed in hosted run
  [#49459153597](https://github.com/SMlc666/urprotect/actions/runs/49459153597)
  at `fb4f379`: `managed-tests`, `real-sample-matrix`, and every non-skipped
  job passed. The artifact retains 18 validated positives / 16 rejections and
  no new positive. This historical run does not record Slice 11 row results.
- [x] Hosted verification of formal-review-2 fix completed in run
  [#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
  at `b6edb07`: every non-skipped job passed; the artifact retains 18 validated
  positives / 16 rejections and no new positive. It records apache2, neovim,
  and nginx as candidate-stage `CandidateNeedsValidation` /
  `IndirectTargetUnresolved` rejections. No Protected Image or rehydration
  stage ran. The local formal-review-3 changes remain outside this hosted run.
  Do not push or promote runtime/support claims from resolver-only results.

## Hosted PR #64 failure follow-up

Hosted run [#49437534702](https://github.com/SMlc666/urprotect/actions/runs/49437534702),
at head `8c32d401ada4669dc9d09e40a450f9192694cc16`, failed only `managed-tests`
and `real-sample-matrix` among the reviewed jobs. The managed lane had 1,494
passes and one failed row: `OutOfRangeWalkRequiresBothCallEdges` expected
`false` for `BL` word `0x94000005`. That call target is exactly the function
end; the resolver follows the in-function continuation, which is `RET`. The
expectation was stale after the external-call continuation contract. The test
now expects `true` and names both local-target and external-continuation paths
(checkpoint `8ca1ba0`). The C# projects compiled locally, but the focused VSTest
host timed out connecting before discovery. The hosted assertion is
deterministic; neither the failed test nor its log shows a FIFO symptom. A
temporary direct invocation of the updated theory passed all four rows; this
does not count as a VSTest-suite result.

The real-sample job's first failures were acquisition 404s for `nodejs`,
`alpine-apk-tools`, and `alpine-openssh`; missing runtime closures and aggregate
evidence errors for these rows were downstream. The original mirrors no longer
serve the exact locked filenames. Verified TUNA and Huawei Cloud mirrors serve
identical bytes: Node.js 26.14.0 (10,598,752 bytes; SHA-256
`04d8939b6fc4ff3d7c42d46c9700a214813e51e1385451eb2d52725bf269618c`), apk-tools
2.14.13-r0 (35,821 bytes; SHA-256
`d10c8d46cec91a67fbfec3f28bf4b3a7edcc6b9b0c479df5bdaa560719a0bf3f`), and
OpenSSH 10.0_p1-r11 (368,797 bytes; SHA-256
`8df7c09e340fefe4c0e46a9af5eb41be6f40fff7eb35906d8e0258b477f50063`). Bounded
extraction reproduced each already-locked member SHA-256. Only archive URLs and
their current digest owners changed; project identities, package hashes,
source-index provenance, selectors, and execution expectations remain intact.

- [x] Correct the stale external-call test expectation, compile the managed
  test project, and directly invoke all four rows in the updated theory (4/4).
  VSTest remains blocked by its local testhost connection failure.
- [x] Replace the three dead archive URLs with verified mirror locations;
  synchronize the candidate ledger, Node.js source lock, runtime-lock digest,
  manifest digest, tests, and fixture README. No raw archive was added to the
  repository. Bounded archive extraction and all three locked member hashes
  matched. Focused validation passed 27 real-sample manifest tests and 17
  Node.js runtime-lock tests; the real-sample registry, runtime-closure, and
  Bionic-lock validators also passed.
- [x] Re-run the focused managed test and complete real-sample matrix in
  hosted CI. Run
  [#49446090517](https://github.com/SMlc666/urprotect/actions/runs/49446090517)
  completed successfully at code head `fc7823d`; `managed-tests` and
  `real-sample-matrix` passed, as did every non-skipped job. The artifact
  retains 18 existing positives and no new positives (18 validated positives
  / 16 rejections). This verifies the recovery from the earlier hosted
  failures at that code head; it predates local formal-review-1 fix
  `ff214e1`. No FIFO failure was observed in the two failed job logs, no
  runtime result is inferred from source reacquisition, and no changes were
  pushed.

## PR #64 formal review 1 — rehydration proof propagation and documentation

The review was read in full. Its six reported rehydration analyzer siblings
were traced, and a seventh sibling was found in
`ValidateSourceCallOwnershipCompleteness`. Commit `ff214e1` creates one
source-scoped non-returning-call provider in `GenericRehydrationEngine` and
passes it into RELATIVE and GLOB_DAT owner checks, external `Branch26` tail
fixup revalidation, both static function-pointer reanalysis paths, in-image
owner revalidation, HostContext callback revalidation, jump-table owner
revalidation, and terminal-call revalidation. The provider-free no-return
provider self-analysis and strict external-provider-table validator remain
unchanged.

The fixture and regression now cover `R_AARCH64_RELATIVE`,
`R_AARCH64_GLOB_DAT`, and an external `Branch26` tail fixup in the same selected
function. Before the fix, the Protected Image publication regression failed at
rehydration with `IndirectTargetUnresolved` and `SemanticPlanMalformed` during
RELATIVE-owner validation. After the fix, publication and rehydration pass. A
negative test changes the source-proved no-return loop into `RET`, refreshes
the Protected Image source binding, and verifies that rehydration rejects the
changed control flow. The narrow guard-recurrence helper contract is documented
and its test name no longer implies full jump-table safety.

The local Release test-project build passed with zero warnings/errors. Focused
direct invocation passed 15 cases across 12 methods, including the new
publication/tamper regressions, HostContext and in-image owner revalidation,
static function-pointer revalidation, and direct-call route tests. A fresh
filtered VSTest run timed out at 60 seconds after `Starting test execution`
without reporting discovery or test results; it is not counted as a pass.

Documentation at that checkpoint recorded hosted run #49459153597 at
`fb4f379` as green with 18 existing positives, 16 rejections, and no new
positives; that run included `ff214e1` but had no hosted Slice 11 row result.
Run #49472328039 at `b6edb07` later confirms the formal-review-2 changes and
records the hosted Slice 11 candidate-stage outcomes below. The real-sample
registry-only aggregate was regenerated to match the current manifest,
including the `alpine-7zip` accepted-and-runs expectation and the updated
environment failure count. README Slice 11 scope names both
`relative-signed32` and `relative-signed16-scaled4`. The README also documents
all five CLI commands, the legal program-header-table relocation path, and a
verified Protected Image-to-Native Image example; the related Phase 5 README
acceptance is complete.

## PR #64 formal re-review 2 — closed-entry proof context propagation

The complete review was read. Before editing, every source-analysis sibling
that can reanalyze selected functions was enumerated: RELATIVE relocation
owners, GLOB_DAT object owners, in-image indirect-call owners, static owner
reconstruction, static-call completeness, HostContext callback owners,
external jump-table consumers, and external `Branch26` tail fixups. The
review's false rejection came from `RevalidateExternalTailFixups` dropping the
source-bound indirect-call owner provider and HostContext proof context. The
same source-bound provider and context are now created once in
`GenericRehydrationEngine` and forwarded through each applicable analyzer.
Provider-free no-return self-analysis remains unchanged; external-provider
validation receives the context while retaining its pinned provider facts.

The first red run reproduced the review case: both `outer-execveat` and
`host-context-entry` failed rehydration at `SemanticFixupMalformed @0x1D8`.
After threading the tail dependencies, the HostContext profile exposed the
same missing context in GLOB_DAT owner analysis
(`IndirectTargetUnresolved` at `0x1F0`); context is now forwarded through the
other owner and completeness passes as well. `SemanticStaticFunctionPointerCallContract` also now rejects
`analysis.IsComplete == false` directly in both source reanalysis loops and
preserves an explicitly supplied indirect-call provider when unwind evidence
is null. The incomplete analysis remains an `IndirectTargetUnresolved`
failure.

Red-first regression coverage includes an untouched positive no-return
rehydration before source tampering; a GLOB_DAT-only fixture with one external
Branch26 tail and no RELATIVE row under both profiles; a HostContext case whose
injected owner provider refuses closed-entry evidence, requiring the real
source-bound HostContext proof context; and static-call completeness with an
incomplete CFG plus a provider-only/no-unwind success case. The initial
focused run failed the new HostContext and static-provider expectations; after
the fix, Release build passed with zero warnings/errors and the focused direct
invocation passed 18/18 cases. VSTest was not run for this checkpoint, so no
full-suite result is claimed.

Fixture documentation records the checked-in DSO SHA-256 and its GLOB_DAT-only
relocation shape. Root README, fixture README, quality guidelines, and this
plan now identify hosted run
[#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
at `b6edb07` as green: `managed-tests`, `real-sample-matrix`, and every
non-skipped job passed; the artifact confirms 18 validated positives / 16
rejections and no new positive. It includes review-1 and review-2 changes.
Slice 11 remains in progress: apache2, neovim, and nginx are hosted
`CandidateNeedsValidation` / `IndirectTargetUnresolved` candidate-stage
rejections with no Protected Image or rehydration stage. `Unknown` /
`ProducerOutcomeUnavailable` belongs to Graphviz. No support claim is
promoted; nothing was pushed.

## PR #64 Sol re-review 3 — pinned external-table tail revalidation

The complete review was read. Before editing, sibling source-analysis paths
were enumerated: producer analysis already receives provider facts derived from
the pinned provider; RELATIVE, GLOB_DAT, in-image, static-call, and HostContext
rehydration validators receive the review-2 source-bound evidence; the pinned
external-consumer validator alone rebuilt its analyzer without unwind/owner
evidence; and `RevalidateExternalTailFixups` reran plain analysis even though
the earlier pinned-consumer validator had already produced a complete,
source-derived analysis. The demand-driven sibling search found that
`GenericRehydrationEngine` constructed source proof providers and the
HostContext whole-image inventory before checking whether artifact decoding,
identity validation, and source parsing had succeeded, while
`HostContextCallbackOwnerValidator` could retry that inventory when passed a
null context.

Red-first regressions reproduce both review cases through successful producer
emission. Symbol-owned tail rehydration fails with
`SemanticFixupMalformed` because plain analysis loses the external table facts;
FDE-owned tail rehydration fails with `AddressUnmapped` because the pinned
consumer analysis lacks unwind ownership. Valid-artifact source-digest mismatch
and malformed-artifact requests both invoke the source-proof provider factory
before the fix. The rehydrator now supplies unwind, indirect-owner, and
non-returning-call providers to pinned-consumer analysis and carries its exact
complete validated result into matching tail-fixup revalidation. Proof-provider
and HostContext inventory construction now waits until the artifact is decoded,
identity-bound, and the bounded source ELF parses without errors; callback
validation no longer retries HostContext inventory construction without the
validated context.

After the fix, the Release test-project build passed with zero warnings/errors.
Eight focused direct invocations passed: symbol- and FDE-owned tails, pinned
provider positive/missing/mismatched controls, digest/artifact rejection gates,
and the GLOB_DAT external-tail control under both profiles. The HostContext
entry without a selected BLR also passes without requiring callback inventory.
Verified code checkpoint `501f653` contains these fixes and tests. These are
focused local results; no full VSTest suite pass is claimed.

Documentation in the root README, real-samples fixture README, backend quality
guidelines, and this plan retains run
[#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
at `b6edb07` as the historical review-2 baseline: green with 18 validated
positives / 16 rejections, no new positive, and all non-skipped jobs passed.
Its artifact records apache2
`dynsym:3347`, neovim `dynsym:2543`, and nginx `dynsym:1073` as
`CandidateNeedsValidation` / `IndirectTargetUnresolved`; each first failed at
candidate generation with `CandidateUnavailable`, so no candidate, Protected
Image, Native Image, rehydration, or behavior stage exists. Graphviz owns the
artifact's `Unknown` / `ProducerOutcomeUnavailable` result. This hosted run
predates the local re-review-3 code fixes. No row becomes a positive, and no
support claim is promoted.

- [x] Enumerate every sibling proof path, add red regressions for symbol/FDE
  owned tails and rejected-request proof work, and observe the named failure
  modes before changing production code.
- [x] Preserve pinned provider facts and unwind ownership across selected
  consumer and external-tail revalidation; defer source proof construction
  until artifact, identity, and source gates pass.
- [x] Build Release and run focused direct invocations for both new tail
  variants plus adjacent provider, GLOB_DAT-tail, and HostContext controls.
- [x] Refresh all four documents to the verified hosted baseline and preserve
  the distinction between candidate-stage hosted outcomes and local review-3
  verification.
- [x] Hosted verification of the review-3 code checkpoint is complete through
  run [#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
  at exact code/evidence head `f33db58976f80788e44c28d5d788dcab5de94fcc`.
  Every non-skipped job passed, including 1,503/1,503 managed tests; the
  artifact retains 18 validated positives / 16 rejections among 34 selected
  projects, 66 ineligible projects, and no new positive. All three Slice 11
  rows remain candidate-stage rejections, so their tail paths were not hosted
  exercised. This closes only the review-3 hosted-verification item; Slice 11
  remains in progress. Do not promote runtime/support claims.

## PR #64 hosted run 49504125985 — managed FIFO promptness timeout

Read the failed `managed-tests` log from run
[#49504125985](https://github.com/SMlc666/urprotect/actions/runs/49504125985)
at code head `9648867`. It failed exactly one of 1,503 managed tests:
`LinuxSafeFileInputTests.RejectsFifoPromptlyWithoutAnExternalWriter` expired
at its two-second wait. The other managed tests passed; all other required
validation lanes passed, including `real-sample-matrix`.

This is the known FIFO timing flake, supported by the same assertion timing
out in runs #47267103195 and #48735300773 and earlier isolated passes (three
replays and 100/100 invocations). The product path passes Linux `O_NONBLOCK`
to `open` before descriptor-type validation. The test used `Task.Run`, making
its deadline include ThreadPool queue latency along with the file operation.
Checkpoint `7c1997a` moves the operation to a dedicated long-running worker
while preserving the two-second bound, FIFO rejection, empty-byte, and
redacted-diagnostic assertions.

The Release test project built, but filtered VSTest could not connect to
testhost within 90 seconds, so no VSTest-suite pass is claimed. A temporary
direct invoker ran the exact FIFO test method 100/100 times successfully; this
is focused method evidence. Run #49504125985 predates `7c1997a`; its matrix
artifact confirms the same 18 validated positives / 16 rejections among 34
selected projects and no new positive. The later green run #49515641337
verifies `7c1997a` at exact code/evidence head
`f33db58976f80788e44c28d5d788dcab5de94fcc`; every non-skipped job passed,
including 1,503/1,503 managed tests. Apache2, Neovim, and Nginx remain
candidate-stage `CandidateNeedsValidation` / `IndirectTargetUnresolved`
rejections. Do not push.

## PR #64 Luna re-review 4 — demand-gated HostContext inventory

The complete review was read. The sibling production paths were enumerated:
rehydration builds HostContext proof context before semantic snapshot/profile
rejection and passes that context to closed-entry, callback, RELATIVE, GLOB_DAT,
in-image, static-call, external-provider, and materialization checks; producer
planning also built the same full-image context before selector resolution.
Rehydration now runs source profile validation first, decodes and validates the
canonical semantic snapshot before any lazy context request, and constructs the
whole-image inventory only when a selected HostContext entry has an indirect
call needing closed-entry evidence. Callback validation checks call
applicability before asking for the context. Producer planning resolves
selectors and validates ranges before its selected-entry call-demand gate.
Unavailable proof remains fail-closed.

Red-first regression evidence reproduced a factory call for a snapshotless
artifact and a no-indirect-call selected entry under the reviewed eager
ordering; both now make zero calls. A selected HostContext indirect-call path
constructs its context once. Release build passed with zero warnings/errors.
The local Rehydration-category fallback directly invoked all 24 cases from 21
methods successfully. Standard VSTest could not connect to testhost within 90
seconds, so no VSTest-suite pass is claimed. Code checkpoints are `daa9fff`,
`1386b1c`, and `631863f`.

Latest green hosted evidence is run
[#49515641337](https://github.com/SMlc666/urprotect/actions/runs/49515641337)
at exact code/evidence head `f33db58976f80788e44c28d5d788dcab5de94fcc`.
Every non-skipped job passed, including 1,503/1,503 managed tests. Its
real-sample artifact records 18 validated positives / 16 rejections among 34
selected projects, 66 ineligible projects, and no new positive versus run
#49472328039. Apache2, Neovim, and Nginx remain candidate-stage
`CandidateNeedsValidation` / `IndirectTargetUnresolved` at offsets 260,672,
554,460, and 153,140, with no candidate or later stage. This run predates the
review-4 code checkpoints, so hosted verification of those follow-up changes
remains open. Slice 11 remains in progress; no support promotion or claim
change is made.

- [x] Enumerate both proof-context factory paths and every rehydration consumer;
  add red-first demand and rejection-order regressions.
- [x] Gate rehydration and producer inventory construction on source/profile,
  semantic snapshot, selector/range, and selected-entry call demand; preserve
  fail-closed results when proof is absent.
- [x] Build Release and directly execute all 24 Rehydration-category cases
  from 21 methods; record VSTest's testhost connection failure separately.
- [x] Refresh the four documentation sources to the latest green hosted
  run/head while preserving the open Slice 11 status and no-promotion rule.
- [ ] Hosted verification of code checkpoints `daa9fff`, `1386b1c`, and
  `631863f` remains open. Run #49515641337 verifies only
  `f33db58976f80788e44c28d5d788dcab5de94fcc`; do not attribute it to later code.
