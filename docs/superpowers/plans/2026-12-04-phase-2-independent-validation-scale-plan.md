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
| nodejs | data/data/com.termux/files/usr/bin/node | bionic; termux-clang | **selected** `dynsym:20826` → `main`, address `0x240ef80`, size 8; source SHA-256 `a0d21a1589312919114b24a5cc520c30ab7f26f9985b3f0c643c153172ebd1e6` | control-flow-flattening |

The registry still publishes project/member identities and static metadata, not function symbols. Slice 1 acquired each locked archive in the replacement CNB native AArch64 oracle workspace, verified the downloaded archive digest against the manifest, safely extracted the exact member, and inspected its bounded `readelf -Ws --wide` inventory. The policy records the archive digest, exact member path and digest, runtime, selector identity (or measured ineligibility), and pass list. The inventory retained 1,670 defined, sized functions for gnu-bash, 73 for caddy, 2 for alpine-7zip, and 18,455 for nodejs. Nodejs exceeded the initial 16,384-record cap; the reviewed bound was raised to 32,768 records while retaining the 8 MiB readelf-output, 45-second timeout, and 16 MiB retained-file bounds. Its measured symbols-only JSON projection was 3,925,935 bytes. No selector was inferred from producer annotations. Candidate execution remains not started for all four rows. The existing native `real-sample-matrix` lane carries this inventory. Hosted GitHub CI acceptance is recorded: run #1008 passed for the implementation head, and run #1015 passed for the review fix-round head, including the newly wired focused protection-evidence contract-test step, the real-sample evidence recheck, and the CI quality gate.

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

Bind Phase 2 to the existing `real-sample-matrix` lane on PR, nightly, and release. The current job has a 90-minute timeout and four concurrent workers ([workflow job limits](../../../.github/workflows/ci.yml#L920-L929)). Each isolated sample command is limited to 30 seconds, 536,870,912 bytes of address space, 32 processes, and 1,048,576 output bytes ([runner invocation](../../../scripts/run-real-sample-matrix.sh#L848-L854)). Source archive acquisition is capped at 64 MiB ([schema constant](../../../scripts/real_sample_schema.py#L38), [download limit use](../../../scripts/run-real-sample-matrix.sh#L923-L930)). The evidence checker rejects an individual retained text file over 16 MiB ([file bound](../../../scripts/check-real-sample-evidence.py#L429-L435)); CI uploads the sanitized `.artifacts/real-samples/` tree ([artifact step](../../../.github/workflows/ci.yml#L1051-L1057)). The workflow does not configure an aggregate artifact-byte ceiling, so the per-file bound is not an aggregate budget.

These existing controls are hard lane limits, not an invented Phase 2 scale budget. During the pilot, measure each row's elapsed wall time from the project worker's start through its terminal row evidence, and sum regular-file bytes in that project's evidence directory after final sanitization and before upload. Key both values by tier and project. Also publish the tier's full job wall time and total uploaded evidence bytes so setup, parallel work, sanitizer, and aggregate evidence costs remain visible. The pilot acceptance must ratify explicit numeric per-row runtime and artifact-byte budgets and an aggregate artifact-byte budget in this plan, using those measurements. The runtime budget must fit the existing 90-minute job ceiling at four workers, and the evidence must continue to satisfy the existing per-command, archive, and per-file bounds. Do not start Slice 4 until the measured costs and exact budgets are published and ratified here.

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
- [ ] Acceptance: at least one unmodified glibc sample has an independently validated transformed function; any pilot rejection is still reported and does not become a false success.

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

Open: Slice 2 still needs a real unmodified glibc candidate that passes the full chain and independent transformed-function validation. The successful-candidate retention and full-chain checklist items remain unchecked; the measured rejected row is retained as evidence and does not count as acceptance.

### Slice 3 — Musl and Bionic pilot rows

**Files:** scripts/run-real-sample-matrix.sh; scripts/check-real-sample-evidence.py; scripts/check-protected-image-evidence.py; scripts/check-rehydration-evidence.py; tests/test_real_sample_evidence.py; .github/workflows/ci.yml.

- [ ] Run alpine-7zip and nodejs only in their registry-declared musl and Bionic closures with their exact selectors frozen from Slice 1.
- [ ] Bind the musl runtime identity and locked Bionic Termux closure/loader identity; compare unmodified and transformed execution inside the same runtime-specific isolation path.
- [ ] Record elapsed time and sanitized retained evidence bytes for every pilot row executed in Slice 2 or Slice 3, keyed by tier and project; publish per-row measurements, per-tier job wall time, and total uploaded evidence bytes, including rows ending in rejection or environment failure.
- [ ] Acceptance: one independently validated transformed function per declared runtime is recorded, or the exact candidate failure is retained and the affected runtime row remains open; pilot cost measurements are published and the exact numeric per-row runtime, per-row evidence-byte, and aggregate evidence-byte budgets are ratified in this plan before Slice 4. No runtime may borrow another runtime's result.

### Slice 4 — Expand to all 100 registered projects in runtime tranches

**Files:** fixtures/real-samples/protection-policy.json; scripts/run-real-sample-matrix.sh; scripts/check-real-sample-evidence.py; scripts/render-real-sample-report.py; focused real-sample evidence tests; .github/workflows/ci.yml; docs/engineering/specs/backend/quality-guidelines.md.

- [ ] Add only individually reviewed, exact selectors to the policy. A project with no selectable function still receives an explicit measured report.
- [ ] Keep each runtime tranche independently mergeable and gated on the ratified pilot budgets. Retain actual runtime, compiler-family, optimization, language, linkage/layout, and per-function classifications with unknowns explicit.

#### Slice 4a — glibc tranche (78 projects)

- [ ] Execute the 78 registry-declared glibc project rows on PR, nightly, and release tiers.
- [ ] Acceptance: 78/78 glibc reports independently pass on each tier, with 0 omitted inputs and 0 environment-unavailable rows; every selected function has a reconciled terminal outcome; all child and aggregate checksum roots close; raw inputs are absent from upload; measured cost stays within the ratified budgets.

#### Slice 4b — musl tranche (21 projects)

- [ ] Execute the 21 registry-declared musl project rows on PR, nightly, and release tiers.
- [ ] Acceptance: 21/21 musl reports independently pass on each tier, with 0 omitted inputs and 0 environment-unavailable rows; every selected function has a reconciled terminal outcome; all child and aggregate checksum roots close; raw inputs are absent from upload; measured cost stays within the ratified budgets.

#### Slice 4c — Bionic tranche (1 project)

- [ ] Execute the 1 registry-declared Bionic project row on PR, nightly, and release tiers.
- [ ] Acceptance: 1/1 Bionic report independently passes on each tier, with 0 omitted inputs and 0 environment-unavailable rows; every selected function has a reconciled terminal outcome; all child and aggregate checksum roots close; raw inputs are absent from upload; measured cost stays within the ratified budgets.

### Slice 5 — User release-policy decision

- [ ] Keep exploratory and validated observations separate from production eligibility.
- [ ] **PROPOSED — user ratification required:** a Phase 2 measurement release requires all 100 project reports to be checker-valid and all selected-function outcomes to be terminal; environment-unavailable, tampered, unbound, or omitted rows block it. Any candidate described as validated must pass the exact independent checks and same-runtime baseline/target oracle above.
- [ ] **PROPOSED — user ratification required:** support claims are row-scoped to the observed compiler/provenance, optimization evidence, language evidence, layout, pass set, profile, and runtime. A finite corpus result creates no general claim. The user must decide any minimum positive/negative observations per claimed stratum before support promotion; until then no automatic production eligibility is emitted.

## Plan End State

The measurement scale is 100 complete per-project report rows: 100 checker-validated reports, 0 silently excluded rows, and 0 rows remaining. This is not a target of 100 successful transformations. Function-level eligible, attempted, candidate, rejection, validation, and transformation counts are measured from the locked inputs and remain empirical. Release criteria above are PROPOSED and do not authorize a promotion claim.

