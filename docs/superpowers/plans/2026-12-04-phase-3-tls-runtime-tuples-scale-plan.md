# Phase 3 — TLS Runtime Tuples: Scale Plan

**Status:** Scale planned; parent acceptance remains open. This plan covers every row in the TLS runtime matrix.

**Goal:** Give every declared model/profile/runtime/lifecycle tuple a terminal, independently evidenced result: transformed behavior validated, or the exact tuple ruled inapplicable/out of scope with deciding evidence and an explicit scope decision.

**Architecture:** Keep the registered five-model by two-profile by three-runtime by two-lifecycle matrix at 60 rows. Replay the four promoted glibc controls first, then add model-specific transformed source and target oracles through the appropriate native runtime lane. A missing toolchain, a placeholder N/A, or a failure to produce an artifact is not a terminal row.

**Tech Stack:** .NET 8 TLS workflow; C/C++ native fixtures; Python matrix producer/checker; native AArch64 glibc, musl, and Bionic lanes.

**Source plans and contracts:** [Master roadmap](./2026-12-03-master-roadmap.md) · [Parent acceptance state](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state) · [TLS matrix registry](../../../fixtures/tls-runtime-matrix.json) · [TLS evidence oracle](../../engineering/specs/backend/tls-evidence-oracle.md) · [TLS runtime contract](../../engineering/specs/backend/runtime-compatibility.md#tls-runtime-projection-additive-evidence-only)

## Global Constraints

- The row identity is exactly model × profile × runtime × lifecycle. No row inherits another row's result.
- Preserve the registry's model-specific fixture and exact function selector. Keep transformed publication, loader execution, and independent child/aggregate checking separate.
- A row is accepted only from executed source and transformed oracles with exact toolchain/runtime identity, source/protected/native digests, actual status and streams, and applicable TLS template, per-thread, zero-fill, and lifecycle observations.
- Environment-unavailable is not a terminal result. Runtime failure remains a failure. Not-applicable requires tuple-specific deciding evidence.
- Keep the parent acceptance open until every row is independently validated or closed under a ratified explicit scope decision.

## Inventory and End-State

The fixture registry dimensions are 5 models (local-exec, initial-exec, local-dynamic, general-dynamic, TLSDESC) × 2 profiles (outer-execveat, host-context-entry) × 3 runtimes (glibc, musl, bionic) × 2 lifecycles (current-thread, registered-worker): 60 rows.

At the post-S0 baseline, evidence has exactly four promoted rows: initial-exec, local-dynamic, general-dynamic, and TLSDESC under glibc / host-context-entry / current-thread. The matrix producer marks all 15 outer-execveat registered-worker tuples not-applicable because that profile has no registered HostContext worker lifecycle. This is a profile decision, not evidence for any current-thread or HostContext worker row. The remaining 41 rows have no transformed matrix oracle; generated not-applicable or environment-unavailable placeholders do not close them.

| Row ID | Current state | Slice | Full-scale terminal target | User scope proposal |
| --- | --- | --- | --- | --- |
| local-exec.outer-execveat.glibc.current-thread | open: run 47390148247 reached rehydration but isolation helper failed before target launch; accepted-and-runs remains required | S1 | accepted-and-runs |  |
| local-exec.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-exec.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-exec.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-exec.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-exec.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-exec.host-context-entry.glibc.current-thread | accepted-and-runs; S1 verified, not promoted | S1 | accepted-and-runs |  |
| local-exec.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | DECIDED: in scope |
| local-exec.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-exec.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| local-exec.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-exec.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| initial-exec.outer-execveat.glibc.current-thread | open: run 47390148247 Protected Image validation rejected the missing TLSIE owner; accepted-and-runs remains required | S1 | accepted-and-runs |  |
| initial-exec.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| initial-exec.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| initial-exec.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| initial-exec.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| initial-exec.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| initial-exec.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| initial-exec.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | DECIDED: in scope |
| initial-exec.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S2 | accepted-and-runs |  |
| initial-exec.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| initial-exec.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S2 | accepted-and-runs |  |
| initial-exec.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| local-dynamic.outer-execveat.glibc.current-thread | open: run 47390148247 Protected Image validation rejected the missing resolver binding; accepted-and-runs remains required | S1 | accepted-and-runs |  |
| local-dynamic.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-dynamic.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-dynamic.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-dynamic.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-dynamic.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-dynamic.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| local-dynamic.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | DECIDED: in scope |
| local-dynamic.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-dynamic.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| local-dynamic.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-dynamic.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| general-dynamic.outer-execveat.glibc.current-thread | open: run 47390148247 Protected Image validation rejected the missing resolver binding; accepted-and-runs remains required | S1 | accepted-and-runs |  |
| general-dynamic.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| general-dynamic.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| general-dynamic.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| general-dynamic.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| general-dynamic.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| general-dynamic.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| general-dynamic.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | DECIDED: in scope |
| general-dynamic.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| general-dynamic.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| general-dynamic.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| general-dynamic.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| tlsdesc.outer-execveat.glibc.current-thread | open: run 47390148247 Protected Image validation rejected the missing TLSDESC owner; accepted-and-runs remains required | S1 | accepted-and-runs |  |
| tlsdesc.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| tlsdesc.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| tlsdesc.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| tlsdesc.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| tlsdesc.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| tlsdesc.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| tlsdesc.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | DECIDED: in scope |
| tlsdesc.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| tlsdesc.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
| tlsdesc.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| tlsdesc.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | REJECTED: OOS alternative; in scope |
The full declared end state is 45 accepted-and-runs rows (all 30 current-thread tuples plus all 15 HostContext registered-worker tuples), 15 not-applicable outer registered-worker rows, and 0 rows remaining. Current evidence counts are 5 accepted-and-runs, 15 profile-inapplicable outer-worker rows, and 40 rows still open.

The 45 non-outer rows are validation targets, not a current support claim. An `accepted-and-runs` row proves only its exact tuple; it does not broaden the runtime compatibility contract or waive parent acceptance.

## Family Execution Path and Pinned Cells

| Family | Concrete path |
| --- | --- |
| glibc HostContext current-thread | Replay the four promoted controls in S0. S1 adds the local-exec gap as its own row. Keep each model on its distinct source fixture and exact selector. |
| glibc outer-execveat current-thread | S1 adds all five model rows through the actual outer-execveat profile and path-preserving native launcher. Do not substitute the HostContext handoff or its result. |
| musl current-thread | Start with initial-exec / host-context-entry / current-thread against the glibc initial-exec control in S2. Use pinned musl 1.2.4 native AArch64 cell, lock SHA-256 7a35eae33d5372a7c0da1188de798726f68825513b7ae3ebe97aaaa52114f039, from runtime-matrix-native-arm64. That cell currently runs in nightly/release; the new required TLS row must also run on PR before promotion. S3 covers the other nine musl current-thread tuples. |
| Bionic current-thread | Start with the same initial-exec control tuple in S2. Use bionic-native-arm64 and runtime cell bionic.termux.locked: native ARM64 Termux image ID sha256:4afeef45d346a5e377724efede889c9ccad1046a71e097037494d16f15467c2e, /system/bin/linker64, and locked Clang/LLD package closure (Clang and LLD 21.1.8-3; NDK sysroot 30). S4 covers the other nine Bionic current-thread tuples. |
| HostContext registered-worker | S5a, S5b, and S5c cover five tuples each for glibc, musl, and Bionic. First replay the native glibc initial-exec worker lifecycle control from runtime.host-context.threaded-initial-exec-tls, then prove the transformed image path in each runtime tranche. Observe independent per-thread values, initialization/zero-fill where applicable, explicit and automatic joins, TLS teardown before image destructors, release ordering, statuses, streams, and cleanup. Extend the current-thread-only TLS wrapper and checker; an existing untransformed worker row is not transformed worker evidence. |
| Outer registered-worker | S0 closes all 15 only with the explicit profile rule and checker-enforced row reason. The matrix policy already says outerRegisteredWorker is not-applicable because outer-execveat has no registered HostContext worker contract. Do not execute or claim this lifecycle in the outer profile. |

The four model-specific glibc current-thread controls keep their own model/fixture pairs. For every newly accepted row, the nearest malformed or ownership-negative case must retain its stable diagnostic and atomic no-publication result. A loader or managed preflight failure must include its actual first-failure stage; it cannot be relabeled environment-unavailable after transformation was attempted.

## Worker Scope Decision — DECIDED 2026-12-04

**Decision:** FULL 45 validated / 15 profile-inapplicable / 0 remaining. The 32 validated / 13 out of scope / 15 profile-inapplicable carve-out is REJECTED. All 15 HostContext registered-worker rows remain in scope and require real tuple-specific evidence. This decision was recorded on [issue #28, comment 7394559563](https://github.com/urprotect-2026/urprotect/issues/28#issuecomment-7394559563).

### Historical proposal (rejected)

The earlier proposal was to mark 13 HostContext worker rows out of scope after collecting deciding contract/toolchain evidence: all five musl models, all five Bionic models, and glibc local-dynamic, general-dynamic, and TLSDESC. The proposal would have produced 32 validated / 13 out of scope / 15 profile-inapplicable / 0 remaining. It was not ratified and is superseded by the full-scope decision above; no worker row is closed by it.

## PR-Sized Slices

### S0 — Inventory, replay promoted rows, and close profile-inapplicable rows

**Files:** fixtures/tls-runtime-matrix.json; scripts/run-tls-runtime-matrix.py; scripts/check-tls-runtime-matrix-evidence.py; scripts/run-tls-host-context-rehydration-e2e.sh; tests/test_tls_runtime_matrix.py; tests/test_tls_runtime_evidence_oracle.py; src/UrProtect.Core/ElfLayout/ElfLayoutContracts.cs; src/UrProtect.Core/ElfLayout/ElfLayoutPlanner.cs; src/UrProtect.Core/Application/Rehydration/GenericRehydrationEngine.cs; tests/UrProtect.Core.Tests/Layout/ElfLayoutTests.cs; tests/UrProtect.Core.Tests/Integration/ExternalJumpTableProviderPublicationTests.cs; docs/engineering/specs/backend/runtime-compatibility.md; docs/engineering/specs/backend/tls-evidence-oracle.md; .github/workflows/ci.yml.

- [x] Replay the exact four promoted glibc rows in fresh roots; preserve current status and exact identities.
- [x] Ensure the producer and checker enumerate exactly all 60 registry products and bind row IDs to dimensions.
- [x] Retain per-row reason/evidence for all 15 outer worker rows and reject a relabeled worker tuple.
- [x] Acceptance: four controls pass both Protected Image and rehydration child checkers; matrix count is 60; outer-worker rows have a checker-verified profile-inapplicable reason; no other row is closed by a placeholder.

**Replay finding and fix:** The CNB AArch64 oracle uses 65536-byte pages. Rehydration previously placed a generated PT_LOAD at file offset `0x11000`, virtual address `0x20000`, with `p_align=0x1000`, which glibc rejected at `dlopen`. Effective generated alignment is now the maximum of configured segment alignment, largest source PT_LOAD alignment, and explicit target page size; the planner enforces congruence at that value. `ElfLayoutOptions` retains a 4 KiB low-level default to preserve direct planner contracts, while `GenericRehydrationEngine` explicitly targets 64 KiB. AArch64 Linux supports 4/16/64 KiB pages and images may run on a host different from the producer, so 64 KiB is selected for portable generated images.

**Regression evidence:** Before target-page plumbing, the strengthened layout regression failed with a generated PT_LOAD at `p_offset=0x5000`, `p_vaddr=0x1000`, and `p_align=0x1000` while the target page was 64 KiB. Its source PT_LOADs all use 4 KiB `p_align` and are individually congruent modulo 64 KiB. With explicit `TargetPageSize=65536`, the regression passes and every generated load satisfies both 64 KiB and `p_align` congruence.

**Replay evidence:** Replayed on the CNB AArch64/.NET 8.0.424 workspace (`pageSize=65536`) from the final PR #45 tree into the fresh root `/tmp/phase3-s0-pr45-recheck-20261204/.artifacts/tls-runtime/phase3-s0-pr45-fresh-20261204`. The producer's embedded checker and a separate checker invocation both reported 60 rows, 4 accepted, 15 profile-inapplicable, and 41 open. The exact promoted rows—`general-dynamic.host-context-entry.glibc.current-thread`, `initial-exec.host-context-entry.glibc.current-thread`, `local-dynamic.host-context-entry.glibc.current-thread`, and `tlsdesc.host-context-entry.glibc.current-thread`—were the four accepted rows; each retained passed stage, rehydration, handoff, and behavioral-oracle evidence. Each generated load was verified congruent at 64 KiB.

**Suite evidence:** After the strengthened regression was shown failing with target-page alignment disabled and passing with the fix, the CNB .NET Release suite passed 801/801 with no skips. The layout suite passed 22/22; TLS matrix tests passed 14/14 and TLS evidence-oracle tests passed 12/12. Existing CI already runs the matrix producer/checker contract, so S0 required no workflow change and opened no workflow follow-up.

### S1 — Close the glibc current-thread gaps

**Files:** native/urprotect-runtime/Makefile and TLS fixtures; scripts/run-tls-runtime-matrix.py; scripts/check-tls-runtime-matrix-evidence.py; TLS managed and Python tests; .github/workflows/ci.yml.

#### Task 1: Add the HostContext local-exec current-thread row

- [x] Add managed and Python regressions first for the local-exec fixture, exact selector, and accepted-but-unpromoted row classification; the focused contract test was run red before the runner-capture fix and passes now.
- [x] Initial execution of `local-exec.host-context-entry.glibc.current-thread` used its own `host-context-tlsle-fixture.so` and `dynsym:2` selector, but both source and transformed observations failed the expected entry status 43. This historical failure checkpoint led to the diagnosis follow-up below; the follow-up records the current row result. Keep the four `promotedRows` unchanged.
- [x] Initial checker results were Protected Image pass and rehydration failure on the baseline/transformed status mismatch; the initial matrix result was `runtime-failure`. The diagnosis follow-up below records the corrected harness and passing current evidence.
- [x] Checkpoint-commit the verified attempt and checker behavior in `612bef9`.

#### Task 2: Add the five outer-execveat current-thread rows

- [x] Add Python regressions for model-specific executable fixtures, profile-specific outer evidence, the path-preserving native launcher, rejection of HostContext evidence as an outer result, and exact selector retention. The selector mutation test was run red, then passes with the invocation record.
- [ ] Execute all five `.outer-execveat.glibc.current-thread` rows through the actual `outer-execveat` profile and native launcher, with source/target behavior oracles. The earlier CNB run stopped at denied namespace creation; hosted run `47390148247` passed all five probes and reached child stages, but none reached the path-preserving launcher. No HostContext evidence was substituted.
- [ ] Verify all five independent Protected Image/rehydration child roots, baseline/target behavior, and nearest-negative witnesses. Exact selectors and source ownership are retained and checked. Run `47390148247` stopped at Protected Image validation for four rows and at the prelaunch isolation helper for local-exec; no baseline/target oracle, outer nearest negative, or native launcher result exists. All five remain `runtime-failure` and open.
- [x] Checkpoint-commit the verified outer fixture, invocation, and unavailable-stage evidence path in `612bef9`; outer runtime execution remains open.

#### Task 3: Wire CI and record S1 evidence

- [x] Update CI to prebuild the path-preserving native launcher for the TLS matrix; verified on AArch64 in checkpoint `72c50b3`. The CI workflow itself was not run from this unpushed branch.
- [x] Diagnose and correct the hosted namespace-probe classification; the contract tests cover exact denial, probe available, and missing bubblewrap. The focused Python suite, syntax checks, and CNB denied-path producer/checker run are recorded in the 2026-12-05 follow-up below.
- [x] Keep an unexpected outer-row failure terminal and row-local so matrix production reaches all 60 rows and the checker decides the verdict; checkpoint `d9d9f71`, full Python TLS suite 28 passed / 4 skipped.
- [x] Configure the Ubuntu bubblewrap user-namespace AppArmor profile before the hosted outer probe; checkpoint `5126030`, workflow contract test passed. The hosted effect remains unverified until the next CI run.
- [x] Bind each terminal outer-row failure to the one retained probe invocation and keep probe-record mismatches row-local; checkpoint `d2222a8`, 29 Python TLS tests passed / 4 skipped.
- [x] Validate the probe schema and exact tuple before classification; preserve the outer launcher exit status in terminal evidence; checkpoint `2732a0f`, 29 Python TLS tests passed / 4 skipped.
- [ ] Hosted run `47390148247` verified that all five probes pass with the AppArmor profile loaded, but did not verify the complete outer path through baseline/target execution, closed child roots, nearest negatives, and child checkers. Require all of those results for each tuple; a preflight pass or terminal runtime failure does not close a row.
- [x] Run focused managed and Python tests, the full producer, and a separate checker invocation on the AArch64 glibc oracle. Record the actual identity, commands, row counts, root/checker results, and unavailable stages below.
- [x] Update this S1 record from observed results. The ten-accepted-row target was not met; the full-scale target remains 45 validated / 15 profile-inapplicable / 0 remaining.
- [x] Checkpoint-commit this plan update after focused documentation verification.

#### S1 execution record — 2026-12-04 (initial partial attempt; acceptance remains open)

The fresh CNB oracle was based on `main` and ran AArch64, .NET SDK 8.0.424, GCC 12.2.0, glibc 2.36, and 65536-byte pages. Runtime identity SHA-256: `039f69d9ca819a4c31ce888f45a13c540430d4fb0fceda52c2bdc76ccefc3b50`; libc SHA-256: `e4ac8ae1d81e4865e3aadedb962879cf9415903b3f2ba81ec75e9962b86ab8b0`; loader SHA-256: `17538b8f9889a470c061f69a8fea8124da89627311cd16546c133a89f09056df`.

Evidence root: `.artifacts/tls-runtime/attempt7-final` (portable archive SHA-256 `a8ba47e59d84d545af990fa92d579bf8a3b23cfdf1882a43270ce84c032271d0`). The producer command was `python3 scripts/run-tls-runtime-matrix.py --tier pr --artifact-root .artifacts/tls-runtime/attempt7-final`; both its integrated checker and a separate `python3 scripts/check-tls-runtime-matrix-evidence.py .artifacts/tls-runtime/attempt7-final` invocation validated the closed 60-row matrix. At that checkpoint, counts were 4 accepted, 15 profile-inapplicable, and 41 open. The four accepted rows were exactly the promoted HostContext rows listed above; no promoted row ID or result changed.

The HostContext local-exec row used `native/urprotect-runtime/build/host-context-tlsle-fixture.so`, exact selector `dynsym:2`, source SHA-256 `3d664d3242d6040b947e30d1dad46bfae28a16f7942c3c48992a716046e04cfa`, and retained protected/native artifacts and closed row roots. In that checkpoint run, baseline entry status was `-1901980688` and transformed entry status was `-486272016` (expected 43); both process statuses were 1, and both streams were empty and equal. The nearest `dynsym:0` negative exited 2 without publication. The Protected Image checker returned 0; the rehydration checker returned 1 with the expected-entry-status mismatch. The row was then recorded as `runtime-failure`; the diagnosis follow-up below records the corrected current result.

Each outer row retained its model-specific executable, path provider, closed row root, exact runtime identity, exact selector, and a tuple-bound profile-invocation record. Selectors were local-exec `dynsym:11`, initial-exec `dynsym:11`, local-dynamic `dynsym:12`, general-dynamic `dynsym:12`, and tlsdesc `dynsym:11`. Each stopped at `outer-process-isolation-preflight` with `bwrap: Creating new namespace failed: Operation not permitted` (`namespace-creation-denied`). No protected/rehydration child, baseline/target oracle, nearest negative, or child-checker result was produced; these rows remain `environment-unavailable` and open for hosted CI. This partial evidence is not relabeled as transformed execution.

Focused verification at that checkpoint: AArch64 managed TLS workflow tests passed 81/81; the AArch64 Python TLS matrix tests passed 23/23; the local Python suite passed 24 tests with 3 architecture-dependent skips; shell syntax and Python compilation checks passed. The full producer and separate matrix checker both reported `60 rows; accepted=4; profile-inapplicable=15; open=41`.

#### Diagnosis follow-up — 2026-12-04 (HostContext local-exec harness correction)

This follow-up updates the current result for the local-exec HostContext row while preserving the first-run failure and its checker output above as historical evidence. The row failure was a host-fixture mismatch, not an observed TLS transformation gap.

The unprotected `host-context-tlsle-fixture.so` is an AArch64 `ET_DYN` with its own `PT_TLS`/`.tdata` symbol `tls_le_value`. Its `urp_entry` uses `R_AARCH64_TLSLE_ADD_TPREL_HI12` and `R_AARCH64_TLSLE_ADD_TPREL_LO12_NC`; disassembly reads `TP + 16` directly and makes no dynamic TLS module lookup. A standalone `dlopen`/`dlsym` driver outside the evidence pipeline returned `-711715856`, `1016796144`, and `986977264` on three processes, each with driver status 10 rather than 43. The DSO's own TLS template therefore did not initialize the host thread's fixed local-exec slot. The first HostContext handoff executable had no `PT_TLS` slot at that offset.

The pipeline baseline and transformed target already used the same `host-context-image-handoff` executable and `host-context.sealed-memfd.dlopen` loader. In the failed run, both diverged before transformation: baseline and target entry values were wrong, process statuses were 1, and streams were empty and equal. Local-exec encodes a fixed TPREL offset, so a HostContext-loaded entry can read that slot only when the main program's initial TLS template owns it. The other four HostContext models use loader-resolved TLS access (initial-exec static TLS allocation, or local-dynamic/general-dynamic/TLSDESC module or descriptor resolution); they do not rely on a DSO's own `PT_TLS` becoming the main program's fixed local-exec slot.

The test handoff now contains initialized local-exec TLS anchor `urp_tlsle_host_anchor = 43` in its executable `PT_TLS` template at the fixture's required TPREL slot. The model-specific source DSO and `dynsym:2` selector remain unchanged. This makes the helper's initial TLS template explicit for both the source baseline and transformed entry. It is a harness-fixture correction; no product code or promoted-row registry entry changed.

The corrected run used a fresh CNB workspace from `main` at `cb1ba632`: native AArch64, .NET SDK 8.0.424, GCC 12.2.0, GNU ld 2.40, glibc 2.36, and 65536-byte pages. Runtime identity SHA-256 is `039f69d9ca819a4c31ce888f45a13c540430d4fb0fceda52c2bdc76ccefc3b50`; libc SHA-256 is `e4ac8ae1d81e4865e3aadedb962879cf9415903b3f2ba81ec75e9962b86ab8b0`; loader SHA-256 is `17538b8f9889a470c061f69a8fea8124da89627311cd16546c133a89f09056df`.

The AArch64 regression `test_host_context_local_exec_fixture_reads_the_main_initial_tls_template` passed. The focused managed TLS suite passed 81/81; `tests/test_tls_runtime_matrix.py` passed 25/25 after all fixtures were built. The full producer command `python3 scripts/run-tls-runtime-matrix.py --tier pr --artifact-root .artifacts/tls-runtime/diagnosis-host-context-local-exec` and an independent checker invocation both validated 60 rows: 5 accepted, 15 profile-inapplicable, 40 open. The accepted set is the four existing promoted HostContext rows plus this accepted-but-unpromoted local-exec row. The four `promotedRows` remain exactly `general-dynamic`, `initial-exec`, `local-dynamic`, and `tlsdesc` under glibc / host-context-entry / current-thread; each still reports source and target entry/process status 43. The five outer-execveat rows remain `environment-unavailable` at the denied namespace-creation preflight for this CNB workspace, so their hosted CI evidence remains outstanding.

The corrected row retained `native/urprotect-runtime/build/host-context-tlsle-fixture.so`, selector `table=dynsym, index=2` (`dynsym:2`), and source SHA-256 `3d664d3242d6040b947e30d1dad46bfae28a16f7942c3c48992a716046e04cfa`. The baseline and transformed entry values are both 43, both handoff process statuses are 43, both releases pass, and baseline/target stdout and stderr are empty and byte-equal. The behavioral oracle passes. The nearest selector negative `dynsym:0` exits 2 before publication and creates no output root. Row and matrix checksum inventories are closed; the row's Protected Image and rehydration checkers both returned 0, and the separate matrix checker passed against the retained local copy at `.artifacts/tls-runtime/diagnosis-host-context-local-exec-archive`. Portable archive SHA-256: `ebb10c0b17a13bcf8853359cdd727d4b7aa1c3190e1e0508e8227c289ee495be`.

#### Hosted outer-probe classification follow-up — 2026-12-05 (five outer rows remain open)

GitHub Actions run `47360735439` (`protection-and-tls` on `ubuntu-24.04-arm`) exposed a preflight-classification defect. In the uploaded TLS artifacts, all five outer current-thread probes recorded `failureCode=bubblewrap-missing`, exit status 127, and diagnostic `bubblewrap is missing\n`. The namespace command was never attempted. The outer runner nevertheless mapped this missing prerequisite to `environment-unavailable`, while the independent checker correctly required an exact namespace-creation denial. This was not evidence that the hosted runner denied namespaces.

Checkpoint `47b43ac` fixes the boundary. The `protection-and-tls` job installs bubblewrap and records its version before the TLS matrix. The probe classifies only status 1 with empty stdout and the exact stderr `bwrap: Creating new namespace failed: Operation not permitted\n` as namespace denial and `environment-unavailable`; a missing bubblewrap executable remains a failed probe. A successful probe is classified available and continues through the full outer profile. The producer and independent checker require exact denial status and bytes for unavailable rows. Python regression coverage exercises denied, available, missing-tool, and inconsistent status/result combinations.

The regression command `python3 tests/test_tls_runtime_matrix.py -v` passed 27 tests with 4 architecture/fixture-dependent skips on the local host. The four focused classifier/checker/CI-contract tests passed; Python compilation, shell syntax, and `git diff --check` passed. On a fresh CNB AArch64 workspace based on `main` at `cb1ba632`, bubblewrap 0.8.0 was installed but namespace creation was genuinely denied. The runtime identity was AArch64 glibc 2.36, .NET SDK 8.0.424, 65536-byte pages; identity SHA-256 `039f69d9ca819a4c31ce888f45a13c540430d4fb0fceda52c2bdc76ccefc3b50`, libc SHA-256 `e4ac8ae1d81e4865e3aadedb962879cf9415903b3f2ba81ec75e9962b86ab8b0`, and loader SHA-256 `17538b8f9889a470c061f69a8fea8124da89627311cd16546c133a89f09056df`.

After building the test assembly, the focused AArch64 managed TLS suite passed 81/81. The producer command `python3 scripts/run-tls-runtime-matrix.py --tier pr --artifact-root .artifacts/tls-runtime/outer-fix-cnb-denial` and separate `python3 scripts/check-tls-runtime-matrix-evidence.py .artifacts/tls-runtime/outer-fix-cnb-denial` both validated 60 rows: 5 accepted, 15 profile-inapplicable, and 40 open. The accepted rows were the four existing promoted HostContext rows plus the accepted-but-unpromoted HostContext local-exec row; the `promotedRows` list was unchanged. All five `.outer-execveat.glibc.current-thread` rows recorded `environment-unavailable` only with exit status 1, empty stdout, and exact stderr `bwrap: Creating new namespace failed: Operation not permitted\n`. Their retained invocation records use the exact outer-execveat profile and model-specific selectors; no child roots, baseline/target oracle, or nearest-negative results were generated because namespace creation was denied. These five rows remain open.

The CNB run validates the genuine-denial branch only. It cannot validate the hosted available-probe branch. The unpushed branch's CI workflow has not yet run; after the director pushes, the hosted job must confirm that bubblewrap preflight succeeds and that each model executes baseline and transformed behavior through the path-preserving native launcher, closes both child roots, exercises its nearest negative, and passes both child checkers. Do not mark an outer row closed from the CNB unavailable result or from the earlier hosted missing-bubblewrap run.

#### Hosted outer loopback-setup follow-up — 2026-12-05 (outer rows remain open)

GitHub Actions run `47372462691` ran on `ubuntu-24.04-arm` after bubblewrap was installed. The `protection-tls-evidence-47372462691` artifact uploaded despite the job failure and contained the retained row diagnostics at `.artifacts/tls-runtime/pr/local-exec.outer-execveat.glibc.current-thread/`. Its `outer-isolation-probe.json` records `status=failed`, `failureCode=unexpected-probe-failure`, and `exitStatus=1`; `outer-isolation-probe.stdout` is empty and stderr is exactly `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n`. The logged probe command includes `--unshare-net`, `--unshare-pid`, `--unshare-ipc`, and `--unshare-uts`. The environment record reports Ubuntu 24.04, AArch64, kernel `7.0.0-1020-azure`, bubblewrap 0.9.0 (`0.9.0-1ubuntu0.3`), glibc 2.39, and 4096-byte pages.

This is not an alternate namespace-creation denial: bubblewrap reached loopback configuration in the network namespace, then failed the `RTM_NEWADDR` operation. The failure is not relabeled `environment-unavailable`, and the exact-denial allowlist remains limited to the CNB creation-denial triple. On the local Ubuntu 24.04.5 host (kernel `7.0.0-44-generic`, bubblewrap 0.9.0, `kernel.apparmor_restrict_unprivileged_userns=1`, seccomp mode 2), the same full network-isolation probe failed during loopback setup with `bwrap: loopback: Failed RTM_NEWADDR: No child processes\n`; a probe without `--unshare-net` passed. This reproduces the network-namespace setup failure class but not the hosted errno. The hosted artifact contains no kernel audit log, so it does not by itself prove which policy denied `RTM_NEWADDR`.

The chosen fix is to configure the hosted runner's Ubuntu bubblewrap AppArmor user-namespace profile while preserving `--unshare-net`: checkpoint `5126030` installs `apparmor-profiles`, copies `/usr/share/apparmor/extra-profiles/bwrap-userns-restrict` to `/etc/apparmor.d/bwrap-userns-restrict`, loads it with `apparmor_parser -r`, and records the package/profile/sysctl state. The packaged profile path is listed by the [Ubuntu noble-updates apparmor-profiles package](https://packages.ubuntu.com/noble-updates/all/apparmor-profiles/filelist). The probe regression explicitly keeps the hosted loopback `RTM_NEWADDR` failure out of the environment-unavailable classification. The profile setup passed its Python workflow contract test; this runner-policy fix still requires hosted confirmation.

The knock-on producer defect is fixed in checkpoint `d9d9f71`. An unexpected outer-row exception now produces a tuple-bound `runtime-failure` row record, retains the row probe streams and partial evidence, closes the row inventory, and allows production to continue through the full 60-row registry. The independent checker validates the failure record and reports the exact unresolved outer row as a runtime failure; it does not turn that row into accepted evidence or environment-unavailable. The regression injects the hosted loopback failure, confirms `matrix.json` contains all 60 rows before the checker verdict, and verifies the checker rejects the runtime-failure disposition with that row ID. The full local Python TLS suite passed 28 tests with 4 architecture/fixture-dependent skips; Python compilation, shell syntax, and `git diff --check` passed.

After the director pushes, the next hosted run must show the AppArmor profile loaded and the exact outer probe passing (status 0, empty stdout/stderr, no failure code). It must then execute every outer model through the path-preserving launcher, retain baseline and transformed behavior, close each protected-image/rehydration/nearest-negative root, and pass all three child checks. The matrix and independent checker must both reach their verdicts, and the feature-evidence gate must see the generated `matrix.json`. If profile setup still fails, the row must remain a terminal runtime failure with its probe output retained; it must not be relabeled environment-unavailable.

#### Hosted outer probe-binding follow-up — 2026-12-05 (outer rows remain open)

GitHub Actions run `47380680420` uploaded `protection-tls-evidence-47380680420`. Its environment record reports AArch64 Ubuntu 24.04, bubblewrap 0.9.0 (`0.9.0-1ubuntu0.3`), `apparmor-profiles` `4.0.1really4.0.1-0ubuntu0.24.04.9`, `apparmor_restrict_unprivileged_userns=1`, and `apparmor_bwrap_profile=loaded:/etc/apparmor.d/bwrap-userns-restrict`. The profile was recorded loaded in this job. All five `outer-isolation-probe.json` records say `status=passed`, `exitStatus=0`, `failureCode=null`, and empty stdout/stderr; both stream hashes are SHA-256 of empty bytes (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`). The actual bwrap preflight passed for every outer model.

The row-failure comparison shows the mismatch. For local-exec, the retained probe says status `passed`, exit 0, stdout `b''`, stderr `b''`, diagnostic `""`. Its `row-failure.json` instead says `firstFailureStage=outer-process-isolation-preflight`, `exitStatus=null`, and a SystemExit diagnostic ending `outer TLS rehydration child failed with status 1`; `outer-runner.stderr` is `outer TLS rehydration child failed with status 1\n`. For initial-exec, local-dynamic, general-dynamic, and tlsdesc, the probe fields are the same passing/empty values, while the row records incorrectly name the preflight stage, have a null exit status, and report `outer TLS protected-image child failed with status 4`; each retained runner stderr has that child-failure message. `row-failure.json` had no direct stdout/stderr fields; it retained the probe record and streams by path/hash.

This was a producer stage-binding defect, not two bubblewrap invocations, a probe/binding copy divergence, or an AppArmor transition between probes. The outer launcher ran one bwrap probe per row, wrote that invocation's record and streams, then advanced to a child stage. The matrix runner checked the whole launcher return code before interpreting the retained probe and its failure recorder treated the probe record's constant stage name as proof that the probe had failed. Consequently, child exit 1/4 was mislabeled as a preflight failure. The run's `matrix.json` did contain all 60 rows; the producer's integrated checker and the separate checker both rejected the mislabeled runtime-failure rows.

Checkpoint `d2222a8` makes `classify_outer_probe_result` consume only the retained probe record and its retained streams; it no longer takes the outer launcher status as probe evidence. A passing probe is classified as available even when a later child exits nonzero, and that child error is recorded at the row-execution stage. Unexpected probe failures retain their own status and preflight stage. `row-failure.json` now hash-binds the exact probe record it used, while the independent checker validates the row's stage, record binding, and stream hashes. A record/stream mismatch becomes a row-local `runtime-failure`; production still writes all 60 rows, then the checker rejects the offending row specifically.

The red/green regression injects a passing probe record with a mismatched stderr digest, confirms complete 60-row `matrix.json` production, and observes the checker reject `local-exec.outer-execveat.glibc.current-thread` for the hash mismatch. A separate runner test supplies one passing probe followed by an outer child status 1 and confirms the probe remains available without a second launcher invocation. The full `python3 tests/test_tls_runtime_matrix.py -v` suite passed 29 tests with 4 architecture/fixture-dependent skips; Python compilation, shell syntax, and `git diff --check` passed.

A read-only review of the round's code found two evidence gaps and both are fixed in checkpoint `2732a0f`. Probe classification now requires the exact record field set, the expected row/model/profile/runtime/lifecycle, and the expected namespace command before returning either available or environment-unavailable. A later nonzero outer launcher result now becomes `outer-execveat-launcher` with its integer exit status in `row-failure.json`; the independent checker requires that nonzero status and retained runner streams. Tests reject a wrong-row probe, verify status 1 is retained and accepted by the checker, and mutate the status to null to prove the checker rejects the loss. The same 29-test TLS suite, Python compilation, launcher shell syntax, and `git diff --check` passed.

One review minor is deferred: invalid UTF-8 in `outer-isolation-probe.json` is terminalized as `outer-row-execution` instead of the more precise `outer-process-isolation-probe-record` stage. It remains a row-local runtime failure and cannot become accepted or environment-unavailable evidence; the stage label is less specific.

The five hosted outer rows remain open. Run `47380680420` reached children but did not produce accepted outer evidence: local-exec's rehydration child failed with status 1, and the other four Protected Image children failed with status 4. The next hosted run must retain the corrected probe binding without a false preflight label, complete the path-preserving baseline/target oracle for every model, close all child roots and nearest-negative evidence, pass the independent child and matrix checkers, and reach the feature-evidence gate. Do not close these rows from the probe pass alone.

#### Hosted outer child-failure diagnosis — 2026-12-05 (run 47390148247; S1 remains open)

The initial diagnosis record was checkpointed as `337c31d`; this completion pass reconciles the child stream details and subsequent readiness-boundary fix below.

Run `47390148247` uploaded `protection-tls-evidence`. Its aggregate runtime identity is AArch64 Ubuntu 24.04, kernel `7.0.0-1020-azure`, glibc `2.39`, 4096-byte pages, libc SHA-256 `2544e7902ec1bd3a68b526b6af427c34d2a98e56b9dbf8395b4b498dd2112cd6`, loader SHA-256 `124e3f166bdc0be365eaa6dc59e415b876b0841a40463edd1b0e084b518bb7cd`, identity SHA-256 `50ce9999e12834f83f86090757f1087c3a340f90ca082bb1bc2c73963f9b2126`. All five outer namespace probes passed. None of the five rows reached the path-preserving native launcher: four stopped in Protected Image and local-exec stopped during rehydration.

The four Protected Image records are under `.artifacts/tls-runtime/pr/ROW/children/protected/real-sample.ROW.protected/`. Each `producer-command.json` has `exitStatus=4` (`ProductExitCode.Validation` in `src/UrProtect.Cli/Commands/CliApplication.cs:16-24,356-361`) and an empty stderr digest `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. In each child, retained `stdout.txt` and `stderr.txt` are empty; `stage.json` retains code `TlsBindingUnresolved` but replaces its message with `Protected Image producer reported a sanitized failure.` The outer `protected-producer.stdout` is the `PASS protected-image evidence: root=<row child root> status=failed\n` checker line and `protected-producer.stderr` is empty. The original CLI JSON stdout bytes were sanitized; only its SHA-256 remains in `producer-command.json`. The exact product messages below were recovered by replaying each exact retained `source-image.bin` on the AArch64 glibc oracle, not read verbatim from the hosted child stream. `run-protected-image-e2e.sh:399-413` checks the failed artifact with `--expect-failure` but then returns the producer's status 4. Consequently `run-tls-outer-execveat-e2e.sh:187-199` stops before its independent positive Protected Image checker, rehydration, nearest-negative child, or native launcher. The internal `--expect-failure` checker accepting a failure artifact is not positive S1 evidence.

| Outer row | Protected Image child result and exact product diagnostic | Rehydration / outer result |
| --- | --- | --- |
| `initial-exec.outer-execveat.glibc.current-thread` | Status 4, `TlsBindingUnresolved`: “The TLSIE MOVW sequence has no unique R_AARCH64_TLS_TPREL64 GOT entry for its symbol and addend.” The selected instructions have TLSIE carriers referring to local `.LANCHOR0`; there is no unique `R_AARCH64_TLS_TPREL64` GOT owner. `producer-command.json` stdout SHA-256 `5ad51af61578ed10ff9113e9359e194cc482f1b651f654af494ca78327818b5c`. Emitted by `TlsStructuralAdapter.ProjectGotEntry` (`src/UrProtect.Core/SemanticPlanning/TlsStructuralAdapter.cs:85-100`). | Not started; the Protected Image runner returned 4. No outer nearest-negative child or launcher result. |
| `local-dynamic.outer-execveat.glibc.current-thread` | Status 4, `TlsBindingUnresolved` at offset `2904`: “The selected dynamic TLS sequence does not have exactly one direct __tls_get_addr call owned by its PLT binding.” TLSLD carriers remain, but the linked local-executable sequence has `R_AARCH64_NONE` and a `NOP` at the source `bl __tls_get_addr`; the model has no selected direct resolver call owned by its PLT binding. `producer-command.json` stdout SHA-256 `78349698a15dcd453edd9ea3119a2c5367470b6c51ee611f45818a3cbc1730a8`. Emitted by `FunctionProtectionPlanning` (`src/UrProtect.Core/Application/Protection/FunctionProtectionPlanning.cs:1308-1325`). | Not started; the Protected Image runner returned 4. No outer nearest-negative child or launcher result. |
| `general-dynamic.outer-execveat.glibc.current-thread` | Status 4, `TlsBindingUnresolved` at offset `2976`, same exact direct-resolver message and check as local-dynamic. The selected TLSGD sequence has no unique direct resolver call that the structural adapter can pair with the `__tls_get_addr` PLT binding. `producer-command.json` stdout SHA-256 `500e77e8a2234210c19a620c406d085506cb1f52d8ecfb9592886dcf5e8b2753`. | Not started; the Protected Image runner returned 4. No outer nearest-negative child or launcher result. |
| `tlsdesc.outer-execveat.glibc.current-thread` | Status 4, `TlsBindingUnresolved`: “The TLSDESC access has no unique loader-owned R_AARCH64_TLSDESC owner for its TLS symbol and addend.” Static TLSDESC instruction carriers are present, but the dynamic relocation table has no unique loader-owned descriptor owner for the selected symbol/addend. `producer-command.json` stdout SHA-256 `919793b5c7563f89c7569b93ef5a82eca3d79e2aa7cd0e8d667a48c51556f528`. Emitted by `TlsStructuralAdapter.ProjectDescriptorOwner` (`src/UrProtect.Core/SemanticPlanning/TlsStructuralAdapter.cs:595-616`). | Not started; the Protected Image runner returned 4. No outer nearest-negative child or launcher result. |
| `local-exec.outer-execveat.glibc.current-thread` | Protected Image producer status 0 and stage passed; the independent Protected Image checker passed. | Rehydration `baseline-isolation.json` has helper status `125`, target status `null`, effective status `125`. Its protocol result is `helper-environment`, `attempted=false`, `targetStatus=null`; the handoff command returned 125, so `native-image-handoff` was never invoked. Retained `rehydration-runner.stdout` contains the same `PASS rehydration failure evidence: root=<row child root> unit=real-sample.local-exec.outer-execveat.glibc.current-thread firstFailureStage=native-handoff\n` line twice, once for each checker. Retained `rehydration-runner.stderr` is exactly `rehydration first failure: native-handoff: native handoff helper returned status 125\n`. `handoff.json` says `helperStatus=not-run`, `execveatInvoked=false`, and `targetStatus=null`, so that stderr diagnosis is false attribution; `run-rehydration-e2e.sh:996-998` emitted runner status 1 after strict and sanitized failure-evidence checkers passed. Baseline/target behavior was not observed; no outer nearest-negative or native-launcher result. The old artifact retained only isolation stderr SHA-256 `0e96d51689f7e327f9e93760e1aff11f7f80ae1719284fb26ff79103660e0797`, while its raw stderr file was sanitized away. The wrapper stderr hash `9f0e44bb62ee28aeb6e4a40a550c70f374cdfbdac3d3f6d451fa5e3bc16d7122` identifies the generic message `environment-unavailable: bubblewrap setup or namespace creation failed\n`, not the underlying bwrap output. |

The status-4 outcomes are correct fail-closed Protected Image validation for these exact emitted ELF files: none carries the loader-owned model binding demanded by the TLS structural adapter. This is a Protected Image result before outer execution, not evidence that the outer profile or launcher ran. Record the current attempt as `runtime-failure` for the four rows, but do not alter their registry expectation: Task 2 S1 requires all five rows to be `accepted-and-runs` with baseline/target oracles, independent child roots, nearest negatives, and child checkers. The TLS evidence contract says `runtime-failure` remains open. No row is closed, and the four promoted HostContext rows and `promotedRows` remain unchanged.

The local-exec failure was a harness attribution/retention defect. Checkpoint `a8ac30e` adds `rehydration-isolation-diagnostics.py`, which retains helper protocol, wrapper streams, and bounded isolation streams only for a recorded prelaunch helper outcome. Checkpoint `7995def` makes the independent checker cross-bind those files to `baseline-isolation.json`, `handoff-command.json`, and `handoff.json`, in addition to the closed manifest. Review then found that the helper's `attempted=false` was not reliable when callers omitted `--dropper`: a launched target could print `bwrap:` and be classified as a setup failure by a stderr substring heuristic. A regression reproduced the false helper status 125. Checkpoint `2d84a46` makes the launch-boundary dropper mandatory, shares its static C source between real-sample and rehydration runners, and passes it to both rehydration isolation calls. A target that prints `bwrap: setup failed` after readiness now retains its target exit status. Focused suites passed: 10 isolation tests, 94 rehydration evidence tests, and 42 real-sample evidence tests; shell syntax, Python compilation, and `git diff --check` passed. In the completion pass, `python3 tests/test_tls_runtime_matrix.py -v` passed 29 tests with 4 architecture/fixture-dependent skips. The focused managed test command `dotnet test tests/UrProtect.Core.Tests/UrProtect.Core.Tests.csproj --filter FullyQualifiedName~TlsLocalExecWorkflowTests --verbosity minimal` could not start because `dotnet` is unavailable in the local environment; hosted CI must provide that managed-suite result.

The first retention-path experiment used CNB workspace `cnb-gs4-1k916fpa9` (`main` at `cb1ba63`, AArch64, glibc `2.36-9+deb12u14`, 65536-byte pages, .NET `8.0.424`) before the dropper review. The verified dropper path was then exercised on fresh CNB workspace `cnb-9bo-1k9182qj7` (`main`, AArch64, 65536-byte pages) using a static scratch build of `scripts/isolation-dropper.c` and the updated helper with `/bin/true`. CNB did not have `musl-gcc`, so this experiment used its static `cc`; the helper produced `helperStatus=125`, `outcome=helper-environment`, `attempted=false`, `targetStatus=null`, wrapper stderr `environment-unavailable: bubblewrap setup or namespace creation failed\n`, empty isolation stdout, and exact isolation stderr `bwrap: Creating new namespace failed: Operation not permitted\n`. The updated retention utility and independent checker had passed on the earlier real helper record. This fresh run confirms the new readiness-boundary invocation preserves honest denial classification. The message does not match the old artifact's `0e96...` stderr digest and therefore does not recover run `47390148247`'s suppressed bwrap bytes. Hosted CI still must verify the musl static build and full helper path.

The next hosted run must show the local-exec `helper-environment` protocol result and exact retained isolation stdout/stderr, with the diagnostic checker binding them to the baseline/handoff records. A passing nested isolation helper must proceed through real baseline and transformed execution. To close any of the six S1 rows, the run must additionally show `accepted-and-runs`, equal baseline/target oracle observations, closed Protected Image/rehydration/nearest-negative roots, and passing independent child and matrix checkers. The four status-4 Protected Image outcomes will repeat until a subsequent fixture or product change supplies the owner bindings above; this PR does not redefine S1 acceptance.

### S2 — Lead with initial-exec in musl and Bionic

**Files:** native/urprotect-runtime TLS fixtures and runtime adapter; scripts/run-tls-runtime-matrix.py; scripts/check-tls-runtime-matrix-evidence.py; runtime identity helpers; affected TLS tests; .github/workflows/ci.yml.

- [ ] Build the initial-exec source with the pinned musl 1.2.4 cell and the locked Termux Clang/LLD Bionic cell. Record compiler, linker, libc, loader, and package identities.
- [ ] Run initial-exec / host-context-entry / current-thread independently in each runtime, with the glibc initial-exec row as control only.
- [ ] Add the pinned musl 1.2.4 row to required PR evidence; the existing extended-tier cell alone does not verify a PR.
- [ ] Acceptance: each runtime has its own executed source/transformed result, status/streams, runtime/toolchain identity, template facts, and closed Protected Image/rehydration children. A capability probe alone does not pass.

### S3 — Complete musl current-thread rows

**Files:** same matrix producer/checker and model fixtures; musl runtime identity helper; runtime-matrix-native-arm64 workflow; affected tests.

- [ ] Add local-exec, local-dynamic, general-dynamic, and TLSDESC for both profiles, plus initial-exec outer-execveat: nine rows beyond S2.
- [ ] Acceptance: all ten musl current-thread rows have terminal evidence; the outer-profile rows use the outer launcher; no glibc fixture/result is reused as the musl result.

### S4 — Complete Bionic current-thread rows

**Files:** same matrix producer/checker and model fixtures; Bionic runtime identity helper; bionic-native-arm64 workflow; affected tests.

- [ ] Add local-exec, local-dynamic, general-dynamic, and TLSDESC for both profiles, plus initial-exec outer-execveat: nine rows beyond S2.
- [ ] Acceptance: all ten Bionic current-thread rows have terminal evidence; the outer-profile rows use the Bionic linker path; exact Termux image/compiler/package/loader identity and closed child roots are retained.

S5 is split into independently mergeable runtime tranches; each owns only its five HostContext worker tuples.

### S5a — Resolve the five glibc HostContext worker tuples

**Files:** native/urprotect-runtime worker/TLS fixtures and adapter; TLS matrix producer/checker; runtime compatibility and TLS evidence contracts; managed and Python TLS tests; glibc workflow.

- [ ] Extend worker evidence to transformed targets for all five models on glibc; prove the glibc initial-exec control first.
- [ ] Acceptance: all five glibc rows are accepted-and-runs with the per-thread and release-order observations above.

### S5b — Resolve the five musl HostContext worker tuples

**Files:** native/urprotect-runtime worker/TLS fixtures and adapter; TLS matrix producer/checker; runtime compatibility and TLS evidence contracts; managed and Python TLS tests; musl workflow.

- [ ] Extend worker evidence to transformed targets for all five models on musl with exact model and runtime evidence.
- [ ] Acceptance: all five musl rows are accepted-and-runs with the per-thread and release-order observations above.

### S5c — Resolve the five Bionic HostContext worker tuples

**Files:** native/urprotect-runtime worker/TLS fixtures and adapter; TLS matrix producer/checker; runtime compatibility and TLS evidence contracts; managed and Python TLS tests; Bionic workflow.

- [ ] Extend worker evidence to transformed targets for all five models on Bionic with exact model and runtime evidence.
- [ ] Acceptance: all five Bionic rows are accepted-and-runs with the per-thread and release-order observations above.

## Plan Acceptance

- [ ] The independent checker derives and verifies all 60 exact row identities, terminal classifications, and root hashes.
- [ ] Full scale: 45 transformed rows independently validated, 15 outer-worker rows explicitly not-applicable, 0 remaining.
- [ ] Keep parent.tls-runtime-tuples open until the full, checker-verified state is reached. Environment-unavailable, runtime-failure, and placeholder not-applicable rows remain open.

