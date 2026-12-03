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

Current evidence has exactly four promoted rows: initial-exec, local-dynamic, general-dynamic, and TLSDESC under glibc / host-context-entry / current-thread. The matrix producer marks all 15 outer-execveat registered-worker tuples not-applicable because that profile has no registered HostContext worker lifecycle. This is a profile decision, not evidence for any current-thread or HostContext worker row. The remaining 41 rows have no transformed matrix oracle; generated not-applicable or environment-unavailable placeholders do not close them.

| Row ID | Current state | Slice | Full-scale terminal target | User scope proposal |
| --- | --- | --- | --- | --- |
| local-exec.outer-execveat.glibc.current-thread | open: fallback disposition is not transformed evidence | S1 | accepted-and-runs |  |
| local-exec.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-exec.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-exec.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-exec.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-exec.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-exec.host-context-entry.glibc.current-thread | open: fallback disposition is not transformed evidence | S1 | accepted-and-runs |  |
| local-exec.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix |  |
| local-exec.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-exec.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| local-exec.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-exec.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| initial-exec.outer-execveat.glibc.current-thread | open: fallback disposition is not transformed evidence | S1 | accepted-and-runs |  |
| initial-exec.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| initial-exec.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| initial-exec.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| initial-exec.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| initial-exec.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| initial-exec.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| initial-exec.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix |  |
| initial-exec.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S2 | accepted-and-runs |  |
| initial-exec.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| initial-exec.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S2 | accepted-and-runs |  |
| initial-exec.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| local-dynamic.outer-execveat.glibc.current-thread | open: fallback disposition is not transformed evidence | S1 | accepted-and-runs |  |
| local-dynamic.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-dynamic.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-dynamic.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-dynamic.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-dynamic.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| local-dynamic.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| local-dynamic.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| local-dynamic.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| local-dynamic.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| local-dynamic.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| local-dynamic.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| general-dynamic.outer-execveat.glibc.current-thread | open: fallback disposition is not transformed evidence | S1 | accepted-and-runs |  |
| general-dynamic.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| general-dynamic.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| general-dynamic.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| general-dynamic.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| general-dynamic.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| general-dynamic.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| general-dynamic.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| general-dynamic.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| general-dynamic.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| general-dynamic.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| general-dynamic.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| tlsdesc.outer-execveat.glibc.current-thread | open: fallback disposition is not transformed evidence | S1 | accepted-and-runs |  |
| tlsdesc.outer-execveat.glibc.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| tlsdesc.outer-execveat.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| tlsdesc.outer-execveat.musl.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| tlsdesc.outer-execveat.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| tlsdesc.outer-execveat.bionic.registered-worker | not-applicable placeholder; close in S0 with profile evidence | S0 | not-applicable: outer profile has no registered-worker contract |  |
| tlsdesc.host-context-entry.glibc.current-thread | accepted-and-runs (promoted row) | S0 | accepted-and-runs |  |
| tlsdesc.host-context-entry.glibc.registered-worker | open: no transformed worker oracle | S5a | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| tlsdesc.host-context-entry.musl.current-thread | open: no transformed runtime oracle | S3 | accepted-and-runs |  |
| tlsdesc.host-context-entry.musl.registered-worker | open: no transformed worker oracle | S5b | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
| tlsdesc.host-context-entry.bionic.current-thread | open: no transformed runtime oracle | S4 | accepted-and-runs |  |
| tlsdesc.host-context-entry.bionic.registered-worker | open: no transformed worker oracle | S5c | accepted-and-runs under full declared matrix | PROPOSED OOS alternative |
The full declared end state is 45 accepted-and-runs rows (all 30 current-thread tuples plus all 15 HostContext registered-worker tuples), 15 not-applicable outer registered-worker rows, and 0 rows remaining. Current evidence counts are 4 accepted-and-runs, 15 profile-inapplicable outer-worker rows, and 41 rows still open.

The 45 non-outer rows are validation targets, not a current support claim. An `accepted-and-runs` row proves only its exact tuple; it does not broaden the runtime compatibility contract or waive parent acceptance. HostContext worker rows therefore remain open targets while the runtime contract excludes dynamic TLS worker claims. Closing those rows as out of scope requires the deciding contract evidence and an explicit ratified scope decision.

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

## PROPOSED Worker Scope Reduction

The current runtime compatibility specification says dynamic TLS worker lifecycle is outside the present contract, and musl/Bionic threaded claims remain outside scope. The 60-row matrix nevertheless declares those tuples. Therefore the plan's default scale remains full validation of all 45 non-outer-worker rows.

**PROPOSED — user ratification required:** If the user chooses to preserve the existing worker contract instead of validating every declared worker tuple, mark only these 13 HostContext worker rows out of scope after collecting the deciding contract/toolchain evidence: all five musl worker models, all five Bionic worker models, and glibc local-dynamic, general-dynamic, and TLSDESC worker models. Keep glibc local-exec and initial-exec worker rows in the in-scope target. With this proposal ratified, the alternative terminal counts are 32 validated, 13 out of scope, 15 outer-worker not applicable, and 0 remaining. Until ratification, all 13 stay open and the full 45-row validation target applies. A missing runtime lane alone is not deciding evidence.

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

- [ ] Add and execute glibc host-context local-exec current-thread evidence, preserving its own model fixture and exact selector.
- [ ] Add all five glibc outer-execveat current-thread rows using the profile-matched launcher and baseline/target oracle.
- [ ] Acceptance: six new glibc tuples have exact runtime identity, baseline and transformed behavior, closed roots, nearest negatives, and independent checker results. The known four promoted HostContext rows remain unchanged.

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
- [ ] Acceptance under the full plan: all five glibc rows are accepted-and-runs with the per-thread and release-order observations above. If the user ratifies the existing 13-row PROPOSED reduction, validate glibc local-exec and initial-exec and close the other three rows as out of scope only with row-specific deciding evidence.

### S5b — Resolve the five musl HostContext worker tuples

**Files:** native/urprotect-runtime worker/TLS fixtures and adapter; TLS matrix producer/checker; runtime compatibility and TLS evidence contracts; managed and Python TLS tests; musl workflow.

- [ ] Extend worker evidence to transformed targets for all five models on musl with exact model and runtime evidence.
- [ ] Acceptance under the full plan: all five musl rows are accepted-and-runs with the per-thread and release-order observations above. If the user ratifies the existing 13-row PROPOSED reduction, close these five rows as out of scope only with row-specific deciding evidence.

### S5c — Resolve the five Bionic HostContext worker tuples

**Files:** native/urprotect-runtime worker/TLS fixtures and adapter; TLS matrix producer/checker; runtime compatibility and TLS evidence contracts; managed and Python TLS tests; Bionic workflow.

- [ ] Extend worker evidence to transformed targets for all five models on Bionic with exact model and runtime evidence.
- [ ] Acceptance under the full plan: all five Bionic rows are accepted-and-runs with the per-thread and release-order observations above. If the user ratifies the existing 13-row PROPOSED reduction, close these five rows as out of scope only with row-specific deciding evidence.

## Plan Acceptance

- [ ] The independent checker derives and verifies all 60 exact row identities, terminal classifications, and root hashes.
- [ ] Full scale: 45 transformed rows independently validated, 15 outer-worker rows explicitly not-applicable, 0 remaining.
- [ ] If and only if the user ratifies the PROPOSED worker reduction: 32 validated, 13 explicitly out of scope, 15 not applicable, 0 remaining.
- [ ] Keep parent.tls-runtime-tuples open until one of those complete, checker-verified states is reached. Environment-unavailable, runtime-failure, and placeholder not-applicable rows remain open.

