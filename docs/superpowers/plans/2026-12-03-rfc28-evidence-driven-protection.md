# Evidence-Driven Protection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Instrument protection failures with precise outcomes, then add a narrowly scoped candidate path and independent validation evidence without weakening hard safety gates or overstating finite test results.

**Architecture:** Implement the RFC in three reviewable slices. Slice 1 classifies selected-function failures from their diagnostics and carries the optional outcome through the existing result/report path without affecting success or publication. Slice 2 separates a specifically authorized pass limitation from ELF-wide rejection while making skipped work explicit. Slice 3 extends the existing evaluator, real-sample matrix, and protected-image E2E to validate and measure candidates on unmodified inputs.

**Tech Stack:** .NET 8 / C# and xUnit; Python `unittest` evidence checkers; existing Bash real-sample, strict-corpus, and protected-image runners; GitHub Actions only where existing native jobs do not cover the new checks.

**Spec:** GitHub issue #28, “Replace blanket fail-closed compatibility gates with evidence-driven transformation validation” (full RFC text staged with the implementation task).

## Global Constraints

- Every input rejected before these slices remains rejected unless a later slice explicitly scopes an exploration-only candidate path; malformed ELF, proven relocation/branch-map errors, invalid ABI invariants, and verified safety violations stay hard stops.
- Failure diagnostics retain error severity and existing diagnostic codes/messages unless a test proves a diagnostic correction is required; outcome classification never decides whether a plan succeeds or output is published.
- Failed protection remains transactional and publishes no protected output. Semantic snapshots continue to represent successful plans only; do not invent a failed-plan snapshot encoding.
- The optional per-function JSON `outcome` property is omitted when no classification exists. Successful reports retain their current serialized form.
- `ValidationFailed` and `ValidatedWithinScope` are reserved for later validation work and must not be emitted in slice 1.
- Candidate generation and finite validation evidence do not establish universal equivalence or production release eligibility.
- Compatibility measurements use ordinary, unmodified input ELFs. Existing synthetic fixtures remain regression tests; test-only ELF normalization is not broad compatibility evidence.
- Do not change project-local package settings, commit, push, merge, or perform network operations in this worktree.

## Review Focus

- **Malformed ELF and invalid selected ranges:** still fail with error diagnostics and no output; pin with `FunctionProtectionTests` and CLI failure tests in Task 1.
- **Different causes sharing `IncompleteControlFlow`:** unresolved indirect targets, unsupported indirect targets, out-of-range direct branches, and unreachable/data-like bytes receive outcomes from their diagnostic, not the status; pin each mapping in Task 1.
- **Outcome absent or present in JSON:** successful reports omit the optional field, while classified failures expose the exact enum name; pin both in Task 1.
- **Skipped or unsupported selected functions:** later partial work must be visible and cannot become an unqualified protection success; pin mixed-function and no-output behavior in Task 2.
- **Evidence scope:** wrapper execution, synthetic fixtures, normalized ELFs, and producer-only artifacts cannot count as unmodified function-protection validation; pin source digest and actually transformed-function accounting in Task 3.

---

### Task 1: Classify selected-function failures without changing fail-closed behavior

**Scope:** RFC §1, failure taxonomy only. Classification is attached at the selected-function planning layer and serialized as optional per-function metadata. No pass fallback or candidate publication is introduced.

**Files:**
- Modify: `src/UrProtect.Core/Application/Protection/FunctionProtectionService.cs`
- Modify: `src/UrProtect.Core/Application/Protection/SelectedFunctionProtectionPlanner.cs`
- Modify: `src/UrProtect.Core/Application/Protection/FunctionProtectionCodeEmitter.cs` to classify function-scoped pass-emission failures
- Modify: `src/UrProtect.Core/Application/Protection/FunctionProtectionSelectionValidation.cs` only if selected-range failures need function-scoped results for `InvalidInput`
- Modify: `src/UrProtect.Cli/Rendering/ProductReport.cs`
- Modify: `tests/UrProtect.Core.Tests/Application/FunctionProtectionTests.cs`
- Modify: `tests/UrProtect.Core.Tests/Cli/CliApplicationTests.cs`
- Modify: `docs/engineering/specs/backend/runtime-compatibility.md`

**Interfaces:**
- Produces: public `FunctionProtectionOutcome` values `InvalidInput`, `ProvenUnsafe`, `PassUnsupported`, `CandidateNeedsValidation`, `ValidationFailed`, and `ValidatedWithinScope`; only the first four may be assigned in this task.
- Produces: nullable `FunctionProtectionFunctionResult.Outcome` and nullable `ProductFunctionProtectionReport.Outcome`; JSON serializes a present value using the enum name and omits a null value.
- Consumes: the existing `Diagnostic` code/message/offset and selected-planning stage. Never infer an outcome from `Aarch64FunctionAnalysisStatus` alone.

**Diagnostic mapping pinned in this slice:**
- `FunctionResourceUnavailable` emitted during `FunctionProtectionSelectionValidator` range checks -> `InvalidInput`.
- `IndirectTargetUnresolved` with the existing signed-relative jump-table message “resolves outside an executable PT_LOAD range” -> `ProvenUnsafe`; the diagnostic code remains an error.
- `AddressUnmapped` for a direct branch outside the selected symbol range, `IndirectTargetUnsupported`, `FunctionResourceUnavailable` from register-resource planning, and `IndirectTargetUnresolved` with the message “resolves outside the selected function closure” -> `PassUnsupported`.
- `IndirectTargetUnresolved` for the unresolved indirect-call proof and `FunctionAnalysisIncomplete` for unreachable/data-like bytes -> `CandidateNeedsValidation`.

The first and third mappings intentionally share `FunctionResourceUnavailable`; classification uses the emitting planner stage as well as the diagnostic. The unresolved indirect-call, out-of-closure, and out-of-executable-segment cases intentionally share `IndirectTargetUnresolved`; classification uses their specific diagnostic messages because they represent unknown evidence, a pass limitation, and a verified unsafe target respectively.

- [x] **Step 1: Add failing classifier and result tests.** Extended `IndirectCallRemainsFailClosedWithStableDiagnostic` to pin `CandidateNeedsValidation`; extended `RelativeJumpTableWithOutOfClosureEntryFailsClosed` and added `DirectBranchOutsideSelectedFunctionIsClassifiedAsPassUnsupported` to pin distinct pass limitations; extended the signed-relative jump-table entry outside executable `PT_LOAD` rejection to pin `ProvenUnsafe`; extended `FailedSelectedTransformationIsAtomic` to pin pass/resource emission failure; added a selected-symbol range crossing its executable `PT_LOAD` boundary to pin `InvalidInput`. The tests also assert the existing failures and successful outcome omission.
- [ ] **Step 2: Verify RED.** Run the focused `FunctionProtectionTests` cases. Expected: the tests fail because the outcome type/property and classification are absent, not because fixture setup or compilation is invalid.
- [x] **Step 3: Add the outcome model and diagnostic-based classification.** Added the enum and nullable result property. Selected-function analysis, resource planning, and function-scoped code emission classify from specific diagnostics and planning context; selected-range failures now produce the function-scoped `InvalidInput` result while retaining the current error diagnostics and no-output behavior.
- [x] **Step 4: Add the optional report field and end-to-end regression.** Added the nullable per-function report field and the `protect --json -` unresolved-indirect case asserting validation exit, `success: false`, `CandidateNeedsValidation`, the existing error code/message/severity, `output.published: false`, and no output file. Added a successful protect JSON assertion that `outcome` is omitted.
- [x] **Step 5: Document the per-function contract.** Documented the hard-safety, pass-limitation, unknown-evidence, and future validation distinctions in the runtime compatibility contract; classification does not permit publication or imply validation.
- [ ] **Step 6: Verify GREEN and fail-closed invariants.** Run the focused C# test classes and the full `dotnet test UrProtect.sln`; confirm no diagnostic severity/code was weakened, failed protection publishes no bytes/file, successful JSON is unchanged, and the semantic snapshot codec is untouched.

**Acceptance:** The four slice-1 categories have representative diagnostic-pinned tests; the end-to-end unresolved-indirect case reports `CandidateNeedsValidation` alongside its existing error and publishes no output. Success and publication still depend on the existing plan/output conditions. The two later validation categories are declared only.

**Risk:** Some diagnostic codes are reused across analysis and resource planning. Keep mapping context explicit and test each code path; never treat every `IncompleteControlFlow` as the same outcome.

---

### Task 2: Decouple one pass limitation from ELF-wide acceptance

**Scope:** RFC §2, after Task 1 is reviewed. Introduce only a narrow policy for one measured rejection class; do not broaden all unsupported or unresolved cases. Preserve the source bytes for skipped regions and make partial coverage visible.

**Files:**
- Modify: `src/UrProtect.Core/Application/Protection/SelectedFunctionProtectionPlanner.cs`
- Modify: `src/UrProtect.Core/Application/Protection/FunctionProtectionPlanning.cs`
- Modify: `src/UrProtect.Core/Application/Protection/FunctionProtectionCodeEmitter.cs` only for the selected, proven-safe fallback boundary
- Modify: `src/UrProtect.Core/Application/Protection/ProtectionWorkflow.cs` and `src/UrProtect.Cli/Rendering/ProductReport.cs` if partial function status/reasons need plumbing
- Modify: `tests/UrProtect.Core.Tests/Application/FunctionProtectionTests.cs`
- Modify: `tests/UrProtect.Core.Tests/Application/ProtectionWorkflowTests.cs`
- Modify: `tests/UrProtect.Core.Tests/Cli/ProtectionCliOwnershipTests.cs`
- Modify: relevant protection-policy/evidence tests if reporting fields are consumed by evidence

**Interfaces:**
- Consumes: `FunctionProtectionFunctionResult.Outcome` from Task 1.
- Produces: an explicit per-function attempted/protected/skipped state and reason sufficient to distinguish transformed, retained-original, and failed functions; no default inference from `Selected` or overall success.

- [x] **Step 1: Add failing mixed-selection tests.** Use one selected function that can be transformed and one function in the single chosen rejection class. Assert the allowed function is transformed, the skipped function remains byte-identical, the report names its outcome/reason and applied passes, and all other rejection classes still fail transactionally. Pin the lead as an insufficient resource plan after complete analysis, including the exact resource reason; pin the same-code invalid-range case as `InvalidInput` with no resource plan.
- [ ] **Step 2: Verify RED.** Run the focused protection workflow and CLI ownership tests. Expected: current all-or-nothing behavior rejects the mixed request or lacks explicit skipped-function reporting.
- [x] **Step 3: Implement the narrow fallback policy.** Add an explicit, opt-in policy for the chosen class. Preserve the affected function unchanged or use a separately validated bridge only if the proof and tests establish its mapping; do not transform unknown code under a production success path. Implemented skip-only; no bridge or alternate transformation path was added.
- [x] **Step 4: Report actual coverage.** Include attempted functions, transformed functions, explicitly skipped functions, pass attempts, and reasons in the result/report. Make a partial result visibly partial and do not claim the requested coverage was achieved when no selected function was transformed.
- [ ] **Step 5: Verify GREEN and hard stops.** Run focused protection tests plus `dotnet test UrProtect.sln`. Confirm malformed ELF, invalid ranges, branch/relocation failures, ABI violations, and unapproved diagnostic categories still stop publication.

**Acceptance:** Only the explicitly selected limitation can be skipped or handled; every skip is reported; unaffected functions may proceed only under the declared policy; no silent protection claim or weakened hard stop is introduced.

**Risk:** The current runtime contract makes any selected-function failure transactional. A fallback changes that boundary; keep it narrow, explicit, and isolated from production acceptance unless the release policy separately authorizes partial coverage.

### PR #41 review follow-up: bind v2 pass-local coverage

**Scope:** Close the four P2 findings against the existing slice-2 decision. Preserve `FunctionSelectorResolver` identity de-duplication by `(symbol table, table index)` and keep the admitted class limited to insufficient register resources after valid analysis.

- [x] Add C# and Python regressions proving that a retained-original stage record carries an insufficient resource-plan witness and its exact `FunctionResourceUnavailable` diagnostic; a same-code `InvalidInput` record without resource-plan provenance remains rejected.
- [x] Add matching C# and Python coverage checks for unique function identities, one record per requested function on passed stages, and at least one attempted pass on each retained-original record.
- [x] Make rehydration and external-provider consumers enforce the complete Protected Image v2 coverage contract; reject booleans anywhere a schema/count integer is required.
- [x] Add direct-report and producer-stage tests where a name selector and identity selector resolve to one function; requested coverage remains one and complete when that function transforms.
- [x] Run the Release build, full managed suite, and all three Python evidence suites in the CNB workspace; record exact results and location before closing slice 2. — Done 2026-12-03 (director, CNB workspace aarch64 / dotnet 8.0.424): Release build 0 errors; full managed suite 800/800 passed; Python evidence suites green in GitHub CI (in the workspace, two rehydration native-identity tests fail identically on the base tree — environment noise, not this change).

**Acceptance:** C# production validation and all three Python evidence consumers agree on v2 records and counts; the invalid-range negative control cannot become an accepted skip by relabeling its shared diagnostic code; selector aliases follow existing resolver semantics without false partial coverage.

### PR #41 round 4: bind selectors to recorded identities

**Scope:** Close confirmation re-review findings 2 and 4 without changing the already-closed provenance and resource-plan behavior.

- [x] Add the exact under-reporting regression: two distinct identity selectors, `requestedFunctionCount=1`, one transformed record, and complete status must fail C# validation and each Python evidence consumer.
- [x] Bind the requested count and function-record identity set to identities resolved by the selectors. Require every selector to bind for passed or complete/partial coverage; preserve alias selectors that resolve to the same `(table, tableIndex)` identity.
- [x] Add a direct CLI report regression using an identity, then a name, then the same identity so the parser retains two raw selectors; assert two reported selectors and one requested, attempted, transformed identity.
- [x] Run the three local Python evidence suites and Python compilation/diff checks.
- [x] Run focused/full managed tests and the CNB oracle/CI reruns in the director environment; local .NET is unavailable. — Done 2026-12-03: CNB oracle rerun green (Release build 0 errors, managed suite 800/800); GitHub CI on the round-4 head bef337f fully green, mergeState CLEAN; confirmation re-review #2 judged findings 2 and 4 closed and PR #41 merge-ready.

**Acceptance:** The crafted complete stage is rejected by the managed producer validator, the Protected Image checker, the rehydration checker, and the external-provider checker. A direct report generated from two raw selectors for one function remains complete with requested coverage one. Previously accepted alias selections and provenance/resource-plan controls remain intact.

---

### Task 3: Add an independent post-transformation validation and measurement lane

**Scope:** RFC §§3–5. Reuse the strict compatibility evaluator, real-sample matrix, independent checkers, and protected-image/rehydration E2E. Add no parallel infrastructure if the existing runners can carry the evidence.

**Files:**
- Modify: `fixtures/real-samples/protection-policy.json`
- Modify: `scripts/run-real-sample-matrix.sh`
- Modify: `scripts/check-real-sample-evidence.py`
- Modify: `scripts/run-strict-compatibility-corpus.sh` and its existing independent checker only where needed to consume protection outcomes/evidence
- Modify: `scripts/run-protected-image-e2e.sh` and existing protected-image checker/test files only where needed to bind the exact source and candidate
- Modify: `tests/test_real_sample_evidence.py`, `tests/test_protected_image_evidence.py`, `tests/test_protected_image_workflow.py`, and registry tests
- Modify: `.github/workflows/ci.yml` only if an existing required native AArch64 job does not execute the extended lane

**Interfaces:**
- Consumes: Task 2's explicit attempted/transformed/skipped function records and the existing source, request, artifact, native-image, and execution evidence bindings.
- Produces: per-unmodified-ELF counts for eligible/attempted, candidate-generated, rejected by outcome, validation passed/failed, and actually transformed functions; retain source digest, immutable original, transformation manifest, assumptions, tested scope, known gaps, and confidence policy.

- [ ] **Step 1: Add failing evidence-contract tests.** Pin exact unmodified source bytes/digest, outcome counts, actually transformed-function coverage, validation scope, and a rejection for wrapper-only/producer-only/normalized-ELF evidence being counted as validated function protection.
- [ ] **Step 2: Verify RED.** Run the real-sample, protected-image, and strict-corpus evidence tests. Expected: existing schemas/checkers do not yet require the new per-function counts and source-scope distinction.
- [ ] **Step 3: Extend the existing policy and runners.** Add reviewed exact symbol selectors covering multiple compiler families, optimization levels, languages, linkage/layouts, and available runtime environments. Route candidate production through the existing protected-image producer and rehydration chain. Retain the immutable source plus a manifest binding tool builds, selector, passes, source digest, candidate digest, assumptions, and outcomes. Keep exploration, validation, and production release eligibility as separate policy states.
- [ ] **Step 4: Extend independent checks.** Recompute outcome and coverage counts from retained per-function reports and exact source/artifact hashes. Reuse static ELF/layout/relocation, address-map, branch-range, and applicable landing-pad, register/stack/ABI, unwind/CFI, and TLS checks. Reuse baseline-versus-transformed E2E to compare return status, stdout/stderr, exit status, signal behavior, and available syscall/memory, constructor/destructor, exception, thread, and loader observations. Add targeted generated/fuzz inputs, sanitizer/instrumented variants, and replayable failure seeds where the current fixtures/runners can supply them. Every finite observation stays bound to its input, runtime, commands, tested behavior, and assumptions.
- [ ] **Step 5: Register the required lane only where needed.** Reuse the existing native AArch64 CI lane if it already covers the checks; otherwise register a required lane with bounded runtime/artifact expectations and exact-root validation.
- [ ] **Step 6: Verify the lane locally and in CI.** Run the focused Python evidence tests, fixture/evaluator validators, managed protection tests, and protected-image checks available locally. Director runs hosted CI; report hosted observations separately and do not upgrade support claims before the independent evidence and review gates pass.

**Acceptance:** Candidate generation, validation pass/fail, rejection reasons, and actually transformed-function coverage are reported separately on unmodified binaries. The independent checker verifies exact provenance and tested scope. Production accepts only candidates meeting an explicit release policy; exploratory results never qualify on their own. Passing finite tests does not become a universal equivalence or unconditional production-safety claim.

**Risk:** Existing strict-corpus functions are homogeneous and protected-image E2E normalizes `PT_GNU_RELRO` for a targeted fixture. Keep those as regression coverage, not broad production compatibility measurements. Native sample selection, CI runtime, and evidence artifact volume need review.

---

## Current Progress

- Task 1: implementation and regression assertions are present; the pre-implementation focused test attempt and post-implementation verification are blocked because this sandbox has no .NET SDK (`dotnet: command not found`). Steps 2 and 6 remain open pending director-side .NET verification.
- Task 2: steps 1, 3, and 4 implemented. Steps 2 and 5 remain open because `dotnet` is unavailable in this sandbox; director-side focused and full .NET verification is required. Python Protected Image, rehydration, dynamic-import, and external-provider evidence tests passed locally. Exact-class decision: only the insufficient resource plan after complete analysis; the same-code `InvalidInput` range case remains a hard stop. Mixed `protect`/`protect-image` results publish with partial coverage and exit success; all-skipped requests publish no artifact and exit validation failure.
- PR #41 confirmation re-review: findings 1 and 3 were closed; findings 2 and 4 remained open and are addressed in the round 4 section above. Earlier round verification passed the three Python evidence suites (99 tests, 5 skipped). Plan A remains open: local `dotnet build -c Release` is unavailable (`dotnet: command not found`), CNB hostname resolution failed, and the specified fallback IP was blocked by the sandbox (`socket: Operation not permitted`); managed and CNB verification remain open.
- PR #41 round 2: corrected the stage JSON assertion to read the published camelCase `stage.json` while retaining the resource-plan witness checks; changed the duplicate producer selection to a name refined by identity plus its identity alias; and corrected the CLI selector listing expectation to the single refined selector, separate from unique-identity coverage counts. The three local Python evidence suites passed (99 tests, 5 skipped). `dotnet` remains unavailable locally; director-side managed rerun is pending.
- PR #41 round 4: C# and Python validators now reconcile selectors with their recorded function identities and requested count. Added the exact forged-stage regressions in C# and all three Python checkers, plus a direct CLI report regression that uses the parser's identity/name/identity sequence to retain two raw selectors for one function. All three local Python evidence suites passed (102 tests, 5 skipped); Python compilation and `git diff --check` passed. Managed tests and director-side oracle/CI reruns remain open because .NET is unavailable locally.
- Task 3: not started; blocked on Task 2 reporting and candidate policy.

## Whole-RFC Acceptance

- [ ] All four initial outcome categories are test-pinned and machine-readable, while hard failures still block output publication.
- [ ] One precisely scoped pass limitation can be handled/skipped under an explicit policy with per-function coverage/reasons.
- [ ] An independent validation lane reuses existing evaluator, real-sample, and protected-image infrastructure and measures unmodified input ELFs.
- [ ] Exploratory results remain distinct from production eligibility; finite tests are reported with scope and gaps.
