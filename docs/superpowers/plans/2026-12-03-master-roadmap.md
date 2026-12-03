# urprotect Master Roadmap

**Status** Active execution roadmap. Repository baseline `c733f8a` (local `origin/main`).

**Goal** Complete the remaining evidence-driven protection work and close runtime acceptance one evidenced tuple at a time. Document the shipped image commands so users can reproduce the producer and rehydration workflow.

> **For agentic workers** Follow the project-local Superpowers execution and verification workflow. Track work against the acceptance checkboxes below and use the linked plans and engineering specifications for implementation details. [Repository guidance](../../../AGENTS.md)

## Current state

- **Shared protection workflow.** The .NET 8 CLI validates AArch64 ELF structurally by default. Explicit selectors and passes drive `protect`, `protect-image`, and `rehydrate-image` through the shared planning, layout, and publication pipeline. The producer publishes a Protected Image and its bindings. Rehydration verifies those bindings and materializes a Native Image. [Backend index](../../engineering/specs/backend/index.md) · [Shared workflow and profiles](../../engineering/specs/backend/runtime-compatibility.md#current-shared-workflow-and-profile-ownership)
- **RFC #28 slice 1 merged.** `5f283c6` adds diagnostic-based per-function outcomes and an optional JSON `outcome` on the direct `protect` report. Rejection and publication are still transactional. `ValidationFailed` and `ValidatedWithinScope` are reserved. The director's staged PR handoff records green hosted PR CI. The staged plan's unchecked RED/GREEN entries record the earlier sandbox limitation, and historical RED remains unobserved. Slice 2 has since merged (below); slice 3 has no implementation yet. [PR #38](https://github.com/SMlc666/urprotect/pull/38) · [Staged RFC plan](./2026-12-03-rfc28-evidence-driven-protection.md)
- **RFC #28 slice 2 merged.** `c733f8a` (PR #41) adds the opt-in `--skip-insufficient-register-resources` fallback: mixed selections publish partial coverage with per-function attempted/applied passes, disposition and diagnostics; all-skipped requests publish no artifact; Protected Image producer stages carry schema v2 coverage bound to selector-resolved function identities. Director verification: CNB oracle (aarch64, .NET 8.0.424) Release build clean, full managed suite 800/800, hosted CI green; two Codex review rounds closed four P2 evidence findings before merge. [PR #41](https://github.com/SMlc666/urprotect/pull/41) · [Staged RFC plan](./2026-12-03-rfc28-evidence-driven-protection.md)
- **Validation infrastructure exists.** The four native AArch64 strict shards and `independent-evaluator` cover 100 registered GCC/glibc `outer-execveat` units. The separate real-sample registry covers 100 upstream projects, and its explicit protection policy has an empty `projects` map. The generic Protected Image regression converts a fixture's `PT_GNU_RELRO` to `PT_NULL`. The strict corpus, wrapper runs, and producer smoke have their own evidence scopes. The unmodified real-sample function-protection measurement remains open. [CI workflow](../../../.github/workflows/ci.yml) · [Strict registry](../../../fixtures/evaluator/compatibility-corpus.json) · [Real-sample policy](../../../fixtures/real-samples/protection-policy.json) · [Producer runner](../../../scripts/run-protected-image-e2e.sh)
- **TLS.** The typed managed rewrite covers the bounded forms of five models. The 60-tuple matrix promotes four models on native AArch64 glibc `host-context-entry` for the current thread (initial-exec, local-dynamic, general-dynamic, and TLSDESC). The separate glibc initial-exec registered-worker adapter and the ownerless zero-file `PT_TLS` parser observation have their own scope. `parent.tls-runtime-tuples` remains open. [TLS rewrite](../../engineering/specs/backend/tls-rewrite.md) · [TLS registry](../../../fixtures/tls-runtime-matrix.json) · [Zero-file TLS plan](./2026-10-25-zero-file-tls-observation.md) · [Parent plan](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state)
- **CFI/unwind.** Bounded CIE/FDE and header rewriting, typed layout edits, and malformed-metadata rejection exist. The fixture registry marks exactly one native CFI row `validated`, `runtime.cfi.transformed-backtrace.glibc.host-context-entry`. It covers genuine typed C++ throw/catch through the relocated target and assembly register-call frame, scoped register/frame and signal/cancellation observations, and an independent malformed `.eh_frame` rollback. `parent.cfi-unwind-tuples` remains open. [Managed unwind tests](../../../tests/UrProtect.Core.Tests/UnwindMetadata/) · [Fixture registry](../../../fixtures/manifest.json) · [Parent plan](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state)
- **User documentation.** CLI help and the runtime contract describe both image commands. The README lacks their workflow and still describes a spare program-header slot as mandatory for direct `protect`. The occupied-table managed regression exercises a legal relocated-table layout. [README](../../../README.md#explicit-function-protection) · [CLI help](../../../src/UrProtect.Cli/Commands/CliApplication.cs) · [Direct protection regression](../../../tests/UrProtect.Core.Tests/Application/FunctionProtectionTests.cs)

## Global constraints

- Keep malformed input, invalid selected ranges, verified unsafe branch or relocation mappings, ABI violations, and final validation failures fail-closed. Reuse the shared typed planning, layout, source rederivation, and transactional publication boundaries. [Runtime compatibility](../../engineering/specs/backend/runtime-compatibility.md) · [Quality guidelines](../../engineering/specs/backend/quality-guidelines.md)
- Track managed checks, native scoped observations, and support promotions separately. Record the revision, CI run and attempt, tier, unit, runtime/profile, artifact root, independent checker result, and remaining gaps for evidence used to close a checkbox. Use fresh, bounded, checksum-closed roots and the runtime that the row claims. [Evidence policy](../../compatibility-evidence-policy.md) · [Parent evidence rules](./2026-10-24-unify-elf-protection-infrastructure.md#required-evidence-and-scope-rules)
- Start each change with the nearest regression and its expected failure, then run focused and relevant full checks. As each phase advances, record its decisions and evidence here and update the corresponding detailed plan or registry. A passing subset closes only the acceptance it exercises. [Repository guidance](../../../AGENTS.md)

## Execution order

| Phase | Size | Dependency and parallel work |
| --- | --- | --- |
| 1. RFC #28 slice 2 — pass-local fallback (complete) | Medium | Start first from merged slice 1. Fix the coverage contract consumed by phase 2. |
| 2. RFC #28 slice 3 — independent validation | Large | Sample and evidence inventory can start during phase 1. Implement and accept the lane against phase 1's coverage records. |
| 3. TLS runtime tuples | Large | Start tuple and toolchain checks in parallel with RFC work. A TLS-specific claim in phase 2 needs the evidence for that tuple. |
| 4. CFI/unwind tuples | Large | Start the structural and toolchain inventory in parallel with phases 1–3. A CFI-specific claim in phase 2 needs the evidence for that scenario. |
| 5. README image workflow | Small | Can land immediately in parallel using the shipped commands. |

Coordinate changes to shared CI, runtime identity helpers, and registries when parallel phases reach those files.

## Phase 1 — RFC #28 slice 2, pass-local fallback

**Objective** Let a supported selected function proceed when a single approved pass limitation affects a different function, with explicit coverage and the original skipped function retained.

**Scope**

1. Reproduce and classify one measured rejection class at its exact emitting stage. Start with the register-resource limitation after valid function analysis, using `FailedSelectedTransformationIsAtomic` as a lead and the invalid-range case that shares `FunctionResourceUnavailable` as a negative control. Confirm the reason with a reproducible sample or baseline before locking the class. [Selected-function planner](../../../src/UrProtect.Core/Application/Protection/SelectedFunctionProtectionPlanner.cs) · [Protection tests](../../../tests/UrProtect.Core.Tests/Application/FunctionProtectionTests.cs)
2. Implement the opt-in skip path at the existing planner/workflow boundary. Exclude skipped functions from generated regions and transformations while retaining their exact source selection and reason. Supply per-function attempted passes, applied passes, disposition and diagnostic, plus aggregate requested and actual coverage, to the direct report and the candidate producer evidence consumed by phase 2. [Staged RFC plan, task 2](./2026-12-03-rfc28-evidence-driven-protection.md#task-2-decouple-one-pass-limitation-from-elf-wide-acceptance)

**Non-goals** A blanket allowlist for `PassUnsupported` or `CandidateNeedsValidation`, unproven candidate generation, new failed-plan snapshots, or a production release-policy change.

**Acceptance**

- [x] A mixed selection under the opt-in policy yields a real transformation of the supported function and byte-identical skipped function bytes. The report names the skip, reason and actual pass coverage, and presents the result as partial.
- [x] An all-skipped request reports zero transformations and publishes no successful protection artifact. Default requests retain all-or-nothing behavior. An unapproved diagnosis or a hard stop still aborts atomically, even if another selected function would succeed. Existing successful reports retain their established behavior.
- [x] Any bridge/trampoline, narrowed region, or pass switch included in the slice earns protection credit only when its mapping, semantics and tested scope have been validated. A skip carries no protection credit.

**Implementation status (closed):** Merged as PR #41 (squash `c733f8a`). The focused managed tests and the full Release suite ran in the director's .NET-enabled CNB environment (800/800 passed) and hosted CI was green; two Codex review rounds closed four P2 evidence findings before merge. No bridge, narrowed region, or pass switch was added.

**Verification** Run focused `FunctionProtectionTests`, `ProtectionWorkflowTests`, `CliApplicationTests`, `ProtectionCliOwnershipTests`, and the affected Protected Image workflow cases, then `dotnet test UrProtect.sln --configuration Release`. Verify mixed/all-skipped and hard-failure outputs and reports in `managed-tests` and the affected `protection-and-tls` evidence steps before handing the report contract to phase 2. [CI workflow](../../../.github/workflows/ci.yml)

**DECIDED** The medium tier permits skip-and-report and validated alternatives. The wide tier of unproven candidates is outside the approval. The staged plan calls for a single opt-in limitation. The policy decision is attributed to the director's handoff for issue #28, whose discussion was outside this offline audit. [Issue #28](https://github.com/SMlc666/urprotect/issues/28) · [Staged RFC plan](./2026-12-03-rfc28-evidence-driven-protection.md)

**DECIDED FOR SLICE 2 (confirmed by managed/hosted verification):** Admit only `FunctionResourceUnavailable` emitted by the insufficient register-resource plan after complete function analysis. The earlier range validator can emit the same code, but classifies it as `InvalidInput` and remains a hard stop. The opt-in surface is `--skip-insufficient-register-resources` on `protect` and `protect-image`. Direct `protect` keeps report schema v1 and adds `fallbackPolicy`, per-function attempted/applied passes, disposition and diagnostics, plus aggregate coverage. New Protected Image producer stages use schema v2 for those records while checkers retain v1 compatibility. A published mixed result returns exit 0 with `Success=true` and `coverage.status=partial`; an all-skipped request returns validation failure with `coverage.status=none` and publishes no artifact or role. These results carry no production-eligibility or protection credit for skipped functions. The director's .NET and evidence runs verified the implementation (CNB oracle and hosted CI, above); this phase is closed.

## Phase 2 — RFC #28 slice 3, independent validation on unmodified inputs

**Objective** Measure actual function-level protection and independently validate eligible candidates on ordinary AArch64 ELFs.

**Scope**

1. Start with one locked upstream ELF and exact selector. Bind archive/member and original ELF SHA-256, selector, passes, tool builds, profile, runtime, assumptions, candidate digest, and phase 1 function records. Expand the pilot through a reviewed sample table spanning compiler families, optimization levels, languages, linkage/layouts, and available declared native runtimes. Keep the 100-project ecology gate and the 100-unit strict regression gate intact. [Real-sample manifest](../../../fixtures/real-samples/manifest.json) · [Staged RFC plan, task 3](./2026-12-03-rfc28-evidence-driven-protection.md#task-3-add-an-independent-post-transformation-validation-and-measurement-lane)
2. Feed only medium-tier candidates through the existing Protected Image, rehydration, and native handoff chain. Independently check input identity, layout, relocations, address map, branch ranges and ABI, plus landing pads, TLS or CFI where applicable. Compare baseline and transformed execution on the same inputs for status, signals and bounded streams, with targeted oracles for loader, constructor/destructor, syscall/memory, thread and exception behavior where exercised. Preserve replayable failure records and use existing fixture, fuzz and sanitizer routes for applicable targeted cases.
3. Retain the immutable source privately during measurement. Run byte-dependent checks before real-sample cleanup and retain sanitized measurements, hashes, the transformation manifest and exact replay instructions. Keep the real-sample upload ban on raw archives, ELF files, and extracted roots. [Real-sample quality contract](../../engineering/specs/backend/quality-guidelines.md#public-real-sample-ci-corpus)

**Non-goals** Wide candidate generation, a second evaluator, normalized inputs in the upstream denominator, automatic production eligibility, or a universal equivalence or protection-strength claim.

**Acceptance**

- [ ] CI reports per-input eligible and attempted functions, generated candidates, rejection reasons, skips, validation pass/fail, actually transformed functions, and any separately approved production-eligible coverage. The independent checker recomputes counts and binds them to exact selected functions and source/product evidence. Skips, wrapper-only runs, producer-only artifacts, normalized fixture inputs and unavailable runtimes earn zero validated function-protection credit.
- [ ] The measured pilot and reviewed expansion include successful and rejected or validation-failed cases. The latter retain first-failure stage, commands, input identity and replayable diagnostics. Each `ValidatedWithinScope` observation records its actual inputs, runtime, checks and known gaps. Missing or tampered evidence fails the gate.
- [ ] Release eligibility remains separately decided and recorded. Until explicit release criteria are approved and met, the lane records bounded validation observations.

**Verification** Run the real-sample manifest and closure validators and focused `tests.test_real_sample_evidence`, `tests.test_protected_image_evidence`, `tests.test_rehydration_evidence`, `tests.test_protected_image_workflow`, and `tests.test_strict_product_corpus`. On native AArch64, use `real-sample-matrix` and `check-real-sample-evidence.py` for upstream policy and results, `protection-and-tls` for the producer/rehydration E2E, and `strict-compatibility-shard` → `independent-evaluator` for strict-chain regression and reuse of its independent checks. The evaluator currently consumes only the strict shard artifacts. Wire the new checks into the relevant existing jobs and verify their results reach `ci-quality-gate`. [CI workflow](../../../.github/workflows/ci.yml) · [Compatibility evidence policy](../../compatibility-evidence-policy.md)

**DECIDED** Reuse existing infrastructure and measure unmodified inputs. Preserve the compatibility-only evaluator and the medium-tier limit from phase 1. [Issue #28](https://github.com/SMlc666/urprotect/issues/28) · [Staged RFC plan](./2026-12-03-rfc28-evidence-driven-protection.md) · [Compatibility evidence policy](../../compatibility-evidence-policy.md)

**STILL OPEN** Exact pilot and expansion rows, applicable behavior per row, time and artifact budget within the existing lanes, and the separate release criteria and approval. Set these from measured pilot cost and evidence.

## Phase 3 — TLS runtime tuples

**Objective** Establish independent transformed TLS behavior for applicable model, profile, runtime and lifecycle tuples.

**Scope**

1. Inventory the 60 rows and replay the four promoted glibc rows. Current-thread gaps are glibc HostContext local-exec, five glibc outer rows, and ten rows apiece for musl and Bionic across both profiles. The current producer records musl/Bionic capability or missing-oracle dispositions without executing transformed TLS there. All 15 HostContext worker rows lack dedicated transformed lifecycle evidence. All 15 outer worker combinations are profile-inapplicable. [TLS registry](../../../fixtures/tls-runtime-matrix.json) · [Matrix producer](../../../scripts/run-tls-runtime-matrix.py)
2. Start with a feasible current-thread HostContext model in each pinned musl and Bionic lane. Use initial-exec as a comparison lead because it has the glibc control. Establish actual compiler, linked TLS model and loader behavior before choosing the row. Reuse the runtime-specific HostContext handoff where applicable and extend the currently glibc-only TLS wrapper, matrix producer and checker for exact new tuples. Keep environment readiness separate from transform or loader failures. [TLS oracle contract](../../engineering/specs/backend/tls-evidence-oracle.md) · [Shared handoff runner](../../../scripts/run-host-context-rehydration-e2e.sh)
3. Add applicable remaining current-thread models and outer execution using their own fixtures and loader/profile baselines. For a transformed worker case, start with the glibc initial-exec registered-worker contract. Bind per-thread values, explicit and automatic joins, TLS teardown before loader destructors, and release ordering to execution of the transformed code. [Runtime TLS and worker contract](../../engineering/specs/backend/runtime-compatibility.md) · [Parent plan](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state)

**Non-goals** Support inferred from metadata/preflight or generic runtime lanes, ownerless `PT_TLS` as a semantic TLS binding, runtime substitution, or registered HostContext workers in the outer profile.

**Acceptance**

- [ ] Each added positive row has a distinct exact selector, source/protected/native digest chain, measured native toolchain/loader identity, and executed source and transformed oracles for TLS value, initialization and applicable zero-fill/lifecycle behavior. Retain actual statuses and streams, a nearest malformed or ownership-negative case with stable diagnostic and atomic rollback, and independently checked child and aggregate roots.
- [ ] The four promoted glibc rows remain reproducible. Every other tuple retains its explicit reason and first-failure stage until independently accepted. Keep `parent.tls-runtime-tuples` open until the applicable declared scope is evidenced or explicitly revised.

**Verification** Run the managed `TlsLocalExecWorkflowTests`, `Aarch64TlsSequenceRecognizerTests` and structural TLS regressions with `tests.test_tls_runtime_matrix`, `tests.test_tls_runtime_evidence_oracle`, and affected Protected Image/rehydration checker tests. Replay `run-tls-prerequisite-probes.py` and `run-tls-runtime-matrix.py --tier pr --artifact-root NEW_ROOT` in native glibc `protection-and-tls`. Run the prerequisite checker on its own root and `check-tls-runtime-matrix-evidence.py NEW_ROOT --registry fixtures/tls-runtime-matrix.json` on the matrix root. Extend the real musl lane (`musl-container-smoke` or pinned native musl in `runtime-matrix-native-arm64`) and locked Termux `bionic-native-arm64` for their rows. Require both producer and rehydration child checks after finalizing each root. [CI workflow](../../../.github/workflows/ci.yml) · [TLS oracle contract](../../engineering/specs/backend/tls-evidence-oracle.md)

**DECIDED** Tuple-specific promotion, four current glibc promotions, outer worker inapplicability, and current glibc-only thread-lifetime capability. [TLS registry](../../../fixtures/tls-runtime-matrix.json) · [Runtime compatibility](../../engineering/specs/backend/runtime-compatibility.md)

**STILL OPEN** First viable musl/Bionic model and pinned cell, precise outer/local-exec witness, and which further worker/model combinations can meet the runtime contract. Determine applicability and coverage with actual baseline and transformed execution. Record scope changes explicitly.

## Phase 4 — CFI/unwind tuples

**Objective** Extend bounded CFI acceptance for transformed code and verify unwind behavior on each claimed runtime/profile.

**Scope**

1. Replay the glibc HostContext positive and malformed negative. Inventory CIE/FDE encodings, ranges and effects for relocated functions, entry trampolines, dispatchers and veneers. Pin which ranges require mapped or regenerated CFI and which malformed cases can be canonicalized without guessing. Current code rewrites bounded records and rejects unresolved mappings or unsupported selected effects. One negative establishes rollback for its malformed class. [Unwind rewriter](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataRewriter.cs) · [Parent plan](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state) · [Original R6 requirements in Git history](https://github.com/SMlc666/urprotect/blob/e281a94/.trellis/tasks/10-06-unify-elf-protection-infrastructure/prd.md#r6-cfi-and-unwind-semantics)
2. Qualify a pinned native musl C/C++ toolchain and matching C++ ABI and unwinder, and qualify the equivalent dependencies in the locked Bionic lane. The current CFI producer and checker are glibc-specific. Start with source-only typed throw/catch through the target and register-call frame in each runtime, then exercise the same fixture after rehydration. Prove actual loader, ABI and unwind dependencies before registering the row. [CFI producer](../../../scripts/run-cfi-host-context-e2e.sh) · [CFI checker](../../../scripts/check-cfi-evidence.py)
3. Cover the remaining applicable profile and behavior rows, including outer execution, backtrace/register restoration, exceptions, and signal or cancellation unwind where applicable. Keep these observations individually scoped. Use the existing layout, address-map, materializer and reparse route for structural changes.

**Non-goals** General DWARF repair, inferred CFI support from a C-only smoke or status comparison, or replacement of the typed exception oracle with C `longjmp`.

**Acceptance**

- [ ] Declared valid CFI ranges and header/FDE entries map or regenerate correctly for each in-scope generated code shape. A reviewed recoverable case yields deterministic canonical output with preserved unwind meaning. Unsupported or irrecoverable records give stable diagnostics and no partial publication. Preserve the glibc row and malformed rollback.
- [ ] Every new native row independently binds the exact mapped frame/FDE, assembly post-BLR PC where applicable, and loader/unwinder/C++ identities. It compares measured baseline/target behavior, including typed catch/token, one RAII cleanup and register/frame and release evidence as applicable. The nearest malformed negative and checksum-refreshed evidence tampering both reject. Keep `parent.cfi-unwind-tuples` open for remaining unproven scope.

**Verification** Run managed `UnwindMetadataParserTests`, `UnwindMetadataRewriterTests` and affected layout/materialization tests, plus `python3 -m unittest tests.test_cfi_evidence`. Use `run-cfi-host-context-e2e.sh --tier pr --artifact-root NEW_ROOT` then `check-cfi-evidence.py NEW_ROOT --tier pr --runtime glibc --unit runtime.cfi.transformed-backtrace.glibc.host-context-entry` on native `protection-and-tls`. Wire reviewed musl/Bionic rows into the selected existing runtime-specific jobs and run the independent checker on each fresh root before changing a fixture status. [Native CFI quality contract](../../engineering/specs/backend/quality-guidelines.md) · [CI workflow](../../../.github/workflows/ci.yml)

**DECIDED** Preserve the bounded parser/layout and malformed rollback contracts. The glibc HostContext evidence binds only its registered row. New runtimes must have their own toolchain, loader, unwind and negative evidence. [Fixture registry](../../../fixtures/manifest.json) · [Parent plan](./2026-10-24-unify-elf-protection-infrastructure.md#required-evidence-and-scope-rules)

**STILL OPEN** Exact recoverable malformed families, generated-code and profile cases in the next slice, pinned musl/Bionic C++ toolchains and unwinder packages, and applicable signal/cancellation behavior for each. Settle from bounded source fixtures and actual native baselines.

## Phase 5 — README image workflow

**Objective** Make the existing producer-to-rehydration commands discoverable and runnable from the README.

**Scope** Extend the explicit protection section. Show `protect-image` with explicit selector, pass and profile, then `rehydrate-image` against the same original and the published artifact. Explain role, stage, manifest, request/source/producer bindings, consumer ID/build hash, and Native Image/record outputs. Distinguish materialization from native handoff and compare the two shipped profiles. Correct the adjacent spare-header statement to require legal layout. [CLI parser](../../../src/UrProtect.Cli/Parsing/CommandLineParser.cs) · [Producer contract](../../engineering/specs/backend/runtime-compatibility.md#scenario-protected-image-v1-producer-evidence) · [Rehydration contract](../../engineering/specs/backend/runtime-compatibility.md#scenario-generic-rehydration-native-image-and-strict-native-handoff)

**Non-goals** CLI or test changes, release-bundle documentation changes, prospective RFC flags, or broader compatibility claims.

**Acceptance**

- [ ] A reader can run both commands from the documented build using the unchanged checked-in `liburp-versioned.so` fixture, `symtab:23`, `control-flow-flattening`, and `outer-execveat`. The example takes unit, profile, source/request digests, producer ID/build digest, and rehydrator consumer ID from the producer role. It supplies the consumer build SHA-256 from the built Core assembly. It states the expected output files and failure boundary.
- [ ] README terminology and flags match shipped help, and occupied header tables are described consistently with the legal relocation path.

**Verification** On .NET 8, run the documented managed example with fresh output paths, check the closed producer manifest and role/record binding, and run the focused `CliApplicationTests` and `GenericRehydrationWorkflowTests` cases. If linking the optional native example, use the existing glibc `run-rehydration-e2e.sh` with a fresh unit root and its independent checker. Describe that example as a regression fixture. [Managed fixture](../../../tests/UrProtect.Core.Tests/Fixtures/SymbolVersions/) · [Rehydration E2E](../../../scripts/run-rehydration-e2e.sh)

**DECIDED** Document the two shipped profiles and the published roles using the current CLI and layout contracts. [CLI help](../../../src/UrProtect.Cli/Commands/CliApplication.cs) · [Shared workflow and profiles](../../engineering/specs/backend/runtime-compatibility.md#current-shared-workflow-and-profile-ownership)

**STILL OPEN** No product decision for this scope.

## Explicit deferral — child.general-ownership

**DECIDED** Leave `child.general-ownership` open as written and unscheduled. The director's review rejected a full-code scan as low gain because the current bounded `Ambiguous` path clones into a distinct read-only `PF_R` range, retargets the selected consumer, and preserves the original table and unselected references. The review also rejected redefining completeness over relocation-visible rows. Alias-symbol rows fall outside the exact-symbol query, and retained rows require a separate decoded-use proof to establish a consumer. `OwnerInventoryComplete` keeps its general meaning and stays false for this family. [Indirect-control plan](./2026-10-24-indirect-control-jump-tables.md#acceptance-state) · [Resolver](../../../src/UrProtect.Core/Aarch64Semantics/AArch64JumpTableResolver.cs)

The owner-row documentation PR (#39, commit `21335ee`) has merged; the guarantee paragraph is on main. The guarantee covers matching parsed section-linked ADRP/ADD relocation rows for one exact table-covering symbol, with valid unique function and section attribution. A missing seed or failed attribution leaves no retained rows. A 1,025th match rejects resolution before retention. Rehydration checks the ordered rows against the source. A validated unselected owner establishes `Shared`. Without one, the successfully resolved table stays `Ambiguous`. [Documentation commit](https://github.com/SMlc666/urprotect/commit/21335ee) · [Resolver](../../../src/UrProtect.Core/Aarch64Semantics/AArch64JumpTableResolver.cs)

**STILL OPEN** Complete consumer enumeration and broader private/shared inference remain unproven. The child plan's scoped cross-runtime observation is already closed. The parent indirect-control acceptance remains open, and the documentation clarification leaves the deferred criterion open. [Indirect-control plan](./2026-10-24-indirect-control-jump-tables.md#acceptance-state) · [Parent plan](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state)
