# Indirect Control and Jump-Table Work Plan

**Status:** in progress; migrated from the active child workstream on 2026-10-24.

## Goal

Resolve bounded indirect targets and ambiguous jump tables with checked source
proofs, address-map-aware layout, fail-closed publication, and measured runtime
evidence. Analysis is selected-function-rooted and table queries are bounded
and demand-driven.

## Scope already completed (scoped claims only)

- Structural ELF validation is decoder-independent by default; protection
  begins at explicit selected functions and uses the common semantic/layout
  pipeline.
- A signed-relative-32 private-table row exercises indices 0–3 and binds each
  entry to its target and output mapping.
- The controlled same-image static callback, imported `GLOB_DAT`/`getpid`,
  read-only shared-table clone, and scoped external-provider consumer slices
  have managed and/or native AArch64/glibc evidence as recorded in the
  [runtime compatibility contract](../../engineering/specs/backend/runtime-compatibility.md).
- Managed `Ambiguous` fallback exists only for the bounded in-image signed-32
  table with the exact selected ADRP/ADD reference when no additional-owner
  read passes source validation. It clones to a distinct `PF_R` range,
  retargets the selected consumer, and preserves the original and
  unselected/unknown refs. A retained relocation pair alone does not upgrade
  this result to `Shared`.
- In the scoped signed-relative-32 case, an unselected owner group counts as
  `Shared` only when its uniquely file-backed executable function range has
  one or more distinct adjacent source ADRP/ADD sites, every retained row pairs
  into that sequence, each pair is followed immediately by an indexed signed
  LDRSW through the same table base with `UXTW #2`, and every decoded base
  equals the source table address. Every matching owner group is evaluated; a
  different validated owner remains sufficient when another group is
  ambiguous. Rehydration rederives the full ordered owner-row sequence and
  classification; inventory remains incomplete and this does not infer privacy
  or establish runtime support.
- Runtime identity evidence checkers enforce unique file-backed and page-rounded
  `p_memsz` `PT_LOAD` ownership. With known bias, wrong-VA candidates are skipped
  before permission filtering; address-matching incompatible owners and
  duplicate owners reject.

## Acceptance state

- [x] **complete: child.ambiguous-safe-default** — the narrow managed
  `Ambiguous` clone-and-retarget policy and rehydration rederivation tests pass
  for the exact signed-32 table/reference family; no broader ownership or
  runtime claim follows.
- [ ] **open: child.general-ownership** — complete consumer-owner enumeration
  and private-versus-shared inference beyond the bounded repeated-site
  signed-relative-32 family are not established. Also unproven are other table
  encodings/instruction chains, fully symbol-less selection, native
  metadata-missing variants, and general indirect-call or runtime
  target-translation behavior. Absence of an observed extra owner does not
  prove privacy.
- [x] **complete: child.cross-runtime-evidence** — Fresh full workflow run
  `40226790546` after the Bionic identity correction, pinned image-digest fix,
  NOBITS checker fix, artifact-root fix, and zero-file TLS parser fix passed
  `fixture-nightly`, `bionic-native-arm64`, `musl-container-smoke`, and
  `runtime-matrix-native-arm64`. Bionic and musl ordinary/shared evidence
  checkers passed on run-specific roots. This closes only the scoped
  cross-runtime observation criterion; it does not promote general indirect
  control support or Bionic/musl runtime support.

## Evidence facts and non-promotion constraints

- Owner-row collection guarantee (reviewed 2026-12-03; this records what the
  resolver proves today and deliberately does not close
  `child.general-ownership` or change `OwnerInventoryComplete` semantics):
  For a bounded in-image signed-relative-32 table, the selected ADRP/ADD pair
  must supply one unambiguous relocation identity to seed owner-row
  collection. The resolver retains every parsed section-linked
  `ADR_PREL_PG_HI21`, `ADR_PREL_PG_HI21_NC`, and `ADD_ABS_LO12_NC` row for
  that exact symbol whose symbol value plus addend equals the table base,
  provided the symbol covers the entire table and every matching row has a
  unique, valid function and section attribution. A missing seed or failed
  attribution yields no owner rows. A 1,025th match rejects resolution
  before any rows are retained. Rehydration requires an exact match with
  the source-derived ordered rows. A fully validated unselected
  ADRP/ADD/indexed-LDRSW owner group establishes `Shared`. Without one, a
  successfully resolved table remains `Ambiguous`.
- The ordinary signed-relative-32 jump-table row passed identity-required
  exact-root checks in post-merge hosted run `39864478180`. This is a scoped
  observation only, not runtime/feature promotion.
- Full workflow run `40226790546` passed the nightly Zig-musl fixture, Bionic,
  musl, and runtime-matrix lanes after the follow-up fixes; the independent
  Bionic/musl ordinary/shared evidence checks passed on the hosted roots. The
  separate `real-sample-matrix` lane still failed because the locked Node.js
  archive returned HTTP 404 (the Alpine libarchive sample downloaded). The
  overall workflow/quality gate therefore remained failed; this hosted evidence
  is not a global CI pass or a runtime-support promotion.
- The external-provider feature stays `unknown` and
  `scoped-observation-not-promoted`. Hosted provider producer/checker/root-bound
  runs `39559228628` (PR #25) and `39561529902` (merged main) passed their
  declared gates. They do not establish branch-protection mapping or general
  runtime support.
- Current preserved local provider positive-root checking fails with
  `retained build provenance tar has an unexpected member count`; current local
  rollback-root checking fails because
  `evidence-tools/run-external-provider-rollback-oracle.sh` is absent. Do not
  rewrite or regenerate those roots to hide the discrepancy. A future exact-root
  pass must use newly produced, run-specific artifacts and current checkers.
- Historical task/evidence archives remain in Git history, not as current
  acceptance state.

## Implementation and verification approach

1. Read [engineering specifications](../../engineering/specs/README.md), the
   [quality/safety contract](../../engineering/specs/backend/quality-guidelines.md),
   and the [runtime identity rules](../../engineering/specs/backend/runtime-compatibility.md)
   before touching a layer.
2. Use test-first changes: add the nearest regression and show it fails for the
   intended reason; implement the smallest fix; run focused tests, then relevant
   broader suites and independent evidence checks.
3. Keep changes to one owner boundary at a time. Never use a missing owner,
   stale root, checksum closure, fixture presence, or one runtime as evidence
   for a different claim.
4. Before closing either open criterion, get a fresh independent review of the
   source-derived checker and newly produced exact-root evidence. Report local
   and hosted results separately.

## Relevant verification commands

```sh
python3 -m unittest tests.test_shared_jump_table_evidence tests.test_rehydration_evidence
python3 tests/test_regression_matrix.py
python3 scripts/validate-fixtures.py fixtures/manifest.json --tier pr
python3 scripts/check-runtime-matrix-evidence.py pr ARTIFACT_ROOT BIONIC_ARTIFACT_ROOT
```

Runtime producers require native AArch64 toolchains and must use unique evidence
roots. Do not substitute emulation, glibc for musl/Bionic, or historical roots
for a fresh required execution.

## Task 2: enumerate multiple verified consumers

**Scope:** Extend only the existing signed-relative-32 ADRP/ADD/indexed-LDRSW
consumer family. Retain every matching source relocation row in deterministic
instruction-address order and validate repeated adjacent reference sites
within one uniquely file-backed executable owner. A fully validated owner is
sufficient for `Shared`; an ambiguous owner group does not qualify, while a
different validated owner may still establish `Shared`.

**Bounds and preserved contracts:** The multi-consumer fixture carries eight
owner-reference rows, below the existing `MaximumJumpTableOwnerReferences`
limit of 1,024. More than 1,024 matching rows fail the proof before a partial
owner set is retained. Keep `OwnerInventoryComplete=false`, preserve URP-SPS6
bytes, ownership ordinals, and the distinct `PF_R` fallback when no additional
read is validated. Do not infer `SelectedFunctionPrivate`, close
`child.general-ownership`, or promote any runtime/feature claim.

**Acceptance:** At least two unselected owners, including one owner with two
separate validated ADRP/ADD/LDRSW sites, remain ordered in the snapshot.
Re-encoded omission and duplication of an additional-owner row fail source
rehydration before Native Image publication. If all additional reads are
malformed, ownership remains `Ambiguous` and the read-only clone is used. A
malformed earlier owner does not mask a later verified consumer, while a
partially malformed repeated-site group plus an invalid other owner remains
`Ambiguous`.

**Verification:** Add the fixture and integration tests before resolver code;
run `dotnet test tests/UrProtect.Core.Tests/UrProtect.Core.Tests.csproj
--filter "FullyQualifiedName~SharedJumpTableOwnerWorkflowTests"` on a
.NET-capable runner. Locally run the relevant Python evidence suites,
`git diff --check`, and static fixture/source review. A missing local .NET SDK is
an environment limitation, not a passing managed test or a reason to close the
open general-ownership criterion.

- [ ] **Step 1: Add a multi-owner fixture and test the repeated-site boundary.**
  Keep tests and fixture ahead of production code. The red case leaves the
  two-site owner valid and makes the other owner's sole LDRSW malformed; it
  expects `Shared` from the valid owner, incomplete inventory, and the same
  retained eight rows. Additional cases prove that a later valid owner still
  establishes `Shared`, a malformed later site cannot be hidden by an earlier
  valid site, and owner-reference overflow fails without truncation. Commit
  this test-only state before production code when repository metadata is
  writable. The files are present, but `.git` is read-only here and `dotnet` is
  absent, so neither the test-only commit nor a managed red result was
  available.
- [x] **Step 2: Validate every paired source site in each owner group.**
  Require nonempty, even ADRP/ADD row groups with one-to-one adjacent sites,
  identical relocation identity, exact table address, and a matching indexed
  signed load after every pair. One invalid group does not qualify; another
  fully validated owner remains sufficient for `Shared`.
- [ ] **Step 3: Exercise source rehydration and fallback.** Re-encoded omission
  and duplication of an additional-owner row must fail before publication;
  malformed reads across all unselected owners remain `Ambiguous` and use the
  distinct `PF_R` clone. Verify malformed-first/valid-later ordering and the
  partial repeated-site failure case. Tests are present; managed execution is
  pending CI.
- [x] **Step 4: Update the runtime contract and this plan without promotion.**
  Preserve URP-SPS6, ownership ordinals, `OwnerInventoryComplete=false`, and
  `child.general-ownership` as open.
- [ ] **Step 5: Run local checks and request managed CI.** Run the focused managed
  test and solution suite when a .NET 8 runner is available; run relevant Python
  evidence tests and repository validators locally. Record any unavailable
  command as blocked rather than passing.

**Current branch status (2026-12-03):** Resolver, fixture, integration tests,
and the two contract documents are updated for this bounded family. The
focused managed tests and test-first commit remain pending because this clone's
`.git` is read-only and the environment has no .NET SDK. `child.general-ownership`
remains open; no runtime or feature claim is promoted.
