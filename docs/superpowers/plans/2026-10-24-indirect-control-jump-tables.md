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
- In the scoped signed-relative-32 fixture, an unselected consumer is counted
  as `Shared` only when one uniquely file-backed executable function range has
  adjacent source ADRP/ADD instructions followed immediately by an indexed
  signed LDRSW through the same table base with `UXTW #2`, and the decoded base
  equals the source table address. Rehydration rederives this classification;
  owner inventory remains incomplete and this does not infer privacy or
  establish runtime support.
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
  and private-versus-shared inference beyond this one source-validated
  additional-owner read are not established. Also unproven are other table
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
python3 scripts/check-runtime-matrix-evidence.py
```

Runtime producers require native AArch64 toolchains and must use unique evidence
roots. Do not substitute emulation, glibc for musl/Bionic, or historical roots
for a fresh required execution.
