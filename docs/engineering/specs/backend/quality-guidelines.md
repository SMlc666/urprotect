# Quality Guidelines

## Build and Language Contract

- Production code targets the pinned .NET SDK `8.0.424` from `global.json`.
- Restore uses committed `packages.lock.json` files and CI uses
  `dotnet restore --locked-mode`.
- Nullable reference types and the SDK analyzers remain enabled; warnings are
  treated as errors in the native launcher build and should not be suppressed
  in C# production code.
- `.editorconfig` requires UTF-8, LF endings, a final newline, four-space
  indentation, file-scoped namespaces, and System directives sorted first.
- Keep public binary/report contracts as explicit records, enums, and typed
  address values. Avoid exposing third-party AsmStone model types.

## Required Design Patterns

- Use `BoundedReader` and checked arithmetic for all untrusted binary reads.
- Use program headers as the authoritative ELF runtime layout; section headers
  may be absent or stripped.
- Keep parser classification separate from profile acceptance. The parser may
  model ET_EXEC as well as ET_DYN, but each new executable class needs an
  explicit `ElfPackService` profile rule, a native baseline/wrapper oracle, and
  a paired rejected boundary before a launch claim is recorded.
- Use `FileOffset`, `VirtualAddress`, and `RuntimeAddress` instead of mixing
  address domains as raw integers.
- Keep `DiagnosticCode` stable and machine-readable. Preserve unknown ELF data
  and report unsupported semantics rather than guessing.
- Keep the no-op pipeline byte-preserving. Any output must be compared to the
  source before publication.
- Keep generic ELF validation, packing, layout materialization, and rehydration
  structural by default: they must not decode unrelated executable bytes.
  Whole-image instruction inspection is an explicitly named observation-only
  mode; protection code analysis begins at selected-function roots and may make
  only bounded, demand-driven dependency queries.
- Pin and retain licenses for AsmStone and miniz. Native source, compiler
  inputs, specs hashes, and output hashes belong in provenance.
- Keep final AArch64 instruction-word generation behind the project-owned
  `Aarch64InstructionEncoder` in `Aarch64Semantics`. It may call AsmStone's
  generated object encoder, but AsmStone model types and generated field names
  must not escape that adapter. Semantic and ELF layers calculate relocation,
  TLS ownership, target, addend, range, scale, and address-map facts; they pass
  those facts as project-owned requests to the adapter.
- Every adapter-produced word must decode through AsmStone and the project
  decoder before it is returned. A failed encode or round trip returns no word;
  callers do not preserve a partially encoded template or fall back to local
  opcode/bitfield assembly.

## Forbidden Patterns

- Do not use a general-purpose ELF library in the production parser.
- Do not cast ELF counts, offsets, or sizes directly to array lengths or `int`
  without a checked bounded conversion.
- Do not duplicate `LoadMap` address arithmetic or frame offsets in consumers.
- Do not rewrite unknown instructions, relocations, dynamic tags, or sections
  as a best effort.
- Do not add a dynamic dependency to the static launcher, require a source
  payload path from the environment, or use a shell for payload execution.
- Do not hide missing toolchains, wrong host architecture, emulator use, or
  host/runtime failures as successful native coverage.

## Testing Requirements

Every parser, pipeline, CLI, frame, launcher, or release change needs focused
tests plus the relevant malformed-input path:

- `ElfParserTests.cs` covers valid models and targeted parser behavior.
- `ElfMalformedCorpusTests.cs` and `ElfParserFuzzTests.cs` cover truncation,
  mutation, overflow, and no-throw safety.
- `BinaryPropertyTests.cs` covers bounded reads, range overflow, and load-map
  round trips.
- `GoldenReportTests.cs` protects JSON diagnostic/report projections.
- `ValidationWorkflowTests.cs` and `CliApplicationTests.cs` cover atomic output,
  stable exit codes, JSON stream behavior, and byte identity.
- `PayloadFrameTests.cs` and `ElfPackServiceTests.cs` cover deterministic
  frames, limits, digests, launcher variants, and publication failures.
- `ConcurrencyRegressionTests.cs` and `LargeInputRegressionTests.cs` cover
  immutable shared-input use, deterministic outputs, exact/plus-one limits,
  multi-megabyte inputs, and no-partial-publication behavior under bounded PR
  and amplified nightly profiles.
- `ContractLayoutTests.cs` and `tests/ContractInventory.md` own the
  cross-language ABI/frame-layout drift check and literal ownership record.
- `tests/regression-matrix.json` and `scripts/validate-regression-matrix.py`
  map each E2E regression class to its command, tier, budget, platform, and
  artifact witness.
- `scripts/run-coverage-fuzz.sh` runs the separate SharpFuzz/libFuzzer ELF and
  payload-frame targets. It must retain the pinned bridge hash, seed/corpus,
  limits, and crash/timeout artifacts; it does not replace deterministic fuzz
  tests or Coverlet line/branch coverage.
- Native `self_test.c` and `test_launcher.sh` cover SHA-256, raw deflate,
  malformed frames, handoff behavior, and signal/status preservation.
- Native indirect-control promotion must execute every declared bounded
  jump-table target, not infer coverage from table contents or fixture presence.
  Retain measured source/transformed handoff records and exact baseline/target
  stdout/stderr bytes plus hashes; the evidence checker recomputes status and
  stream comparison from those files, binds the selected function and case
  symbols to the source ELF dynamic symbols, binds source entries to the
  source table's mapped file range, and binds rewritten entries to the declared
  output table range. Dispatch-chain recognition must check the exact opcode:
  in particular, ADD-immediate bit 23 must exclude tagged ADDG rather than
  accepting it through the shared high-byte prefix. Keep a refreshed-checksum
  Native Image opcode-substitution regression.
  The current bounded relative-table row uses a distinct
  PF_R-only clone under the schema-v3 clone-preserving contract (also carried
  by the rehydration schema-v4 projection):
  verify its file-backed placement, ownership ordinal and clone/retarget policy,
  exact per-entry target/base bindings and bytes, the unchanged original table,
  and the selected consumer's decoded reference to the clone. Do not apply the
  retired schema-2 assumption that edit offsets point into the source table.
  Reject refreshed-checksum forgeries of these facts as well as bool/float/string
  ownership ordinals. Its address-map range must cover the selected function and all
  case targets and map to file-backed executable output. Layout evidence also
  retains one planner-derived typed binding per table entry: table/entry/target
  identities, entry index and source row, source target/base VAs, and the mapped
  output target/base VAs. The checker independently recomputes each target from
  the retained address map and each signed-32-bit entry from those VAs, then
  compares it with source table bytes, layout edits, and Native Image bytes;
  missing, duplicate, remapped, or checksum-refreshed forged bindings fail.
  The shared-table copy slice first introduced canonical semantic snapshot v3
  (`URP-SPS3`) to persist bounded owner/reference-site evidence; the current
  single semantic schema is v6 (`URP-SPS6`), with the unchanged provider-facts
  external-table record (discriminator 8) and appended typed selected-consumer
  companion (9) alongside the static function-pointer call owner, while strictly
  rejecting v1-v5. See [external consumer publication](./external-consumer-proof.md)
  for exact source/fixup, logical-map and complete final-emission validation. SPS6 retains the semantic snapshot byte
  ordinals `SelectedFunctionPrivate=0`, `Shared=1`, `External=2`,
  `RuntimeOwned=3`, and `Ambiguous=4`. These are distinct from layout-evidence
  schema v3 JSON ownership ordinals; see
   `runtime-compatibility.md` for that mapping and its exact-integer-token
   validation requirement. The provider-facts reader takes one bounded private
  input snapshot after the raw-size gate, verifies its SHA-256, and uses that
  same snapshot for ELF parsing and all retained provider facts; do not reuse
  caller-owned bytes after the copy. Test the maximum-plus-one refusal before
  copy/access, wrong-hash rejection before parsing, and deterministic mutation
  on a later caller-memory observation. Its strict single-`PT_DYNAMIC` /
  no-`PT_INTERP` rule is provider-profile-only: retain the ordinary parser's
  zero-`PT_DYNAMIC` behavior. Provider facts alone still do not establish
  consumer `GLOB_DAT`/GOT semantics or executable publication. Managed pinned
  admission requires the linked consumer companion, independently rederived
  source analysis/fixups and unchanged GOT mappings, then whole-output
  re-emission plus exact producer-offset, entry, dependency and owner checks.
  Neither managed publication nor the earlier native source-loader self-test
  alone establishes runtime acceptance. A scoped native AArch64/glibc
  source-versus-rehydrated-Native-Image run and separate provider-loaded
  rollback evidence are retained with exact-root checkers and local CI wiring.
  Hosted PR #25 run `39559228628` and merged-main run `39561529902` passed the
  provider positive and separate provider-loaded rollback evidence checks.
  Hosted verification is not automatic promotion: the feature remains
  `unknown` / `scoped-observation-not-promoted`; the documentation/registry
  consistency review is complete while broader task/runtime criteria remain
  open. These runs do not establish branch-protection required-check mapping.
  See the [runtime evidence contract and current inventory](./runtime-compatibility.md#scenario-external-provider-managed-admission-and-scoped-native-evidence).
  Do not promote musl/Bionic or general provider/table support. The underlying
  `ElfLayoutEvidence` model remains schema 3. Rehydration records project those
  clone ranges, permissions, ownership, rewrite policy, and per-entry
  target/base bindings unchanged in schema 4 while adding compact unwind-edit
  summaries. The Protected Image ABI
  remains v1. Its independent native glibc checker proves one selected
  `urp_entry` consumer reads a distinct read-only file-backed clone while an
  unselected `urp_observer` keeps its original table bytes/reference chain;
  this is limited to the controlled signed-32-bit shared-table fixture and does
  not promote other encodings or runtimes. A separate native AArch64/musl
  evidence runner for this same fixture requires identity checks for all four
  selected/observer source/transformed handoffs, a bounded closed evidence root,
  and outer plus nested failed-build sidecars; a hosted pass records only this
  scoped observation and does not promote support. Runtime/feature state remains
  `unknown` pending the task-wide compatibility criteria and remaining gates. See
  the [shared-table musl evidence contract](./runtime-compatibility.md#scenario-native-shared-table-musl-evidence).
  For a proven bounded in-image table
  with an exact selected ADRP/ADD reference but incomplete owner inventory, the
  managed safe-default is `Ambiguous` ownership plus the same distinct PF_R
  clone-and-retarget policy. Global/default-visible symbols and missing or
  stripped metadata prove neither `Shared`, `SelectedFunctionPrivate`,
  `External`, nor `RuntimeOwned`.
  Leave the source table and unselected/unknown references unchanged.
  Rehydration must re-decode the selected source reference chain and rederive
  every carried owner fact/classification before layout/publication; a changed
  selected chain or conflicting selected-site relocation fails before Protected
  Image or Native Image publication. Derive each owner function's section
  identity and executable/file-backed address/file bounds from the retained
  source ELF; every section-linked RELA row must have bounded `sh_info` equal
  to that function's `st_shndx`, contain the complete function and four-byte
  relocation site, and map the site to the section's file bytes. Carry these
  typed section facts through the current URP-SPS6 snapshot, then independently
  cross-check them against source section headers, linked RELA rows, and
  function symbols at rehydration publication; any mismatch or ambiguity
  discards the ownership proof. The static local function-pointer row separately
  carries exact caller/target symbol and section identities, the ordered
  ADRP/ADD/stack spill/reload/BLR chain, exact static RELA sites, and an
  identity-preserved callback range; rehydration re-derives these from source
  ELF and validates the emitted caller and final callback VA/bytes. This is a
  compiler/toolchain-shaped same-image local/hidden `STT_FUNC` mode only;
  arbitrary pointers, imported function pointers, moved callees, veneers, and
  runtime translation remain unpromoted. Python evidence consumers retain the
  nested semantic snapshot as opaque bounded bytes plus its digest. Retain each observer helper's actual process
  exit status and stdout/stderr bytes, bind their hashes/statuses in behavior
  evidence, and require exact source/transformed image hashes, HostContext
  loader identity, release order/status, no failure stage, and expected fixture
  stream behavior. Keep the malformed-table and
  post-CMP/B.HI checked-index-clobber negatives separate,
  require the producer's stable
  diagnostic and actual failed stage, and prove no Protected Image, Native
  Image, or loader handoff was published. Refreshed-manifest tampering tests
  cover forged equality, stream hashes, statuses, negative diagnostics, and
  missing negative artifacts. A true out-of-range relative-entry negative must
  be distinct from an in-image target outside the selected closure: retain the
  exact pre-mutation input and mutated source ELF, independently parse the table
  symbol/range and signed entry/base, recompute the target, and prove it lies
  outside every PT_LOAD memory range and executable file-backed range. Preserve
  the actual producer command, structured failed producer stage and exit status;
  require its stable out-of-executable-PT_LOAD diagnostic and reject refreshed
  checksums that forge the table value, target/range, diagnostic, or publication
  claims. A separate external-table nearest-negative source must use an undefined
  dynamic STT_OBJECT imported by `urp_entry`, one exact non-PLT
  `R_AARCH64_GLOB_DAT` bound by dynsym index, and a guarded ADRP/GOT-LDR to
  indexed signed LDRSW to relative ADD to BR dataflow chain. The evidence
  checker reparses PT_DYNAMIC, dynsym/string facts, RELA ownership, writable
  file-backed GOT mapping, and selected-function bytes from the retained
  source ELF; the GOT slot is a pointer carrier, never external table storage.
  The source-byte proof must bind the taken bounds-branch edge to the exact safe
  default-return path, prove its bounded instructions terminate without
  re-entering or reaching the GOT/indexed-read/relative-dispatch chain, and
  reject an in-function destination that can enter that chain. Keep a
  checksum-refreshed raw-ELF branch-immediate mutation targeting the indexed
  read, and assert rejection for the unsafe bounds destination rather than a
  stale hash. Bind the observed producer command/source digest/exit/stage and stable
  diagnostic, reject downstream publication, and reject refreshed checksums
  that forge owner, relocation, GOT, instruction-link, diagnostic, or stage
  facts. This negative establishes fail-closed behavior only and does not claim
  external-table support or widen indirect-call admission.
- Bounded jump-table guard re-entry proofs may follow a returning external
  direct call only through its decoded in-function continuation. A local call
  keeps its bounded callee route; an exact source-bound no-return proof may
  remove only the call-return continuation. A direct branch entry into the
  guarded interval is safe only when every modeled route reaches the exact
  compare and guard again or terminates before the indexed load. Calls
  invalidate checked index, NZCV, table-base, and X30 provenance as required
  by their contracts. Unknown indirect calls, missing continuations, stale
  guard state, and unproven X30 restoration remain fail-closed. Source
  rehydration must independently rederive the same jump-table and no-return
  facts. A local resolver result does not count as a validated positive or
  promote runtime support; a new positive or support claim requires complete
  retained publication, rehydration, and behavior evidence.
- Generic BLR target provenance requires source-digest-bound closed-entry
  evidence covering incoming direct-control-flow, call/return, lifecycle, and
  exception/unwind landing-pad routes; symbol extents, FDE ownership, and
  relocation records alone do not prove this inventory. The HostContext profile
  may attach evidence only through `HostContextProofContextFactory` for its
  exact dynamic entry after bounded source validation. Generic function-owner
  evidence cannot substitute for missing HostContext closed-entry evidence at
  planning or publication. The generic producer
  accepts at most 16 MiB of source, 4 MiB of allocated executable-section bytes,
  1,000,000 route facts, 8 MiB of route-identity text, and 1,048,576
  link-register route instructions and a 4 MiB executable-data probe. The Go
  path retains its own 64 MiB source / 32 MiB executable-section / 64 MiB
  pclntab / 2,000,000 function caps, 1,000,000 route facts, 32 MiB route
  material, 1,048,576 LR-route instruction cap, and a separate 32 MiB
  executable-data probe. Raw pointer checks are separately bounded by the
  generic 16 MiB and Go 64 MiB source caps.
  Every nonempty file-backed `PF_X PT_LOAD` must contain a mapped allocated
  executable section; an isolated executable load with only data/metadata
  leaves inventory unavailable. Executable-data probes inspect allocated
  non-code sections mapped by `PF_X` loads for control-transfer and exception
  encodings; raw aligned pointer scans cover non-code regions and gaps for
  selected-interior pointers. They do not decode data as functions or collect
  computed-target owners.
  Every executable load must be file-backed without a memory tail, aligned,
  non-overlapping, and contain mapped executable code. Every executable
  section must be allocated, file-backed by
  exactly one validated executable load, aligned, non-overlapping, and within
  its path's byte budget; every word in those sections must decode. The
  section name table is required. `e_entry` is a root for inputs classified as
  executable; a `SharedObject`'s header entry is not a loader transfer root.
  Defined function, lifecycle, and FDE roots plus direct targets and
  fallthroughs into executable memory must resolve to a decoded executable
  section. Every defined non-local dynamic symbol is also an entry root,
  regardless of symbol type or size; roots mapped to non-executable data do
  not become code entries, while uncovered executable roots fail closed. A
  Go protected-range ingress audit checks FDE starts and those same dynamic
  symbol roots against guarded and validated table ranges. A
  data-only executable load,
  omitted memory tail, overlapping executable extent, uncovered root/target,
  undecodable word, or fallthrough into an unscanned executable gap fails
  closed. Allocated non-`SHF_EXEC` sections sharing a `PF_X` load are bounded
  probed for control-transfer and exception encodings; non-code load gaps are
  raw-pointer-probed for pointers into the selected interior. Non-allocated
  metadata is excluded because it is not runtime-mapped. Executable load bytes
  outside decoded sections are not treated as code or as an owner set.
  Direct transfers and preceding-instruction fallthrough into the selected
  interior are rejected; an exact entry route is recorded only when its source
  is modeled. A second defined non-local dynamic symbol at
  the exact selected entry, including a same-address alias, is rejected; only
  the selected dynamic-symbol row supplies the HostContext ABI seed. Nonselected
  computed transfers fail closed except exact executable PLT `BR X17` stubs,
  the bounded undefined weak-function `GLOB_DAT` `ADRP/LDR/CBZ/MOV/BR X16`
  hook, and Go's validated bounded read-only indexed `BR X27` tables. ELF
  entry, lifecycle, function-symbol, FDE, IRELATIVE, and IFUNC roots into PLT
  code fail closed, as does fallthrough from outside PLT code into it. An
  admitted direct call may target PLT code only at an exact validated stub
  entry; internal PLT fallthrough remains part of that stub route. Validated Go
  indexed-table destinations exclude all PLT code, including exact stub starts.
  Weak-hook
  routes require
  exact hook entry and reject mid-sequence ingress; their indirect branch
  mnemonic/register and complete instruction sequence are checked. The weak hook requires one `PT_INTERP`, a writable file-backed
  slot, exactly one `PT_GNU_RELRO` header in the image with exact file-offset
  and memory coverage, no
  same-name loader-visible definition, and exclusive RELA/RELR
  relocation-writer proof; a slot outside RELRO remains mutable. The same-name
  check covers eligible dynamic definitions and scans at most 2,000,000
  aggregate `SHT_SYMTAB` rows, including non-function symbol types; malformed
  or over-budget static tables make the weak-hook inventory unavailable. Go
  table routes require the exact guard, ADRP/ADD base, and indexed-load
  sequence, immutable table bytes, and validated non-PLT destinations. The
  bounded Go CFG follows intra-owner BL targets and exact validated sibling `BR X27`
  table edges; call-target and post-call edges invalidate X30 range facts, and
  the post-call edge clears X0–X30. Any reachable unmodeled sibling indirect
  branch or out-of-range index fails closed. No Go
  startup-main, async-preemption, SVC, or runtime callback
  waiver bounds a computed destination. An FDE identifies a call site's source
  range but does not bound its BLR destination. Selected
  non-call computed transfers fail closed, and selected BLR self-recursion is
  rejected because its callee-entry state is not merged into the original
  function-entry seed. The X30 provenance is followed over modeled roots and
  reachable flow, including sibling Go functions and modeled call targets.
  Route joins preserve an X30 address unless each incoming value is
  independently safe; undecoded `PF_X` addresses cannot collapse into a safe
  exit. Both returns and external exits reject X30 destinations in undecoded
  `PF_X` memory, PLT/weak-hook entry or interior ranges, and guarded Go-transfer
  interiors. The sole undecoded-`PF_X` exception is an authentic BL/BLR
  continuation at the exact start of a source-validated Go terminal-undefined
  suffix. Unknown, clobbered, or selected-interior return routes and unknown
  exits fail closed.
  Every direct B/B.cond/BL and validated-table target must be instruction
  aligned, lie in an executable PT_LOAD, and name an exact decoded instruction
  in the bounded inventory. Data, unmapped, and undecoded targets fail closed,
  including selected BL destinations; a direct PLT call is accepted only when
  its exact validated stub instructions are included in that inventory.
  X30 pointer-load provenance accepts only plain 64-bit LDRs through a unique
  file-backed loader-stable slot. Read-only slots are stable; writable slots
  with exact RELRO coverage are stable only when a runtime linker applies
  relocations and seals RELRO: exactly one `PT_INTERP`, or an `ET_DYN`
  `SharedObject` loaded by another image's linker. The image must contain
  exactly one `PT_GNU_RELRO` header in total, not merely one overlapping the
  queried range. Static PIE has no interpreter and its writable RELRO is not
  stable. A dynamic RELATIVE writer requires a dynamic relocation row, symbol
  index zero, a nonnegative addend, and exclusive write ownership; section-only
  RELATIVE rows are unsupported. Dynamic relocation symbols resolve through
  `.dynsym`; section-only symbols resolve through their linked table, and a
  section-linked `SHN_UNDEF` never falls back to `.dynsym`.
  Section-backed pointer relocations are limited to ABS64 with checked signed
  S+A and a valid ordinary in-range `st_shndx` or `SHN_ABS`. Reserved indices,
  including `SHN_COMMON` and unresolved `SHN_XINDEX`, fail closed. Offset and
  pre-indexed LDRs use base plus offset, post-indexed LDR uses the pre-update
  base, and unsupported modes fail closed. Any W-register write invalidates
  address provenance. A section-only ABS64 pointer read is accepted only when
  its raw file word equals resolved `S+A`, because the runtime loader does not
  apply section relocations; dynamic RELATIVE retains its loader-applied
  provenance rule. These X30 memory checks do not replace the distinct
  lifecycle-array, weak-GOT, or immutable Go-table guards.
  Generic inventories use at most 1,000,000 route facts and
  8 MiB of route-identity text. A source-digest-bound producer rejection
  disposition may identify the first unsupported route in diagnostics, but it
  never satisfies inventory validation or authorizes a call.
- The bounded Go route analyzer treats saved-PC restores and runtime callbacks
  as unresolved computed transfers unless they match the exact validated
  indexed-table contract above. It does not waive `SVC`, authenticated branches,
  or image-wide X30 routes based on a function name, FDE, or startup thunk. The
  Go inventory inspects every word in its bounded executable sections for
  computed transfers and structural direct/fallthrough routes; LR state only
  propagates along modeled roots and reachable edges. Its limits are 64 MiB of
  source, 32 MiB of executable sections, 64 MiB of pclntab, 2,000,000 functions,
  1,000,000 route facts, 32 MiB of route material, 1,048,576 LR-route
  instructions, and 32 MiB of executable-data probe.
- Relocation target classification is type- and source-specific: only modeled
  absolute pointer kinds such as `ABS64`, dynamic `RELATIVE`, `GLOB_DAT`, and
  `JUMP_SLOT` resolve as pointer values. Dynamic RELATIVE rows require symbol
  index zero and a nonnegative addend; section-only RELATIVE rows are
  unsupported. Dynamic rows resolve symbols through `.dynsym`; section-only
  rows use their linked symbol table. A section-linked `SHN_UNDEF` is
  unsupported and never falls back to `.dynsym`. Defined symbols must use
  `SHN_ABS` or a valid ordinary in-range section index. Reserved indices,
  including `SHN_COMMON` and unresolved `SHN_XINDEX`, fail closed; unresolved
  imports keep only the narrow `GLOB_DAT`/`JUMP_SLOT` disposition. Known
  PC-relative, instruction, and TLS kinds do not use a generic `S + A` pointer
  formula; unknown or unsupported write kinds fail closed.
  RELR writes participate in protected-slot and executable-pointer checks.
- The Go CFG proof evaluates MOVZ values in an unsigned wide representation
  before applying the bounded table-index limit, so valid high-half encodings
  cannot overflow into an accepted negative value or throw. `ABS64` relocation
  addend magnitude handles `long.MinValue` without negation overflow and
  returns `Unsupported` when the target is unrepresentable. SP stack-slot
  tracking follows checked 64-bit ADD/SUB-immediate operations from a tracked
  stack-derived base, including its current displacement, and pure 64-bit MOV
  aliases. Unsupported SP writes, including masks and unmodeled arithmetic,
  clear the tracked offset. Pair-load output address and stack-base facts are
  snapshotted before the memory-effect transfer; every lane uses the same
  pre-instruction state, so writeback and earlier output lanes cannot shift a
  later lane's slot lookup. The Go range CFG clears X0–X30 range facts on the
  post-call continuation and clears X30 on the intra-function callee edge. The
  proof uses decoded operand and memory-effect classes for MOVZ shifts, SP
  arithmetic and aliases, stack-derived escapes,
  flags, all destination registers, pair and atomic write footprints, and
  Go/unknown-ABI
  call clobbers. Saved X30 state is restored only from an exact full-width
  slot; uncertain footprints or decoder outputs invalidate affected facts.
- The inventory includes `e_entry` for executable ELF kinds, defined function
  entries, and loader `DT_INIT`, `DT_FINI`, preinit/init/fini arrays as roots.
  A shared object's `e_entry` is not a dynamic-loader entry route. Lifecycle
  arrays must be bounded, file-backed, loader-stable (writable arrays require
  exact coverage by the sole `PT_GNU_RELRO` header plus a runtime-loader
  profile: one `PT_INTERP`
  or an `ET_DYN` shared object loaded by another image's linker; static PIE is
  excluded), and their RELATIVE targets are resolved; a lifecycle
  target into the selected extent rejects the proof. Until resolver return
  values are modeled, any image-local IRELATIVE relocation or defined GNU IFUNC
  invalidates the inventory. Data relocations and aligned raw words pointing
  into the selected extent are checked, while a pointer value alone is not
  considered an executed edge. In-image vtable and unresolved computed
  consumers are rejected unless the selected call passes its exact source
  proof or the narrow PLT/weak-hook route above applies. Personality/LSDA,
  ARM exidx/extab, exception-return, and in-image
  signal-return routes fail closed. Rehydration must rederive every retained
  BLR claim from the source at the publication boundary, including HostContext
  X0 field identity and guard proof; retained target metadata cannot prove
  itself. An entry symbol or FDE alone never satisfies the gate.
  The shared Generic and Go LR route analyzer applies bounded call stack-write
  effects only for exact image-local targets with one exact body extent from a
  function symbol or supplied function-entry range. Bodies must decode
  contiguously, stay within the 1,048,576 instruction, call-effect, and
  stack-slot work limits, have modeled control flow, and return with the entry
  SP restored. Transfer simulation tracks saved-X30 slots,
  stack-base spills, and exact 64-bit GPR address spills through unindexed
  SP-relative LDR/LDUR/LDP/LDNP reloads. Overlapping stores invalidate the
  affected slot facts; unknown memory effects clear them. Recursive or
  ambiguous targets, unknown extents, unmodeled transfers, stack-derived
  aliases escaping through arguments or memory, and work-budget exhaustion
  fail closed. Bounded local-call summaries join every returning path. An old
  caller-slot fact survives only when unchanged on every path. New stack-base
  spills propagate only when identical across all returns; X0-X29 stack-base
  facts are conservatively merged, with disagreement represented as unknown
  and returned to the caller. A consistent new spill remains tracked at any
  caller-relative offset, including below callee-entry SP. A divergent spill,
  escaped alias, missing return, or over-budget summary fails closed.
  Unresolved BLR and unknown-ABI calls never preserve caller
  stack facts. A source-proved canonical BLR owner callsite or exact validated
  AAPCS stub may preserve them only with known SP, no stack-base spills or
  aliases in X0-X29, and no saved-X30 or code-address spill below SP. X19-X29
  provenance survives only an exact validated AAPCS call; Go and unknown-ABI
  calls clear it. The indirect-call owner prepass has no bounded callee
  memory-write summary, so every direct or indirect call clears stack-stored
  owner facts, including `ImportedFunction` and `ElfAddress` facts. Only
  selected exact-owner proofs for canonical `BLR` produce
  `ValidatedAapcsCallSites`; authenticated call forms stay inventoried but
  cannot produce a validated site. The shared LR consumer independently
  checks both indirect-call classification and the canonical `BLR` mnemonic.
  Pair memory
  input footprints cover both lanes for LDP/LDNP/LDPSW and supported exclusive
  pair forms, including overlap by the second lane; an unknown lane shape fails
  closed. Lifecycle-array and relocation-offset resolution are separate
  consumers and do not inherit X30 pointer authority.
- HostContext callback rederivation is claim-specific and begins with a
  source-validated exact `HostContextProofContextFactory` context; a generic
  function-owner provider cannot fill a missing HostContext inventory during
  planning or publication. The loader profile alone does not make every
  selected helper a HostContext callback entry. A retained
  HostContext callback claim always requires source rederivation. With no such
  claim, an exact selected `urp_entry` containing a BLR that does not satisfy
  the complete source-bound TLSDESC validator must still be analyzed and its
  complete source-derived callback set compared with the retained (possibly
  empty) set, so omission remains a rejection. A TLSDESC BLR is excluded from
  callback applicability only when its binding, descriptor ownership, ordered
  relocation markers, decoded source instructions, and retained snapshot
  projection all match that validator. Malformed or mismatched markers receive
  no bypass and remain fail-closed. An exact selected entry with no applicable
  BLR has no callback target to rederive; an unrelated helper selected under the
  HostContext loader profile likewise does not consume the X0 callback ABI.
  These scope cases do not bypass the common publication-time closed-entry
  check for selected BLRs outside the separately validated TLSDESC contract or
  the separate source-derived dynamic-import,
  static-function-pointer, jump-table, and other owner validators. If an entry
  cannot be bounded and decoded to decide callback applicability, fail closed.
- This is an image-local claim, not a process-wide call-graph proof. External
  DSOs/host callbacks that re-enter the selected function, external
  `longjmp`/`setcontext` implementations, and external signal handlers that
  rewrite saved contexts are outside the declared observation scope. The exact
  selected HostContext dynamic entry is the only ABI seed; X0 represents the
  documented HostContext argument. The inventory does not enumerate jump-table
  owners or establish general BLR support; `child.general-ownership` remains
  open.
- Hosted Slice 10 evidence includes the earlier green run
  [#49129630165](https://github.com/SMlc666/urprotect/actions/runs/49129630165)
  at `e70956d`, whose artifact verifies 18 existing positives and no new
  positives. The later run
  [#49157854152](https://github.com/SMlc666/urprotect/actions/runs/49157854152)
  at `4bdf019` failed managed tests 38/1,387. The failures were reproducible
  producer/test-fixture expectations around shared-object `e_entry`, synthetic
  executable metadata, and tests that expected generic fixture evidence to
  override the exact HostContext inventory. The local fix preserves the
  fail-closed gates; its direct focused invocation passed 90/90 cases. The
  local VSTest host failed to connect within 90 seconds, so no local VSTest
  suite pass is claimed. The subsequent green run
  [#49166608113](https://github.com/SMlc666/urprotect/actions/runs/49166608113)
  at `a25a9a99ae975cfde75c5cfed83bfeebc8a46964` had green CI and verifies the
  18 existing positives with no new positives, confirming that earlier
  correction. At the prior checkpoint, the last fully green hosted
  observation was run
  [#49179042360](https://github.com/SMlc666/urprotect/actions/runs/49179042360)
  at `727bace5fe6c4bbb98614ac45a4b2e4edc9f6134`: CI was green and the artifact
  verifies the 18 existing positives with no new positives. It predates local
  checkpoints `01aac5b`, `3938c14`, `2bab8eb`, and `578e792`, so it does not
  verify those fixes. The follow-up has focused local test evidence only;
  sanitized local evidence did not retain the six raw row inputs for a new
  replay. `child.general-ownership` remains open.
- The subsequent hosted run
  [#49191836168](https://github.com/SMlc666/urprotect/actions/runs/49191836168)
  tested PR head `5c7c7db`. `managed-tests` built with no warnings/errors and
  passed 1,407/1,409 tests. One failure was a genuine regression: the X30
  proof rejected the exact call continuation to a source-validated Morestack
  terminal-undefined suffix. Local checkpoint `44ab92d` allows only an
  authentic call continuation at a recognized suffix start; its focused
  direct harness passed 14 route cases. The second failure was the known
  two-second FIFO promptness timing flake; that isolated test passed locally.
  All other validation jobs, including the real-sample matrix, succeeded.
  Run `49191836168` predates checkpoint `44ab92d`; it does not verify it. The
  prior green hosted artifact was run `49179042360`, which verifies 18
  existing positives and no new positives; the later green observation is
  recorded below.
  The subsequent green run
  [#49212101732](https://github.com/SMlc666/urprotect/actions/runs/49212101732)
  at `28ee228ed168eef018e7b85ca002dca77d4d369f` has all required CI jobs green;
  its real-samples artifact verifies the 18 existing positives with no new
  positives. It was the latest green observation before run `49225824438` and
  predates local review-5 checkpoints `d90dd1c`, `5996ae3`,
  `a10a27d`, and `bd80f01`; focused local Release direct-invocation checks pass
  for those fixes. No fresh six-row replay or support promotion is claimed.
  The latest fully green hosted observation was run
  [#49238731294](https://github.com/SMlc666/urprotect/actions/runs/49238731294)
  completed successfully at code head `bbb62a3866b17e369243fa22f09303c97d5a1dba`;
  its artifact verifies the 18 existing positives and no new positives. It
  predates review-7 checkpoints `f054b1e`, `40e9745`, `4516620`, and `d17f7ec`,
  so it does not verify them. The Release test-project build completed with
  zero warnings/errors, and focused Release direct invocation passed 28/28
  methods. No full VSTest suite pass or fresh six-row replay is claimed. No
  support promotion is claimed, and `child.general-ownership` remains open.
  The next hosted run
  [#49255219819](https://github.com/SMlc666/urprotect/actions/runs/49255219819)
  at `8158acc7a07dcf2d8cbd86adc75b54e08673c0eb` failed `managed-tests` and
  `protection-and-tls`. Both logs include closed-entry route failures after an
  exact static callback target was lost across an SP-relative spill/reload;
  the CFI/unwind producer reported
  `function-owner-link-register-route-inventory:unsafe-return` at `urp_entry`
  and emitted zero transformed functions. The preceding transformed TLS
  matrix step passed, and neither failed log contains a FIFO failure. Local
  checkpoint `c8557a5` carries exact GPR address spills through the bounded
  local call summary; the Debug test-project build and 16/16 focused
  direct-invocation cases passed, including rejection of an unselected
  computed transfer. The last verified real-samples artifact is
  still run `49238731294` (18 existing positives, no new positives); there is
  no fresh six-row replay or support promotion at this checkpoint.
  The subsequent hosted run
  [#49278194334](https://github.com/SMlc666/urprotect/actions/runs/49278194334)
  at `db746e5e4e390e6e5e7e5482003736c83c47c764` passed
  `protection-and-tls`, `real-sample-matrix`, and every validation lane except
  `managed-tests`; the quality-gate failed because that lane failed. Managed
  tests passed 1,461/1,462. The sole failure was the stale expectation in
  `GenericClosedEntryInventorySeparatesDirectBranchFromCallStackEffects`:
  exact direct BL to the selected entry is now proven by the bounded local
  call summary. Checkpoint `50ca779` splits the behavior into direct-call and
  direct-branch positive facts. Its Debug build passed, and focused direct
  invocation passed 10/10 cases, including unselected-transfer and malicious-
  callee negatives. The log contains no FIFO failure. Run `49278194334` is not
  fully green and does not verify `50ca779`. At that checkpoint, the latest
  fully green row-count artifact was run `49238731294` (18 existing positives,
  no new positives).
  The later hosted run
  [#49284984963](https://github.com/SMlc666/urprotect/actions/runs/49284984963)
  completed successfully at code head
  `2f166acc0953fee6c587cf102434b31a1416f68b`; its artifact verifies 18 existing
  positives and no new positives. It predates local review-8 checkpoint
  `0ae6f5d` and does not verify that code. The Debug test-project build passed
  with zero warnings/errors, and focused direct invocation passed 27/27 cases
  across 19 methods. The VSTest wrapper timed out connecting to testhost and is
  not counted. Sanitized local evidence does not retain the six raw row members,
  so there is no fresh local locked-row replay. No new positive, selector
  broadening, support promotion, or impossibility finding is claimed;
  `child.general-ownership` remains open.
- Hosted run
  [#49309668740](https://github.com/SMlc666/urprotect/actions/runs/49309668740)
  tested `3f56ec9465f7708365846998b6388d76d1c398ca` and failed both
  `managed-tests` (37 failures, 1,441 passes) and `protection-and-tls`. The
  transformed TLS matrix passed; the CFI producer failed at `urp_entry` BLR
  `0x10030` with `function-owner-link-register-route-inventory:unsafe-return`.
  Both failures came from selected exact HostContext/GLOB_DAT call owners
  lacking call-effect facts during inventory construction. Checkpoint
  `a67cc38` adds a bounded exact-owner prepass, reuses the bounded dynamic and
  section-relocation snapshots, and keeps HostContext publication validation
  bound to the expected profile and entry. All 37 hosted failing cases passed
  individually through focused direct invocation, including the import-owner
  mutation cases; unknown-ABI and unselected-computed-transfer controls also
  passed. The Debug test-project build had zero warnings/errors. The filtered
  VSTest run could not connect to testhost within 90 seconds and is not counted.
  Neither hosted failure log contains a FIFO failure. Run `49309668740`
  predates `a67cc38`; at that time the latest fully green row-count artifact
  was run `49284984963`, with 18 existing positives and no new positives. No fresh
  six-row replay, selector broadening, support promotion, or impossibility
  finding is claimed; `child.general-ownership` remains open.
  Review-9 local checkpoint `63a1c7b` fixes the shared call-summary and owner
  boundaries: returned stack-base register facts and consistent spills are
  retained across exact bounded local calls, and every call clears
  stack-stored owner facts in the owner prepass. Authenticated indirect calls
  remain inventoried but do not pass the canonical-BLR owner gate or the
  consumer's independent gate. The Debug test-project build passed with zero
  warnings/errors and focused direct invocation passed 16 cases across 12
  methods. Formal review-1 checkpoint `ff214e1` then threaded a single
  source-bound non-returning-call provider through all seven production
  rehydration source-reanalysis siblings. Its RELATIVE/GLOB_DAT/Branch26
  fixture and source-tamper rejection regression passed through direct
  invocation. The Release test-project and full solution builds passed with
  zero warnings/errors; 15 focused cases across 12 methods passed. Filtered
  VSTest timed out after starting without reporting discovery or results and
  is not counted as a suite pass. Hosted run
  [#49459153597](https://github.com/SMlc666/urprotect/actions/runs/49459153597)
  completed successfully at exact code head `fb4f379`; `managed-tests` and
  `real-sample-matrix` passed. Its artifact confirmed 18 existing positives
  and no new positives. It included formal review-1 fix `ff214e1`; the
  subsequent hosted run #49472328039 below supersedes its row-count and review
  currency. No fresh six-row replay, selector broadening, support promotion,
  or impossibility finding is claimed. The Git RELATIVE
  slot remains outside `PT_GNU_RELRO`; aria2's vtable and cpio/gnu-tar parser
  callback sets remain unbounded by retained evidence. Caddy and Git-LFS retain
  their exact `runtime.rt0_go` owners, and `child.general-ownership` remains
  open.
- Formal re-review 2 found that rehydration's external-tail analysis and other
  selected-function proof passes could omit the indirect-call owner provider or
  HostContext proof context. The rehydrator now constructs source-bound owner
  evidence and HostContext context once and forwards them through RELATIVE,
  GLOB_DAT, in-image, static-call, external-provider, HostContext callback, and
  external-tail reanalysis. Static-call source analysis explicitly rejects an
  incomplete CFG, and its analyzer preserves owner evidence when no unwind
  provider is available. Red-first regressions cover a positive untouched
  rehydration, GLOB_DAT-only plus external-tail revalidation in both profiles,
  and incomplete static analysis with and without owner evidence. The Release
  test-project build passed with zero warnings/errors and 18 focused direct
  invocations passed. Hosted run
  [#49472328039](https://github.com/SMlc666/urprotect/actions/runs/49472328039)
  completed successfully at exact code head `b6edb07`; every non-skipped job
  passed. Its artifact retains 18 validated positives / 16 rejections among
  34 selected projects, with the other 66 ineligible, retained evidence
  checked for all 100 projects, and no new positive. It confirms the review-2
  fixes and records apache2, neovim, and nginx as candidate-stage
  `CandidateNeedsValidation` / `IndirectTargetUnresolved` rejections; all
  stopped before Protected Image and rehydration. `Unknown` /
  `ProducerOutcomeUnavailable` is the Graphviz result in both the current and
  preceding artifacts. No support promotion is claimed.
- Sol re-review 3 found pinned external-table consumers with owned tail
  branches failed rehydration: the pinned-consumer analyzer omitted unwind
  evidence and tail revalidation discarded its independently validated
  provider facts. It also found HostContext whole-image instruction analysis
  ran after artifact or source-digest rejection. Red-first symbol-owned and
  FDE-owned tail tests reproduced `SemanticFixupMalformed` and
  `AddressUnmapped`; digest-mismatch and malformed-artifact cases observed
  source-proof provider construction before the fix. Rehydration now derives
  pinned consumer analysis with the same source owner providers and carries its
  exact result into tail validation. HostContext proof construction now runs
  only after artifact decoding, identity checks, and source parsing succeed;
  callback validation no longer retries the whole-image scan. Release build
  passed with zero warnings/errors, and eight focused direct invocations
  passed. Hosted run
  [#49504125985](https://github.com/SMlc666/urprotect/actions/runs/49504125985)
  at `9648867` passed `real-sample-matrix` and every lane except
  `managed-tests`; the quality gate failed only because of that managed-test
  result. Its artifact retains the same 18 validated positives / 16 rejections
  among 34 selected projects, the same 18 positive projects as run
  #49472328039, and 66 ineligible projects. The hosted evidence gate checked
  all 100 projects and all layers. The three Slice 11 rows remain
  candidate-stage `IndirectTargetUnresolved` rejections. The sole managed-test
  failure was `RejectsFifoPromptlyWithoutAnExternalWriter` expiring at its
  two-second bound. The same assertion timed out in runs #47267103195 and
  #48735300773; prior isolated runs passed three times and 100/100 times.
  `LinuxSafeFileInput.OpenReadOnly` already passes Linux `O_NONBLOCK`; the
  timed `Task.Run` also included ThreadPool queue latency. Checkpoint `7c1997a`
  moves the test to a dedicated long-running worker while preserving its bound
  and rejection assertions. The Release test project built, but filtered
  VSTest could not connect to testhost within 90 seconds. A temporary direct
  invoker ran the exact test method 100/100 times successfully; this is focused
  method evidence, not a VSTest-suite pass. Run #49504125985 predates `7c1997a`;
  the later fully green hosted run #49515641337 at exact code/evidence head
  `f33db58976f80788e44c28d5d788dcab5de94fcc` verifies the harness change.
  Every non-skipped job passed, including 1,503/1,503 managed tests. Its
  artifact retains 18 validated positives / 16 rejections among 34 selected
  projects, 66 ineligible projects, and no new positive. It records the same
  three Slice 11 candidate-stage rejections. No support promotion is claimed.
- Luna re-review 4 found HostContext inventory construction ran before source
  profile/snapshot rejection and before selected-entry demand. Rehydration now
  validates source profile and canonical semantic snapshot before lazily
  constructing the whole-image inventory for a selected HostContext indirect
  call requiring closed-entry evidence. The callback validator determines
  call applicability before requesting that context. Producer planning also
  resolves selectors and validates selected ranges before applying the
  selected-entry call gate. Missing or unavailable proof remains fail-closed.
  Red-first regressions reproduce factory invocation under eager ordering for a
  snapshotless artifact and a selected entry with no indirect call; after the
  fix those paths make zero factory calls, while a demanded callback path makes
  one. Release build passed with zero warnings/errors, and direct invocation
  passed all 24 Rehydration-category cases from 21 methods. VSTest could not
  connect to testhost within 90 seconds, so no VSTest-suite pass is claimed.
  Local code checkpoints `daa9fff`, `1386b1c`, and `631863f` postdate run
  #49515641337 at `f33db58976f80788e44c28d5d788dcab5de94fcc`; hosted
  verification of those follow-up changes remains open. Slice 11 remains in
  progress, and no support promotion is claimed.
- Native CFI promotion must retain genuine typed C++ throw/catch execution
  through the transformed target FDE and register-call assembly frame. Keep the
  C `setjmp`/`longjmp` observation separately named; require the exact BLR
  return-PC symbol/offset and an active assembly FDE covering that PC, plus
  throw-site target-frame/return-PC observations, token-specific catch, no
  normal target return, one RAII cleanup, successful release, and measured
  source/target process results. Bind each runtime target start/end and callback
  PC through measured load bias, mapped VA/extent, and the retained rehydration
  address map using overflow-checked arithmetic; recompute address-derived
  booleans rather than trusting flags, and keep the checks independent of ASLR
  absolute addresses. Retain C/C++ compiler plus libstdc++/libgcc/glibc
  identities. The evidence checker must reject refreshed-checksum tampering;
  these relational checks do not establish cryptographic authenticity of
  self-reported runtime observations. Malformed-CFI rollback remains an
  independent negative gate.
- HostContext worker-lifetime changes require the real-linker initial-exec TLS
  fixture on native AArch64 glibc, with inherited event/gate pipes, exact
  readelf TLS/relocation facts, explicit and automatic joins, TLS teardown
  before image destructor, serial reruns, concurrent independent dispatches,
  and retained runtime identity/status/hash evidence. Musl/bionic execution is
  not a substitute for the glibc cell.
- Native indirect-control evidence must bind a handoff to independently checked
  runtime identity and prove both unique file-backed and page-rounded `p_memsz`
  `PT_LOAD` ownership of each VMA, using checked half-open arithmetic. Keep
  executable-map load-bias discovery conservative. After bias is known, skip a
  partial rounded-file candidate and skip a fully containing candidate whose
  checked expected VMA start differs before permission filtering or owner
  counting. An address-matching permission-incompatible candidate rejects, and
  exactly one fully containing address-matching compatible file owner is
  required; two full candidates that both match still reject. Independently,
  the page-rounded VIRTUAL `p_memsz` proof must fully contain the VMA in exactly
  one owner identical to the file owner; reject
  partial or multiple memory intersections, BSS overlaps, VA-only aliases, and
  overflow. Accept valid adjacent ranges and RELRO splits only when both owner
  proofs pass. This is evidence-checker behavior only and does not promote
  Bionic or any runtime support. Standalone checkers must
  scan a bounded no-follow evidence tree (512 directories including root) and
  load sibling helpers through explicit file-relative bounded reads rather
  than ambient `PYTHONPATH`. Run Python evidence tests with `PYTHONPATH` unset;
  keep optional historical glibc handling distinct from mandatory fresh glibc
  and musl identity. See the [native runtime identity contract](runtime-compatibility.md#scenario-native-runtime-identity-and-pt_load-ownership-for-ordinary-indirect-control-evidence).

Package-merge cleanup tests must inventory only resources owned by that test,
not a before/after glob of shared `/tmp`. Keep the real merge shell, privilege
drop, timeout, path-security checks, and exit status intact. A test-only
`mktemp` interceptor must validate the exact production invocation and delegate
to the real executable under a private root accessible to the dropped UID.
Test both an unrelated concurrent stage (ignored) and a leaked owned stage
(rejected). Capture return code and both streams on failure. A green rerun or
fixed cleanup assertion does not explain a historical nonzero child exit;
retain that failure separately until its cause is established.

Use external `readelf`/`llvm-readelf` checks for produced ELF structure when a
change affects a launcher, fixture, or release. Compare runtime behavior using
status, stdout, stderr, signals, cwd, environment, and declared files; exclude
ASLR addresses and timing.

## Scenario: Native musl fixture-build boundary and failed-build evidence

### 1. Scope / Trigger

Apply this contract when ordinary indirect-control or HostContext rehydration
runners build musl fixtures/helper. It governs build configuration and failure
provenance, not runtime identity; the separate [native runtime identity contract](runtime-compatibility.md#scenario-native-runtime-identity-and-pt_load-ownership-for-ordinary-indirect-control-evidence)
remains authoritative for musl execution evidence.

### 2. Signatures

```sh
make -C native/urprotect-runtime \
  "CC=$runtime_cc" "LD=ld" \
  BUILD_DIR=build/musl-indirect-control \
  jump-table-fixture jump-table-index-clobber-fixture external-jump-table-fixture

# HostContext helper only; pass this only for runtime=musl.
make -C native/urprotect-runtime \
  "CC=$runtime_cc" "LD=ld" "HOST_ADAPTER_CFLAGS=-mno-outline-atomics" \
  BUILD_DIR=build/musl-indirect-control \
  host-context-entry-fixture host-context-image-handoff
```

Ordinary Make stdout/stderr are retained under `<upload-root>/ordinary/`; its
command/status sidecar is in sibling `<upload-root>/ordinary.native-build-diagnostics/`.
Nested HostContext Make diagnostics are under
`ordinary.native-build-diagnostics/host-context-image-handoff/`.

### 3. Contracts

- Keep `CC` bound to the selected `musl-gcc` driver for C compilation and
  helper linkage; set `LD=ld` for recipes that directly invoke the linker with
  options such as `--build-id=none`, `--no-undefined`, and `--eh-frame-hdr`.
- For musl only, pass `HOST_ADAPTER_CFLAGS=-mno-outline-atomics` to the
  HostContext helper build. Apply it only while compiling `host_adapter.o`, not
  through common `CFLAGS`: GCC outlined atomics can otherwise pull in
  `libgcc.a(lse-init.o)` and its glibc-internal `__getauxval` reference, which
  musl does not provide. This changes code-generation policy, not atomic
  semantics.
- The object-specific `host_adapter.compile-config` stamp records effective
  `CC`, `CPPFLAGS`, `CFLAGS`, and `HOST_ADAPTER_CFLAGS`; `host_adapter.o`
  depends on it. Check the configuration on each Make invocation, replacing
  the stamp only when its contents change: changed flags rebuild the object in
  the same `BUILD_DIR`, while an unchanged configuration does not. Allow only
  one independent Make writer per `BUILD_DIR`; concurrent independent builds
  must use separate build directories.
- The ordinary runner records exact Make argv, cwd, runtime, both streams, and
  actual status; it propagates a failed fixture build and stops before readelf,
  handoff, or evidence checking. The HostContext runner likewise retains nested
  `native-build.command.txt`, `.stdout`, `.stderr`, and numeric `.status`
  (including argv/cwd/runtime), outside the positive evidence root but inside
  the uploaded run-specific parent. It exits with the nested Make status, and
  the ordinary runner propagates that status unchanged.
- Preserve both diagnostics roots in the `if: always()` upload. Fake-tool tests
  prove only build-failure/configuration handling; musl acceptance still
  requires the pinned producer and exact-root runtime-identity checker.

### 4. Validation & Error Matrix

| Condition | Required result |
|---|---|
| Musl assembly fixture uses linker-only flags | direct `LD=ld`; C/helper compiler remains `CC=musl-gcc` |
| Musl HostContext helper is built | only `host_adapter.o` receives `-mno-outline-atomics`; ordinary `CFLAGS` and other objects stay unchanged |
| `CC`, `CPPFLAGS`, `CFLAGS`, or `HOST_ADAPTER_CFLAGS` changes in the same build directory | compile-config stamp changes and `host_adapter.o` rebuilds; unchanged config leaves stamp/object current |
| Ordinary or nested Make fails | retain exact argv/cwd/runtime, streams, and numeric status; propagate that status and publish no success evidence |
| Diagnostics escape the uploaded run root, overlap the positive evidence root, or status is lost | executable regression fails |
| Independent Make processes would share one `BUILD_DIR` | use separate build directories; cross-process writers are not locked |
| Required architecture/toolchain is absent | explicit environment failure; no substitute runtime or success claim |

### 5. Good / Base / Bad Cases

- Good: same-directory default → musl → unchanged musl → default builds invoke
  the compiler `1, 2, 2, 3` times; the unchanged stamp mtime is stable. A nested
  fake Make exits 23; the HostContext runner retains exact streams/argv/cwd/runtime
  and `23\n`, and the ordinary runner propagates 23 without positive evidence.
- Base: the pinned musl build succeeds, after which normal ELF, HostContext,
  and exact-root runtime-identity checks run.
- Bad: put `-mno-outline-atomics` in common `CFLAGS`, reuse a stale
  `host_adapter.o` after a configuration change, share one `BUILD_DIR` across
  independent writers, lose a nested status/stream, or treat build failure as
  musl runtime evidence.

### 6. Tests Required

`tests/test_rehydration_evidence.py` retains the CC/LD source-contract check,
`test_musl_jump_table_runner_retains_and_propagates_stubbed_make_failure`,
`test_musl_host_context_helper_build_failure_retains_nested_make_and_propagates_status`,
and `test_host_adapter_make_rule_rebuilds_only_when_compile_configuration_changes`.
The ordinary and nested fake-Make tests assert exit 23, exact distinct streams,
status/argv/cwd/runtime, upload-parent containment, no positive-root pollution,
and that the availability-only compiler stub is not invoked. The actual-Makefile
configuration test uses one `BUILD_DIR`, checks `1, 2, 2, 3` compiler counts,
stable unchanged-stamp mtime/content, effective `CC`/`CPPFLAGS`/`CFLAGS`/
`HOST_ADAPTER_CFLAGS`, and the musl-only object compiler argument. Also run
shell syntax and diff hygiene checks; hosted musl production and exact-root
checking remain a separate gate.

### 7. Wrong vs Correct

```text
Wrong: CC=musl-gcc LD=musl-gcc; put the musl workaround in common CFLAGS;
       trust Make to notice changed command-line flags or coerce nested errors.
Correct: CC=musl-gcc LD=ld; set HOST_ADAPTER_CFLAGS=-mno-outline-atomics
         only for host_adapter.o, track compile inputs with its config stamp,
         give each independent writer its own BUILD_DIR, and retain/propagate
         the nested command, streams, and actual status before runtime evidence.
```

## CI and Release Contract

- Required native Linux jobs run on `aarch64` and retain an environment report.
- In the Alpine musl container job, Actions runs steps under `/bin/sh` unless
  an explicit `shell` is selected. Keep container `run` blocks POSIX-compatible
  (or select a shell guaranteed by the pinned image), and test extracted blocks
  with that shell rather than assuming the hosted runner's default.
- Changes to an auxiliary registry such as `fixtures/manifest.json` or
  `fixtures/real-samples/manifest.json` must update the corresponding
  `retainedEvidenceRegistries` digest in
  `fixtures/evaluator/compatibility-corpus.json` in the same batch. This is the
  current registry owner; the retired `fixtures/evaluator/evaluator-protocol.json`
  must not be restored. Validate the live registry chain and tests. Keep frozen
  product-evidence baselines immutable; regenerate the real-sample metadata-only
  aggregate only through its `--registry-only` renderer.
- `fixtures/manifest.json` is the source of truth for fixture IDs, tiers,
  toolchains, runtimes, and execution facts. `fixtures/runtime-matrix.json`
  owns the named AArch64 runtime environment covering set and immutable OCI
  pins; run `scripts/check-runtime-matrix-evidence.py` after each producer.
- Required toolchain or runtime failures fail the job. Optional Android native
  bridge capability is reported explicitly and is not relabeled as native
  ARM64 hardware.
- NuGet caching belongs to `actions/setup-dotnet`; Gradle caching belongs to
  `gradle/actions/setup-gradle`. Do not cache build outputs, APKs, or dirty AVDs.
- Release packages contain normalized checksums, source/provenance, third-party
  notices, and SBOM-equivalent inventory. The static launcher must be ELF64
  AArch64 `ET_DYN` with no `PT_INTERP` or `DT_NEEDED`.

## Review Checklist

- Are all offsets, lengths, counts, additions, multiplications, and address
  conversions bounded before use?
- Is the owning parser/codec/report helper reused rather than reimplemented?
- Does every failure return a stable diagnostic and avoid publishing output?
- Are stripped ELF files, unknown records, and unsupported semantics handled
  without guessing?
- For host-pinned provider input, does Infrastructure open nonblocking and
  no-final-symlink, verify regular-file type/size through the descriptor, and
  snapshot that same handle before pre-parse SHA verification? Is a FIFO with
  no writer promptly rejected rather than blocking before validation?
- Do external-consumer tamper tests refresh both snapshot/artifact digests and
  include a mapped dead chain after the live BR is removed? Does publication
  compare the full source-derived emitted output and offsets, not branch counts?
- Are tests present for both the valid path and the nearest malformed path?
- Are concurrency, large-input, fuzz, and E2E profiles bounded, reproducible,
  and assigned to the correct CI tier?
- Does every promoted fuzz finding have a minimized deterministic regression?
- Does CI retain enough environment and failure evidence to distinguish a
  product failure from a missing capability?
- Does every new or migrated AArch64 instruction writer use
  `Aarch64InstructionEncoder`, and is every remaining manual writer recorded
  with an owner, replacement slice, and focused test?

## Examples

- `src/UrProtect.Core/StructuralElf/ElfParser.cs` demonstrates bounded program-header,
  dynamic-table, note, relocation, and symbol-version parsing.
- `src/UrProtect.Core/Application/Pack/ElfPackService.cs` demonstrates source/launcher
  separation, atomic wrapper publication, and final recovery verification.
- `tests/UrProtect.Core.Tests/Cli/GoldenReportTests.cs` demonstrates stable
  report snapshots rather than assertions on incidental console formatting.
- `native/urprotect-launcher/Makefile` demonstrates the pinned static-PIE
  compile/link contract and strict AArch64 build checks.

## Scenario: AsmStone-backed AArch64 instruction encoding

### 1. Scope / Trigger

This contract applies whenever managed protection, semantic relocation, TLS
materialization, layout, a fixture builder, or a golden test generates or
re-encodes an AArch64 instruction word. It establishes the one encoding
boundary between UrProtect's ELF/TLS semantics and AsmStone's instruction
codec.

### 2. Signatures

The project-owned API is:

```text
Aarch64InstructionEncoder : IAarch64InstructionEncoder
  TryEncode(Aarch64InstructionEncodeRequest)
    -> Aarch64InstructionEncodeResult
  TryCreate(Aarch64InstructionBuildRequest)
    -> Aarch64InstructionEncodeResult
```

`Aarch64InstructionEncodeRequest` carries the source word/address, output
address, one project-owned `Aarch64InstructionEncodingFamily`, the resolved
target or immediate, optional access width, optional output template, an
explicit source-immediate preservation flag, and optional register width.
`TryCreate` is reserved for adapter-backed fixture or generated-instruction
construction. Current owned families are Branch26, Call26,
ConditionalBranch19, TestBranch14, AdrPrelLo21, AdrPrelPgHi21, Literal19,
AddImmediate, LoadStoreUnsignedImmediate, MoveWideImmediate, MoveRegister,
CompareImmediate, and Return.

`Aarch64InstructionEncodeResult` returns `IsSuccess`, a word, the project-owned
`Aarch64Instruction`, a stable adapter diagnostic code, and a bounded message.
The adapter diagnostic codes include invalid request, source/template decode
failure, unsupported family, operand/width failure, target misalignment or
range failure, backend failure, and round-trip failure.

### 3. Contracts

- Source and output addresses are four-byte aligned and source words must
  decode before re-encoding.
- An output template, when supplied, must decode to the same instruction
  family as the source. The adapter does not infer a different opcode from a
  relocation type.
- AsmStone owns operand legality, register/width/scale encoding, and generic
  PC-relative target encoding. UrProtect owns relocation-family selection,
  TLS symbol/module/GOT/TLSDESC ownership, addends, address-map placement,
  target calculation, range policy, and relaxation decisions.
- The adapter invokes AsmStone encoding and then decodes the result through
  AsmStone and the project decoder. It returns a successful result only when
  the decoded family and requested target/immediate/width still match.
- `Aarch64SemanticFixupEncoder` uses the adapter for Branch26/Call26,
  conditional/test branches, ADR/ADRP, literal loads, ADD low-12, and
  unsigned LDR/STR low-12. Dispatcher MOV/CMP/branch/RET generation,
  layout direct and near-veneer branches, TLSIE literal/pairs, local-exec
  field preservation, dynamic TLS resolver/module/DTPREL output, and TLSDESC
  output use the same boundary. Remaining raw masks are recognition or
  invariant checks only; they are not a second writer.
- GNU assembler/linker output remains an independent ABI/toolchain oracle. It
  can provide a positive fixture, but it does not replace the project adapter
  in managed production paths.
- Raw masks are permitted for bounded recognition or validation only when the
  instruction is also checked through project-owned AsmStone-projected
  operands. They are not a new final-word encoding mechanism.

### 4. Validation & Error Matrix

| Condition | Required result |
| --- | --- |
| source/output address is not four-byte aligned | `InvalidRequest`; no word |
| source or output template cannot be decoded | source/template decode diagnostic; no word |
| requested family does not match decoded instruction | unsupported-family or invalid-operand diagnostic; no word |
| PC-relative target is misaligned or outside its signed range | target alignment/range diagnostic; semantic caller maps it to its stable fixup diagnostic |
| immediate width, access width, or load/store scale is invalid | operand/width diagnostic; no word |
| AsmStone encode fails | backend diagnostic; no fallback encoding |
| AsmStone or project decode round trip changes family or requested value | round-trip diagnostic; no publication |
| instruction is individually encodable but TLS relocation/GOT/PT_TLS facts are inconsistent | TLS semantic/layout diagnostic before materialization; encoding success does not override ELF validation |
| a new production writer bypasses the adapter | review/architecture failure; add or migrate the adapter seam first |

### 5. Good/Base/Bad Cases

- Good: UrProtect validates a TLS relocation and mapped target, sends a typed
  request to `Aarch64InstructionEncoder`, verifies the AsmStone/project decode
  round trip, and materializes only the returned word.
- Base: an existing manual writer remains while its owner, replacement test,
  and bounded migration scope are recorded in the task research; it does not
  receive new instruction families.
- Bad: a semantic or layout consumer imports AsmStone model types, copies an
  opcode mask into a new writer, accepts a backend failure by retaining the
  source word, or treats an encodable instruction as proof of valid TLS
  relocation ownership.

### 6. Tests Required

- `tests/UrProtect.Core.Tests/Semantics/Aarch64InstructionEncoderTests.cs`
  must cover adapter construction, PC-relative remapping, ADD and unsigned
  load/store width/scale requests, target alignment/range rejection, and
  mandatory AsmStone/project round trips.
- `tests/UrProtect.Core.Tests/Semantics/SemanticRelocationTests.cs` and TLS
  workflow tests must prove the production semantic fixup path uses the
  adapter while retaining relocation/addend/address-map decisions in
  UrProtect.
- Positive fixture and golden words must come from the adapter or a named GNU
  assembler/linker oracle and must decode through AsmStone. Nearest-negative
  cases mutate structured operands or relocation metadata from valid fixtures.
- Release build, focused adapter/semantic/TLS tests, full managed tests,
  `git diff --check`, task validation, architecture checks, and the applicable
  native checks must run before promotion. Missing `musl-gcc` is retained as
  an explicit environment gap for the launcher lane.

### 7. Wrong vs Correct

```text
Wrong: calculate a TLS target, OR it into a local opcode mask, and keep the
       source word when AsmStone rejects the result.

Correct: validate TLS ownership and the mapped target in UrProtect, submit a
         project-owned request to Aarch64InstructionEncoder, require both
         AsmStone and project decode round trips, then publish only that word.
```

## Public real-sample CI corpus

`fixtures/real-samples/manifest.json` is a separate ecology evidence layer from
`fixtures/manifest.json`. It locks exactly 100 distinct public AArch64 upstream
project identities, records the approved target of 100, and retains
archive/version/file hashes, extracted paths, runtime facts, and layer
policies. A libc/build variant is an attribute of one identity and never
another corpus count. The candidate ledger and selection report retain why
selected, rejected, and deferred public candidates differ.

Local developer commands for this layer are metadata-only:

```sh
python3 scripts/validate-real-samples.py fixtures/real-samples/manifest.json \
  --candidates fixtures/real-samples/candidates.json --tier pr
python3 tests/test_real_sample_manifest.py
```

The real-sample runner rejects non-GitHub-Actions or non-AArch64 invocation
before network access. CI downloads into `RUNNER_TEMP`, checks immutable
archive SHA-256, rejects archive traversal/special links, checks the declared
extracted-file path, and deletes the temporary tree after each run. Raw input
archives, ELF files, and rootfs contents are never uploaded. Every PR runs all
approved projects; no diff-path, label, or affected-sample filter is allowed.
Nightly and release reuse the exact registry and oracle implementation and may
only add repetition/retention/environment strength.

The Phase 2 selected-function lane records a measurement for every tracked
policy row. Its ratified ceilings are 600,000 ms runtime and 16,777,216 bytes
of sanitized evidence per row, plus 536,870,912 bytes of uncompressed visible
evidence per tier. The row gate compares retained monotonic nanoseconds with
the runtime ceiling and recounts sanitized regular files; either per-row
overage fails the gate. CI totals the visible uncompressed payload before
upload and skips the artifact upload if the tier ceiling is exceeded. With the
complete Slice 4 policy, the CI summary reports all 100 tracked rows (78 glibc, 21
musl, and 1 Bionic) and their row and tier budget status. A
systematic overage requires renegotiating the budget with the user; CI must not
raise a ceiling silently. The execution-policy details and current PR-tier
observations are recorded in `fixtures/real-samples/README.md`.

The bounded extractor and its schema share archive/member/expanded-size limits
through `scripts/real_sample_schema.py`. Alpine v3.22 APKs are gzip-compressed
tar archives with `.SIGN.*`, `.PKGINFO`, and payload paths directly in the
archive; the runner checks locked package name, version, `aarch64` architecture,
origin, and license from `.PKGINFO` before static inspection. Do not treat an
APK as a tar containing a nested `data.tar.gz`; any new APK packaging format
requires a separately named, bounded extraction contract and fixture.

Static evidence is mandatory for all 100. An applicable dynamic oracle must run
in a networkless bounded isolation root with read-only inputs, temporary output,
dropped privileges/no-new-privileges behavior, bounded wall time, memory,
process count, output, and cleanup. A missing isolation capability is
`environment-unavailable` and fails the gate. A layer without its declared
contract is an explicit `not-applicable` result, never a silent skip. The
runner and `check-real-sample-evidence.py` retain normalized fingerprint,
bounded readelf output, UrProtect JSON, hashes, environment facts, result
classification, per-sample logs, and schema-2 top-level aggregate coverage
with schema-3 nested `functionProtection` coverage. The shared first-failure
taxonomy is `acquisition`, `fingerprint`, `parse-model`,
`static-validation`, `outer`, `host-context`, or `environment`.

Real observations do not by themselves promote support. Terminal rejections
remain unresolved engineering debt until converted into validated positives or
supported by evidence of fundamental theoretical impossibility. Closing
three-tier measurement acceptance confirms complete measurements; it does not
resolve a rejection or establish production eligibility. Automatic production
eligibility is based on validated positive observations; negative observations
do not establish eligibility, and “cannot do it now” is not an accepted
resting state. A parser/validator, packer, launcher, native-runtime,
fixture-contract, or compatibility-document change must list its affected
real-sample project IDs, tier, layer-specific oracle, expected result, and
evidence path in the plan. A new support claim still needs a controlled
positive fixture, nearest-negative fixture, stable diagnostic, and updated
contract/docs.
`unexpected-rejection` and `unexpected-acceptance` keep the compatibility task
open until classified and resolved.

### Scenario: real-sample evidence and aggregate contract

#### 1. Scope / Trigger

Changes to the public real-sample inspector, CI runner, evidence gate,
aggregate renderer, registry validator, or candidate ledger must preserve the
documented bounded evidence schemas across `pr`, `nightly`, and `release`. The
checked-in baseline is metadata-only; only the native CI artifact root is
execution evidence.

#### 2. Signatures

```sh
python3 scripts/inspect-real-sample.py \
  --input ELF --output FINGERPRINT_JSON --readelf-output READELF_TXT \
  --project-id PROJECT_ID --producer PRODUCER --runtime RUNTIME
python3 scripts/render-real-sample-report.py MANIFEST --tier TIER \
  --artifact-root ARTIFACT_ROOT --require-evidence
python3 scripts/check-real-sample-evidence.py MANIFEST --tier TIER \
  --artifact-root ARTIFACT_ROOT
```

#### 3. Contracts

- Fingerprints and per-sample results use schema version `2`; normalized
  feature objects are bounded and retain `unknownFields` instead of guessing.
- Results contain all four layers (`static`, `baseline`, `outerWrapper`, and
  `hostContext`) and use only the shared result vocabulary. `firstFailureLayer`
  is derived from retained layer outcomes. When no layer has run, a pre-layer
  acquisition, fingerprint, or parse-model value is accepted only when the
  retained fingerprint error establishes that failure boundary. A summary
  field cannot otherwise override the retained evidence. The supported values
  are `acquisition`, `fingerprint`, `parse-model`,
  `static-validation`, `outer`, `host-context`, and `environment`.
- The top-level aggregate remains schema 2 and contains `identityCount`,
  `coverage` with target, current count, and shortfall, `featureHistogram`,
  `firstFailureLayers`, and project IDs. Feature frequency is counted by
  distinct `identityKey`, not by variants. Its nested `functionProtection`
  evidence is schema 3 and includes `trackedProjectCount`, `glibcProjectCount`,
  `muslProjectCount`, and `bionicProjectCount`, plus per-project selection
  records and checksum roots.
- A policy-ineligible function-protection row must retain a complete measured
  symbol inventory. The retained symbols and `MeasuredIneligibility` reason
  must exactly match policy. An incomplete or emptied inventory fails the
  gate, even if its checksum closure is recomputed.
- Every selected tranche row must retain a complete symbol inventory and one
  reviewed identity for each exact policy selector. The review identity must
  match both the selector and the retained inventory; a missing or mismatched
  review fails the gate.
- The Bionic tranche rejects `environment-unavailable` runtime-closure,
  baseline or outer-wrapper layer, and row-measurement evidence. Such evidence
  cannot count as a completed Bionic report.
- Features at or above 5% require a matching entry in
  `fixtures/real-samples/feature-dispositions.json`; a disposition never
  changes product support status.
- Raw archives, ELF files, extracted roots, and temporary runner paths are
  removed or sanitized before artifact upload. `raw-inputs-removed.txt` is a
  required postcondition for each schema-2 sample.
- A selected real-sample end-to-end row has a terminal report contract. A
  terminal rejection is retained evidence with its first-failure stage and
  sanitized diagnostic; its producer process exit does not fail the lane by
  itself. The row process exit is not a success signal either: aggregate and
  evidence gates determine the lane result, and a rejected transform never
  counts as a passed transformation. A missing terminal report or a report
  that fails validation must fail the lane.
- If a candidate fails before a sanitized producer classification is
  available, retain the exact `Unknown` / `ProducerOutcomeUnavailable`
  classification and a terminal candidate-stage and selected-function outcome.
  An unclassified abort with no terminal records is incomplete evidence and
  fails the gate.
- A row that claims end-to-end success must bind each Protected Image,
  rehydration, and baseline/target behavior success to passing retained child
  stage records. In sanitized real-sample evidence, baseline status and stream
  hashes in behavior comparisons must match the retained
  `baseline-isolation.json`; equality flags alone are not evidence of equality.
- Independent Protected Image and rehydration checker results are retained in
  their own ordered end-to-end stage. A checker rejection must identify the
  failed checker and retain the same sanitized reason in both that check and
  `firstFailure`; it must not be projected as a failure of source-byte checks.
  Bounded checker supervisor statuses 124 (timeout), 125 (output limit), and
  127 (launch/log failure) are execution-unavailable outcomes: retain the exact
  `supervisorStatus` and `IndependentCheckerUnavailable`, mark the check
  `unavailable`, the stage/row `environment-unavailable`, and the function
  `validationStatus=not-run`. They are neither completed checker rejections nor
  validation successes and cannot earn positive credit.
  The `rehydrate-image --json -` record must use the same publisher projection
  as retained `rehydration.json`, so stdout field-binds the complete retained
  record without emitting expanded unwind bytes.
  Rehydration layout evidence schema 4 preserves the schema-v3 clone-preserving
  fields and summarizes each unwind edit with its output offset, edit kind,
  byte length, and SHA-256. The rehydration, indirect-control, shared-jump-table,
  and external-provider checkers accept only schema 3 or 4; for schema 4 each
  independently checks the compact summary fields, non-overlap, and digest
  against the exact retained Native Image byte range. Do not duplicate whole
  rewritten unwind sections in the bounded JSON record or raise its per-file
  byte limit to accommodate duplicated bytes.
- A non-Bionic end-to-end success must retain `runtimeIdentity.loaderSha256`,
  measured from the actual loader bytes resolved inside that row's runtime
  closure. Loader symlinks are resolved within the closure root; missing,
  escaping, unstable, or over-bound loader files fail closed. A path or
  synthetic digest is not a measurement.
- Before Protected Image child `SHA256SUMS` closure, stage and role evidence
  paths are normalized to unit-relative paths. The closed child evidence must
  remain relocatable and independently verifiable after artifact extraction.

#### 4. Validation & Error Matrix

| Condition | Required result |
| --- | --- |
| schema-1 sample/result/aggregate evidence | evidence gate rejects it |
| duplicate `identityKey` or candidate provenance drift | registry validator rejects it |
| missing layer or unsupported result vocabulary | evidence gate rejects it |
| missing target/shortfall consistency | evidence gate rejects aggregate |
| threshold feature without reviewed disposition | evidence gate rejects aggregate |
| bounded tool output or unknown field | retain bounded evidence with `unknownFields` |

#### 5. Good/Base/Bad Cases

- Good: native CI writes schema-2 evidence, sanitizes runner paths, renders a
  distinct-identity histogram, and the post-run gate verifies every record.
- Base: the metadata-only baseline reports the current 100/100 coverage and is
  clearly labeled `registry-baseline`.
- Bad: a report infers support from a feature tag, counts a libc variant as a
  new identity, or uploads a raw archive/temp-root path.

#### 6. Tests Required

- Manifest tests assert identity uniqueness, provenance equality, target count,
  candidate hashes, and variant non-inflation.
- Fingerprint tests assert schema-2 fields, canonical ELF names, and output
  bounds against a real local ELF without acquiring a corpus sample.
- Aggregate tests assert deterministic baseline regeneration, feature
  projection, first-failure normalization, and required-evidence failure.
- Evidence/security tests assert all-layer coverage, threshold dispositions,
  cleanup markers, raw-file rejection, and archive traversal rejection.
- Native CI must run the full approved registry, render the aggregate, then run
  the evidence gate; local metadata tests never substitute for that oracle.

#### 7. Wrong vs Correct

```text
Wrong: accept a schema-1 result because its directory and JSON are non-empty.
Correct: require schema-2 fields, all layer results, cleanup marker, and a
         target-consistent aggregate before upload can pass.
```

## Scenario: Managed TLS semantic rewrite and current artifact handoff

### 1. Scope / Trigger

This contract applies when selected-function protection encounters AArch64 TLS
relocations. Structural PT_TLS facts, typed TLS bindings, semantic fixups, the
canonical Protected Image v1 snapshot operation, and shared layout/materializer
validation must remain one flow. The current managed rewrite slice is bounded
and does not by itself promote a native runtime claim.

### 2. Signatures

```text
FunctionProtectionService.Plan(ELF_BYTES, FunctionProtectionOptions)
  -> FunctionProtectionPlanResult

SemanticPlanSnapshotCodec.Create(SemanticRewritePlan)
  -> SemanticPlanSnapshotResult

ProtectedImageSemanticPlanSnapshot(canonicalBytes, planSha256)

TlsSemanticFixupPlanner.Build(SemanticRewritePlan)
  -> TlsSemanticFixupPlanResult
```

The current managed positive forms include:

- local-exec `ADD_TPREL_HI12 + ADD_TPREL_LO12/LO12_NC`;
- local-exec `ADD_TPREL_HI12 + LDST32_TPREL_LO12_NC`;
- local-exec `MOVW_TPREL_G1 + MOVW_TPREL_G0_NC`;
- initial-exec `MOVW_GOTTPREL_G1 + MOVW_GOTTPREL_G0_NC` with one preserved
  `R_AARCH64_TLS_TPREL64` GOT owner;
- initial-exec `ADR_GOTTPREL_PAGE21 + LD64_GOTTPREL_LO12_NC` with the same
  preserved GOT owner and validated page/scale semantics;
- initial-exec standalone `LD_GOTTPREL_PREL19` with one preserved
  `R_AARCH64_TLS_TPREL64` GOT owner and a signed, 4-byte-scaled literal range.
- the exact TLSDESC `ADRP + LD64 + ADD + BLR X1` form with four ordered static
  markers, one preserved 16-byte descriptor owner, paired `DT_TLSDESC_PLT/GOT`
  metadata, and a validated resolver PLT/GOT shape; the marker-owned fallthrough
  block remains adjacent in emitted flattening output.

### 3. Contracts

- `TlsBinding` carries the typed access model, relocation family, image-local
  module/template facts, defined `STT_TLS` symbol, addend, ordered relocation
  sites, instruction sequence, address expression, and profile/runtime needs.
- The producer emits exactly one bounded `ProtectedImageSemanticPlanSnapshot`
  operation whenever transformed TLS fixups are present. It uses
  `SemanticPlanSnapshotCodec` and does not change Protected Image ABI v1 or
  Payload Frame v3.
- Layout and rehydration apply TLS fixups only through the shared
  `ElfLayoutPlanner` and `ElfLayoutMaterializer`. PT_TLS template, zero-fill,
  alignment, relocation identity, and initial-exec GOT ownership are reparsed
  and compared before publication.
- TLSIE ADRP/LD64 requires an adjacent pair, page-congruent ADRP target,
  signed page-range validity, scaled 64-bit LD64 low-12 offset, and a TP-relative
  ADD that does not overwrite the GOT-loaded value before the final access.
- TLSIE LD_GOTTPREL_PREL19 requires one standalone 64-bit literal load, a unique
  writable `R_AARCH64_TLS_TPREL64` GOT owner, and a signed 19-bit displacement
  scaled by four; no ADR/ADRP instruction pair is part of this form.
- Planner and materializer bind all relocation/source/output offsets through
  checked bounded ranges before subtraction or integer conversion.
- A decoder may report zero optional operand-width metadata. The semantic
  projector fills missing widths from a decoded register or memory base and
  uses bounded scalar defaults for non-register operands; nonzero decoder widths
  are preserved. Snapshot validation still rejects zero or out-of-range widths.
- Native adapter/baseline evidence, managed semantic evidence, and transformed
  runtime evidence remain separate. A local environment or one runtime never
  promotes another runtime.

### 4. Validation & Error Matrix

| Condition | Required result |
| --- | --- |
| missing snapshot for transformed TLS operations | reject before materialization/publication |
| model, family, symbol, pair order, addend, or register mismatch | stable TLS semantic diagnostic; no artifact |
| incomplete ADD/MOVW/LDST32/ADRP-LD64/LD_GOTTPREL_PREL19/TLSDESC sequence or non-supported TLS form | fail closed before layout |
| initial-exec GOT or TLSDESC descriptor missing, duplicated, overlapping, non-writable, or unmapped | stable GOT/TLS diagnostic; no output |
| source/output range, opcode, width, scale, or address-map mismatch | layout diagnostic; no Native Image |
| PT_TLS/template/zero-fill/relocation reparse mismatch | output validation failure; no publication |
| zero or unbounded canonical operand width | snapshot malformed diagnostic |
| unavailable native toolchain/runtime | explicit `environment-unavailable`; no promotion |

### 5. Good/Base/Bad Cases

- Good: a selected TLS function produces a canonical typed snapshot, shared
  layout fixups preserve PT_TLS/GOT facts, output reparses equivalently, and
  publication is atomic.
- Base: managed semantic/layout tests pass while transformed glibc, musl, or
  bionic execution evidence is still absent; the runtime claim remains open.
- Bad: a producer carries only raw TLS bytes, rescans unrelated code, accepts a
  missing GOT owner, or treats native adapter acceptance as managed rewrite
  support.

### 6. Tests Required

- Structural tests cover PT_TLS ranges, template/zero-fill, TLS relocation
  identity, GOT ownership, truncation, overlap, and malformed metadata.
- Semantic tests cover each accepted pair, nearest unsupported pair, opcode and
  register ownership, addend/symbol identity, canonical snapshot round-trip,
  digest/tamper rejection, and bounded operand widths.
- Integration tests cover producer snapshot emission, rehydration, shared layout
  output reparse, PT_TLS/GOT equivalence, incomplete pairs, source mismatch,
  mapping conflicts, and no-partial-publication.
- Native matrix tests must separately retain baseline/transformed status,
  streams, per-thread values, lifecycle order, toolchain/runtime identity, and
  rollback evidence for every promoted model/profile/runtime row.

### 7. Wrong vs Correct

```text
Wrong: copy a TLS relocation into an artifact and let rehydration infer its
       model or GOT ownership from unrelated output bytes.
Correct: recognize a bounded typed sequence, carry its canonical snapshot,
        map every source site through the shared layout plan, reparse the
        output, and publish only after identity and TLS facts match.
```

## Scenario: Linked retained TLS relocations

When a linked AArch64 ELF retains section-owned relocation records, the record's
symbol index belongs to the linked section symbol table (`SHT_SYMTAB`), while
loader-owned dynamic/GOT records use the dynamic symbol table (`DT_SYMTAB`).
Raw indices and `r_info` remain preserved for round-trip identity, but semantic
owner matching across those records compares the complete bounded TLS symbol
identity (name, binding, type, visibility, section, value, and size), never a
raw index from the other table. A linked `--emit-relocs` instruction may also
retain an already-resolved page/low-12 field; accept it only when the decoded
page and scaled low-12 value equal the carried GOT owner plus addend. The
relocatable zero-field form remains valid, and any inconsistent nonzero field
fails before snapshot or publication.

## Scenario: Bounded private provider-file input

### 1. Scope / Trigger

Apply this contract to host-supplied external provider bytes before semantic
planning or rehydration. Application code coordinates but performs no direct
file I/O. Do not replace the Infrastructure adapter with `File.ReadAllBytes`,
a blocking `FileStream` followed by type validation, or a path-stat/reopen pair.
See [managed publication](./external-consumer-proof.md) for admission after the
snapshot has been pinned and [provider errors](./error-handling.md#scenario-managed-external-provider-failures)
for sanitized failure propagation.

### 2. Signatures

```csharp
// Application coordinator; returns private bytes or sanitized diagnostics.
public static ExternalJumpTableProviderFileSnapshot Read(
    ExternalJumpTableProviderInput input); // ExternalJumpTableProviderFileReader

// Infrastructure owns all path/descriptor access.
public static FileSnapshot ReadBoundedPrivateSnapshot(
    string path, int maximumBytes); // FileSystemAdapter

// Internal Linux descriptor owner and deterministic race-test seam.
internal static SafeFileHandle OpenReadOnly(string path); // LinuxSafeFileInput
internal static FileSnapshot ReadFromOpenedHandle(
    SafeFileHandle handle, int maximumBytes, string fullPath = "",
    Action? afterInitialSizeValidation = null);
```

### 3. Contracts

- Supported safe-open hosts are **Linux/AArch64 and Linux/x64** with audited
  open flags and `statx` UAPI; other architectures and non-Linux hosts fail
  closed with `InputIoFailure`. This is a managed input-helper policy, **not**
  an x64 ELF/runtime backend. The product ELF remains AArch64-only. Linux/AArch64
  safe-file tests were executed; Linux/x64 and unsupported-host branches were
  statically reviewed, not executed by the accepted review.
- Normalize the host path, open once with
  `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, immediately transfer descriptor
  ownership to `SafeFileHandle`, and dispose it on every path. `O_NOFOLLOW` is
  `0x8000` for AArch64 and `0x20000` for x64; never guess on another architecture.
  This forbids a **final-component** symlink; it does not promise a sandbox or
  no-follow traversal of every ancestor directory.
- Query **that descriptor** using `statx(fd, "", AT_EMPTY_PATH, STATX_TYPE |
  STATX_SIZE, ...)` and the fixed 256-byte Linux UAPI shape; require both mask
  bits and `S_IFREG` before allocating or reading file bytes. No fallback to a
  libc-specific `struct stat` layout or reopening a checked path is allowed.
  A directory/device/FIFO is not an empty provider. `O_NONBLOCK` is required
  before type inspection: an unopened FIFO cannot first be rejected by fstat.
- Reject length above the supplied maximum (provider maximum **8 MiB**) before
  allocating; checked-convert only the accepted descriptor length. Read exactly
  that length with offset-based `RandomAccess.Read` on the same handle. Early
  EOF is truncation, never success with a shorter array. Probe one byte at the
  original end for growth, query descriptor type/size again, and require the
  original regular-file size. Reject growth even if the initial length fit.
  Path replacement must not change which inode supplies the snapshot.
- File size checks are not a content-integrity proof. Public provider-reader
  input gets one private copy after the raw-size gate; the managed file path
  passes its already private bytes to `ReadPrivateSnapshot`. Hash that snapshot
  and require fixed-time SHA-256 equality **before** ELF parsing. Every retained
  provider identity, table byte and target fact must use that same byte array.
- Provider paths, the `ExternalJumpTableProviderInput` pin object and raw
  exception text never enter semantic snapshots or provider diagnostics/reports.
  Derived SONAME/build-ID/content hash remain semantic facts. Internal
  `FileSnapshot.FullPath` is host bookkeeping, not a serialization field;
  Application projects only bytes/diagnostics into provider planning.
- No new provider environment key is introduced. The native configured-provider
  aggregate parser-work budget (8 MiB) is a separate work contract, not the
  managed raw-file length limit; neither can substitute for the other.

### 4. Validation & Error Matrix

| Boundary | Required result |
|---|---|
| Blank/invalid path or negative byte limit | sanitized `InvalidArgument`; no successful snapshot |
| Non-Linux, unaudited architecture, unavailable `open`/`statx` or failed descriptor query | sanitized `InputIoFailure`; no portable read fallback |
| Final symlink, directory, FIFO without writer or device | `InputIoFailure`, empty bytes; FIFO rejected promptly without an external writer |
| Initial size is maximum + 1 | `SemanticPlanSnapshotLimitExceeded` before file-byte allocation/read |
| EOF before initial length, end probe sees data or final descriptor size/type differs | `InputIoFailure`, empty bytes; no partial snapshot |
| Path replaced after descriptor size query | original descriptor bytes, never replacement-path bytes |
| Correct bounded snapshot, wrong SHA | `OutputIdentityMismatch` before ELF parser invocation |
| Correct snapshot/hash, invalid ELF/provider profile | bounded semantic/parser failure, no publication |

### 5. Good / Base / Bad Cases

- Good: exact-limit regular file, one nonblocking no-final-symlink descriptor,
  same-handle snapshot, pre-parse SHA match, bounded provider facts.
- Base: a symlink or FIFO is refused with redacted diagnostics; no output is
  published and no missing host capability is labeled native coverage.
- Bad: size-check a pathname then reopen it, block on FIFO open before checking
  type, silently accept a shortened read, or hash caller memory and parse it
  again after a possible mutation.

### 6. Tests Required

- `LinuxSafeFileInputTests.ReadsRegularFileWithinExactLimitAndRejectsMaximumPlusOne`
  asserts exact bytes versus limit diagnostic/empty failure bytes.
- `RejectsDirectoryAndFinalSymlinkWithoutFollowingTheSymlink`,
  `RejectsFifoPromptlyWithoutAnExternalWriter` (two-second bound on a dedicated
  worker thread, excluding ThreadPool queue latency) and
  `RejectsCharacterDeviceInput` assert `InputIoFailure` and path-redacted messages.
- `DescriptorRemainsBoundToOriginalRegularFileIfPathIsReplaced` replaces the
  path at `afterInitialSizeValidation`; assert original snapshot and distinct
  replacement bytes. Growth and truncation tests mutate deterministically at
  that same seam and assert failure/empty bytes/redaction, not a flaky race.
- `SemanticExternalJumpTableProviderReaderTests` asserts maximum-plus-one refusal
  before observing caller memory, hash rejection before parsing and mutation
  isolation through one private snapshot. CLI/publication tests assert missing
  provider and sanitized errors leave no successful artifacts.
- Preserve the accepted Linux/AArch64 executed-versus-Linux/x64 static-review
  distinction in any report; an unavailable host/test skip cannot promote it.

### 7. Wrong vs Correct

```text
Wrong: FileInfo(path).Length -> FileStream(path) -> reject non-regular file
       (can hang on a FIFO or reopen a replacement); hash then reread path.
Correct: no-follow/nonblocking open -> descriptor regular-file/size check
         -> exact same-handle read + growth/final-size checks -> private bytes
         -> fixed-time SHA comparison -> bounded parse -> publication validation.
```
