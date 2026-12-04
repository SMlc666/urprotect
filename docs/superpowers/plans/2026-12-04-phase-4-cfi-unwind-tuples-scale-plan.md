# Phase 4 — CFI and Unwind Tuples: Scale Plan

**Status:** Scale planned; parent acceptance remains open. This plan expands the one registered native CFI row to an explicit runtime/profile/behavior matrix.

**Goal:** Establish transformed unwind behavior independently for each claimed runtime, profile, and behavior, while keeping every parser/rewriter rejection bounded, deterministic, and transactional.

**Architecture:** Replay the current glibc HostContext C++ unwind row first. Qualify each runtime's C++ ABI and unwinder before adding its rows. Add row-specific evidence and independent checks for transformed C++ unwind/backtrace, signal-frame unwind, and pthread-cancellation unwind in both declared profiles.

**Tech Stack:** .NET 8 bounded CFI parser/rewriter and layout pipeline; native C/C++/assembly fixtures; Python CFI evidence producer/checker; native AArch64 CI lanes.

**Source plans and contracts:** [Master roadmap](./2026-12-03-master-roadmap.md) · [Parent acceptance state](./2026-10-24-unify-elf-protection-infrastructure.md#acceptance-state) · [Fixture registry](../../../fixtures/manifest.json) · [CFI rewriter](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataRewriter.cs) · [CFI parser](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataParser.cs) · [CI workflow](../../../.github/workflows/ci.yml)

## Global Constraints

- A row is runtime × profile × behavior. No glibc, musl, Bionic, HostContext, or outer-execveat result promotes another tuple.
- Preserve bounded parsing, typed source-derived address maps, stable rejection diagnostics, same-length rewrite constraints, and transactional publication.
- Runtime identity, C/C++ compiler identity, C++ ABI/unwinder identity, source/protected/native hashes, actual statuses/streams, numeric frame/address observations, and child checksum roots are required evidence.
- A C++ typed exception, signal-frame observation, cancellation forced-unwind, and C longjmp are distinct behaviors. Do not substitute one for another.
- Keep the parent CFI acceptance open while any declared row is missing, environment-unavailable, failed, or represented only by a placeholder.
- An explicit scope reduction is a user decision. Any later proposal to remove a runtime/profile/behavior row must be labeled PROPOSED and leave the affected rows open until ratified.

## Review Focus

- CIE/FDE/header ownership and bounded lengths: malformed structure fails before publication.
- Selected CFI with opaque instructions or unrepresentable encodings: stable unsupported diagnostic, no partial output.
- FDE and CFI effect address mapping: every transformed range and location transition follows the source-derived map.
- C++ exception identity and cleanup: exact typed catch/token and one RAII cleanup, not status-only comparison.
- Signal and cancellation semantics: separate runtime-scoped records; cancellation is not C++ application exception evidence.

## Row Universe and Counts

The fixture registry currently marks only runtime.cfi.transformed-backtrace.glibc.host-context-entry validated. Its obligation bundles a transformed backtrace, genuine typed C++ throw/catch through the selected target FDE and register-call assembly frame, baseline/transformed register-frame observations, and malformed-CFI publication rollback. The existing CFI harness also records signal-frame and cancellation observations, but the registry/checker does not expose them as separate runtime/profile rows.

The plan's row dimensions are 3 runtimes (glibc, musl, Bionic) × 2 profiles (host-context-entry, outer-execveat) × 3 behavior rows: 18 total.

| Behavior row | Required scope |
| --- | --- |
| transformed-backtrace | Preserve the existing compound contract: backtrace through transformed code, genuine typed C++ throw/catch through the target FDE and register-call assembly frame, exact catch token, one RAII cleanup, exact active FDE for the post-BLR return PC, and baseline/transformed register/frame comparison. |
| signal-unwind | Compare baseline and transformed signal-frame/backtrace observations, including a frame in the transformed target where the current oracle requires it. Record signal status, frame count, and signal-frame witness separately from ordinary exception and cancellation rows. |
| cancellation-unwind | Compare baseline and transformed pthread cancellation across the target, with cancellation cleanup and target-return observations. Keep cancellation's forced unwind distinct from typed C++ application exceptions and C longjmp. |

| Runtime | Profile | transformed-backtrace | signal-unwind | cancellation-unwind |
| --- | --- | --- | --- | --- |
| glibc | host-context-entry | validated: existing fixture row | open | open |
| glibc | outer-execveat | open | open | open |
| musl | host-context-entry | open | open | open |
| musl | outer-execveat | open | open | open |
| Bionic | host-context-entry | open | open | open |
| Bionic | outer-execveat | open | open | open |

The declared end state is 18 validated rows, 0 rows ruled inapplicable, and 0 rows remaining. Current state is 1 validated registry row and 17 additional runtime/profile/behavior rows not yet independently registered. The current glibc composite artifact is one registered row today; its signal/cancellation fields do not close separate rows until the evidence schema and checker validate those row identities independently.

Every accepted behavior row also requires a nearest malformed CFI negative with its stable diagnostic, no Protected Image publication, and checksum-closed evidence. These negatives are paired acceptance evidence for the 18 behavior rows, not a second unbounded Cartesian matrix.

## Malformed-Family Inventory From the Rewriter

The parser and rewriter source define these rejection families. Each family needs a named regression; representative cases must also reach the real producer rollback path.

| Family | Actual rejection boundary | Expected evidence |
| --- | --- | --- |
| .eh_frame framing and bounds | Invalid/truncated/overlong record length, overflow, missing identifier, nonzero bytes after terminator, record outside its section, overlapping/out-of-bounds records, invalid ELF64 length prefix, excess CFI instruction stream, or truncated/overflowing instruction operands. | Parser diagnostic; selected malformed producer case publishes no Protected Image. |
| CIE/FDE ownership and augmentation | Truncated CIE operands; FDE CIE pointer underflow or missing CIE; truncated/unsupported FDE address range; augmentation outside record; malformed P, truncated L/R operands; transform without a parsed CIE owner. | Stable malformed/unsupported diagnostic with exact record offset and no partial rewrite. |
| .eh_frame_hdr structure | Bad version/encoding header, wrong .eh_frame pointer, unsupported or over-limit FDE count, truncated/unsupported location or FDE table, unsorted locations, FDE address outside parsed records, or bytes beyond declared table. | Header parser rejection or rewrite failure; no publication. |
| Opaque or unsupported CFI instruction/effect | A selected FDE containing an Unsupported instruction; unknown effect string; cfa=sp+offset beyond the configured offset bound; effect stream beyond its configured maximum; effect replacement whose encoding cannot fit the original instruction width. | UnwindMetadataUnsupported or bounded-effect diagnostic; no output bytes or role. |
| Missing source/output address mapping | A selected FDE is not file-mapped or is not contained by one selected output mapping; an advance transition has no representable output address; a requested effect does not land on an existing CFI instruction boundary. | UnwindAddressMapMissing bound to the source record/effect; no partial publication. |
| Unrepresentable pointer encodings | FDE initial-location or header pointer/count/table encoding is not fixed-width where rewriting requires it; indirect or unsupported application/format cannot be written; mapped address/range is not representable in the original CIE/header encoding. | UnwindMetadataUnsupported and exact encoding witness; no output. |
| Same-length/layout constraint | The rewritten FDE or whole .eh_frame would change length without coordinated section/layout update; an FDE instruction boundary falls outside its record; or a canonical effect cannot preserve the bounded record width. | UnwindMetadataUnsupported or UnwindMetadataMalformed, plus proof no Protected Image was published. |

The implementation bounds that tests must pin include MaximumRecordBytes 1 MiB, MaximumInstructionsPerRecord 65,536, MaximumAugmentationBytes 65,536, MaximumHeaderEntries 262,144, MaximumLebBytes 10, MaximumInstructionBytes 1 MiB, MaximumRegisterNumber 4,096, MaximumCfiEffects 65,536, and MaximumCfiOffset 1 MiB ([configured constants](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataContracts.cs#L146-L156)). Slice 2 must add a header-count rejection above MaximumHeaderEntries, a CIE return-register rejection above MaximumRegisterNumber, and a CFI block rejection case where opcode 0x0f in a small CFI record declares a block length above MaximumInstructionBytes while the actual payload is short. Expect the stable UnwindMetadataMalformed diagnostic “A CFI instruction has truncated or overflowing operands.” This reaches TryReadBlock's declared-length limit check before its available-payload check; the small record does not hit MaximumRecordBytes first ([record bound](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataParser.cs#L212-L220), [block bound](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataParser.cs#L745-L755)). A missing .eh_frame section produces UnwindMetadataUnavailable; it is not itself malformed metadata and cannot serve as a malformed-family negative.

Current parser coverage includes unknown CIE reference, record overrun, a truncated header FDE table, GCC-shaped records, raw instruction retention, and sectionless-unavailable behavior. `RejectsAHeaderWithAnOutOfRangeFdeCount` sets the header count to 2 while the fixture contains one table entry, so it exercises truncation; it does not cross the configured MaximumHeaderEntries bound of 262,144 ([existing test](../../../tests/UrProtect.Core.Tests/UnwindMetadata/UnwindMetadataParserTests.cs#L89-L102), [bound check](../../../src/UrProtect.Core/UnwindMetadata/UnwindMetadataParser.cs#L811-L818)). Add a separate header-count rejection test above that maximum. Current rewriter coverage includes identity map, mapped FDE/header edits, same-width NOP effect, unrelated FDE exclusion, missing mapping, transactional layout/materialization, and unsupported effect. Slice 2 adds focused negatives for the missing MaximumHeaderEntries and MaximumRegisterNumber rejection cases, plus the MaximumInstructionBytes block declaration above its limit with a short actual payload and the stable diagnostic specified above.

## Toolchain and Runtime Qualification

- **glibc control:** replay in protection-and-tls on ubuntu-24.04-arm. Preserve the exact compiler executable hashes/build IDs, C++ compiler version/target, libstdc++, libgcc unwinder, glibc/loader identity, harness unwind readelf output, source/protected/native digests, and current per-row outputs.
- **musl C++ qualification:** use runtime-matrix-native-arm64's pinned musl.1.2.4.ubuntu-native source cell (musl 1.2.4 source SHA-256 7a35eae33d5372a7c0da1188de798726f68825513b7ae3ebe97aaaa52114f039) as the runtime base. The current lock installs a musl GCC wrapper/runtime but does not lock a C++ ABI/unwinder closure. Add and hash-lock the AArch64 musl C++ compiler, C++ standard library/ABI, and unwinder used by the harness. Record exact file hashes/build IDs and prove typed exception identity and cleanup in the baseline harness before registering a transformed row.
- **Bionic C++ qualification:** use bionic-native-arm64 and runtime cell bionic.termux.locked. The existing compiler lock names Termux Clang/LLD 21.1.8-3 and NDK sysroot 30, but the existing Node runtime lock is not a C++ runtime lock. Add exact libc++/libc++abi/libunwind (or the measured static alternatives) to the compiler package lock, verify their hashes, and prove the baseline typed exception/catch/cleanup contract through /system/bin/linker64.
- The musl and Bionic C++ qualification is its own slice. A C-only smoke or a successful C++ compile without executing the expected unwinder behavior does not qualify that runtime. Keep C++ dependencies in the harness when the target C fixture does not require them; report each dependency exactly where it is loaded.

## Evidence Roots and CI Lanes

- Preserve the existing glibc root .artifacts/cfi/current for the replay control and use a fresh per-row child under .artifacts/cfi/<tier>/<runtime>/<profile>/<unit> for new rows. Never mutate a historical root into passing evidence.
- Keep the native glibc oracle in protection-and-tls. Add the CFI producer/checker and exact-runtime identity to runtime-matrix-native-arm64 for the pinned musl cell and bionic-native-arm64 for the locked Termux cell. The required CI gate must include each declared runtime/profile row; the existing musl C container smoke is not a replacement for the hash-locked 1.2.4 C++ cell.
- For every row, retain source/protected/native images, the Protected Image stage, rehydration map, baseline/transformed unwind tables, behavioral JSON/streams, C/C++/unwinder/runtime identities, nearest malformed negative, and closed SHA256SUMS. Keep raw sample-style artifacts bounded and checksum-closed.
- Run managed UnwindMetadataParserTests, UnwindMetadataRewriterTests, affected layout/materialization tests, and tests/test_cfi_evidence.py in the normal managed/evidence lanes; native rows run only in their declared native AArch64 runtime lanes.
- Add every row checker and child root to ci-quality-gate. CI registration, toolchain compilation, or a green unrelated lane is not row evidence.

## PR-Sized Slices

### Slice 1 — Replay and preserve the glibc HostContext control

**Files:** scripts/run-cfi-host-context-e2e.sh; scripts/check-cfi-evidence.py; tests/test_cfi_evidence.py; fixtures/manifest.json; .github/workflows/ci.yml.

- [x] Replay runtime.cfi.transformed-backtrace.glibc.host-context-entry in a fresh native AArch64 root before changing schemas or feature status.
- [x] Verify the typed C++ token/catch, one cleanup, register-call frame, exact active-FDE post-BLR PC, signal observations, cancellation cleanup, malformed rollback diagnostic, and runtime/toolchain bindings.
- [x] Acceptance: the current feature row remains independently checker-valid and its existing bounded artifact is not overwritten or retagged as other runtimes/profiles.

**Slice 1 verification record (2026-12-04, PR #47 fix round):**

- Replayed on `cnb-dgu-1k902sd4f-001.b1819801-a305-4e0d-9d6e-4992722da783-up7@cnb.space`: native AArch64, 65,536-byte pages, .NET SDK 8.0.424, glibc 2.36. The fresh root is `.artifacts/cfi/pr/glibc/host-context-entry-replay-final`, a sibling of the earlier `host-context-entry` evidence root. No ancestor of the new root under `.artifacts/cfi` carries `SHA256SUMS`.
- Baseline and transformed runs both caught the specific C++ type with token `0x4346495f45584331`, one RAII cleanup, register-call attempted and unwound (`attempted=1`, `returned=0`), no normal target return, and nine throw-site frames. The post-BLR return symbol is `0x35fc` in `urp_cfi_invoke_with_registers` (function `0x35b0..0x3620`) and is covered by its active FDE (`0x35b8..0x3620`).
- Both runs observed signal status 42, ten signal frames, `signalFrameObserved=1`, and `signalBoundary=1`. Both reported `cancellationBoundary=1`; the harness sets this only after successful thread create/join, the pthread cleanup handler ran, and the target did not return.
- The malformed `.eh_frame` negative failed during `protected-image-producer` with `UnwindMetadataMalformed` at offset 608 (producer exit 4); `publicationComplete=false`, no Protected or Native Image was published, and the loader was not invoked. The diagnostic reports an `.eh_frame` record length exceeding the bounded input.
- Runtime/toolchain binding is retained in `cpp-runtime-identity.json` (SHA-256 `0e0b47ee275728d9db20f7cff9ae52ddaaf142217a2d67be1d4c9531538d0a0a`) and `glibc-runtime-identity.json` (file SHA-256 `cd922da4a424b4f6e2a8c443352f24e1582112b51e737857c1ed0224e46a3bdd`; embedded identity SHA-256 `039f69d9ca819a4c31ce888f45a13c540430d4fb0fceda52c2bdc76ccefc3b50`). The measured compilers were AArch64 GCC/G++ 12.2.0; libstdc++ and libgcc unwinder identities, hashes, and build IDs are retained. Source, Protected Image, and Native Image SHA-256 values are bound in `cfi-behavior.json`.
- The fresh root's 55-file checksum manifest (SHA-256 `cdcb936a0eb83f9525bdbbef63a2bac0fe41f621bf3edba682cb508190455308`) and 36-file positive-row manifest (SHA-256 `1cf2a13c5a5ed74fe1041811d4b454bda115e751ba2390ce891f05b18ee90c3c`) have no unlisted, missing, or corrupt files. `check-cfi-evidence.py` passed on CNB and on the per-file `scp` copy in this checkout. `check-rehydration-evidence.py` passed on the positive row directory on both hosts.
- The ancestor-root regression was run test-first: before the guard, the runner created `nested/`, the requested root, and build logs beneath an existing manifest root, leaving its checksum manifest unchanged; the regression failed on the changed parent tree. After the guard, `CfiRunnerArtifactRootTests` passed and the runner returned 2 with `CFI artifact root is nested under existing evidence root: <ancestor>` before creating anything. The test snapshots all parent paths and file bytes, including the manifest.
- The parent/child race regression was run test-first with both invocations synchronized after their ancestor scans. Before lifecycle locking, the child wrote `bar/native-build.stdout` after the parent manifest closed, and the parent manifest no longer matched the tree. The runner now takes an exclusive `flock` on an open descriptor for `.artifacts/cfi` before scanning and holds it through execution and manifest closure; the directory descriptor avoids adding a lock file to an evidence tree, and the OS releases the lock on process exit. An exit handler closes the root manifest on ordinary exits after root creation. After the change, both invocations rendezvous at lock acquisition, the child waits until the parent manifest is closed, then gets the ancestor diagnostic; the parent manifest verifies intact. The same-leaf race test also synchronizes at lock acquisition and verifies the winner's manifest closure.
- `python3 tests/test_cfi_evidence.py` passed all 27 tests; `CfiRunnerArtifactRootTests` passed all 4 root and concurrency tests. The AArch64 `.NET` UnwindMetadata and ELF layout filter passed 37/37 tests on CNB in the preceding fix round. Hosted CI run #1038 on that then-current head (`8298d6a`) passed with `protection-and-tls` and `managed-tests` included; it predates the lifecycle-lock changes in this round.
- The requested AArch64 filter rerun for this lifecycle-lock round was initially blocked (CNB gateway disconnects during authentication; local host is x86_64 without `dotnet`) and is now superseded by hosted CI run #1040 on the lock-change head (`f55021f`), which passed including the native CFI evidence step in `protection-and-tls` and the CFI contract tests in `managed-tests`. The row remains registered in `protection-and-tls`, its feature audit remains before `ci-quality-gate`, and the CFI evidence tests remain in `managed-tests`.
- Removed the previous mistakenly nested generated subtree from both the local checkout and CNB at `.artifacts/cfi/pr/glibc/host-context-entry/runtime.cfi.transformed-backtrace.glibc.host-context-entry`: 114 files and 12 directories on each host. This restored the earlier parent root to its original 55-file manifest closure (manifest SHA-256 `03641fbf62536a1dadb4a30fd3f4576e47dbdd2436276c868907bbdf991578b9`). `.artifacts/cfi/current` was absent on both hosts before and after cleanup and replay, and was never targeted. Feature status remains `validated`; no schema or fixture-manifest change was made.

### Slice 2 — Cover actual parser/rewriter rejection families

**Files:** src/UrProtect.Core/UnwindMetadata/UnwindMetadataParser.cs; src/UrProtect.Core/UnwindMetadata/UnwindMetadataRewriter.cs; UnwindMetadataParserTests.cs; UnwindMetadataRewriterTests.cs; tests/test_cfi_evidence.py; scripts/check-cfi-evidence.py.

- [ ] Add test-first regressions for each malformed-family row in the inventory, checking exact diagnostic class, record/effect boundary, and no partial edits/publication.
- [ ] Add a header-count rejection above MaximumHeaderEntries (separate from the existing truncated-table case), a CIE return-register rejection above MaximumRegisterNumber, and a CFI opcode 0x0f rejection in a small record whose declared block length exceeds MaximumInstructionBytes while the actual payload is short; expect `UnwindMetadataMalformed` with “A CFI instruction has truncated or overflowing operands.”
- [ ] Add checksum-refreshed tampering cases so semantic validation, not only SHA mismatch, rejects rewritten row facts.
- [ ] Acceptance: every actual parser/rewriter rejection family has a test, including the MaximumInstructionBytes declared-block rejection with short payload and its stable diagnostic; current same-length, bounded parsing, source-derived map, and atomic layout contracts remain enforced.

### Slice 3 — Qualify musl and Bionic C++ toolchains and unwinders

**Files:** fixtures/runtime-matrix-toolchains.json; bionic compiler-package lock and verifier; scripts/install-runtime-musl-toolchain.sh or a separate locked C++ installer; native/urprotect-runtime Makefile and C++ qualification fixture; .github/workflows/ci.yml; runtime identity checkers.

- [ ] Lock and verify the complete C++ compiler, ABI library, and unwinder files for musl 1.2.4 and Bionic Termux. Do not infer the C++ runtime from C compiler or loader success.
- [ ] Execute baseline C++ typed throw/catch through a register-call frame on each runtime and record exact token, cleanup, runtime library identities, readelf unwind tables, actual status, and streams.
- [ ] Acceptance: the native toolchain and unwinder are independently identified and repeatable in the declared pinned CI cell. No CFI support row is promoted by qualification alone.

### Slice 4 — Complete transformed-backtrace rows

**Files:** scripts/run-cfi-host-context-e2e.sh or a multi-profile/runtime producer; scripts/check-cfi-evidence.py; native C/C++/assembly fixtures; fixtures/manifest.json; tests/test_cfi_evidence.py; .github/workflows/ci.yml.

- [ ] Add the remaining five runtime/profile transformed-backtrace rows after Slice 3 qualification, using the exact CFI core behavior and nearest malformed negative.
- [ ] Separate the core row's evidence fields from signal and cancellation row identities, even when one native harness execution produces more than one observation.
- [ ] Acceptance: all six transformed-backtrace runtime/profile rows independently pass their matching source/product/runtime/unwinder checkers; none borrows the existing glibc result.

Each runtime's signal and cancellation work is an independently mergeable sub-slice covering that runtime's two profiles. Together the sub-slices preserve the six signal rows and six cancellation rows.

### Slice 5a — Complete glibc signal-unwind rows

**Files:** native CFI signal fixture/harness; CFI producer/checker; fixture registry; CFI evidence tests; glibc CI lane.

- [ ] Register and run signal-unwind for glibc / host-context-entry and glibc / outer-execveat.
- [ ] Compare baseline and transformed status, signal frame count, transformed-target frame evidence, streams, and glibc identity. Pair each row with a nearest malformed negative.
- [ ] Acceptance: both glibc signal rows validate independently, or each blocked glibc tuple remains open with the exact runtime/toolchain failure captured.

### Slice 5b — Complete musl signal-unwind rows

**Files:** native CFI signal fixture/harness; CFI producer/checker; fixture registry; CFI evidence tests; musl CI lane.

- [ ] Register and run signal-unwind for musl / host-context-entry and musl / outer-execveat.
- [ ] Compare baseline and transformed status, signal frame count, transformed-target frame evidence, streams, and musl identity. Pair each row with a nearest malformed negative.
- [ ] Acceptance: both musl signal rows validate independently, or each blocked musl tuple remains open with the exact runtime/toolchain failure captured.

### Slice 5c — Complete Bionic signal-unwind rows

**Files:** native CFI signal fixture/harness; CFI producer/checker; fixture registry; CFI evidence tests; Bionic CI lane.

- [ ] Register and run signal-unwind for Bionic / host-context-entry and Bionic / outer-execveat.
- [ ] Compare baseline and transformed status, signal frame count, transformed-target frame evidence, streams, and Bionic identity. Pair each row with a nearest malformed negative.
- [ ] Acceptance: both Bionic signal rows validate independently, or each blocked Bionic tuple remains open with the exact runtime/toolchain failure captured.

### Slice 6a — Complete glibc cancellation-unwind rows

**Files:** native CFI cancellation fixture/harness; CFI producer/checker; fixture registry; CFI evidence tests; glibc CI lane.

- [ ] Register and run cancellation-unwind for glibc / host-context-entry and glibc / outer-execveat.
- [ ] Compare baseline and transformed pthread-cancellation result, cleanup count, target-return state, stream/status, and loaded glibc unwinder identity. Do not substitute typed C++ exception success.
- [ ] Acceptance: both glibc cancellation rows validate independently, or each blocked glibc tuple remains open with exact first-failure evidence.

### Slice 6b — Complete musl cancellation-unwind rows

**Files:** native CFI cancellation fixture/harness; CFI producer/checker; fixture registry; CFI evidence tests; musl CI lane.

- [ ] Register and run cancellation-unwind for musl / host-context-entry and musl / outer-execveat.
- [ ] Compare baseline and transformed pthread-cancellation result, cleanup count, target-return state, stream/status, and loaded musl unwinder identity. Do not substitute typed C++ exception success.
- [ ] Acceptance: both musl cancellation rows validate independently, or each blocked musl tuple remains open with exact first-failure evidence.

### Slice 6c — Complete Bionic cancellation-unwind rows

**Files:** native CFI cancellation fixture/harness; CFI producer/checker; fixture registry; CFI evidence tests; Bionic CI lane.

- [ ] Register and run cancellation-unwind for Bionic / host-context-entry and Bionic / outer-execveat.
- [ ] Compare baseline and transformed pthread-cancellation result, cleanup count, target-return state, stream/status, and loaded Bionic unwinder identity. Do not substitute typed C++ exception success.
- [ ] Acceptance: both Bionic cancellation rows validate independently, or each blocked Bionic tuple remains open with exact first-failure evidence.

## Plan Acceptance

- [ ] All 18 runtime/profile/behavior rows have exact independent evidence and row-specific checker acceptance.
- [ ] Each row has a matched nearest malformed CFI rollback negative; every malformed-family category in this plan is represented by a focused regression.
- [ ] End state: 18 validated, 0 ruled inapplicable, 0 remaining. Any scope reduction must be presented to the user as PROPOSED; until ratified, the affected rows remain open.
- [ ] Keep parent.cfi-unwind-tuples open until the full matrix and exact-runtime toolchain/unwinder evidence are complete.

