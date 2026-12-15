# Dynamic-import indirect-call fixture

`liburp-glob-dat-indirect.so` is built from
`native/urprotect-runtime/host_context_dynamic_import_fixture.S` by the
`dynamic-import-fixture` Make target. The fixture is a bounded AArch64 shared
object with an undefined global `getpid` `STT_NOTYPE` dynsym row, one non-PLT
`R_AARCH64_GLOB_DAT` GOT owner, and an `ADRP`/page-alias/independent-clobber/
`LDR`/`BLR` sequence. The clobber deliberately overwrites the original ADRP
register after its page value has been copied, exercising reaching-definition
validation rather than just a listed-producer check.
It has no GNU symbol-version table or version-need records, so versioned import
acceptance is not inferred from this fixture.

The checked-in DSO has ELF `e_entry == 0`. Closed-entry inventory treats
`e_entry` as a control-flow root for executable ELF kinds; the dynamic loader
does not enter a shared object through that header field. Its defined function
symbols, lifecycle arrays, relocation resolvers, direct routes, and computed
transfers remain independently inventoried. This fixture exercises the
`urp_entry` symbol route and its source-bound `GLOB_DAT` owner, not a process
entry point.

`liburp-glob-dat-indirect-tail.so` is a focused sibling: its selected
`urp_entry` loads undefined `getpid` through one `R_AARCH64_GLOB_DAT`, performs
`BLR`, then has an out-of-range `Branch26` tail transfer to a separate,
source-owned function symbol. It contains no `R_AARCH64_RELATIVE` row. The
managed rehydration regression requires both `outer-execveat` and
`host-context-entry` profiles to independently revalidate the indirect-call
owner and external tail fixup. This fixture is static analysis evidence; it
does not add a runtime result or support claim.

The retained DSO is SHA-256
`439ff38ff45f0aaffa27d234882ec3d8db0fdcbda70c9cfb6b6dfd016a259822`.
The regression asserts exactly one `R_AARCH64_GLOB_DAT` row and no
`R_AARCH64_RELATIVE` rows.

Rebuild on AArch64 with:

```sh
make -C native/urprotect-runtime dynamic-import-fixture
```

For a cross-build, pass the matching AArch64 assembler and linker as `AS` and
`LD`. The checked-in bytes are consumed by the managed producer/snapshot/
Protected Image/rehydration integration test; native runtime compatibility is
not promoted by that managed test.

Rebuild the indirect-call-plus-tail fixture with:

```sh
aarch64-linux-gnu-as -o /tmp/liburp-glob-dat-indirect-tail.o \
  tests/UrProtect.Core.Tests/Fixtures/DynamicImports/liburp-glob-dat-indirect-tail.S
aarch64-linux-gnu-ld -shared --build-id=none --hash-style=gnu -z now \
  --unresolved-symbols=ignore-all /tmp/liburp-glob-dat-indirect-tail.o \
  -o tests/UrProtect.Core.Tests/Fixtures/DynamicImports/liburp-glob-dat-indirect-tail.so
```
