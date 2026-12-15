# Jump-table guard re-entry fixture

`no-return-fallthrough.so` exercises the signed 16-bit, scale-4 jump-table
resolver. Its `main` uses `CMP`/`B.LS`; the out-of-range fallthrough calls the
bounded `guard_noreturn` function, whose exact local `STT_FUNC` body loops
without returning. A second conditional branch enters that same terminal path
inside the guarded interval. The in-range cases return through the original
X30 value, with one case using a sibling-function tail branch. The selected
function's Protected Image rehydration also reanalyzes in the presence of both
an `R_AARCH64_RELATIVE` row and an unrelated `R_AARCH64_GLOB_DAT` row; the
tail branch exercises `Branch26` owner revalidation. The unselected
`unused_import_reader` function supplies the GOT reference for that GLOB_DAT
row. The managed regressions cover publication, source revalidation, and
rejection after the source-proved no-return loop is changed to `RET`. A bounded
hidden object symbol retains the exact table range in section-linked
relocation evidence. The fixture is test input and does not establish runtime
support. The retained linked ELF SHA-256 is
`1abcc003ec3ae68b7d42024bbb227c337bd1f6a042f9b84fbc87131145e4d132`.

Rebuild the retained ELF with the AArch64 binutils:

```sh
aarch64-linux-gnu-as -o /tmp/no-return-fallthrough.o \
  tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/no-return-fallthrough.S
aarch64-linux-gnu-ld -shared --build-id=none --no-undefined --eh-frame-hdr \
  -z now --emit-relocs /tmp/no-return-fallthrough.o \
  -o tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/no-return-fallthrough.so
```
