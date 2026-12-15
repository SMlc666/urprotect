# Jump-table guard re-entry fixture

`no-return-fallthrough.so` exercises the signed 16-bit, scale-4 jump-table
resolver. Its `main` uses `CMP`/`B.LS`; the out-of-range fallthrough calls the
bounded `guard_noreturn` function, whose exact local `STT_FUNC` body loops
without returning. A second conditional branch enters that same terminal path
inside the guarded interval. The in-range cases return through an exact
stack-saved X30 restore, and one case calls a local returning helper before the
restore. The managed workflow regression checks analysis and Protected Image
publication, including source revalidation. A bounded hidden object symbol
retains the exact table range in section-linked relocation evidence. The
fixture is test input and does not establish runtime support.

Rebuild the retained ELF with the AArch64 binutils:

```sh
aarch64-linux-gnu-as -o /tmp/no-return-fallthrough.o \
  tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/no-return-fallthrough.S
aarch64-linux-gnu-ld -shared --build-id=none --no-undefined --eh-frame-hdr \
  -z now --emit-relocs /tmp/no-return-fallthrough.o \
  -o tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/no-return-fallthrough.so
```
