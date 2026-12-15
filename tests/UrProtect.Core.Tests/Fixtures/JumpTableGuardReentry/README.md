# Jump-table guard re-entry fixture

`no-return-fallthrough.so` exercises the signed 16-bit, scale-4 jump-table
resolver. Its `main` uses `CMP`/`B.LS`; the out-of-range fallthrough calls the
bounded `guard_noreturn` function, whose exact local `STT_FUNC` body loops
without returning. A second conditional branch enters that same terminal path
inside the guarded interval. The in-range cases return through the original
X30 value. The managed workflow regression checks analysis and Protected Image
publication, including source revalidation. A bounded hidden object symbol
retains the exact table range in section-linked relocation evidence. The
fixture is test input and does not establish runtime support. The retained
linked ELF SHA-256 is
`d6b0bcf32636b66ae5db42f4a686114ee94569cf69f2f18eccce849a756d90f9`.

Rebuild the retained ELF with the AArch64 binutils:

```sh
aarch64-linux-gnu-as -o /tmp/no-return-fallthrough.o \
  tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/no-return-fallthrough.S
aarch64-linux-gnu-ld -shared --build-id=none --no-undefined --eh-frame-hdr \
  -z now --emit-relocs /tmp/no-return-fallthrough.o \
  -o tests/UrProtect.Core.Tests/Fixtures/JumpTableGuardReentry/no-return-fallthrough.so
```
