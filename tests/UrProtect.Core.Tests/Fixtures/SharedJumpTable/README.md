# Multi-consumer signed-relative jump-table fixture

`liburp-shared-jump-table-multi-consumer.so` keeps the selected `urp_entry`
table read and adds two unselected functions. `urp_observer` has two distinct
adjacent ADRP/ADD/LDRSW reads of the same table; `urp_observer_two` has one.
The second function is retained as a local ELF function symbol. The managed
tests inspect these source functions and do not execute them.

The linked AArch64 ELF is checked in so the managed suite does not need a
cross-toolchain. To rebuild it with the repository's AArch64 binutils:

```sh
aarch64-linux-gnu-as -o /tmp/shared-jump-table-multi-consumer.o \
  tests/UrProtect.Core.Tests/Fixtures/SharedJumpTable/multi-consumer.S
aarch64-linux-gnu-ld -shared --build-id=none --no-undefined --eh-frame-hdr \
  -z now --emit-relocs /tmp/shared-jump-table-multi-consumer.o \
  -o tests/UrProtect.Core.Tests/Fixtures/SharedJumpTable/liburp-shared-jump-table-multi-consumer.so
```

The snapshot retains all eight selected and unselected owner-reference rows,
below the existing 1,024-row limit. The fixture does not claim complete owner
inventory or private ownership.
