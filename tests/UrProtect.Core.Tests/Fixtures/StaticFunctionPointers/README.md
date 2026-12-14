# Static function-pointer owner fixture

`liburp-static-function-pointer.so` is a synthetic AArch64 DSO used by managed
owner and rehydration tests. The checked-in image deliberately has an
unselected indirect call in `urp_observer` and places `.gnu.hash` metadata in a
`PF_X` load alongside `.text`; it is not itself a production closed-entry
positive.

The test-only positive variant removes the observer BLR and the selected
entry's frame-pointer alias. It also moves the program-header table to an
appended bounded file range, splits the read-only metadata prefix from the
executable `.text` range, and preserves the original `PT_GNU_STACK` and
`PT_GNU_RELRO` entries. These edits keep section, symbol, and relocation
offsets fixed while making the synthetic load permissions explicit. The
variant is test input only; it does not establish native runtime compatibility
or broaden production owner support.

`urp_entry` forms the `urp_static_callback` address with ADRP/ADD, spills it
through an SP-relative slot at `[SP,#40]`, reloads it, and calls through BLR.
The shared closed-entry review helper NOPs that BLR to isolate other cases.
`StackSpilledStaticTargetCannotHideLocalCalleeStackWrite` restores it, verifies
the benign callback path, then changes the local callback body to overwrite
`[SP,#8]`, where `urp_entry` saved its caller's X30. This fixture regression
checks that the source-bound owner route resolves the stack-spilled target and
applies its bounded local call effect.
