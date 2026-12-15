.text
.align 2

.macro URP_EXTERNAL_DISPATCH symbol
.global \symbol
.type \symbol, %function
\symbol:
    cbz w3, .Ltail_\symbol
    // The test passes the desired bounded index in launch_args.argc.
    ldr w0, [x1, #8]
    cmp w0, #3
    bhi .Ldefault_\symbol
    adrp x9, :got:urp_external_jump_table
    ldr x9, [x9, :got_lo12:urp_external_jump_table]
    ldrsw x2, [x9, w0, uxtw #2]
    add x1, x9, x2
    br x1
.Ldefault_\symbol:
    mov w0, #-1
    ret
.Ltail_\symbol:
    b .Lguard_tail_target
.size \symbol, .-\symbol
.endm

URP_EXTERNAL_DISPATCH urp_entry
URP_EXTERNAL_DISPATCH urp_observer

.p2align 2
.ifdef URP_TAIL_SYMBOL
.global guard_tail_target
.else
.local guard_tail_target
.endif
.type guard_tail_target, %function
guard_tail_target:
.Lguard_tail_target:
.cfi_startproc
    .cfi_def_cfa sp, 0
    mov w0, #-9
    ret
.cfi_endproc
.size guard_tail_target, .-guard_tail_target

.extern urp_external_jump_table
.type urp_external_jump_table, %object
.size urp_external_jump_table, 16
