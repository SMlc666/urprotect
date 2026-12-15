.section .text
.p2align 2
.globl urp_entry
.type urp_entry, %function
urp_entry:
    stp x29, x30, [sp, #-16]!
    adrp x1, :got:getpid
    mov x2, x1
    mov x1, xzr
    mov x0, xzr
    ldr x9, [x2, :got_lo12:getpid]
    blr x9
    ldp x29, x30, [sp], #16
    b guard_tail_target
.size urp_entry, .-urp_entry

.p2align 2
.globl guard_tail_target
.hidden guard_tail_target
.type guard_tail_target, %function
guard_tail_target:
    mov w0, #0
    ret
.size guard_tail_target, .-guard_tail_target
