.section .text
.balign 4
.global main
.type main, %function
main:
    stp x29, x30, [sp, #-16]!
    adrp x9, guard_reentry_table
    add x9, x9, :lo12:guard_reentry_table
    cmp w1, #0
    b.ne .Lout_of_range
    cmp w0, #1
    b.ls .Lload
.Lout_of_range:
    bl guard_noreturn
.Lload:
    ldrh w10, [x9, w0, uxtw #1]
    adr x11, .Ltarget_base
    add x10, x11, w10, sxth #2
    br x10
.Ltarget_base:
.Lcase0:
    mov w0, #0
    bl guard_returning
    b .Lreturn
.Lcase1:
    mov w0, #1
.Lreturn:
    ldp x29, x30, [sp], #16
    ret
.size main, .-main

.balign 4
.type guard_noreturn, %function
guard_noreturn:
    b guard_noreturn
.size guard_noreturn, .-guard_noreturn

.balign 4
.type guard_returning, %function
guard_returning:
    ret
.size guard_returning, .-guard_returning

.section .rodata
.balign 2
.global guard_reentry_table
.hidden guard_reentry_table
.type guard_reentry_table, %object
guard_reentry_table:
    .hword ((.Lcase0 - .Ltarget_base) >> 2)
    .hword ((.Lcase1 - .Ltarget_base) >> 2)
.size guard_reentry_table, .-guard_reentry_table
