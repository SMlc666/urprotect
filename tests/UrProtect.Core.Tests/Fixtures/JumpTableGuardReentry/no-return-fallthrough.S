.section .text
.balign 4
.global main
.type main, %function
main:
    adrp x9, .Ltable
    add x9, x9, :lo12:.Ltable
    cmp w0, #1
    b.ls .Lload
    bl guard_noreturn
.Lload:
    ldrh w10, [x9, w0, uxtw #1]
    adr x11, .Ltarget_base
    add x10, x11, w10, sxth #2
    br x10
.Ltarget_base:
.Lcase0:
    mov w0, #0
    ret
.Lcase1:
    mov w0, #1
    ret
.size main, .-main

.balign 4
.type guard_noreturn, %function
guard_noreturn:
    b guard_noreturn
.size guard_noreturn, .-guard_noreturn

.section .rodata
.balign 2
.Ltable:
    .hword ((.Lcase0 - .Ltarget_base) >> 2)
    .hword ((.Lcase1 - .Ltarget_base) >> 2)
