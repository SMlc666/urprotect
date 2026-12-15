.section .text
.balign 4
.global main
.type main, %function
main:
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
    ret
.Lcase1:
    b guard_tail_target
.size main, .-main

.balign 4
.type guard_tail_target, %function
guard_tail_target:
    mov w0, #1
    ret
.size guard_tail_target, .-guard_tail_target

.balign 4
.type guard_noreturn, %function
guard_noreturn:
    b guard_noreturn
.size guard_noreturn, .-guard_noreturn

.section .rodata
.balign 2
.global guard_reentry_table
.hidden guard_reentry_table
.type guard_reentry_table, %object
guard_reentry_table:
    .hword ((.Lcase0 - .Ltarget_base) >> 2)
    .hword ((.Lcase1 - .Ltarget_base) >> 2)
.size guard_reentry_table, .-guard_reentry_table

.section .data
.balign 8
.global guard_reentry_target_pointer
.hidden guard_reentry_target_pointer
.type guard_reentry_target_pointer, %object
guard_reentry_target_pointer:
    .xword .Lcase0
.size guard_reentry_target_pointer, .-guard_reentry_target_pointer

.global guard_imported_object
.type guard_imported_object, %object
guard_imported_object:
    .xword 0
.size guard_imported_object, .-guard_imported_object

.section .text
.balign 4
.type unused_import_reader, %function
unused_import_reader:
    adrp x9, :got:guard_imported_object
    ldr x0, [x9, :got_lo12:guard_imported_object]
    ret
.size unused_import_reader, .-unused_import_reader
