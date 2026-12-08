#include <stdlib.h>

__attribute__((noinline, noreturn)) static void terminal_exit(int status) {
    exit(status);
}

__attribute__((noinline, noreturn, visibility("default"))) void selected_noreturn(int status) {
    terminal_exit(status);
}

__asm__(
    ".text\n"
    ".global selected_unknown\n"
    ".type selected_unknown, %function\n"
    "selected_unknown:\n"
    "bl puts\n"
    ".size selected_unknown, .-selected_unknown\n"
    ".global selected_fde_noreturn\n"
    ".type selected_fde_noreturn, %function\n"
    "selected_fde_noreturn:\n"
    ".cfi_startproc\n"
    "bl .Lterminal_without_symbol\n"
    ".cfi_endproc\n"
    ".size selected_fde_noreturn, .-selected_fde_noreturn\n"
    ".Lterminal_without_symbol:\n"
    ".cfi_startproc\n"
    "mov w0, #0\n"
    "bl exit\n"
    ".cfi_endproc\n");
