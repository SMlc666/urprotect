.text
.hidden personality_v0
.type personality_v0,%function
personality_v0:
    ret
.size personality_v0, .-personality_v0

.global selected_throw
.type selected_throw,%function
selected_throw:
.cfi_startproc
.cfi_personality 0x9b, personality_v0
.cfi_def_cfa sp, 0
    nop
    ret
.cfi_endproc
.size selected_throw, .-selected_throw
