; Assembly.asm: x64 shellcode entry + RIP helpers
;
; Lives in .text$A (first block of the shellcode).
; Main() is the real C entry point.

extern Main

global Start
global GetRIP
global GetRIPC

section .text$A
Start:
    push    rsi
    mov     rsi, rsp
    and     rsp, 0FFFFFFFFFFFFFFF0h   ; 16-byte stack alignment
    sub     rsp, 020h                 ; Windows x64 ABI shadow space
    call    Main
    mov     rsp, rsi
    pop     rsi
    ret

; ---- Padding / instance pointer section ----
; Placed in .text$C so GetRIPC() + offset can address it.
section .text$C
GetRIPC:
    call    _retptrC
_retptrC:
    pop     rax
    sub     rax, 5
    ret

; ---- GetRIP helper (used by SYMBOL / STRING macros) ----
section .text$F
GetRIP:
    call    _retptr
_retptr:
    pop     rax
    sub     rax, 5
    ret
