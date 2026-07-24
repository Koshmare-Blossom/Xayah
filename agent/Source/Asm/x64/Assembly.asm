; Assembly.asm: Entrée shellcode x64 + helpers RIP
;
; Placé en section .text$A (premier bloc du shellcode).
; Main() est le vrai point d'entrée C.

extern Main

global Start
global GetRIP
global GetRIPC

section .text$A
Start:
    push    rsi
    mov     rsi, rsp
    and     rsp, 0FFFFFFFFFFFFFFF0h   ; alignement 16 octets
    sub     rsp, 020h                 ; shadow space Windows x64 ABI
    call    Main
    mov     rsp, rsi
    pop     rsi
    ret

; ---- Section de padding / pointeur d'instance ----
; Placée en .text$C pour que GetRIPC() + offset pointe dessus.
section .text$C
GetRIPC:
    call    _retptrC
_retptrC:
    pop     rax
    sub     rax, 5
    ret

; ---- Helper GetRIP (utilisé par les macros SYMBOL / STRING) ----
section .text$F
GetRIP:
    call    _retptr
_retptr:
    pop     rax
    sub     rax, 5
    ret
