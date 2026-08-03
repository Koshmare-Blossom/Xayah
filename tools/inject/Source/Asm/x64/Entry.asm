; Entry.asm: PIC entry jumps to InjectEntry (technique export)

extern InjectEntry

global Start

section .text$A
Start:
    jmp     InjectEntry
