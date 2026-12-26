; Entry.asm: PIC entry jumps to SpawnEntry (spawn technique export)

extern SpawnEntry

global Start

section .text$A
Start:
    jmp     SpawnEntry