# ============================================================
# Makefile: Xayah agent (Windows x64/x86 shellcode)
# Dependencies: x86_64-w64-mingw32-gcc, nasm, python3 pefile
# ============================================================

PROJECT     := Xayah

CCX64       := x86_64-w64-mingw32-gcc
CCX86       := i686-w64-mingw32-gcc

# Flags: PIC, no-stdlib, size optimisation
CFLAGS      := -Os -fno-asynchronous-unwind-tables -nostdlib
CFLAGS      += -fno-ident -fpack-struct=8 -falign-functions=1
CFLAGS      += -s -ffunction-sections -falign-jumps=1 -w
CFLAGS      += -falign-labels=1 -fPIC
# -fno-builtin prevents GCC from inserting CRT calls (strlen, memcpy, ...)
CFLAGS      += -fno-builtin
CFLAGS      += -Wl,-TScripts/Linker.ld
CFLAGS      += -Wl,-s,--no-seh,--enable-stdcall-fixup

INCLUDES    := -IInclude
SOURCES     := Source/Main.c \
               Source/Xayah.c \
               Source/Win32.c \
               Source/Package.c \
               Source/Transport.c \
               Source/Tasks.c \
               Source/Memory.c \
               Source/Crypt.c \
               Source/Syscall.c \
               Source/Sleep.c \
               Source/Spoof.c \
               Source/Bypass.c \
               Source/Evasion.c \
               Source/ScoffLdr.c \
               Source/Inject.c

SOURCES_DBG := $(SOURCES) Source/Debug.c

BIN_DIR     := Bin

EXE_X64     := $(BIN_DIR)/$(PROJECT).x64.exe
BIN_X64     := $(BIN_DIR)/$(PROJECT).x64.bin
EXE_X86     := $(BIN_DIR)/$(PROJECT).x86.exe
BIN_X86     := $(BIN_DIR)/$(PROJECT).x86.bin
ASM_OBJ_X64     := $(BIN_DIR)/asm.x64.o
ASM_OBJ_SYS_X64 := $(BIN_DIR)/syscall.x64.o
ASM_OBJ_SPOOF_X64 := $(BIN_DIR)/spoof.x64.o
ASM_OBJ_X86     := $(BIN_DIR)/asm.x86.o

.PHONY: all x64 x86 hashes strings clean

all: hashes strings x64

# ---- Auto-generate API hash constants ----
hashes: Include/Hashes.h

Include/Hashes.h: Scripts/hashstring.py
	@echo "[*] Generating API hashes..."
	@python3 Scripts/hashstring.py --gen-header > $@
	@echo "[+] Include/Hashes.h updated"

# ---- Generate encrypted string table (new random key every build) ----
strings: Include/Strings.h

Include/Strings.h: Scripts/crypt.py
	@echo "[*] Encrypting strings (random XOR key per build)..."
	@python3 Scripts/crypt.py --gen-header > $@
	@echo "[+] Include/Strings.h updated"

# ---- x64 target ----
x64: hashes strings $(BIN_DIR)
	@echo "[*] Compiling x64..."
	@nasm -f win64 Source/Asm/x64/Assembly.asm -o $(ASM_OBJ_X64)
	@nasm -f win64 Source/Asm/x64/Syscall.asm  -o $(ASM_OBJ_SYS_X64)
	@nasm -f win64 Source/Asm/x64/Spoof.asm    -o $(ASM_OBJ_SPOOF_X64)
	@$(CCX64) $(SOURCES) $(ASM_OBJ_X64) $(ASM_OBJ_SYS_X64) $(ASM_OBJ_SPOOF_X64) -o $(EXE_X64) \
	    $(CFLAGS) $(INCLUDES) -masm=intel
	@echo "[*] Extracting shellcode: $(BIN_X64)"
	@python3 Scripts/extract.py -f $(EXE_X64) -o $(BIN_X64)
	@rm -f $(ASM_OBJ_X64) $(ASM_OBJ_SYS_X64) $(ASM_OBJ_SPOOF_X64)
	@echo "[+] x64 done -> $(BIN_X64) + $(EXE_X64)"

# ---- debug x64 target (logs to C:\Users\Public\xayah_dbg.txt) ----
# Outputs SEPARATE files so they do not overwrite the release artefacts
BIN_X64_DBG := $(BIN_DIR)/$(PROJECT).x64.dbg.bin
EXE_X64_DBG := $(BIN_DIR)/$(PROJECT).x64.dbg.exe

debug: hashes strings $(BIN_DIR)
	@echo "[*] Compiling x64 DEBUG (logs -> C:\\Users\\Public\\xayah_dbg.txt)..."
	@nasm -f win64 Source/Asm/x64/Assembly.asm -o $(ASM_OBJ_X64)
	@nasm -f win64 Source/Asm/x64/Syscall.asm  -o $(ASM_OBJ_SYS_X64)
	@nasm -f win64 Source/Asm/x64/Spoof.asm    -o $(ASM_OBJ_SPOOF_X64)
	@$(CCX64) $(SOURCES_DBG) $(ASM_OBJ_X64) $(ASM_OBJ_SYS_X64) $(ASM_OBJ_SPOOF_X64) -o $(EXE_X64_DBG) \
	    $(CFLAGS) $(INCLUDES) -masm=intel -DXAYAH_DEBUG
	@echo "[*] Extracting debug shellcode: $(BIN_X64_DBG)"
	@python3 Scripts/extract.py -f $(EXE_X64_DBG) -o $(BIN_X64_DBG)
	@rm -f $(ASM_OBJ_X64) $(ASM_OBJ_SYS_X64) $(ASM_OBJ_SPOOF_X64)
	@echo "[+] debug done -> $(BIN_X64_DBG) + $(EXE_X64_DBG)"

# ---- x86 target (optional) ----
x86: hashes strings $(BIN_DIR)
	@echo "[*] Compiling x86..."
	@nasm -f win32 Source/Asm/x86/Assembly.asm -o $(ASM_OBJ_X86)
	@$(CCX86) $(SOURCES) $(ASM_OBJ_X86) -o $(EXE_X86) \
	    $(CFLAGS) $(INCLUDES) -masm=intel
	@echo "[*] Extracting shellcode: $(BIN_X86)"
	@python3 Scripts/extract.py -f $(EXE_X86) -o $(BIN_X86)
	@rm -f $(ASM_OBJ_X86)
	@echo "[+] x86 done -> $(BIN_X86) + $(EXE_X86)"

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

clean:
	@rm -rf $(BIN_DIR) Include/Strings.h
	@echo "[+] Cleaned"
