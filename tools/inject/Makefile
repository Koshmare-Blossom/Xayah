# Build Xayah inject technique PIC (shellcode-load inject bin)
CC      := x86_64-w64-mingw32-gcc
CFLAGS  := -Os -fno-asynchronous-unwind-tables -nostdlib
CFLAGS  += -fno-ident -fpack-struct=8 -falign-functions=1
CFLAGS  += -s -ffunction-sections -falign-jumps=1 -w
CFLAGS  += -falign-labels=1 -fPIC -fno-builtin
CFLAGS  += -Wl,-TScripts/Linker.ld
CFLAGS  += -Wl,-s,--no-seh,--enable-stdcall-fixup

BIN_DIR := Bin
EXE     := $(BIN_DIR)/Inject.x64.exe
BIN     := $(BIN_DIR)/Inject.x64.bin
ASM_OBJ := $(BIN_DIR)/entry.x64.o

.PHONY: all clean

all: $(BIN)

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

$(BIN): $(BIN_DIR)
	@nasm -f win64 Source/Asm/x64/Entry.asm -o $(ASM_OBJ)
	@$(CC) Source/Main.c $(ASM_OBJ) -o $(EXE) $(CFLAGS) -IInclude -masm=intel
	@python3 Scripts/extract.py -f $(EXE) -o $(BIN)
	@rm -f $(ASM_OBJ)
	@echo "[+] $(BIN)"

clean:
	@rm -rf $(BIN_DIR)
