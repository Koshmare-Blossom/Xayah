CC := x86_64-w64-mingw32-gcc
CFLAGS := -O2 -s -mconsole

.PHONY: all clean

all:
	@mkdir -p Bin
	$(CC) $(CFLAGS) -o Bin/testloader.exe Source/Main.c
	@echo "[+] Bin/testloader.exe"

clean:
	rm -rf Bin