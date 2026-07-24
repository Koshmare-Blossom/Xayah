CC := x86_64-w64-mingw32-gcc
CFLAGS := -c -Os -fno-asynchronous-unwind-tables -w

.PHONY: all clean

all: hello.x64.o

hello.x64.o: hello.c
	$(CC) $(CFLAGS) -o $@ $<
	@echo "[+] $@"
	@x86_64-w64-mingw32-nm $@ | grep -E ' (T|U) '

clean:
	rm -f *.o
