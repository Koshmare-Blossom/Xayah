/*
 * Dev-only loader: read shellcode file, RX map, call entry.
 * Not for production; validates agent PIC in a Windows lab VM.
 */
#include <windows.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    HANDLE h;
    DWORD  sz, rd;
    PVOID  mem;
    DWORD  old;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <shellcode.bin>\n", argv[0]);
        return 1;
    }
    h = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "open failed\n");
        return 1;
    }
    sz = GetFileSize(h, NULL);
    if (sz == 0 || sz == INVALID_FILE_SIZE) {
        CloseHandle(h);
        return 1;
    }
    mem = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        CloseHandle(h);
        return 1;
    }
    if (!ReadFile(h, mem, sz, &rd, NULL) || rd != sz) {
        VirtualFree(mem, 0, MEM_RELEASE);
        CloseHandle(h);
        return 1;
    }
    CloseHandle(h);
    if (!VirtualProtect(mem, sz, PAGE_EXECUTE_READ, &old)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return 1;
    }
    ((void (*)(void))mem)();
    return 0;
}