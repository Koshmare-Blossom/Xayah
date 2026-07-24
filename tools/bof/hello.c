/*
 * Minimal x64 BOF for Xayah inline-execute testing.
 * Entry: go
 * Build: make -C tools/bof
 */
#define CALLBACK_OUTPUT 0x0

__declspec(dllimport) void BeaconPrintf(int type, char *fmt, ...);

void go(char *args, int alen)
{
    (void)args;
    (void)alen;
    BeaconPrintf(CALLBACK_OUTPUT, "Xayah BOF: hello from inline-execute\n");
}
