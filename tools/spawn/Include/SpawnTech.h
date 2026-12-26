#ifndef XAYAH_SPAWN_TECH_H
#define XAYAH_SPAWN_TECH_H

#include <windows.h>
#include <winternl.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

#ifndef InitializeObjectAttributes
#define InitializeObjectAttributes(p, n, a, r, s) { \
    (p)->Length = sizeof(OBJECT_ATTRIBUTES); \
    (p)->RootDirectory = (r); \
    (p)->Attributes = (a); \
    (p)->ObjectName = (n); \
    (p)->SecurityDescriptor = (s); \
    (p)->SecurityQualityOfService = NULL; \
}
#endif

#ifndef PROCESS_ALL_ACCESS
#define PROCESS_ALL_ACCESS 0x001FFFFF
#endif
#ifndef THREAD_ALL_ACCESS
#define THREAD_ALL_ACCESS 0x001FFFFF
#endif

#define XAYAH_CB_GOOD  0x90
#define XAYAH_CB_INFO  0x91
#define XAYAH_CB_ERROR 0x92

typedef struct _XINJECT_API {
    NTSTATUS (NTAPI *NtOpenProcess)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
    NTSTATUS (NTAPI *NtClose)(HANDLE);
    NTSTATUS (NTAPI *NtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    NTSTATUS (NTAPI *NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    NTSTATUS (NTAPI *NtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
    NTSTATUS (NTAPI *NtCreateThreadEx)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    NTSTATUS (NTAPI *NtFreeVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG);
    VOID (*TransmitPrintf)(INT Type, PCHAR Format, ...);
} XINJECT_API;

typedef struct _XSPAWN_API {
    XINJECT_API Inject;
    BOOL (WINAPI *CreateProcessA)(
        LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
        BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION
    );
    DWORD (WINAPI *ResumeThread)(HANDLE);
} XSPAWN_API;

DWORD SpawnEntry(
    XSPAWN_API *Api,
    char *SpawnTo,
    DWORD SpawnToLen,
    BOOL x64,
    PVOID Payload,
    SIZE_T Size,
    UINT64 Offset,
    PVOID Argv,
    SIZE_T Argc,
    DWORD Flags
);

#endif