#ifndef XAYAH_NATIVE_H
#define XAYAH_NATIVE_H

#include <windows.h>
#include <winternl.h>
#include <stdarg.h>

/* ------------------------------------------------------------------ */
/* NT types not exposed by standard MinGW headers                      */
/* ------------------------------------------------------------------ */

/* Extended LDR_DATA_TABLE_ENTRY (additional fields) */
typedef struct _LDR_DATA_TABLE_ENTRY_EX {
    LIST_ENTRY  InLoadOrderLinks;
    LIST_ENTRY  InMemoryOrderLinks;
    LIST_ENTRY  InInitializationOrderLinks;
    PVOID       DllBase;
    PVOID       EntryPoint;
    ULONG       SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    ULONG       Flags;
    SHORT       LoadCount;
    SHORT       TlsIndex;
    HANDLE      SectionHandle;
    ULONG       CheckSum;
    ULONG       TimeDateStamp;
} LDR_DATA_TABLE_ENTRY_EX, *PLDR_DATA_TABLE_ENTRY_EX;

/* ------------------------------------------------------------------ */
/* NT status codes                                                     */
/* ------------------------------------------------------------------ */

#ifndef NT_SUCCESS
#define NT_SUCCESS( s )  ( ( (NTSTATUS)(s) ) >= 0 )
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS   ( (NTSTATUS)0x00000000L )
#endif

/* ------------------------------------------------------------------ */
/* Explicit typedefs for NT functions not declared in MinGW            */
/* Required for WIN32_FUNC on these functions                          */
/* ------------------------------------------------------------------ */

/* ntdll: memory management */
typedef NTSTATUS (NTAPI *FN_NtProtectVirtualMemory)(
    HANDLE   ProcessHandle,
    PVOID   *BaseAddress,
    PSIZE_T  RegionSize,
    ULONG    NewProtect,
    PULONG   OldProtect
);

typedef PVOID (NTAPI *FN_RtlAllocateHeap)(
    PVOID HeapHandle,
    ULONG Flags,
    SIZE_T Size
);

typedef PVOID (NTAPI *FN_RtlReAllocateHeap)(
    PVOID HeapHandle,
    ULONG Flags,
    PVOID BaseAddress,
    SIZE_T Size
);

typedef BOOLEAN (NTAPI *FN_RtlFreeHeap)(
    PVOID HeapHandle,
    ULONG Flags,
    PVOID BaseAddress
);

/* ntdll: OS version */
typedef NTSTATUS (NTAPI *FN_RtlGetVersion)(
    PRTL_OSVERSIONINFOW lpVersionInformation
);

/* ntdll: loader */
typedef NTSTATUS (NTAPI *FN_LdrLoadDll)(
    PWCHAR          PathToFile,
    ULONG          *Flags,
    PUNICODE_STRING ModuleFileName,
    PVOID          *ModuleHandle
);

typedef NTSTATUS (NTAPI *FN_LdrGetProcedureAddress)(
    PVOID           ModuleHandle,
    PANSI_STRING    FunctionName,
    WORD            Ordinal,
    PVOID          *FunctionAddress
);

/* ntdll: precise sleep without kernel32 dependency */
typedef NTSTATUS (NTAPI *FN_NtDelayExecution)(
    BOOLEAN        Alertable,
    PLARGE_INTEGER DelayInterval
);

/* ntdll: virtual memory management */
typedef NTSTATUS (NTAPI *FN_NtAllocateVirtualMemory)(
    HANDLE     ProcessHandle,
    PVOID     *BaseAddress,
    ULONG_PTR  ZeroBits,
    PSIZE_T    RegionSize,
    ULONG      AllocationType,
    ULONG      Protect
);

typedef NTSTATUS (NTAPI *FN_NtFreeVirtualMemory)(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T RegionSize,
    ULONG   FreeType
);

typedef NTSTATUS (NTAPI *FN_NtWriteVirtualMemory)(
    HANDLE  ProcessHandle,
    PVOID   BaseAddress,
    PVOID   Buffer,
    SIZE_T  NumberOfBytesToWrite,
    PSIZE_T NumberOfBytesWritten
);

/* ntdll: thread creation */
typedef NTSTATUS (NTAPI *FN_NtCreateThreadEx)(
    PHANDLE     ThreadHandle,
    ACCESS_MASK DesiredAccess,
    PVOID       ObjectAttributes,
    HANDLE      ProcessHandle,
    PVOID       StartRoutine,
    PVOID       Argument,
    ULONG       CreateFlags,
    SIZE_T      ZeroBits,
    SIZE_T      StackSize,
    SIZE_T      MaximumStackSize,
    PVOID       AttributeList
);

/* kernel32: timer wait */
typedef DWORD (WINAPI *FN_WaitForSingleObjectEx)(
    HANDLE hHandle,
    DWORD  dwMilliseconds,
    BOOL   bAlertable
);

/* kernel32: computer name */
typedef BOOL (WINAPI *FN_GetComputerNameExA)(
    COMPUTER_NAME_FORMAT NameType,
    LPSTR                lpBuffer,
    LPDWORD              nSize
);

/* kernel32: module path */
typedef DWORD (WINAPI *FN_GetModuleFileNameA)(
    HMODULE hModule,
    LPSTR   lpFilename,
    DWORD   nSize
);

/* kernel32: memory protection */
typedef BOOL (WINAPI *FN_VirtualProtect)(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flNewProtect,
    PDWORD lpflOldProtect
);

/* kernel32: module handle */
typedef HMODULE (WINAPI *FN_GetModuleHandleA)(
    LPCSTR lpModuleName
);

typedef HMODULE (WINAPI *FN_LoadLibraryA)(
    LPCSTR lpLibFileName
);

typedef FARPROC (WINAPI *FN_GetProcAddress)(
    HMODULE hModule,
    LPCSTR  lpProcName
);

typedef BOOL (WINAPI *FN_FreeLibrary)(
    HMODULE hLibModule
);

/* msvcrt: printf family for Beacon API */
typedef INT (__cdecl *FN_vsnprintf)(
    PCHAR       buffer,
    SIZE_T      count,
    const CHAR *format,
    va_list     argptr
);

/* kernel32: current PID */
typedef DWORD (WINAPI *FN_GetCurrentProcessId)(VOID);

/* kernel32: process / pipe / I-O */
typedef BOOL (WINAPI *FN_CreatePipe)(
    PHANDLE               hReadPipe,
    PHANDLE               hWritePipe,
    LPSECURITY_ATTRIBUTES lpPipeAttributes,
    DWORD                 nSize
);

typedef BOOL (WINAPI *FN_CreateProcessA)(
    LPCSTR                lpApplicationName,
    LPSTR                 lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL                  bInheritHandles,
    DWORD                 dwCreationFlags,
    LPVOID                lpEnvironment,
    LPCSTR                lpCurrentDirectory,
    LPSTARTUPINFOA        lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
);

typedef HANDLE (WINAPI *FN_CreateFileA)(
    LPCSTR                lpFileName,
    DWORD                 dwDesiredAccess,
    DWORD                 dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD                 dwCreationDisposition,
    DWORD                 dwFlagsAndAttributes,
    HANDLE                hTemplateFile
);

typedef BOOL (WINAPI *FN_ReadFile)(
    HANDLE       hFile,
    LPVOID       lpBuffer,
    DWORD        nNumberOfBytesToRead,
    LPDWORD      lpNumberOfBytesRead,
    LPOVERLAPPED lpOverlapped
);

typedef BOOL (WINAPI *FN_CloseHandle)(
    HANDLE hObject
);

typedef DWORD (WINAPI *FN_ResumeThread)(
    HANDLE hThread
);

typedef DWORD (WINAPI *FN_GetCurrentDirectoryA)(
    DWORD  nBufferLength,
    LPSTR  lpBuffer
);

typedef BOOL (WINAPI *FN_SetCurrentDirectoryA)(
    LPCSTR lpPathName
);

typedef HANDLE (WINAPI *FN_FindFirstFileA)(
    LPCSTR            lpFileName,
    LPWIN32_FIND_DATAA lpFindFileData
);

typedef BOOL (WINAPI *FN_FindNextFileA)(
    HANDLE            hFindFile,
    LPWIN32_FIND_DATAA lpFindFileData
);

typedef BOOL (WINAPI *FN_FindClose)(
    HANDLE hFindFile
);

typedef BOOL (WINAPI *FN_PeekNamedPipe)(
    HANDLE  hNamedPipe,
    LPVOID  lpBuffer,
    DWORD   nBufferSize,
    LPDWORD lpBytesRead,
    LPDWORD lpTotalBytesAvail,
    LPDWORD lpBytesLeftThisMessage
);

typedef BOOL (WINAPI *FN_TerminateProcess)(
    HANDLE hProcess,
    UINT   uExitCode
);

/* advapi32: username */
typedef BOOL (WINAPI *FN_GetUserNameA)(
    LPSTR   lpBuffer,
    LPDWORD pcbBuffer
);

/* advapi32: token */
typedef BOOL (WINAPI *FN_GetTokenInformation)(
    HANDLE                  TokenHandle,
    TOKEN_INFORMATION_CLASS TokenInformationClass,
    LPVOID                  TokenInformation,
    DWORD                   TokenInformationLength,
    PDWORD                  ReturnLength
);

/* iphlpapi: network adapters */
typedef ULONG (WINAPI *FN_GetAdaptersInfo)(
    PIP_ADAPTER_INFO AdapterInfo,
    PULONG           SizePointer
);

/* winhttp: session */
typedef HINTERNET (WINAPI *FN_WinHttpOpen)(
    LPCWSTR pszAgentW,
    DWORD   dwAccessType,
    LPCWSTR pszProxyW,
    LPCWSTR pszProxyBypassW,
    DWORD   dwFlags
);

typedef HINTERNET (WINAPI *FN_WinHttpConnect)(
    HINTERNET    hSession,
    LPCWSTR      pswzServerName,
    INTERNET_PORT nServerPort,
    DWORD        dwReserved
);

typedef HINTERNET (WINAPI *FN_WinHttpOpenRequest)(
    HINTERNET hConnect,
    LPCWSTR   pwszVerb,
    LPCWSTR   pwszObjectName,
    LPCWSTR   pwszVersion,
    LPCWSTR   pwszReferrer,
    LPCWSTR  *ppwszAcceptTypes,
    DWORD     dwFlags
);

typedef BOOL (WINAPI *FN_WinHttpSetOption)(
    HINTERNET hInternet,
    DWORD     dwOption,
    LPVOID    lpBuffer,
    DWORD     dwBufferLength
);

typedef BOOL (WINAPI *FN_WinHttpSendRequest)(
    HINTERNET hRequest,
    LPCWSTR   lpszHeaders,
    DWORD     dwHeadersLength,
    LPVOID    lpOptional,
    DWORD     dwOptionalLength,
    DWORD     dwTotalLength,
    DWORD_PTR dwContext
);

typedef BOOL (WINAPI *FN_WinHttpReceiveResponse)(
    HINTERNET hRequest,
    LPVOID    lpReserved
);

typedef BOOL (WINAPI *FN_WinHttpAddRequestHeaders)(
    HINTERNET hRequest,
    LPCWSTR   lpszHeaders,
    DWORD     dwHeadersLength,
    DWORD     dwModifiers
);

typedef BOOL (WINAPI *FN_WinHttpReadData)(
    HINTERNET hRequest,
    LPVOID    lpBuffer,
    DWORD     dwNumberOfBytesToRead,
    LPDWORD   lpdwNumberOfBytesRead
);

typedef BOOL (WINAPI *FN_WinHttpQueryDataAvailable)(
    HINTERNET hRequest,
    LPDWORD   lpdwNumberOfBytesAvailable
);

typedef BOOL (WINAPI *FN_WinHttpCloseHandle)(
    HINTERNET hInternet
);

#endif /* XAYAH_NATIVE_H */
