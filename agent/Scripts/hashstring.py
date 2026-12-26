#!/usr/bin/env python3
"""
hashstring.py: Generate API hash constants for Xayah.
Algorithm: ROR-13 djb2-like, case-insensitive.

Usage:
    python3 hashstring.py <string> [<string2> ...]
    python3 hashstring.py --gen-header   # write Include/Hashes.h to stdout
"""
import sys
import struct

# ------------------------------------------------------------------ #
# Hash algorithm: must stay identical to HashStringA/W in C          #
# ------------------------------------------------------------------ #

def ror32(v: int, n: int) -> int:
    v &= 0xFFFFFFFF
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF

def hash_str(s: str, wide: bool = False) -> int:
    """Case-insensitive hash; wide strings process WCHAR high bytes as 0."""
    h = 0
    for c in s:
        lo = ord(c) & 0xFF
        if 0x41 <= lo <= 0x5A:   # uppercase -> lowercase
            lo |= 0x20
        h = (ror32(h, 13) + lo) & 0xFFFFFFFF
        if wide:
            h = (ror32(h, 13) + 0x00) & 0xFFFFFFFF  # high byte of WCHAR
    return h

# ------------------------------------------------------------------ #
# Modules and functions to hash                                      #
# ------------------------------------------------------------------ #

MODULES = {
    "HASH_KERNEL32": ("kernel32.dll", True),
    "HASH_NTDLL":    ("ntdll.dll",    True),
    "HASH_WINHTTP":  ("winhttp.dll",  True),
    "HASH_ADVAPI32": ("advapi32.dll", True),
    "HASH_IPHLPAPI": ("iphlpapi.dll", True),
    "HASH_AMSI":     ("amsi.dll",     True),
}

FUNCTIONS = {
    # Kernel32
    "HASH_VIRTUALPROTECT":        ("VirtualProtect",        False),
    "HASH_GETCOMPUTERNAMEEX":     ("GetComputerNameExA",    False),
    "HASH_GETMODULEFILENAME":     ("GetModuleFileNameA",    False),
    "HASH_GETUSERNAME":           ("GetUserNameA",          False),
    "HASH_WAITFORSINGLEOBJECTEX": ("WaitForSingleObjectEx", False),
    "HASH_GETMODULEHANDLEA":      ("GetModuleHandleA",      False),
    "HASH_LOADLIBRARYA":          ("LoadLibraryA",          False),
    "HASH_GETPROCADDRESS":        ("GetProcAddress",        False),
    "HASH_FREELIBRARY":           ("FreeLibrary",           False),
    "HASH_VSNPRINTF":             ("vsnprintf",             False),
    "HASH_CREATEPIPE":            ("CreatePipe",            False),
    "HASH_CREATEPROCESSA":        ("CreateProcessA",        False),
    "HASH_RESUMETHREAD":          ("ResumeThread",          False),
    "HASH_READFILE":              ("ReadFile",              False),
    "HASH_CLOSEHANDLE":           ("CloseHandle",           False),
    "HASH_PEEKNAMEDPIPE":         ("PeekNamedPipe",         False),
    "HASH_TERMINATEPROCESS":      ("TerminateProcess",      False),
    "HASH_GETCURRENTPROCESSID":   ("GetCurrentProcessId",   False),
    "HASH_GETPROCESSID":          ("GetProcessId",          False),
    "HASH_GETCURRENTDIRECTORYA":  ("GetCurrentDirectoryA",  False),
    "HASH_SETCURRENTDIRECTORYA":  ("SetCurrentDirectoryA",  False),
    "HASH_FINDFIRSTFILEA":        ("FindFirstFileA",        False),
    "HASH_FINDNEXTFILEA":         ("FindNextFileA",         False),
    "HASH_FINDCLOSE":             ("FindClose",             False),
    "HASH_IMPERSONATELOGGEDONUSER": ("ImpersonateLoggedOnUser", False),
    "HASH_REVERTTOSELF":          ("RevertToSelf",          False),
    # ScoffLdr SEC_IMAGE map
    "HASH_CREATEFILEA":           ("CreateFileA",           False),
    "HASH_CREATEFILEMAPPINGA":    ("CreateFileMappingA",    False),
    "HASH_MAPVIEWOFFILE":         ("MapViewOfFile",         False),
    "HASH_UNMAPVIEWOFFILE":       ("UnmapViewOfFile",       False),
    # Ntdll (not in winternl.h exports, resolved by name hash)
    "HASH_NTDELAYEXECUTION":          ("NtDelayExecution",           False),
    "HASH_LDRLOADDLL":                ("LdrLoadDll",                 False),
    "HASH_LDRGETPROCEDUREADDRESS":    ("LdrGetProcedureAddress",     False),
    # Ntdll: syscall targets (used by Syscall.c for SSN lookup)
    "HASH_NTALLOCATEVIRTUALMEMORY":   ("NtAllocateVirtualMemory",    False),
    "HASH_NTFREEVIRTUALMEMORY":       ("NtFreeVirtualMemory",        False),
    "HASH_NTWRITEVIRTUALMEMORY":      ("NtWriteVirtualMemory",       False),
    "HASH_NTCREATETHREADEX":          ("NtCreateThreadEx",           False),
    "HASH_NTOPENPROCESS":             ("NtOpenProcess",              False),
    "HASH_NTCLOSE":                   ("NtClose",                    False),
    "HASH_NTQUERYSYSTEMINFORMATION":  ("NtQuerySystemInformation",   False),
    # WinHTTP
    "HASH_WINHTTPQUERYDATAAVAIL": ("WinHttpQueryDataAvailable", False),
    # Ntdll
    "HASH_RTLALLOCATEHEAP":       ("RtlAllocateHeap",       False),
    "HASH_RTLREALLOCATEHEAP":     ("RtlReAllocateHeap",     False),
    "HASH_RTLFREEHEAP":           ("RtlFreeHeap",           False),
    "HASH_RTLGETVERSION":         ("RtlGetVersion",         False),
    "HASH_NTPROTECTVIRTUALMEM":   ("NtProtectVirtualMemory",False),
    # Iphlpapi
    "HASH_GETADAPTERSINFO":       ("GetAdaptersInfo",       False),
    # WinHttp
    "HASH_WINHTTPOPEN":           ("WinHttpOpen",           False),
    "HASH_WINHTTPCONNECT":        ("WinHttpConnect",        False),
    "HASH_WINHTTPOPENREQUEST":    ("WinHttpOpenRequest",    False),
    "HASH_WINHTTPSETOPTION":      ("WinHttpSetOption",      False),
    "HASH_WINHTTPSENDREQUEST":    ("WinHttpSendRequest",    False),
    "HASH_WINHTTPRECEIVERESPONSE":("WinHttpReceiveResponse",False),
    "HASH_WINHTTPREADDATA":       ("WinHttpReadData",       False),
    "HASH_WINHTTPADDHEADERS":     ("WinHttpAddRequestHeaders",False),
    "HASH_WINHTTPCLOSEHANDLE":    ("WinHttpCloseHandle",    False),
    # Advapi32
    "HASH_GETTOKENINFORMATION":   ("GetTokenInformation",   False),
    # Evasion
    "HASH_GETTHREADCONTEXT":      ("GetThreadContext",      False),
    "HASH_SETTHREADCONTEXT":      ("SetThreadContext",      False),
    "HASH_GETCURRENTTHREAD":      ("GetCurrentThread",      False),
    "HASH_RTLADDVEH":             ("RtlAddVectoredExceptionHandler", False),
    "HASH_ETWEVENTWRITE":         ("EtwEventWrite",         False),
    "HASH_AMSISCANBUFFER":        ("AmsiScanBuffer",        False),
}

def gen_header() -> str:
    lines = [
        "/* Hashes.h: AUTO-GENERATED by Scripts/hashstring.py */",
        "/* Do not edit by hand. Regenerate with: make hashes */",
        "#ifndef XAYAH_HASHES_H",
        "#define XAYAH_HASHES_H",
        "",
        "/* ---- DLL modules ---- */",
    ]
    for name, (s, wide) in MODULES.items():
        h = hash_str(s, wide=wide)
        lines.append(f"#define {name:<35} 0x{h:08x}UL  /* {s!r} */")

    lines += ["", "/* ---- Win32 functions ---- */"]
    for name, (s, wide) in FUNCTIONS.items():
        h = hash_str(s, wide=wide)
        lines.append(f"#define {name:<35} 0x{h:08x}UL  /* {s!r} */")

    lines += ["", "#endif /* XAYAH_HASHES_H */", ""]
    return "\n".join(lines)

if __name__ == "__main__":
    if "--gen-header" in sys.argv:
        print(gen_header())
    else:
        for s in sys.argv[1:]:
            print(f"  {s!r:40s} => 0x{hash_str(s):08x} (ascii)")
            print(f"  {s!r:40s} => 0x{hash_str(s, wide=True):08x} (wide)")
