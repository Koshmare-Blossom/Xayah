/*
 * Debug.c: Debug logging for the Xayah agent (XAYAH_DEBUG only)
 *
 * When XAYAH_DEBUG is defined:
 *  - Each call to XayahDbgWrite() appends a line to C:\Users\Public\xayah_dbg.txt
 *  - Uses only Kernel32 APIs resolved directly (CreateFileA, WriteFile, CloseHandle)
 *  - Also calls OutputDebugStringA (visible in DebugView without admin rights)
 *  - Compile with: -DXAYAH_DEBUG in CFLAGS
 *
 * In production (XAYAH_DEBUG not defined): all macros expand to nothing.
 */
#ifdef XAYAH_DEBUG

#include <Xayah.h>
#include <Win32.h>
#include <Memory.h>
#include <Hashes.h>

/*
 * Log file path: inside Public (writable without admin rights)
 * Override with: -DXAYAH_DBG_PATH='"D:\\log.txt"'
 */
#ifndef XAYAH_DBG_PATH
#define XAYAH_DBG_PATH "C:\\Users\\Public\\xayah_dbg.txt"
#endif

/*
 * XayahDbgWrite: writes a debug line to the log file.
 * Resolves CreateFileA, WriteFile, CloseHandle from Kernel32 directly
 * so it can be called early in the init sequence before the instance is ready.
 */
XAYAH VOID XayahDbgWrite( PCHAR Msg )
{
    typedef HANDLE (WINAPI *FN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    typedef BOOL   (WINAPI *FN_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
    typedef BOOL   (WINAPI *FN_CloseHandle)(HANDLE);
    typedef VOID   (WINAPI *FN_OutputDebugStringA)(LPCSTR);

    PVOID k32 = LdrModulePeb( HASH_KERNEL32 );
    if ( !k32 ) return;

    FN_CreateFileA          pCreateFile = (FN_CreateFileA)        LdrFunction( k32,
        HashStringA( STRING("CreateFileA"), 0 ) );
    FN_WriteFile            pWriteFile  = (FN_WriteFile)           LdrFunction( k32,
        HashStringA( STRING("WriteFile"), 0 ) );
    FN_CloseHandle          pClose      = (FN_CloseHandle)         LdrFunction( k32,
        HashStringA( STRING("CloseHandle"), 0 ) );
    /* OutputDebugStringA: visible in DebugView/ProcessHacker without admin rights */
    FN_OutputDebugStringA   pDbgStr     = (FN_OutputDebugStringA)  LdrFunction( k32, 0x47cd23dc );

    /* Channel 1: OutputDebugStringA (always available) */
    if ( pDbgStr )
        pDbgStr( Msg );

    /* Channel 2: C:\Users\Public\xayah_dbg.txt */
    if ( !pCreateFile || !pWriteFile || !pClose ) return;

    HANDLE hF = pCreateFile(
        STRING(XAYAH_DBG_PATH),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL
    );
    if ( hF == INVALID_HANDLE_VALUE ) return;

    DWORD Written = 0;
    ULONG Len = (ULONG)StringLengthA( Msg );
    pWriteFile( hF, Msg, Len, &Written, NULL );
    pWriteFile( hF, STRING("\r\n"), 2, &Written, NULL );

    pClose( hF );
}

#endif /* XAYAH_DEBUG */
