/*
 * Win32.c: Dynamic API resolution via PEB walk
 *
 * MinGW exposes NT structs partially (Reserved1/2/3...).
 * Raw offsets are used to access hidden fields.
 *
 * PEB_LDR_DATA offsets (x64):
 *   +0x10 : InLoadOrderModuleList  (LIST_ENTRY)
 *   +0x20 : InMemoryOrderModuleList (LIST_ENTRY, exposed by MinGW)
 *
 * LDR_DATA_TABLE_ENTRY offsets (x64):
 *   +0x00 : InLoadOrderLinks   (LIST_ENTRY)
 *   +0x30 : DllBase            (PVOID)
 *   +0x58 : BaseDllName        (UNICODE_STRING = {USHORT, USHORT, pad4, PWSTR})
 *     -> +0x58 Length (USHORT), +0x60 Buffer (PWSTR)
 */
#include <Xayah.h>
#include <Win32.h>
#include <Memory.h>

/* ------------------------------------------------------------------ */
/* ROR-13 hash: identical to Scripts/hashstring.py                    */
/* ------------------------------------------------------------------ */

static XAYAH ULONG Ror32( ULONG v )
{
    return ( v >> 13 ) | ( v << 19 );
}

XAYAH ULONG HashStringA( PCHAR String, SIZE_T Length )
{
    ULONG  Hash = 0;
    SIZE_T i    = 0;

    while ( Length ? ( i < Length ) : String[ i ] ) {
        UCHAR c = (UCHAR)String[ i ];
        if ( c >= 'A' && c <= 'Z' ) c |= 0x20;
        Hash = Ror32( Hash ) + c;
        i++;
    }
    return Hash;
}

XAYAH ULONG HashStringW( PWCHAR String, SIZE_T ByteLen )
{
    ULONG  Hash  = 0;
    SIZE_T Chars = ByteLen ? ( ByteLen / sizeof(WCHAR) ) : (SIZE_T)-1;
    SIZE_T i     = 0;

    while ( i < Chars && String[ i ] ) {
        WCHAR c = String[ i ];
        if ( c >= L'A' && c <= L'Z' ) c |= 0x20;
        Hash = Ror32( Hash ) + (UCHAR)( c & 0xFF );
        Hash = Ror32( Hash ) + (UCHAR)( ( c >> 8 ) & 0xFF );
        i++;
    }
    return Hash;
}

/* ------------------------------------------------------------------ */
/* PEB/LDR field access via raw offsets                                */
/* ------------------------------------------------------------------ */

/* Retrieve InLoadOrderModuleList from PEB.Ldr (offset 0x10 in Ldr) */
#define LDR_LOAD_ORDER_HEAD( pLdr ) \
    ( (PLIST_ENTRY)( (ULONG_PTR)(pLdr) + 0x10 ) )

/* LDR_DATA_TABLE_ENTRY fields via offset from InLoadOrderLinks (=base) */
#define LDR_ENTRY_DLLBASE( entry ) \
    ( *(PVOID*)( (ULONG_PTR)(entry) + 0x30 ) )

#define LDR_ENTRY_BASENAME_LEN( entry ) \
    ( *(USHORT*)( (ULONG_PTR)(entry) + 0x58 ) )

#define LDR_ENTRY_BASENAME_BUF( entry ) \
    ( *(PWCHAR*)( (ULONG_PTR)(entry) + 0x60 ) )

/* ------------------------------------------------------------------ */
/* Walk PEB InLoadOrderModuleList                                       */
/* ------------------------------------------------------------------ */

XAYAH PVOID LdrModulePeb( ULONG Hash )
{
    PPEB        Peb   = NtCurrentPeb();
    PLIST_ENTRY Head  = LDR_LOAD_ORDER_HEAD( Peb->Ldr );
    PLIST_ENTRY Entry = Head->Flink;

    for ( ; Entry != Head; Entry = Entry->Flink ) {
        PWCHAR BaseBuf = LDR_ENTRY_BASENAME_BUF( Entry );
        USHORT BaseLen = LDR_ENTRY_BASENAME_LEN( Entry );

        if ( BaseBuf && BaseLen > 0 ) {
            if ( HashStringW( BaseBuf, BaseLen ) == Hash )
                return LDR_ENTRY_DLLBASE( Entry );
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Load a module not yet present in the PEB                            */
/* ------------------------------------------------------------------ */

XAYAH PVOID LdrModuleLoad( PCHAR Name )
{
    NAMESPACE_XAYAH

    PVOID          Module  = NULL;
    UNICODE_STRING UniStr  = { 0 };
    USHORT         NameLen = (USHORT)StringLengthA( Name );

    /* Inline ASCII -> WCHAR conversion (no CRT) */
    WCHAR WName[ 64 ] = { 0 };
    for ( USHORT i = 0; i < NameLen && i < 63; i++ )
        WName[ i ] = (WCHAR)(UCHAR)Name[ i ];

    UniStr.Buffer        = WName;
    UniStr.Length        = NameLen * sizeof(WCHAR);
    UniStr.MaximumLength = UniStr.Length + sizeof(WCHAR);

    if ( Instance->Win32.LdrLoadDll )
        Instance->Win32.LdrLoadDll( NULL, NULL, &UniStr, &Module );

    return Module;
}

/* ------------------------------------------------------------------ */
/* Resolve an exported function by hash                                */
/* ------------------------------------------------------------------ */

XAYAH PVOID LdrFunction( PVOID Module, ULONG Hash )
{
    PIMAGE_DOS_HEADER       DosHeader  = NULL;
    PIMAGE_NT_HEADERS       NtHeaders  = NULL;
    PIMAGE_EXPORT_DIRECTORY ExpDir     = NULL;
    PDWORD                  Names      = NULL;
    PDWORD                  Functions  = NULL;
    PWORD                   Ordinals   = NULL;
    DWORD                   ExpDirRva  = 0;
    DWORD                   ExpDirSize = 0;

    if ( !Module ) return NULL;

    DosHeader  = (PIMAGE_DOS_HEADER)Module;
    NtHeaders  = C_PTR( U_PTR(Module) + DosHeader->e_lfanew );
    ExpDirRva  = NtHeaders->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ].VirtualAddress;
    ExpDirSize = NtHeaders->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ].Size;
    if ( !ExpDirRva ) return NULL;

    ExpDir     = C_PTR( U_PTR(Module) + ExpDirRva );
    Names      = C_PTR( U_PTR(Module) + ExpDir->AddressOfNames );
    Functions  = C_PTR( U_PTR(Module) + ExpDir->AddressOfFunctions );
    Ordinals   = C_PTR( U_PTR(Module) + ExpDir->AddressOfNameOrdinals );

    for ( DWORD i = 0; i < ExpDir->NumberOfNames; i++ ) {
        PCHAR Name = (PCHAR)( U_PTR(Module) + Names[ i ] );

        if ( HashStringA( Name, 0 ) != Hash )
            continue;

        DWORD Rva  = Functions[ Ordinals[ i ] ];
        PVOID Addr = C_PTR( U_PTR(Module) + Rva );

        /* Forwarded export: RVA points inside the export directory itself
         * (string like "KERNELBASE.VirtualProtect"). Follow it. */
        if ( Rva >= ExpDirRva && Rva < ExpDirRva + ExpDirSize ) {
            PCHAR Fwd = (PCHAR)Addr;
            PCHAR Dot = Fwd;
            while ( *Dot && *Dot != '.' ) Dot++;
            if ( !*Dot ) return NULL;

            /* Build "module.dll" (lowercase) on the stack */
            CHAR  ModBuf[ 72 ];
            ULONG ModLen = (ULONG)( Dot - Fwd );
            if ( ModLen == 0 || ModLen >= 64 ) return NULL;

            for ( ULONG k = 0; k < ModLen; k++ ) {
                UCHAR c = (UCHAR)Fwd[ k ];
                if ( c >= 'A' && c <= 'Z' ) c |= 0x20;
                ModBuf[ k ] = (CHAR)c;
            }
            ModBuf[ ModLen + 0 ] = '.';
            ModBuf[ ModLen + 1 ] = 'd';
            ModBuf[ ModLen + 2 ] = 'l';
            ModBuf[ ModLen + 3 ] = 'l';
            ModBuf[ ModLen + 4 ] = '\0';

            /* PEB module names are hashed as WCHAR (lo + hi=0 per char).
             * Build a temporary wide name and hash with HashStringW. */
            WCHAR WMod[ 72 ];
            for ( ULONG k = 0; k <= ModLen + 4; k++ )
                WMod[ k ] = (WCHAR)(UCHAR)ModBuf[ k ];

            PVOID FwdBase = LdrModulePeb(
                HashStringW( WMod, ( ModLen + 4 ) * sizeof(WCHAR) ) );
            if ( !FwdBase ) {
                /* Not in PEB yet: try LdrLoadDll if available */
                FwdBase = LdrModuleLoad( ModBuf );
            }
            if ( !FwdBase ) return NULL;

            return LdrFunction( FwdBase, HashStringA( Dot + 1, 0 ) );
        }

        return Addr;
    }
    return NULL;
}
