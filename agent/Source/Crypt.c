/* Crypt.c: Runtime XOR string decryption.
 *
 * Decrypt strings whose encrypted form lives in Include/Strings.h.
 * Each XStrDup call allocates a fresh heap buffer, decrypts into it,
 * and returns it. Callers MUST zero + free the buffer after use to
 * avoid leaving plaintext in process memory.
 */

#include <Xayah.h>
#include <Crypt.h>
#include <Memory.h>

/* ------------------------------------------------------------------ */
/* XStrDup                                                             */
/* Decrypt an XOR-encrypted ASCII byte array into a null-terminated   */
/* heap string. XSTR_KEY comes from Include/Strings.h (per-build).    */
/* ------------------------------------------------------------------ */
XAYAH PCHAR XStrDup( const BYTE *Enc, UINT32 Len )
{
    NAMESPACE_XAYAH

    PCHAR Out = (PCHAR)NtHeapAlloc( Len + 1 );
    if ( !Out ) return NULL;

    for ( UINT32 i = 0; i < Len; i++ )
        Out[ i ] = (CHAR)( Enc[ i ] ^ XSTR_KEY );

    Out[ Len ] = '\0';
    return Out;
}

/* ------------------------------------------------------------------ */
/* XStrDupW                                                            */
/* Decrypt an XOR-encrypted ASCII byte array into a null-terminated   */
/* wide (WCHAR) heap string. Useful for WinAPI calls that expect LPWSTR*/
/* ------------------------------------------------------------------ */
XAYAH PWCHAR XStrDupW( const BYTE *Enc, UINT32 Len )
{
    NAMESPACE_XAYAH

    PWCHAR Out = (PWCHAR)NtHeapAlloc( ( Len + 1 ) * sizeof(WCHAR) );
    if ( !Out ) return NULL;

    for ( UINT32 i = 0; i < Len; i++ )
        Out[ i ] = (WCHAR)( (BYTE)( Enc[ i ] ^ XSTR_KEY ) );

    Out[ Len ] = L'\0';
    return Out;
}
