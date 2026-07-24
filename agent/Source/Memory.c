/*
 * Memory.c: CRT-independent memory functions
 *
 * All functions are placed in section .text$B so they are
 * position-independent and usable without imports.
 */
#include <Xayah.h>
#include <Memory.h>

XAYAH PVOID MemCopy( PVOID Dst, PVOID Src, SIZE_T Size )
{
    PUCHAR D = (PUCHAR)Dst;
    PUCHAR S = (PUCHAR)Src;
    while ( Size-- ) *D++ = *S++;
    return Dst;
}

XAYAH PVOID MemSet( PVOID Ptr, INT Val, SIZE_T Size )
{
    PUCHAR P = (PUCHAR)Ptr;
    while ( Size-- ) *P++ = (UCHAR)Val;
    return Ptr;
}

XAYAH INT MemCmp( PVOID A, PVOID B, SIZE_T Size )
{
    PUCHAR a = (PUCHAR)A;
    PUCHAR b = (PUCHAR)B;
    while ( Size-- ) {
        if ( *a != *b ) return (INT)(*a) - (INT)(*b);
        a++; b++;
    }
    return 0;
}

XAYAH SIZE_T StringLengthA( PCHAR String )
{
    SIZE_T n = 0;
    while ( String[ n ] ) n++;
    return n;
}

XAYAH SIZE_T StringLengthW( PWCHAR String )
{
    SIZE_T n = 0;
    while ( String[ n ] ) n++;
    return n;
}

XAYAH INT StringCompareA( LPCSTR String1, LPCSTR String2 )
{
    for ( ; *String1 == *String2; String1++, String2++ ) {
        if ( *String1 == '\0' )
            return 0;
    }
    return ( ( *(LPCSTR)String1 < *(LPCSTR)String2 ) ? -1 : +1 );
}

XAYAH PCHAR StringTokenA( PCHAR String, PCHAR Delim )
{
    PCHAR SpanP = NULL;
    PCHAR Token = NULL;
    INT   C     = 0;
    INT   SC    = 0;

    if ( String == NULL )
        return NULL;

CONTINUE:
    C = *String++;

    for ( SpanP = Delim; ( SC = *SpanP++ ) != 0; ) {
        if ( C == SC )
            goto CONTINUE;
    }

    if ( C == 0 )
        return NULL;

    Token = String - 1;
    for ( ;; ) {
        C = *String++;
        SpanP = Delim;
        do {
            if ( ( SC = *SpanP++ ) == C ) {
                if ( C == 0 )
                    String = NULL;
                else
                    String[ -1 ] = '\0';
                return Token;
            }
        } while ( SC != 0 );
    }
}
