/*
 * Package.c: Xayah packet serialisation / deserialisation
 *
 * Endianness convention:
 *   SENDING to the handler  (BufferAddInt32) -> big-endian    (BITSWAP32)
 *   RECEIVING from handler  (ParseInt32)     -> little-endian (native x86)
 *
 * This asymmetry matches the Go handler behaviour:
 *   Go parser  defaults to bigEndian=true to read agent data.
 *   Go packer  uses binary.LittleEndian to send tasks.
 */
#include <Xayah.h>
#include <Package.h>
#include <Memory.h>

/* ================================================================== */
/* Buffer (outbound)                                                   */
/* ================================================================== */

XAYAH PXBUFFER BufferNew( VOID )
{
    NAMESPACE_XAYAH
    PXBUFFER Buf = NtHeapAlloc( sizeof(XBUFFER) );
    if ( Buf ) {
        Buf->Buffer = NULL;
        Buf->Length = 0;
    }
    return Buf;
}

XAYAH VOID BufferDestroy( PXBUFFER Buffer )
{
    NAMESPACE_XAYAH

    if ( !Buffer ) return;

    if ( Buffer->Buffer ) {
        RtlSecureZeroMemory( Buffer->Buffer, Buffer->Length );
        NtHeapFree( Buffer->Buffer );
    }
    RtlSecureZeroMemory( Buffer, sizeof(XBUFFER) );
    NtHeapFree( Buffer );
}

XAYAH VOID BufferAddRaw( PXBUFFER Buffer, PVOID Data, UINT32 Size )
{
    NAMESPACE_XAYAH

    if ( Buffer->Buffer )
        Buffer->Buffer = NtHeapReAlloc( Buffer->Buffer, Buffer->Length + Size );
    else
        Buffer->Buffer = NtHeapAlloc( Size );

    if ( !Buffer->Buffer ) return;

    MemCopy( C_PTR( U_PTR(Buffer->Buffer) + Buffer->Length ), Data, Size );
    Buffer->Length += Size;
}

/* size (BE) + raw data */
XAYAH VOID BufferAddData( PXBUFFER Buffer, PVOID Data, UINT32 Size )
{
    BufferAddInt32( Buffer, Size );
    BufferAddRaw(   Buffer, Data, Size );
}

/* 32-bit integer converted to big-endian */
XAYAH VOID BufferAddInt32( PXBUFFER Buffer, UINT32 Data )
{
    UINT32 be = BITSWAP32( Data );
    BufferAddRaw( Buffer, &be, sizeof(UINT32) );
}

XAYAH VOID BufferAddByte( PXBUFFER Buffer, BYTE Data )
{
    BufferAddRaw( Buffer, &Data, sizeof(BYTE) );
}

/* ================================================================== */
/* Parser (inbound)                                                    */
/* ================================================================== */

XAYAH VOID ParserNew( PXPARSER Parser, PVOID Buffer, UINT32 Size )
{
    NAMESPACE_XAYAH

    if ( !Parser ) return;

    Parser->Original = NtHeapAlloc( Size );
    if ( !Parser->Original ) return;

    MemCopy( Parser->Original, Buffer, Size );
    Parser->Buffer = Parser->Original;
    Parser->Length = Size;
    Parser->Size   = Size;
}

XAYAH VOID ParserDestroy( PXPARSER Parser )
{
    NAMESPACE_XAYAH

    if ( !Parser ) return;
    if ( Parser->Original ) {
        NtHeapFree( Parser->Original );
        Parser->Original = NULL;
    }
}

/* Read a u32 little-endian (response from the Go handler) */
XAYAH UINT32 ParseInt32( PXPARSER Parser )
{
    UINT32 v = 0;
    if ( Parser->Length < 4 ) return 0;
    MemCopy( &v, Parser->Buffer, sizeof(UINT32) );
    Parser->Buffer  = C_PTR( U_PTR(Parser->Buffer) + 4 );
    Parser->Length -= 4;
    return v; /* native LE on x86 */
}

XAYAH UINT64 ParseInt64( PXPARSER Parser )
{
    UINT64 v = 0;
    if ( Parser->Length < 8 ) return 0;
    MemCopy( &v, Parser->Buffer, sizeof(UINT64) );
    Parser->Buffer  = C_PTR( U_PTR(Parser->Buffer) + 8 );
    Parser->Length -= 8;
    return v;
}

XAYAH BYTE ParseByte( PXPARSER Parser )
{
    BYTE b = 0;
    if ( Parser->Length < 1 ) return 0;
    b = *( (PBYTE)Parser->Buffer );
    Parser->Buffer  = C_PTR( U_PTR(Parser->Buffer) + 1 );
    Parser->Length -= 1;
    return b;
}

/* Read a length-prefixed blob (u32 LE + data) */
XAYAH PVOID ParseBytes( PXPARSER Parser, PUINT32 OutSize )
{
    UINT32 Len  = 0;
    PVOID  Data = NULL;

    if ( Parser->Length < 4 ) return NULL;

    MemCopy( &Len, Parser->Buffer, sizeof(UINT32) );
    Parser->Buffer  = C_PTR( U_PTR(Parser->Buffer) + 4 );
    Parser->Length -= 4;

    Data = Parser->Buffer;

    Parser->Buffer  = C_PTR( U_PTR(Parser->Buffer) + Len );
    Parser->Length -= Len;

    if ( OutSize ) *OutSize = Len;
    return Data;
}
