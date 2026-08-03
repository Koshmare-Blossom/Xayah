#ifndef XAYAH_PACKAGE_H
#define XAYAH_PACKAGE_H

#include <windows.h>
#include <Macros.h>

/* ------------------------------------------------------------------ */
/* Dynamic buffer (outbound: for packets sent to the C2)              */
/* ------------------------------------------------------------------ */

typedef struct _XBUFFER {
    PVOID  Buffer;
    UINT32 Length;
} XBUFFER, *PXBUFFER;

/* ------------------------------------------------------------------ */
/* Parser (inbound: for responses received from the handler)          */
/* ------------------------------------------------------------------ */

typedef struct _XPARSER {
    PVOID  Original; /* allocated copy for freeing  */
    PVOID  Buffer;   /* current read cursor         */
    UINT32 Length;   /* remaining bytes             */
    UINT32 Size;     /* original total size         */
} XPARSER, *PXPARSER;

/* ------------------------------------------------------------------ */
/* Buffer: allocation / write                                         */
/* ------------------------------------------------------------------ */

PXBUFFER BufferNew( VOID );
VOID     BufferDestroy( PXBUFFER Buffer );

VOID BufferAddRaw(   PXBUFFER Buffer, PVOID  Data, UINT32 Size );
VOID BufferAddData(  PXBUFFER Buffer, PVOID  Data, UINT32 Size ); /* size + data */
VOID BufferAddInt32( PXBUFFER Buffer, UINT32 Data );              /* big-endian  */
VOID BufferAddByte(  PXBUFFER Buffer, BYTE   Data );

/* ------------------------------------------------------------------ */
/* Parser: read                                                       */
/* ------------------------------------------------------------------ */

VOID   ParserNew(     PXPARSER Parser, PVOID Buffer, UINT32 Size );
VOID   ParserDestroy( PXPARSER Parser );

UINT32 ParseInt32(  PXPARSER Parser );           /* little-endian (handler response) */
UINT64 ParseInt64(  PXPARSER Parser );           /* little-endian u64 */
BYTE   ParseByte(   PXPARSER Parser );
PVOID  ParseBytes(  PXPARSER Parser, PUINT32 OutSize );

#endif /* XAYAH_PACKAGE_H */
