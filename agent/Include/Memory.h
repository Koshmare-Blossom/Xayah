#ifndef XAYAH_MEMORY_H
#define XAYAH_MEMORY_H

#include <windows.h>
#include <Macros.h>

/* ------------------------------------------------------------------ */
/* PIC memory functions (no CRT dependency)                            */
/* ------------------------------------------------------------------ */

PVOID MemCopy( PVOID Dst, PVOID Src, SIZE_T Size );
PVOID MemSet(  PVOID Ptr, INT    Val, SIZE_T Size );
INT   MemCmp(  PVOID A,   PVOID B,   SIZE_T Size );

SIZE_T StringLengthA( PCHAR  String );
SIZE_T StringLengthW( PWCHAR String );
INT    StringCompareA( LPCSTR String1, LPCSTR String2 );
PCHAR  StringTokenA( PCHAR String, PCHAR Delim );

#endif /* XAYAH_MEMORY_H */
