#ifndef XAYAH_MACROS_H
#define XAYAH_MACROS_H

#include <windows.h>

/* ------------------------------------------------------------------ */
/* PEB / TEB access                                                    */
/* ------------------------------------------------------------------ */
#ifdef _WIN64
#  define PPEB_PTR  __readgsqword( 0x60 )
#  define PTEB_PTR  __readgsqword( 0x30 )
#else
#  define PPEB_PTR  __readfsdword( 0x30 )
#  define PTEB_PTR  __readfsdword( 0x18 )
#endif

/* ------------------------------------------------------------------ */
/* Section placement                                                   */
/* ------------------------------------------------------------------ */
#define SEC( s, x )      __attribute__( ( section( "." #s "$" #x ) ) )

/* Section markers for each code type */
#define XAYAH            SEC( text, B )  /* Main agent code           */
#define XAYAH_GLOBAL     SEC( text, D )  /* Global instance accessor  */
#define XAYAH_PADDING    SEC( text, C )  /* Padding + instance ptr    */
#define XAYAH_DATA       __attribute__( ( section( ".rdata" ) ) )  /* RO data */

/* ------------------------------------------------------------------ */
/* Typed pointers                                                      */
/* ------------------------------------------------------------------ */
#define C_PTR( x )   ( ( PVOID    )( x ) )
#define U_PTR( x )   ( ( UINT_PTR )( x ) )

/* ------------------------------------------------------------------ */
/* PIC symbol resolution (relative to GetRIP)                          */
/* ------------------------------------------------------------------ */
UINT_PTR GetRIP( VOID );
UINT_PTR GetRIPC( VOID );

#define SYMBOL( x )   ( PVOID  )( GetRIP() - ( ( ULONG_PTR )&GetRIP  - ( ULONG_PTR )(x) ) )
#define STRING( x )   ( PCHAR  )( GetRIP() - ( ( ULONG_PTR )&GetRIP  - ( ULONG_PTR )(x) ) )
#define WSTRING( x )  ( PWCHAR )( GetRIP() - ( ( ULONG_PTR )&GetRIP  - ( ULONG_PTR )(x) ) )

/* ------------------------------------------------------------------ */
/* Instance pointer via TEB.ArbitraryUserPointer                       */
/*                                                                     */
/* TEB.ArbitraryUserPointer:                                           */
/*   x64 -> offset 0x28 in TEB                                         */
/*   x86 -> offset 0x14 in TEB                                         */
/*                                                                     */
/* Advantages:                                                         */
/*  - TEB is always writable (no VirtualProtect needed)                */
/*  - PIC without fragile offsets                                      */
/*  - Works when injected into any host process                        */
/* ------------------------------------------------------------------ */
#ifdef _WIN64
#  define XAYAH_TEB_INST_OFFSET  0x28
#else
#  define XAYAH_TEB_INST_OFFSET  0x14
#endif

/* Read/write: TEB.ArbitraryUserPointer */
#define InstancePointer \
    ( *( PVOID* )( ( ULONG_PTR )NtCurrentTeb() + XAYAH_TEB_INST_OFFSET ) )

/*
 * Instance: reads TEB.ArbitraryUserPointer on every access.
 * The compiler (-Os) will fold repeated reads.
 *
 * NAMESPACE_XAYAH is kept for compatibility but is empty:
 * the old local variable caused a macro name collision.
 */
#define NAMESPACE_XAYAH  /* empty: Instance reads TEB directly */

#define Instance \
    ( ( PINSTANCE )( *( PVOID* )( ( ULONG_PTR )( (PTEB)( PTEB_PTR ) ) + XAYAH_TEB_INST_OFFSET ) ) )

/* ------------------------------------------------------------------ */
/* Current process / thread handles                                    */
/* ------------------------------------------------------------------ */
#define NtCurrentProcess()  ( ( HANDLE )( LONG_PTR )( -1 ) )
#define NtCurrentThread()   ( ( HANDLE )( LONG_PTR )( -2 ) )
#define NtCurrentPeb()      ( ( PPEB   ) PPEB_PTR )
#define NtCurrentTeb()      ( ( PTEB   ) PTEB_PTR )

/* ------------------------------------------------------------------ */
/* Byte-swap                                                           */
/* ------------------------------------------------------------------ */
#define BITSWAP16( x ) ( ( UINT16 )( ( ( (x) & 0xFF00U ) >> 8 ) | ( ( (x) & 0x00FFU ) << 8 ) ) )
#define BITSWAP32( x ) ( ( UINT32 )__builtin_bswap32( (x) ) )

/* ------------------------------------------------------------------ */
/* Update the size field at the start of a buffer                      */
/* (first u32 = total_length - 4, big-endian)                          */
/* ------------------------------------------------------------------ */
#define BUFFER_UPDATE_SIZE( buf ) \
    do { \
        UINT32 _sz = BITSWAP32( (buf)->Length - sizeof(UINT32) ); \
        MemCopy( (buf)->Buffer, &_sz, sizeof(UINT32) ); \
    } while(0)

/* ------------------------------------------------------------------ */
/* Win32 function pointer typedef (kept for backward compatibility)    */
/* Prefer FN_xxx typedefs from Native.h                                */
/* ------------------------------------------------------------------ */
#define WIN32_FUNC( x )  __typeof__( x ) * x

/* ------------------------------------------------------------------ */
/* Heap wrappers (shortcuts after instance initialisation)             */
/* ------------------------------------------------------------------ */
#define NtHeapAlloc( size )         Instance->Win32.RtlAllocateHeap( Instance->ProcessHeap, HEAP_ZERO_MEMORY, (size) )
#define NtHeapReAlloc( ptr, size )  Instance->Win32.RtlReAllocateHeap( Instance->ProcessHeap, HEAP_ZERO_MEMORY, (ptr), (size) )
#define NtHeapFree( ptr )           ( (VOID)Instance->Win32.RtlFreeHeap( Instance->ProcessHeap, 0, (ptr) ) )

/* DATA_FREE: zero + free */
#define DATA_FREE( ptr, size ) \
    do { \
        if ( ptr ) { \
            RtlSecureZeroMemory( ptr, size ); \
            NtHeapFree( ptr ); \
            ptr = NULL; \
        } \
    } while(0)

/* ------------------------------------------------------------------ */
/* DEF32: dereference a u32 at an address                              */
/* ------------------------------------------------------------------ */
#define DEF32( x )  ( *( UINT32* )(x) )

/* ------------------------------------------------------------------ */
/* End-of-code marker (used by extract.py)                             */
/* ------------------------------------------------------------------ */
#define XAYAH_END_TAG  XAYAH_DATA CHAR __xayah_end_tag[] = "ENDOFCODE"

#endif /* XAYAH_MACROS_H */
