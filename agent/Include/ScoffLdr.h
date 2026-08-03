#ifndef XAYAH_SCOFFLDR_H
#define XAYAH_SCOFFLDR_H

#include <windows.h>

#define MACHINETYPE_AMD64 0x8664

#ifndef SEC_IMAGE
#define SEC_IMAGE 0x1000000
#endif

#pragma pack(push,1)

typedef struct _COFF_FILE_HEADER
{
    UINT16  Machine;
    UINT16  NumberOfSections;
    UINT32  TimeDateStamp;
    UINT32  PointerToSymbolTable;
    UINT32  NumberOfSymbols;
    UINT16  SizeOfOptionalHeader;
    UINT16  Characteristics;
} COFF_FILE_HEADER, *PCOFF_FILE_HEADER;

typedef struct _COFF_SECTION
{
    CHAR    Name[ 8 ];
    UINT32  VirtualSize;
    UINT32  VirtualAddress;
    UINT32  SizeOfRawData;
    UINT32  PointerToRawData;
    UINT32  PointerToRelocations;
    UINT32  PointerToLineNumbers;
    UINT16  NumberOfRelocations;
    UINT16  NumberOfLinenumbers;
    UINT32  Characteristics;
} COFF_SECTION, *PCOFF_SECTION;

typedef struct _COFF_RELOC
{
    UINT32  VirtualAddress;
    UINT32  SymbolTableIndex;
    UINT16  Type;
} COFF_RELOC, *PCOFF_RELOC;

typedef struct _COFF_SYMBOL
{
    union
    {
        CHAR   Name[ 8 ];
        UINT32 Value[ 2 ];
    } First;

    UINT32 Value;
    UINT16 SectionNumber;
    UINT16 Type;
    UINT8  StorageClass;
    UINT8  NumberOfAuxSymbols;
} COFF_SYMBOL, *PCOFF_SYMBOL;

#pragma pack(pop)

typedef struct _SECTION_MAP
{
    PVOID   Original;
    PCHAR   Ptr;
    SIZE_T  Size;
} SECTION_MAP, *PSECTION_MAP;

typedef struct _SCOFFEE
{
    struct {
        PVOID         Original;
        PVOID         Buffer;
        SIZE_T        Length;
    } Memory;

    PVOID             Data;
    SIZE_T            DataSize;
    PCOFF_FILE_HEADER Header;
    PCOFF_SECTION     Section;
    PCOFF_RELOC       Reloc;
    PCOFF_SYMBOL      Symbol;

    PSECTION_MAP      SecMap;
    PCHAR             FunMap;

    /* SEC_IMAGE residency (Scoff) */
    BOOL              Stomped;
    HANDLE            SecFile;
    HANDLE            SecMapH;
    PVOID             SecView;
} SCOFFEE, *PSCOFFEE;

/* Modern COFF/BOF loader: SEC_IMAGE stomp preferred, private RW→RX fallback. Never RWX. */
DWORD ScoffLdr( PCHAR EntryName, PVOID ObjectData, SIZE_T ObjectSize, PVOID ArgData, SIZE_T ArgSize );

/* Beacon Object API hashes (must match TrustedSec/CS BOF ABI) */
#define COFFAPI_BEACONDATAPARSER                0xd0d30e22
#define COFFAPI_BEACONDATAINT                   0xff041492
#define COFFAPI_BEACONDATASHORT                 0xd10d2177
#define COFFAPI_BEACONDATALENGTH                0xe2262f89
#define COFFAPI_BEACONDATAEXTRACT               0x38d8c562

#define COFFAPI_BEACONFORMATALLOC               0x67aab721
#define COFFAPI_BEACONFORMATRESET               0x68da9d99
#define COFFAPI_BEACONFORMATFREE                0xf3a32998
#define COFFAPI_BEACONFORMATAPPEND              0x5d4c05ee
#define COFFAPI_BEACONFORMATPRINTF              0x8069e8c9
#define COFFAPI_BEACONFORMATTOSTRING            0x245f03f0
#define COFFAPI_BEACONFORMATINT                 0x2669d741

#define COFFAPI_BEACONPRINTF                    0x89bf3d20
#define COFFAPI_BEACONOUTPUT                    0x87a66ede
#define COFFAPI_BEACONUSETOKEN                  0xd7dbbb5b
#define COFFAPI_BEACONREVERTTOKEN               0xd7421e6
#define COFFAPI_BEACONISADMIN                   0xa88e0392
#define COFFAPI_BEACONGETSPAWNTO                0x32e13a39
#define COFFAPI_BEACONSPAWNTEMPORARYPROCESS     0xad80158
#define COFFAPI_BEACONINJECTPROCESS             0xe8f5bd09
#define COFFAPI_BEACONINJECTTEMPORARYPROCESS    0x96fbf28c
#define COFFAPI_BEACONCLEANUPPROCESS            0xa0dc954

#define COFFAPI_TOWIDECHAR                      0x5cec66cf
#define COFFAPI_LOADLIBRARYA                    0xb7072fdb
#define COFFAPI_GETPROCADDRESS                  0xdecfc1bf
#define COFFAPI_GETMODULEHANDLE                 0xd908e1d8
#define COFFAPI_FREELIBRARY                     0x4ad9b11c

#define CALLBACK_OUTPUT           0x0
#define CALLBACK_OUTPUT_OEM       0x1e
#define CALLBACK_ERROR            0x0d
#define CALLBACK_OUTPUT_UTF8      0x20

#define CALLBACK_MSG_GOOD         0x90
#define CALLBACK_MSG_INFO         0x91
#define CALLBACK_MSG_ERRO         0x92

typedef struct {
    PCHAR  original;
    PCHAR  buffer;
    INT    length;
    INT    size;
} datap, *PDATA, *PFORMAT;

VOID    BeaconDataParse( PDATA parser, PCHAR  buffer, INT size );
INT     BeaconDataInt( PDATA parser );
SHORT   BeaconDataShort( PDATA parser );
INT     BeaconDataLength( PDATA parser );
PCHAR   BeaconDataExtract( PDATA parser, PINT size );

VOID    BeaconFormatAlloc( PFORMAT format, INT maxsz );
VOID    BeaconFormatReset( PFORMAT format );
VOID    BeaconFormatFree( PFORMAT format );
VOID    BeaconFormatAppend( PFORMAT format, PCHAR text, INT len );
VOID    BeaconFormatPrintf( PFORMAT format, PCHAR fmt, ... );
PCHAR   BeaconFormatToString( PFORMAT format, PINT size );
VOID    BeaconFormatInt( PFORMAT format, INT value );

VOID    BeaconPrintf( INT Type, PCHAR fmt, ... );
VOID    BeaconOutput( INT Type, PCHAR data, INT len );

BOOL    BeaconUseToken( HANDLE token );
VOID    BeaconRevertToken( VOID );

VOID    BeaconGetSpawnTo( BOOL x86, PCHAR  buffer, INT length );
BOOL    BeaconSpawnTemporaryProcess( BOOL x86, BOOL ignoreToken, STARTUPINFO* sInfo, PROCESS_INFORMATION* pInfo );
VOID    BeaconInjectProcess( HANDLE hProc, INT pid, PCHAR  payload, INT p_len, INT p_offset, PCHAR  arg, INT a_len );
VOID    BeaconInjectTemporaryProcess( PROCESS_INFORMATION * pInfo, PCHAR  payload, INT p_len, INT p_offset, PCHAR  arg, INT a_len );
VOID    BeaconCleanupProcess( PROCESS_INFORMATION* pInfo );

BOOL   toWideChar( PCHAR src, PWCHAR dst, INT max );
UINT32 swap_endianess( UINT32 indata );

#endif /* XAYAH_SCOFFLDR_H */
