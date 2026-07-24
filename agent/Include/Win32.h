#ifndef XAYAH_WIN32_H
#define XAYAH_WIN32_H

#include <windows.h>
#include <iptypes.h>
#include <winhttp.h>

#include <Macros.h>
#include <Native.h>
#include <Hashes.h>

/* ------------------------------------------------------------------ */
/* Function resolution via PEB walk + hash                             */
/* ------------------------------------------------------------------ */

/*
 * LdrModulePeb: find a module already loaded in the PEB
 * @param Hash : ROR13 hash of the DLL name (wide, lowercase)
 */
PVOID LdrModulePeb( ULONG Hash );

/*
 * LdrModuleLoad: load a module via LdrLoadDll
 * @param Name : ASCII name of the DLL
 */
PVOID LdrModuleLoad( PCHAR Name );

/*
 * LdrFunction: find an exported function by hash
 * @param Module : module base address
 * @param Hash   : ROR13 hash of the function name (ASCII)
 */
PVOID LdrFunction( PVOID Module, ULONG Hash );

/* ------------------------------------------------------------------ */
/* Win32 utilities (instance-independent)                              */
/* ------------------------------------------------------------------ */

ULONG HashStringA( PCHAR  String, SIZE_T Length );
ULONG HashStringW( PWCHAR String, SIZE_T Length );

#endif /* XAYAH_WIN32_H */
