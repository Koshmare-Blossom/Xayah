#ifndef XAYAH_TRANSPORT_H
#define XAYAH_TRANSPORT_H

#include <windows.h>
#include <winhttp.h>
#include <Macros.h>
#include <Package.h>
/* HOST_DATA is defined in Xayah.h: included before Transport.h */

/* ------------------------------------------------------------------ */
/* Transport interface                                                 */
/* ------------------------------------------------------------------ */

/*
 * HttpSend: sends Request to the C2 and fills Response.
 * @return TRUE on success with a received response.
 */
BOOL HttpSend( PHOST_DATA Host, PXBUFFER Request, PXBUFFER Response );

/*
 * HostFailed: marks the current host as failed and rotates to the next.
 */
VOID HostFailed( PHOST_DATA *Hosts );

#endif /* XAYAH_TRANSPORT_H */
