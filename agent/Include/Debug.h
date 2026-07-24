#ifndef XAYAH_DEBUG_H
#define XAYAH_DEBUG_H

#ifdef XAYAH_DEBUG
  VOID XayahDbgWrite( PCHAR Msg );
  /* __FUNCTION__ is not a string literal and cannot be concatenated with STRING() */
  #define XDBG( msg )  XayahDbgWrite( STRING(msg) )
#else
  #define XDBG( msg )  /* no-op in production */
#endif

#endif /* XAYAH_DEBUG_H */
