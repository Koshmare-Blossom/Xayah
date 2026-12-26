ENTRY(Start)

SECTIONS
{
    .text :
    {
        /*
         * CRITICAL order:
         * 1. Entry point (asm .text$A)
         * 2. Agent C code (.text$B)
         * 3. RIP helpers (.text$F): BEFORE .rdata
         *    STRING/SYMBOL/WSTRING call GetRIP() via a relative call.
         * 4. All read-only data (.rdata*) from every object file
         *    (STRING/WSTRING/SYMBOL macro strings from each .c)
         * 5. ENDOFCODE tag HARDCODED HERE: always AFTER all .rdata*
         *    extract.py cuts the shellcode at this marker.
         *    Do not put XAYAH_END_TAG in a .c file: the linker does not
         *    guarantee it lands after strings from other translation units.
         */
        *( .text$A )
        *( .text$B )
        *( .text$F )
        *( .rdata* )

        /*
         * "ENDOFCODE" = 0x45 0x4E 0x44 0x4F 0x46 0x43 0x4F 0x44 0x45
         * Placed HERE: after all .rdata* so extract.py cuts at the right spot.
         */
        BYTE(0x45) BYTE(0x4E) BYTE(0x44) BYTE(0x4F)
        BYTE(0x46) BYTE(0x43) BYTE(0x4F) BYTE(0x44)
        BYTE(0x45)
    }
}
