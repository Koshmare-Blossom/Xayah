SECTIONS
{
    .text :
    {
        /*
         * Ordre CRITIQUE :
         * 1. Entry point (asm .text$A)
         * 2. Code C de l'agent (.text$B)
         * 3. Helpers RIP (.text$F): AVANT .rdata !
         *    STRING/SYMBOL/WSTRING appellent GetRIP() via un call relatif.
         * 4. Toutes les données read-only (.rdata*) de TOUS les fichiers objets
         *    (strings des macros STRING/WSTRING/SYMBOL de chaque .c)
         * 5. Tag ENDOFCODE HARDCODÉ ICI: toujours APRÈS tout le .rdata*
         *    extract.py coupe le shellcode ici.
         *    Ne pas placer XAYAH_END_TAG dans un fichier .c : le linker
         *    ne garantit pas qu'il arrive après les strings des autres unités.
         */
        *( .text$A )
        *( .text$B )
        *( .text$F )
        *( .rdata* )

        /*
         * "ENDOFCODE" = 0x45 0x4E 0x44 0x4F 0x46 0x43 0x4F 0x44 0x45
         * Placé ICI : après tous les .rdata* → extract.py coupe au bon endroit.
         */
        BYTE(0x45) BYTE(0x4E) BYTE(0x44) BYTE(0x4F)
        BYTE(0x46) BYTE(0x43) BYTE(0x4F) BYTE(0x44)
        BYTE(0x45)
    }
}
