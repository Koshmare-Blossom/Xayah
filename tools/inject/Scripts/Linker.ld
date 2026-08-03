SECTIONS
{
    .text :
    {
        *( .text$A )
        *( .text$B )
        *( .text$F )
        *( .rdata* )
        BYTE(0x45) BYTE(0x4E) BYTE(0x44) BYTE(0x4F)
        BYTE(0x46) BYTE(0x43) BYTE(0x4F) BYTE(0x44)
        BYTE(0x45)
    }
}
