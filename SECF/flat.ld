ENTRY(main_entry)
SECTIONS {
    . = 0x00400000;
    .text : {
        *(.text.entry)
        *(.text*)
        *(.rodata*)
    }
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
