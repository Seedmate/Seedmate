/* harness.c for the MPLAB X simulator: the application's free flash, the entry of
   its main() (MAIN_AT, run_binary.py) and the boot flash */
OUTPUT_FORMAT("elf32-tradlittlemips")
OUTPUT_ARCH(pic32mx)
ENTRY(harness)
MEMORY
{
    boot (rx) : ORIGIN = 0xBFC00000, LENGTH = 0x40
    entry (rx) : ORIGIN = MAIN_AT, LENGTH = 0x20
    flash (rx) : ORIGIN = 0x9D03A000, LENGTH = 0x5000
}
SECTIONS
{
    .boot : { KEEP(*(.boot)) } > boot
    .patch_main : { KEEP(*(.patch_main)) } > entry
    .text : { *(.text .text.*) *(.rodata .rodata.* .sdata2 .lit4 .lit8) *(.data .data.* .sdata .sdata.*) } > flash
    /DISCARD/ : { *(.bss .bss.* .sbss .reginfo .MIPS.abiflags .pdr .comment .gnu.attributes .mdebug*) }
}
