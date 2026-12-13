/*--------------------------------------------------------------------------
 * MPLAB XC Compiler - PIC32MM0256GPM036 linker script (Bootloader)
 *--------------------------------------------------------------------------*/

OUTPUT_FORMAT("elf32-tradlittlemips")
OUTPUT_ARCH(pic32mx)
ENTRY(_reset)

EXTERN (_min_stack_size _min_heap_size)
PROVIDE(_min_stack_size = 0x400) ;

#if defined(__XC32_VERSION__) && (__XC32_VERSION__ < 2100)
OPTIONAL("processor.o")
#endif

PROVIDE(_vector_spacing = 0x0001);
PROVIDE(_ebase_address = 0xBFC01000);

/* Explicitly provide symbols expected by the startup routines */
PROVIDE(_stack = ORIGIN(kseg0_data_mem) + LENGTH(kseg0_data_mem));
PROVIDE(_ramfunc_begin = 0);

_RESET_ADDR                    = 0xBFC00000;
_BEV_EXCPT_ADDR                = 0xBFC00380;
_DBG_EXCPT_ADDR                = 0xBFC00480;
_DBG_CODE_ADDR                 = 0x9FC00490;
_DBG_CODE_SIZE                 = 0x760;
_SIMPLE_TLB_REFILL_EXCPT_ADDR  = _ebase_address + 0;
_GEN_EXCPT_ADDR                = _ebase_address + 0x180;

MEMORY
{
  /* The bootloader owns 12 KB of main flash: 10 KB for its code (with the version tag
     at the end) and the last 2 KB page, 0x9D002800, for its state (BOOT_STATE_PHYS) */
  kseg0_program_mem     (rx)  : ORIGIN = 0x9D000000, LENGTH = 0x27F0
  
  debug_exec_mem              : ORIGIN = 0x9FC00490, LENGTH = 0x760
  kseg0_boot_mem        (rx)  : ORIGIN = 0x9FC00490, LENGTH = 0x0
  
  /* Physical Boot Flash allocation for reset and exception vectors */
  kseg1_boot_mem        (rx)  : ORIGIN = 0xBFC00000, LENGTH = 0x1700

  /* Free boot flash for the bootloader screen, through the cached KSEG0
     alias so calls to and from the main flash (0x9D...) stay in reach:
     the area kept for the debug executive (from 0x4B0, after the 40 byte
     debug exception handler, to 0xFFF; unused in production builds) and the end after the exception vector */
  boot_ui_code_mem      (rx)  : ORIGIN = 0x9FC004B0, LENGTH = 0xB50
  boot_ui_data_mem      (rx)  : ORIGIN = 0x9FC01190, LENGTH = 0x570
  /* Gaps between the reset vector (ends 0x140) and the BEV exception
     (0x380), and after it (0x38C) up to the debug exception handler (0x480):
     the SHA-256 code */
  boot_gap1_mem         (rx)  : ORIGIN = 0x9FC00140, LENGTH = 0x240
  /* Version tag of the bootloader, read by the app at this fixed address: the
     last 16 bytes of the code area in main flash (not the boot flash, where
     the app read of the tag hung the device) */
  boot_version_mem      (r)   : ORIGIN = 0x9D0027F0, LENGTH = 0x10
  boot_gap2_mem         (rx)  : ORIGIN = 0x9FC0038C, LENGTH = 0xF4
  /* The TLB refill vector, EBASE + 0, up to the general exception vector at
     EBASE + 0x180: this core has no TLB, so nothing ever jumps there (empty
     in every build before). Petit FatFs code that the main flash needs room for */
  boot_hole_mem         (rx)  : ORIGIN = 0x9FC01000, LENGTH = 0x180
  
  config_BFC01744             : ORIGIN = 0xBFC01744, LENGTH = 0x4
  config_BFC01748             : ORIGIN = 0xBFC01748, LENGTH = 0x4
  config_BFC0174C             : ORIGIN = 0xBFC0174C, LENGTH = 0x4
  config_BFC01750             : ORIGIN = 0xBFC01750, LENGTH = 0x4
  config_BFC01754             : ORIGIN = 0xBFC01754, LENGTH = 0x4
  config_BFC01758             : ORIGIN = 0xBFC01758, LENGTH = 0x4
  config_BFC01760             : ORIGIN = 0xBFC01760, LENGTH = 0x4
  config_BFC017C4             : ORIGIN = 0xBFC017C4, LENGTH = 0x4
  config_BFC017C8             : ORIGIN = 0xBFC017C8, LENGTH = 0x4
  config_BFC017CC             : ORIGIN = 0xBFC017CC, LENGTH = 0x4
  config_BFC017D0             : ORIGIN = 0xBFC017D0, LENGTH = 0x4
  config_BFC017D4             : ORIGIN = 0xBFC017D4, LENGTH = 0x4
  config_BFC017D8             : ORIGIN = 0xBFC017D8, LENGTH = 0x4
  config_BFC017E0             : ORIGIN = 0xBFC017E0, LENGTH = 0x4
  kseg0_data_mem       (w!x)  : ORIGIN = 0x80000000, LENGTH = 0x7FF0  /* Seedmate: the last 16 B hold the update flag, outside any stack (audit IND-H4) */
  sfrs                        : ORIGIN = 0xBF800000, LENGTH = 0x100000
  configsfrs_BFC01740         : ORIGIN = 0xBFC01740, LENGTH = 0x1C
  configsfrs_BFC017C0         : ORIGIN = 0xBFC017C0, LENGTH = 0x1C
}

/* boot_ui_code_mem uses the area of the debug executive: a build for the
   debugger would put both in the same place (audit IND-L3) */
ASSERT(!DEFINED(_DEBUGGER), "The bootloader cannot be built for the debugger: boot_ui_code_mem holds the debug executive area")

SECTIONS
{
  .config_BFC01744 : { KEEP(*(.config_BFC01744)) KEEP(*(.config_9FC01744)) } > config_BFC01744
  .config_BFC01748 : { KEEP(*(.config_BFC01748)) KEEP(*(.config_9FC01748)) } > config_BFC01748
  .config_BFC0174C : { KEEP(*(.config_BFC0174C)) KEEP(*(.config_9FC0174C)) } > config_BFC0174C
  .config_BFC01750 : { KEEP(*(.config_BFC01750)) KEEP(*(.config_9FC01750)) } > config_BFC01750
  .config_BFC01754 : { KEEP(*(.config_BFC01754)) KEEP(*(.config_9FC01754)) } > config_BFC01754
  .config_BFC01758 : { KEEP(*(.config_BFC01758)) KEEP(*(.config_9FC01758)) } > config_BFC01758
  .config_BFC01760 : { KEEP(*(.config_BFC01760)) KEEP(*(.config_9FC01760)) } > config_BFC01760
  .config_BFC017C4 : { KEEP(*(.config_BFC017C4)) KEEP(*(.config_9FC017C4)) } > config_BFC017C4
  .config_BFC017C8 : { KEEP(*(.config_BFC017C8)) KEEP(*(.config_9FC017C8)) } > config_BFC017C8
  .config_BFC017CC : { KEEP(*(.config_BFC017CC)) KEEP(*(.config_9FC017CC)) } > config_BFC017CC
  .config_BFC017D0 : { KEEP(*(.config_BFC017D0)) KEEP(*(.config_9FC017D0)) } > config_BFC017D0
  .config_BFC017D4 : { KEEP(*(.config_BFC017D4)) KEEP(*(.config_9FC017D4)) } > config_BFC017D4
  .config_BFC017D8 : { KEEP(*(.config_BFC017D8)) KEEP(*(.config_9FC017D8)) } > config_BFC017D8
  .config_BFC017E0 : { KEEP(*(.config_BFC017E0)) KEEP(*(.config_9FC017E0)) } > config_BFC017E0
}

SECTIONS
{
  .reset _RESET_ADDR :
  {
    KEEP(*(.reset))
    KEEP(*(.reset.startup))
  } > kseg1_boot_mem
  
  .bev_excpt _BEV_EXCPT_ADDR :
  {
    KEEP(*(.bev_handler))
  } > kseg1_boot_mem
  
  .dbg_excpt _DBG_EXCPT_ADDR (NOLOAD) :
  {
    . += (DEFINED (_DEBUGGER) ? 0x8 : 0x0);
  } > kseg1_boot_mem
  
  .dbg_code _DBG_CODE_ADDR (NOLOAD) :
  {
    . += (DEFINED (_DEBUGGER) ? _DBG_CODE_SIZE : 0x0);
  } > debug_exec_mem

  .simple_tlb_refill_excpt _SIMPLE_TLB_REFILL_EXCPT_ADDR :
  {
    KEEP(*(.simple_tlb_refill_vector))
  } > kseg1_boot_mem
  
  .app_excpt _GEN_EXCPT_ADDR :
  {
    KEEP(*(.gen_handler))
  } > kseg1_boot_mem

  /* SHA-256 of the update file (boot_sha.o): code in the vector gaps */
  .boot_sha_a :
  {
    *boot_sha.o(.text.transform .text.boot_sha_init .text.boot_sha_update)
  } > boot_gap1_mem

  .boot_version :
  {
    KEEP(*(.boot_version))
  } > boot_version_mem

  .boot_sha_b :
  {
    *boot_sha.o(.text.boot_sha_final)
  } > boot_gap2_mem

  /* Bootloader screen: boot_ui.o (with the app's TFT.c) and spi_boot.o
     (the app's SPI.c) in the boot flash. The second area is listed first so
     it takes the update flow helpers before .boot_ui takes the rest. */
  .boot_hole :
  {
    *pff.o(.text.pf_read)       /* check_fs() moved to the main area when FAT32 made both too big */
  } > boot_hole_mem

  .boot_ui_data :
  {
    *boot_ui.o(.rodata .rodata.*)
    *boot_ui.o(.text.finish .text.fail_app_intact .text.fail_app_erased .text.error_text)
    *boot_ui.o(.text.wait_ok_back .text.app_missing)
  } > boot_ui_data_mem

  .boot_ui :
  {
    *main.o(.text.ui_hash)
    /* Seedmate: the handler of a flash page that cannot be read (2026-12-13) */
    *main.o(.text._general_exception_handler)
    /* pf_mount() too since 2026-12-06: the TFT set-up as a table (flash
       audit A4) left room here, and the main area had 16 B */
    *pff.o(.text.pf_mount)
    *boot_ui.o(.text .text.*)
    *spi_boot.o(.text .text.* .rodata .rodata.*)
  } > boot_ui_code_mem

  /* Move startup code and C runtime to main program memory */
  .startup :
  {
    KEEP(*(.startup))
  } > kseg0_program_mem

  .text :
  {
    *(.text .text.*)
    *(.stub .gnu.linkonce.t.*)
    KEEP (*(.text.*personality*))
    *(.mips16.fn.*)
    *(.mips16.call.*)
    *(.gnu.warning)
    . = ALIGN(4) ;
  } > kseg0_program_mem  

  .init :
  {
    KEEP (*crti.o(.init))
    KEEP (*crtbegin.o(.init))
    KEEP (*(EXCLUDE_FILE (*crtend.o *crtend?.o *crtn.o ).init))
    KEEP (*crtend.o(.init))
    KEEP (*crtn.o(.init))
    . = ALIGN(4) ;
  } > kseg0_program_mem

  .fini :
  {
    KEEP (*(.fini))
    . = ALIGN(4) ;
  } > kseg0_program_mem

  .rodata :
  {
    *(.rodata .rodata.*)
    *( .gnu.linkonce.r.*)
    *(.rodata1)
    . = ALIGN(4) ;
  } > kseg0_program_mem

  .sdata2 ALIGN(4) :
  {
    *(.sdata2 .sdata2.* .gnu.linkonce.s2.*)
    . = ALIGN(4) ;
  } > kseg0_program_mem

  .sbss2 ALIGN(4) :
  {
    *(.sbss2 .sbss2.* .gnu.linkonce.sb2.*)
    . = ALIGN(4) ;
  } > kseg0_program_mem

  .eh_frame_hdr :
  {
    *(.eh_frame_hdr)
  } > kseg0_program_mem
    . = ALIGN(4) ;
    
  .eh_frame : ONLY_IF_RO
  {
    KEEP (*(.eh_frame))
  } > kseg0_program_mem
    . = ALIGN(4) ;
    
  .gcc_except_table : ONLY_IF_RO
  {
    *(.gcc_except_table .gcc_except_table.*)
  } > kseg0_program_mem
    . = ALIGN(4) ;

  .dbg_data (NOLOAD) :
  {
    . += (DEFINED (_DEBUGGER) ? 0x200 : 0x0);
  } > kseg0_data_mem

  .data :
  {
    *(.data .data.*)
    *( .gnu.linkonce.d.*)
    SORT(CONSTRUCTORS)
    *(.data1)
    . = ALIGN(4) ;
  } > kseg0_data_mem

  . = .;
  _gp = ALIGN(16) + 0x7ff0;
  .got ALIGN(4) :
  {
    *(.got.plt) *(.got)
    . = ALIGN(4) ;
  } > kseg0_data_mem

  .sdata ALIGN(4) :
  {
    _sdata_begin = . ;
    *(.sdata .sdata.* .gnu.linkonce.s.*)
    . = ALIGN(4) ;
    _sdata_end = . ;
  } > kseg0_data_mem

  .sbss ALIGN(4) :
  {
    _sbss_begin = . ;
    *(.dynsbss)
    *(.sbss .sbss.* .gnu.linkonce.sb.*)
    *(.scommon)
    _sbss_end = . ;
    . = ALIGN(4) ;
  } > kseg0_data_mem

  .bss :
  {
    *(.bss .bss.*)
    *(.dynbss)
    *(COMMON)
   . = ALIGN(. != 0 ? 4 : 1);
  } > kseg0_data_mem
  
  . = ALIGN(4) ;
  _end = . ;
  _bss_end = . ;
  _bmxdudba_address = LENGTH(kseg0_data_mem) ;
  _bmxdupba_address = LENGTH(kseg0_data_mem) ;
  
  /DISCARD/ : { *(.pdr) }
}