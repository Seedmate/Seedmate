/*******************************************************************************
 * Project:     Seedmate
 * File:        ff_ascii.c
 *
 * Summary:
 *   The character conversions FatFs needs for long file names, for ASCII only,
 *   in place of fatfs/ffunicode.c (its code page 437 and Unicode case tables,
 *   about 1.3 KB of flash). The firmware writes and opens printable ASCII names
 *   only; any character past ASCII converts to '?' so the long name is still
 *   shown in the file list with '?' (instead of falling back to its 8.3 alias)
 *   and selecting it explains why it cannot be opened ('?' is refused by
 *   f_open). fatfs/ stays as distributed.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#include "fatfs/ff.h"

// Unicode (UTF-16) to the OEM code page: ASCII as it is, '?' past 0x7F
WCHAR ff_uni2oem(DWORD uni, WORD cp) {
    (void)cp;
    return (uni < 0x80) ? (WCHAR)uni : '?';
}

// OEM code page to Unicode: ASCII only, 0 for anything else
WCHAR ff_oem2uni(WCHAR oem, WORD cp) {
    (void)cp;
    return (oem < 0x80) ? oem : 0;
}

// Upper case: 'a'..'z' only, the rest as it is
DWORD ff_wtoupper(DWORD uni) {
    return (uni >= 'a' && uni <= 'z') ? uni - ('a' - 'A') : uni;
}
