/*******************************************************************************
 * Project:     Seedmate
 * File:        ff_ascii.c
 *
 * Summary:
 *   The character conversions FatFs needs for long file names, for ASCII only,
 *   in place of fatfs/ffunicode.c (its code page 437 and Unicode case tables,
 *   about 1.3 KB of flash). The firmware writes and accepts printable ASCII
 *   names only and its font has no other characters; a name with any other
 *   character does not convert, so FatFs leaves it out of the listing, as the
 *   file picker would not show it anyway. fatfs/ stays as distributed.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#include "fatfs/ff.h"

// Unicode (UTF-16) to the OEM code page: ASCII only, 0 for anything else
WCHAR ff_uni2oem(DWORD uni, WORD cp) {
    (void)cp;
    return (uni < 0x80) ? (WCHAR)uni : 0;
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
