// Requirements (SRS): SR-SD-011, SR-BL-001
// The cards test_format.c left in out/ opened with the bootloader's own reader
// (bootloader/src/pff.c): UPDATE.HEX reads back exactly on each, so a card
// formatted on the device takes a firmware update. Run by build_test.bat.
#include "sparse.h"
#include "pff.h"
#include "diskio.h"

DSTATUS disk_initialize(void) { return 0; }
DRESULT disk_readp(BYTE *buff, DWORD sector, UINT offset, UINT count) {
    uint8_t b[512];
    if (offset + count > 512) return RES_PARERR;
    if (sector >= card_sectors) return RES_ERROR;
    card_read(sector, b);
    if (buff) memcpy(buff, b + offset, count);
    return RES_OK;
}

int main(int argc, char **argv) {
    int failures = 0;
    for (int i = 1; i < argc; i++) {
        FATFS fs;
        static BYTE got[512];
        UINT n = 0;
        uint32_t len = 0;
        bool ok = card_load(argv[i]) && pf_mount(&fs) == FR_OK && pf_open("UPDATE.HEX") == FR_OK;
        while (ok && pf_read(got, 512, &n) == FR_OK && n > 0) {
            for (UINT k = 0; k < n; k++, len++) if (got[k] != (uint8_t)(len * 7u + (len >> 8))) ok = false;
        }
        ok = ok && len == 200000u;
        printf("%s %s\n", ok ? "ok  " : "FAIL", argv[i]);
        failures += !ok;
    }
    printf(failures || argc < 2 ? "%d FAILURE(S)\n" : "ALL TESTS PASSED\n", failures);
    return failures != 0 || argc < 2;
}
