// Host test of the bootloader's Petit FatFs (pff.c, with its Seedmate checks of
// audit IND-M7) on the cards of gen_cards.c: FAT16 and FAT32 mount and
// UPDATE.HEX reads back exactly; a boot sector with any field out of range
// (sectors per cluster 0 or not a power of two, 0 or 3 FATs, sectors of 1024
// bytes, a system area larger than the volume, a FAT size that would wrap or
// is 0, a system area whose sum wraps, a FAT32 root directory cluster 0, 1 or
// past the volume)
// is refused as no file system, and an error code of disk_initialize() other
// than bit 0 is no longer taken for success (SR-BL-002, SR-BL-009).
//   gcc -std=c99 -Wall -O1 -I../src test_pff.c ../src/pff.c -o test_pff
//   ./test_pff      (after gen_cards)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "pff.h"
#include "diskio.h"

static uint8_t *card;
static uint32_t card_sectors;
static DSTATUS init_result;
static int failures;

#define CHECK(c, what) do { if (c) printf("ok   %s\n", what); \
                            else { printf("FAIL %s (line %d)\n", what, __LINE__); failures++; } } while (0)

DSTATUS disk_initialize(void) { return init_result; }

DRESULT disk_readp(BYTE *buff, DWORD sector, UINT offset, UINT count) {
    if (offset + count > 512) return RES_PARERR;        // As the device's diskio.c (audit IND-M7)
    if (sector >= card_sectors) return RES_ERROR;
    if (buff) memcpy(buff, &card[sector * 512u + offset], count);
    return RES_OK;
}

static void load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("cannot open %s: run gen_cards first\n", path);
        exit(1);
    }
    free(card);
    if (fread(&card_sectors, 4, 1, f) != 1) exit(1);
    card = calloc(card_sectors, 512);
    uint32_t s;
    while (fread(&s, 4, 1, f) == 1) {
        if (s >= card_sectors || fread(&card[s * 512u], 512, 1, f) != 1) exit(1);
    }
    fclose(f);
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static void wr16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, v); wr16(p + 2, v >> 16); }

// The boot sector of the volume: sector 0, or the first partition of the table
static uint8_t *volume_boot(void) {
    uint8_t *s0 = card;
    if (s0[510] == 0x55 && s0[511] == 0xAA && (memcmp(&s0[54], "FAT", 3) == 0 || memcmp(&s0[82], "FAT", 3) == 0)) return s0;
    uint32_t lba = s0[454] | (s0[455] << 8) | (s0[456] << 16) | ((uint32_t)s0[457] << 24);
    return &card[lba * 512u];
}

static bool reads_update_hex(void) {
    static uint8_t got[6000], want[5000];
    FATFS fs;
    UINT n = 0, total = 0;
    for (uint32_t i = 0; i < sizeof(want); i++) want[i] = (uint8_t)(i * 7 + 3);
    if (pf_mount(&fs) != FR_OK || pf_open("UPDATE.HEX") != FR_OK) return false;
    do {
        if (pf_read(&got[total], 512, &n) != FR_OK) return false;
        total += n;
    } while (n == 512 && total < sizeof(got) - 512);
    return total == sizeof(want) && memcmp(got, want, sizeof(want)) == 0;
}

// One field of the boot sector changed: the card must be refused, then the
// field is put back
static void refused(const char *what, int offset, int size, uint32_t value) {
    uint8_t *b = volume_boot();
    uint8_t keep[4];
    FATFS fs;
    memcpy(keep, &b[offset], (size_t)size);
    if (size == 1) b[offset] = (uint8_t)value;
    else if (size == 2) wr16(&b[offset], value);
    else wr32(&b[offset], value);
    CHECK(pf_mount(&fs) == FR_NO_FILESYSTEM, what);
    memcpy(&b[offset], keep, (size_t)size);
}

static void run(const char *path, bool fat32) {
    FATFS fs;
    printf("%s\n", path);
    load(path);
    init_result = 0;
    CHECK(reads_update_hex(), "mounts, UPDATE.HEX reads back exactly");

    refused("sectors per cluster 0", 13, 1, 0);
    refused("sectors per cluster 3", 13, 1, 3);
    refused("no FAT", 16, 1, 0);
    refused("three FATs", 16, 1, 3);
    refused("sectors of 1024 bytes", 11, 2, 1024);
    uint8_t *b = volume_boot();
    uint32_t reserved = rd16(&b[14]);
    if (rd16(&b[19]) != 0) refused("system area larger than the volume", 19, 2, reserved + 1);
    else refused("system area larger than the volume", 32, 4, reserved + 1);
    if (fat32) {
        refused("FAT size that would wrap", 36, 4, 0x80000000u);
        // Audits Neon AUD-L1 and Carbon SM-NEW-08 (2026-12-17): a FAT size
        // whose sum with the reserved sectors wrapped past 32 bits, no FAT
        // size at all, and a root directory cluster outside the volume
        refused("FAT size of 2^30 sectors", 36, 4, 0x40000000u);
        refused("FAT size 0", 36, 4, 0);
        refused("root directory cluster 0", 44, 4, 0);
        refused("root directory cluster 1", 44, 4, 1);
        refused("root directory cluster past the volume", 44, 4, 0x0FFFFFF0u);
        uint8_t keep[6];
        memcpy(keep, &b[14], 2);
        memcpy(keep + 2, &b[36], 4);
        wr16(&b[14], 0x0300);
        wr32(&b[36], 0x7FFFFF00u);          // 2 x 0x7FFFFF00 + 0x300 wraps to 0x100
        CHECK(pf_mount(&fs) == FR_NO_FILESYSTEM, "system area that wrapped past 32 bits");
        memcpy(&b[14], keep, 2);
        memcpy(&b[36], keep + 2, 4);
    } else {
        refused("FAT size that would wrap", 22, 2, 0xFFFF);   // 16 bit: wraps nothing, larger than the volume
    }
    CHECK(reads_update_hex(), "every field put back: reads again");

    init_result = 6;                // ACMD41 timeout: bit 0 clear
    CHECK(pf_mount(&fs) == FR_NOT_READY, "disk_initialize() code 6 is an error");
    init_result = 8;                // CMD16 failed: bit 0 clear
    CHECK(pf_mount(&fs) == FR_NOT_READY, "disk_initialize() code 8 is an error");
    init_result = 0;
}

int main(void) {
    run("out/card16.img", false);
    run("out/card32.img", true);
    uint8_t buf[16];
    card_sectors = 1;
    CHECK(disk_readp(buf, 0, 510, 16) == RES_PARERR, "a read past the sector is refused (mock as diskio.c)");
    free(card);
    printf(failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
