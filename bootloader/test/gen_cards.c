// Writes the card images that test_pff.c reads with the bootloader's Petit
// FatFs: a FAT16 card of 16 MB and a FAT32 card of 64 MB, formatted with
// FatFs (the application's copy, as a PC would format them, with a partition
// table) and holding UPDATE.HEX. Only the sectors that are not blank are
// written (sector number, then its 512 bytes), so the files stay small.
//   gcc -std=c99 -Wall -O1 -DSD_FILES_HOST_TEST -DFF_USE_MKFS=1 -I../../SW/src gen_cards.c
//       ../../SW/src/sd_files.c ../../SW/src/fatfs/ff.c ../../SW/src/fatfs/ffunicode.c -o gen_cards
//   ./gen_cards     (writes out/card16.img, out/card32.img)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sd_files.h"
#include "fatfs/ff.h"

static uint8_t *card;
static uint32_t card_sectors;

bool sd_init(void) { return card != NULL; }
DWORD sd_host_sector_count(void) { return card_sectors; }
void sd_files_host_no_budget(void);

bool sd_read_partial(uint32_t sector, uint32_t offset, uint32_t count, uint8_t *dst) {
    if (sector >= card_sectors || offset + count > 512) return false;
    memcpy(dst, &card[sector * 512u + offset], count);
    return true;
}

bool sd_write_block(uint32_t sector, const uint8_t *buffer) {
    if (sector >= card_sectors) return false;
    memcpy(&card[sector * 512u], buffer, 512);
    return true;
}

// The content test_pff.c expects in UPDATE.HEX: 5,000 bytes over several clusters
void update_hex_content(uint8_t *out, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) out[i] = (uint8_t)(i * 7 + 3);
}

static int make(const char *path, uint32_t sectors, BYTE fmt) {
    static BYTE work[4096];
    static uint8_t data[5000];
    FATFS fs;
    FIL f;
    UINT bw;
    MKFS_PARM opt = { fmt, 1, 0, 0, 0 };

    card_sectors = sectors;
    card = calloc(sectors, 512);
    sd_files_host_no_budget();
    f_mount(&fs, "", 0);
    if (f_mkfs("", &opt, work, sizeof(work)) != FR_OK) return 1;
    if (f_mount(&fs, "", 1) != FR_OK) return 1;
    if (f_open(&f, "NOTES.TXT", FA_WRITE | FA_CREATE_ALWAYS) != FR_OK) return 1;
    f_write(&f, "other file\r\n", 12, &bw);
    f_close(&f);
    update_hex_content(data, sizeof(data));
    if (f_open(&f, "UPDATE.HEX", FA_WRITE | FA_CREATE_ALWAYS) != FR_OK) return 1;
    if (f_write(&f, data, sizeof(data), &bw) != FR_OK || bw != sizeof(data)) return 1;
    f_close(&f);
    f_mount(NULL, "", 0);

    FILE *o = fopen(path, "wb");
    if (!o) return 1;
    fwrite(&sectors, 4, 1, o);
    static const uint8_t blank[512];
    for (uint32_t s = 0; s < sectors; s++) {
        if (memcmp(&card[s * 512u], blank, 512) != 0) {
            fwrite(&s, 4, 1, o);
            fwrite(&card[s * 512u], 512, 1, o);
        }
    }
    fclose(o);
    free(card);
    card = NULL;
    printf("wrote %s\n", path);
    return 0;
}

int main(void) {
    return make("out/card16.img", 32768, FM_FAT) | make("out/card32.img", 131072, FM_FAT32);
}
