// Card images with a FAT file system for the simulator, made and read with the
// application's own FatFs (as a PC would format the card, with a partition
// table):
//   fat_card make IMAGE MB FILE...    format a card of MB megabytes (FAT16 up to
//                                     32, FAT32 over) and copy the files into its
//                                     root directory under their own names
//   fat_card list IMAGE               names and sizes of the root directory
//   fat_card get IMAGE NAME FILE      copy the file NAME of the card to FILE
//   fat_card fill IMAGE               add FILLER.BIN, as large as the free space: a full card
//   fat_card many IMAGE COUNT FILE    add COUNT copies of FILE, named F001.PSBT, F002.PSBT...
// The image is the whole card, sector after sector, as "card file" of the
// simulator takes it and "card save" writes it.
// Build: see build_sim.bat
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
    memcpy(dst, &card[(size_t)sector * 512u + offset], count);
    return true;
}

bool sd_write_block(uint32_t sector, const uint8_t *buffer) {
    if (sector >= card_sectors) return false;
    memcpy(&card[(size_t)sector * 512u], buffer, 512);
    return true;
}

static int fail(const char *what, const char *name) {
    printf("fat_card: %s %s\n", what, name);
    return 1;
}

static const char *base_name(const char *path) {
    const char *name = path;
    for (const char *p = path; *p; p++) if (*p == '/' || *p == '\\') name = p + 1;
    return name;
}

static int save_image(const char *path) {
    FILE *o = fopen(path, "wb");
    if (o == NULL || fwrite(card, 512, card_sectors, o) != card_sectors) return fail("cannot write", path);
    fclose(o);
    return 0;
}

static int load_image(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return fail("cannot open", path);
    fseek(f, 0, SEEK_END);
    card_sectors = (uint32_t)(ftell(f) / 512);
    rewind(f);
    card = malloc((size_t)card_sectors * 512u);
    if (card == NULL || fread(card, 512, card_sectors, f) != card_sectors) return fail("cannot read", path);
    fclose(f);
    return 0;
}

int main(int argc, char **argv) {
    static BYTE work[4096];
    static uint8_t data[65536];
    static FATFS fs;
    FIL f;
    UINT n;

    sd_files_host_no_budget();
    if (argc >= 4 && strcmp(argv[1], "make") == 0) {
        uint32_t mb = (uint32_t)strtoul(argv[3], NULL, 10);
        if (mb < 2 || mb > 2048) return fail("card size 2..2048 MB, not", argv[3]);
        MKFS_PARM opt = { (BYTE)(mb > 32 ? FM_FAT32 : FM_FAT), 1, 0, 0, 0 };
        card_sectors = mb * 2048u;
        card = calloc(card_sectors, 512);
        if (card == NULL) return fail("no memory for", argv[3]);
        f_mount(&fs, "", 0);
        if (f_mkfs("", &opt, work, sizeof(work)) != FR_OK || f_mount(&fs, "", 1) != FR_OK) return fail("cannot format", argv[2]);
        for (int i = 4; i < argc; i++) {
            FILE *in = fopen(argv[i], "rb");
            if (in == NULL) return fail("cannot open", argv[i]);
            if (f_open(&f, base_name(argv[i]), FA_WRITE | FA_CREATE_NEW) != FR_OK) return fail("cannot create", argv[i]);
            size_t got;
            while ((got = fread(data, 1, sizeof(data), in)) > 0) {
                if (f_write(&f, data, (UINT)got, &n) != FR_OK || n != got) return fail("cannot write", argv[i]);
            }
            f_close(&f);
            fclose(in);
        }
        f_mount(NULL, "", 0);
        return save_image(argv[2]);
    }
    if (argc >= 3 && (strcmp(argv[1], "list") == 0 || (argc == 5 && strcmp(argv[1], "get") == 0))) {
        if (load_image(argv[2]) != 0) return 1;
        if (f_mount(&fs, "", 1) != FR_OK) return fail("no FAT volume in", argv[2]);
        if (argv[1][0] == 'l') {
            DIR dir;
            FILINFO info;
            if (f_opendir(&dir, "") != FR_OK) return fail("cannot list", argv[2]);
            while (f_readdir(&dir, &info) == FR_OK && info.fname[0] != '\0') {
                printf("%8u  %s\n", (unsigned)info.fsize, info.fname);
            }
            return 0;
        }
        if (f_open(&f, argv[3], FA_READ) != FR_OK) return fail("no such file on the card:", argv[3]);
        FILE *o = fopen(argv[4], "wb");
        if (o == NULL) return fail("cannot write", argv[4]);
        while (f_read(&f, data, sizeof(data), &n) == FR_OK && n > 0) fwrite(data, 1, n, o);
        fclose(o);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "fill") == 0) {
        if (load_image(argv[2]) != 0) return 1;
        if (f_mount(&fs, "", 1) != FR_OK) return fail("no FAT volume in", argv[2]);
        if (f_open(&f, "FILLER.BIN", FA_WRITE | FA_CREATE_NEW) != FR_OK) return fail("cannot create FILLER.BIN in", argv[2]);
        memset(data, 0x55, sizeof(data));
        do {                                    // Until the card takes no more: no free cluster is left
            n = 0;
        } while (f_write(&f, data, 512, &n) == FR_OK && n == 512);
        f_close(&f);
        f_mount(NULL, "", 0);
        return save_image(argv[2]);
    }
    if (argc == 5 && strcmp(argv[1], "many") == 0) {
        int count = atoi(argv[3]) % 1000;
        FILE *in = fopen(argv[4], "rb");
        if (in == NULL) return fail("cannot open", argv[4]);
        size_t got = fread(data, 1, sizeof(data), in);
        fclose(in);
        if (load_image(argv[2]) != 0) return 1;
        if (f_mount(&fs, "", 1) != FR_OK) return fail("no FAT volume in", argv[2]);
        for (int i = 1; i <= count; i++) {
            char name[24];
            sprintf(name, "F%03d.PSBT", i);
            if (f_open(&f, name, FA_WRITE | FA_CREATE_NEW) != FR_OK) return fail("cannot create", name);
            if (f_write(&f, data, (UINT)got, &n) != FR_OK || n != got) return fail("cannot write", name);
            f_close(&f);
        }
        f_mount(NULL, "", 0);
        return save_image(argv[2]);
    }
    printf("usage: fat_card make IMAGE MB FILE... | list IMAGE | get IMAGE NAME FILE\n");
    return 1;
}
