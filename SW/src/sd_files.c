/*******************************************************************************
 * Project:     SeedMate
 * File:        sd_files.c
 *
 * Summary:
 *   SD card files over FatFs. See sd_files.h.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#include <string.h>
#include "sd_files.h"
#include "fatfs/ff.h"
#include "fatfs/diskio.h"
#include "memzero.h"

// SD driver in main.c (a RAM card in the host test)
bool sd_init(void);
bool sd_read_partial(uint32_t sector, uint32_t offset, uint32_t count, uint8_t *dst);
bool sd_write_block(uint32_t sector, const uint8_t *buffer);
#ifdef SD_FILES_HOST_TEST
DWORD sd_host_sector_count(void);
#endif

static FATFS fs;
static FIL file;                // The one open file
static bool card_ready;

// Sectors one sd_files_* call may read or write. A card taken out can answer
// garbage that looks valid, and FatFs then walks a directory of up to 2 MB
// (4096 sectors, seconds on the device) on every pass: a page of the file
// list would take minutes. Past the budget every access fails, so every call
// ends soon. A listing pass needs a few sectors on a real card (the root
// directory and the FAT entries of its chain); saving a PSBT and reading it
// back needs well under the file budget.
#define SD_FILES_LIST_BUDGET 256u
#define SD_FILES_FILE_BUDGET 4096u
static uint32_t sector_budget;

static void budget_reset(uint32_t sectors) {
    sector_budget = sectors;
}

#ifdef SD_FILES_HOST_TEST
// The host test formats and fills its RAM cards with FatFs directly
void sd_files_host_no_budget(void) {
    sector_budget = 0xFFFFFFFFu;
}
#endif

static bool budget_take(void) {
    if (sector_budget == 0) { return false; }
    sector_budget--;
    return true;
}

// ============================================================================
// FatFs disk interface (one drive, 512 byte sectors)
// ============================================================================

DSTATUS disk_initialize(BYTE pdrv) {
    (void)pdrv;
    card_ready = sd_init();
    return card_ready ? 0 : STA_NOINIT;
}

DSTATUS disk_status(BYTE pdrv) {
    (void)pdrv;
    return card_ready ? 0 : STA_NOINIT;
}

DRESULT disk_read(BYTE pdrv, BYTE *buff, LBA_t sector, UINT count) {
    (void)pdrv;
    for (UINT i = 0; i < count; i++) {
        if (!budget_take() || !sd_read_partial(sector + i, 0, 512, buff + 512u * i)) { return RES_ERROR; }
    }
    return RES_OK;
}

DRESULT disk_write(BYTE pdrv, const BYTE *buff, LBA_t sector, UINT count) {
    (void)pdrv;
    for (UINT i = 0; i < count; i++) {
        if (!budget_take() || !sd_write_block(sector + i, buff + 512u * i)) { return RES_ERROR; }
    }
    return RES_OK;
}

DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *buff) {
    (void)pdrv;
    if (cmd == CTRL_SYNC) { return RES_OK; }    // Every block is written before returning
#ifdef SD_FILES_HOST_TEST
    if (cmd == GET_SECTOR_COUNT) { *(LBA_t *)buff = sd_host_sector_count(); return RES_OK; }
    if (cmd == GET_BLOCK_SIZE) { *(DWORD *)buff = 1; return RES_OK; }
#else
    (void)buff;
#endif
    return RES_PARERR;
}

// ============================================================================
// Reading
// ============================================================================

bool sd_files_mount(void) {
    // A card just put in (the vault card changed for a file card) often does
    // not answer its first start: once more, as vault_load() does
    for (int attempt = 0; attempt < 2; attempt++) {
        budget_reset(SD_FILES_FILE_BUDGET);
        f_mount(NULL, "", 0);
        card_ready = false;
        if (f_mount(&fs, "", 1) == FR_OK) { return true; }  // Initializes the card and reads the volume now
    }
    sd_files_unmount();                     // Not a file card: nothing of it is kept
    return false;
}

// The last sector read stays in fs: on a card of the first Seedmate, looked at for
// files, it is its first seed slot (found by monkey_faults.py, 2026-12-25)
void sd_files_unmount(void) {
    f_mount(NULL, "", 0);
    memzero(&fs, sizeof(fs));
    memzero(&file, sizeof(file));
}

// True if the name ends in one of the wanted extensions, in any case
static bool has_extension(const char *name, const char *const *exts, uint32_t ext_count) {
    const char *dot = strrchr(name, '.');
    if (dot == NULL) { return false; }
    for (uint32_t i = 0; i < ext_count; i++) {
        const char *a = dot + 1, *b = exts[i];
        while (*a != '\0' && *b != '\0' && (char)(*a >= 'a' && *a <= 'z' ? *a - 32 : *a) == *b) {
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0') { return true; }
    }
    return false;
}

// Control and non-ASCII bytes (e.g. OEM bytes >= 0x80 in an 8.3 entry) become
// '?' so the list shows them as '?' and selecting the file explains the problem
static void sanitize_name(char *s) {
    for (; *s != '\0'; s++) {
        if ((uint8_t)*s < 0x20u || (uint8_t)*s > 0x7Eu) { *s = '?'; }
    }
}

bool sd_files_find(uint32_t n, const char *const *exts, uint32_t ext_count,
                   char *name, uint32_t *size) {
    budget_reset(SD_FILES_LIST_BUDGET);
    DIR dir;
    FILINFO info;
    bool found = false;
    uint32_t seen = 0;

    if (f_opendir(&dir, "") != FR_OK) { return false; }
    while (f_readdir(&dir, &info) == FR_OK && info.fname[0] != '\0' && ++seen <= SD_FILES_MAX_ENTRIES) {
        if (info.fattrib & (AM_DIR | AM_HID | AM_SYS)) { continue; }
        sanitize_name(info.fname);
        if (!has_extension(info.fname, exts, ext_count)) { continue; }
        if (n-- != 0) { continue; }

        (void)memcpy(name, info.fname, SD_FILES_NAME_LEN);
        *size = (uint32_t)info.fsize;
        found = true;
        break;
    }
    f_closedir(&dir);
    return found;
}

// Names compared with ASCII letters in upper case, as FAT treats them
static int name_cmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        uint8_t x = (*a >= 'a' && *a <= 'z') ? (uint8_t)(*a - 32) : (uint8_t)*a;
        uint8_t y = (*b >= 'a' && *b <= 'z') ? (uint8_t)(*b - 32) : (uint8_t)*b;
        if (x != y) { return (int)x - (int)y; }
        a++;
        b++;
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int32_t sd_files_next_sorted(const char *after, int32_t after_entry,
                             const char *const *exts, uint32_t ext_count, char *name) {
    budget_reset(SD_FILES_LIST_BUDGET);
    DIR dir;
    FILINFO info;
    int32_t best = -1, n = 0;
    uint32_t seen = 0;

    if (f_opendir(&dir, "") != FR_OK) { return -1; }
    while (f_readdir(&dir, &info) == FR_OK && info.fname[0] != '\0' && ++seen <= SD_FILES_MAX_ENTRIES) {
        if (info.fattrib & (AM_DIR | AM_HID | AM_SYS)) { continue; }
        sanitize_name(info.fname);
        if (!has_extension(info.fname, exts, ext_count)) { continue; }
        int after_cmp = (after == NULL) ? 1 : name_cmp(info.fname, after);
        if ((after_cmp > 0 || (after_cmp == 0 && n > after_entry)) &&
            (best < 0 || name_cmp(info.fname, name) < 0)) {
            best = n;
            (void)memcpy(name, info.fname, SD_FILES_NAME_LEN);
        }
        n++;
    }
    f_closedir(&dir);
    return best;
}

bool sd_files_open(const char *name) {
    budget_reset(SD_FILES_FILE_BUDGET);
    f_close(&file);
    return f_open(&file, name, FA_READ) == FR_OK;
}

int32_t sd_files_read(void *dst, uint32_t len) {
    budget_reset(SD_FILES_FILE_BUDGET);
    UINT got = 0;
    if (f_read(&file, dst, (UINT)len, &got) != FR_OK) { return -1; }
    return (int32_t)got;
}

// ============================================================================
// Writing
// ============================================================================

bool sd_files_free_name(const char *stem, const char *ext, char *name) {
    budget_reset(SD_FILES_FILE_BUDGET);
    size_t n = strlen(stem), e = strlen(ext);
    FILINFO info;

    if (n + 2 + e >= SD_FILES_NAME_LEN) { return false; }
    for (int k = 1; k <= 9; k++) {
        size_t len = n;
        (void)memcpy(name, stem, n);
        if (k > 1) {
            name[len++] = '-';
            name[len++] = (char)('0' + k);
        }
        (void)memcpy(&name[len], ext, e + 1);

        FRESULT r = f_stat(name, &info);
        if (r == FR_NO_FILE) { return true; }
        if (r != FR_OK) { return false; }
    }
    return false;
}

bool sd_files_new_name(const char *src, char *name) {
    static const char suffix[] = "-signed";
    const size_t room = SD_FILES_NAME_LEN - 1 - (sizeof(suffix) - 1) - 2 - 5;     // "-2" ".psbt"
    char stem[SD_FILES_NAME_LEN];
    size_t n = 0;

    if (src != NULL) {
        const char *dot = strrchr(src, '.');
        n = (dot != NULL) ? (size_t)(dot - src) : strlen(src);
        if (n > room) { n = room; }
    }
    if (n > 0) {
        // The name comes from the card: a path separator, a drive colon, a
        // wildcard or a control character becomes '_' (audit IND-M13)
        for (size_t i = 0; i < n; i++) {
            char ch = src[i];
            stem[i] = ((unsigned char)ch < 0x20 || strchr("/\\:*?\"<>|", ch) != NULL) ? '_' : ch;
        }
        (void)memcpy(&stem[n], suffix, sizeof(suffix));
    } else {
        (void)memcpy(stem, "signed", 7);                      // A PSBT that came from a QR
    }
    return sd_files_free_name(stem, ".psbt", name);
}

sd_save_t sd_files_save(const char *name, const uint8_t *data, uint32_t len,
                        void (*progress)(bool verifying, uint32_t done, uint32_t total)) {
    budget_reset(SD_FILES_FILE_BUDGET);
    UINT done;
    uint32_t pos = 0;
    sd_save_t result = SD_SAVE_OK;

    f_close(&file);
    FRESULT r = f_open(&file, name, FA_WRITE | FA_CREATE_NEW);
    if (r == FR_EXIST) { return SD_SAVE_EXISTS; }
    if (r == FR_DENIED) { return SD_SAVE_FULL; }         // No free directory entry
    if (r != FR_OK) { return SD_SAVE_WRITE_ERROR; }

    while (pos < len) {
        uint32_t chunk = (len - pos > 512u) ? 512u : len - pos;
        r = f_write(&file, &data[pos], (UINT)chunk, &done);
        if (r != FR_OK) { result = SD_SAVE_WRITE_ERROR; break; }
        if (done < chunk) { result = SD_SAVE_FULL; break; }
        pos += chunk;
        if (progress != NULL) { progress(false, pos, len); }
    }
    if (f_close(&file) != FR_OK && result == SD_SAVE_OK) { result = SD_SAVE_WRITE_ERROR; }

    // Read back what was written, from the card
    if (result == SD_SAVE_OK) {
        uint8_t back[64];
        if (f_open(&file, name, FA_READ) != FR_OK || f_size(&file) != len) { result = SD_SAVE_VERIFY_ERROR; }
        for (pos = 0; result == SD_SAVE_OK && pos < len; pos += done) {
            uint32_t chunk = (len - pos > sizeof(back)) ? sizeof(back) : len - pos;
            if (f_read(&file, back, (UINT)chunk, &done) != FR_OK || done != chunk ||
                memcmp(back, &data[pos], chunk) != 0) {
                result = SD_SAVE_VERIFY_ERROR;
                break;
            }
            if (progress != NULL && (((pos + done) & 511u) == 0 || pos + done == len)) { progress(true, pos + done, len); }
        }
        f_close(&file);
    }
    // No half or wrong file is left: with a fresh budget, and said when the
    // card does not let it go (audit IND-M13)
    if (result != SD_SAVE_OK) {
        budget_reset(SD_FILES_FILE_BUDGET);
        FRESULT u = f_unlink(name);
        if (u != FR_OK && u != FR_NO_FILE) { result = SD_SAVE_NOT_REMOVED; }
    }
    return result;
}

// ============================================================================
// Formatting (FORMAT FILES CARD)
// ============================================================================

#define FMT_WIPED    2048u      // The first 1 MB: seed slots, vault, marker, old partition table
#define FMT_START    8192u      // The volume starts at 4 MB, as on a card from the shop
#define FMT_RESERVED 32u        // Sectors before the first FAT: boot sector, FSInfo and their copies

static void put32(uint8_t *p, uint32_t v) {
    for (uint32_t i = 0; i < 4u; i++) { p[i] = (uint8_t)(v >> (8u * i)); }
}

static uint32_t block_sum(const uint8_t *p) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < 512u; i++) { sum = sum * 31u + p[i]; }
    return sum;
}

// Writes a block and reads it back into work, which is the same after it: a
// card that keeps something else without saying so is found
static bool format_write(uint32_t sector, uint8_t *work) {
    const uint32_t sum = block_sum(work);
    return sd_write_block(sector, work) && sd_read_partial(sector, 0, 512, work) && block_sum(work) == sum;
}

// Writes work with the 55 AA of a boot record when asked, and clears it
static bool format_put(uint32_t sector, uint8_t *work, bool boot) {
    if (boot) {
        work[510] = 0x55;
        work[511] = 0xAA;
    }
    bool ok = format_write(sector, work);
    (void)memset(work, 0, 512);
    return ok;
}

sd_format_t sd_files_format(uint32_t sectors, uint32_t serial, uint8_t *work,
                            bool (*step)(uint32_t done, uint32_t total)) {
    static const uint8_t head[] = {0xEB, 0x58, 0x90, 'M', 'S', 'D', 'O', 'S', '5', '.', '0', 0, 2};
    static const uint8_t part[] = {0xFE, 0xFF, 0xFF, 0x0C, 0xFE, 0xFF, 0xFF};  // FAT32, by sector number
    if (sectors < SD_FORMAT_MIN_SECTORS) { return SD_FORMAT_ERROR; }
    const uint32_t volume = sectors - FMT_START;
    // 32 KB clusters, as cards of 4 to 32 GB come, so the FATs are short; 4 KB under 3 GB
    const uint32_t cluster = (sectors < 6291456u) ? 8u : 64u;
    // Sectors of a FAT: 128 entries each, one a cluster and two reserved, for
    // the clusters that fit once both FATs are taken out of the volume
    const uint32_t per_fat = 128u * cluster + 2u;
    const uint32_t fat = (volume - FMT_RESERVED + 2u * cluster + per_fat - 1u) / per_fat;
    const uint32_t first_fat = FMT_START + FMT_RESERVED;
    const uint32_t total = FMT_WIPED + FMT_RESERVED + 2u * fat + cluster;

    sd_files_unmount();
    (void)memset(work, 0, 512);
    for (uint32_t i = 0; i < total; i++) {
        if ((i % 64u) == 0 && !step(i, total)) { return SD_FORMAT_STOPPED; }
        if (!format_write((i < FMT_WIPED) ? i : FMT_START + i - FMT_WIPED, work)) { return SD_FORMAT_ERROR; }
    }
    for (uint32_t i = 0; i < 2u; i++) {             // Cluster 2 is the root directory, one cluster
        put32(&work[0], 0x0FFFFFF8u);
        put32(&work[4], 0x0FFFFFFFu);
        put32(&work[8], 0x0FFFFFFFu);
        if (!format_put(first_fat + i * fat, work, false)) { return SD_FORMAT_ERROR; }
    }
    for (uint32_t copy = 0; copy < 2u; copy++) {    // Boot sector and FSInfo at 0 and 1, copies at 6 and 7
        (void)memcpy(work, head, sizeof(head));
        work[13] = (uint8_t)cluster;
        work[14] = FMT_RESERVED;
        work[16] = 2;                               // FATs
        work[21] = 0xF8;                            // Media
        work[24] = 63;                              // Geometry, not used
        work[26] = 255;
        put32(&work[28], FMT_START);
        put32(&work[32], volume);
        put32(&work[36], fat);
        work[44] = 2;                               // Cluster of the root directory
        work[48] = 1;                               // FSInfo
        work[50] = 6;                               // Copy of the boot sector
        work[64] = 0x80;
        work[66] = 0x29;
        put32(&work[67], serial);
        (void)memcpy(&work[71], "NO NAME    FAT32   ", 19);
        if (!format_put(FMT_START + 6u * copy, work, true)) { return SD_FORMAT_ERROR; }
        put32(&work[0], 0x41615252u);
        put32(&work[484], 0x61417272u);
        put32(&work[488], (volume - FMT_RESERVED - 2u * fat) / cluster - 1u);   // Free clusters
        put32(&work[492], 3u);                                                  // The first of them
        if (!format_put(FMT_START + 6u * copy + 1u, work, true)) { return SD_FORMAT_ERROR; }
    }
    (void)memcpy(&work[447], part, sizeof(part));
    put32(&work[454], FMT_START);
    put32(&work[458], volume);
    if (!format_put(0, work, true)) { return SD_FORMAT_ERROR; }

    bool ok = sd_files_mount();
    sd_files_unmount();
    return ok ? SD_FORMAT_OK : SD_FORMAT_ERROR;
}
