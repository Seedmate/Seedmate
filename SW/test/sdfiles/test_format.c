// Requirements (SRS): SR-SD-011
// Host test of sd_files_format() (FORMAT FILES CARD) on simulated cards from
// 512 MB to 1 TB, of which only the sectors written are kept, the others read
// as 0xE5 (old content of the card): the volume mounts with the application's
// FatFs as FAT32 with the free clusters its FAT really has, a file is saved
// and read back, and nothing outside the sectors it says is written. A card
// that refuses any one write or keeps it changed, a stop at any step and a cut after any write
// leave no volume that mounts. The cards go to out/, where check_fat32.py
// (written from the FAT specification) and test_format_boot.c (the
// bootloader's reader) open them. Run by build_test.bat.
#include <stdio.h>
#include <stdlib.h>
#include "sparse.h"
#include "sd_files.h"
#include "fatfs/ff.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static uint32_t writes, fail_at, garble_at, stop_at, steps;    // fail_at: this write and the later ones are refused (1 = first)
static uint32_t highest, last_sector, step_total;
void sd_files_host_no_budget(void);
bool sd_init(void) { return true; }
DWORD sd_host_sector_count(void) { return card_sectors; }

bool sd_read_partial(uint32_t sector, uint32_t offset, uint32_t count, uint8_t *dst) {
    uint8_t b[512];
    if (sector >= card_sectors) return false;
    card_read(sector, b);
    memcpy(dst, b + offset, count);
    return true;
}

bool sd_write_block(uint32_t sector, const uint8_t *b) {
    if (sector >= card_sectors) return false;
    writes++;
    if (fail_at != 0 && writes >= fail_at) return false;
    if (sector > highest) highest = sector;
    last_sector = sector;
    if (writes == garble_at) {                      // The card keeps one byte changed and says nothing
        uint8_t bad[512];
        memcpy(bad, b, 512);
        bad[(garble_at * 37u) % 512u] ^= 0x10;
        b = bad;
        card_write(sector, b);
        return true;
    }
    card_write(sector, b);
    return true;
}

static bool step(uint32_t done, uint32_t total) {
    CHECK(done < total && done == steps * 64u);
    step_total = total;
    steps++;
    return steps != stop_at;
}

static void new_card(uint32_t sectors) {
    card_clear(sectors);
    writes = fail_at = garble_at = stop_at = steps = highest = 0;
}

static sd_format_t format(uint32_t sectors) {
    static uint8_t work[512 + 16];
    memset(work, 0xA5, sizeof(work));               // As a caller may leave it
    sd_format_t r = sd_files_format(sectors, 0x12345678u, work, step);
    for (int i = 512; i < 528; i++) CHECK(work[i] == 0xA5);
    return r;
}

static void size(uint32_t sectors, const char *name) {
    static uint8_t data[200000], back[200000];
    char path[40];
    FATFS *fs;
    DWORD said = 0, real = 0;

    new_card(sectors);
    CHECK(format(sectors) == SD_FORMAT_OK);
    uint32_t n = writes;
    CHECK(last_sector == 0);                        // The partition table last
    CHECK(n == step_total + 7u);                    // The FATs' first sectors, boot sectors, table
    CHECK(highest < 8192u + step_total);
    CHECK(sd_files_mount());
    sd_files_host_no_budget();
    CHECK(f_getfree("", &said, &fs) == FR_OK && fs->fs_type == FS_FAT32);
    uint32_t clusters = fs->n_fatent - 2u, kb = fs->csize / 2u;
    CHECK(clusters >= 65525u);
    CHECK(said == clusters - 1u);                   // What FSInfo says (the root directory has one)
    if (clusters < 2000000u) {                      // And what the FAT says, counted entry by entry
        fs->free_clst = 0xFFFFFFFFu;
        CHECK(f_getfree("", &real, &fs) == FR_OK && real == said);
    }
    for (uint32_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 7u + (i >> 8));
    CHECK(sd_files_save("UPDATE.HEX", data, sizeof(data), NULL) == SD_SAVE_OK);
    CHECK(sd_files_mount() && sd_files_open("UPDATE.HEX"));
    CHECK(sd_files_read(back, sizeof(back)) == (int32_t)sizeof(back) && memcmp(back, data, sizeof(data)) == 0);
    sd_files_unmount();
    sprintf(path, "out/%s.card", name);
    card_save(path);
    printf("%-8s %9u clusters of %u KB, %u sectors written\n", name, (unsigned)clusters, (unsigned)kb, (unsigned)n);
}

int main(void) {
    static const uint32_t mb[] = {512, 1000, 1900, 3000, 3071, 3072, 3800, 7600, 15200, 30400, 60800, 121600, 243200, 488000, 1000000};
    char name[16];

    for (unsigned i = 0; i < sizeof(mb) / sizeof(mb[0]); i++) {
        sprintf(name, "%uMB", (unsigned)mb[i]);
        size(mb[i] * 2048u, name);
    }
    size(SD_FORMAT_MIN_SECTORS, "smallest");
    size(15523840u + 1777u, "odd");                 // Not a whole number of anything

    new_card(SD_FORMAT_MIN_SECTORS - 1u);           // Too small: nothing written
    CHECK(format(SD_FORMAT_MIN_SECTORS - 1u) == SD_FORMAT_ERROR && writes == 0);

    // On a card that had a FAT32 volume with a file: every write refused in
    // turn from the last back (the same as a cut there), then a sample of the
    // rest; STOP at each step
    const uint32_t small = 1000000u;
    new_card(small);
    CHECK(format(small) == SD_FORMAT_OK);
    const uint32_t all = writes, all_steps = steps;
    uint32_t cases = 0;
    for (uint32_t at = 1; at <= all; at += (at > 40u && at + 40u < all) ? 97u : 1u) {
        new_card(small);
        CHECK(format(small) == SD_FORMAT_OK);
        CHECK(sd_files_mount() && sd_files_save("OLD.TXT", (const uint8_t *)"old", 3, NULL) == SD_SAVE_OK);
        writes = steps = 0;
        fail_at = at;
        CHECK(format(small) == SD_FORMAT_ERROR && writes == at);
        fail_at = 0;
        if (at > 1u) CHECK(!sd_files_mount());      // With the first refused the old card is untouched
        else CHECK(sd_files_mount() && sd_files_open("OLD.TXT"));
        sd_files_unmount();
        cases++;
    }
    for (uint32_t at = 1; at <= all; at += (at > 40u && at + 40u < all) ? 97u : 1u) {
        new_card(small);
        garble_at = at;
        CHECK(format(small) == SD_FORMAT_ERROR && writes == at);
        cases++;
    }
    for (uint32_t at = 1; at <= all_steps; at++) {
        new_card(small);
        CHECK(format(small) == SD_FORMAT_OK);
        writes = steps = 0;
        stop_at = at;
        CHECK(format(small) == SD_FORMAT_STOPPED && steps == at && writes == 64u * (at - 1u));
        CHECK(sd_files_mount() == (at == 1u));
        sd_files_unmount();
        cases++;
    }
    printf("%u writes refused, stored wrong or stops: none taken for a formatted card\n", (unsigned)cases);
    printf(failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
