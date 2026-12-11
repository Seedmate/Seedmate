// Requirements (SRS): SR-SET-001, SR-SET-002, SR-SET-003, SR-SET-004, SR-DAT-002
// Host-side test for settings.c with a mock of the reserved flash page. The
// mock fails the test if a double-word is programmed twice without an erase
// (that corrupts the ECC on the real PIC32MM) or if a slot is out of range.
#define SETTINGS_HOST_TEST
#include <stdio.h>
#include <string.h>
#include "settings.c"
#include "app_defs.h"
#include "flags_extract.inc"     // The flag helpers of main.c (extract_flags.py)

static uint8_t page[SETTINGS_SLOTS][8];
static uint8_t written[SETTINGS_SLOTS];
static int erases = 0, writes = 0, double_writes = 0, failures = 0;
static int fail_next_write = 0;

#define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static bool nvm_erase_page(void) {
    memset(page, 0xFF, sizeof(page));
    memset(written, 0, sizeof(written));
    erases++;
    return true;
}

static bool nvm_write_slot(unsigned slot, const uint8_t rec[8]) {
    if (slot >= SETTINGS_SLOTS) { printf("FAIL: slot %u out of range\n", slot); failures++; return false; }
    if (fail_next_write) { fail_next_write = 0; return false; }
    if (written[slot]) double_writes++;
    written[slot] = 1;
    for (int i = 0; i < 8; i++) page[slot][i] &= rec[i];    // Flash can only clear bits
    writes++;
    return true;
}

static void nvm_read_slot(unsigned slot, uint8_t rec[8]) {
    memcpy(rec, page[slot], 8);
}

static void fresh_page(void) {
    nvm_erase_page();
    erases = 0; writes = 0; double_writes = 0;
}

int main(void) {
    // A new or erased page means the factory defaults
    fresh_page();
    CHECK(settings_load() == SETTINGS_DEFAULT);
    CHECK((settings_load() & SETTING_DECOY_OFF) && (settings_load() & SETTING_SEEDQR_OFF));
    CHECK(settings_load() & SETTING_SDWRITE_OFF);

    // Saving the current value writes nothing
    CHECK(settings_save(SETTINGS_DEFAULT) && writes == 0);

    // Round trip, newest wins
    CHECK(settings_save((uint8_t)~SETTING_DECOY_OFF) && settings_load() == (uint8_t)~SETTING_DECOY_OFF);
    CHECK(settings_save((uint8_t)~(SETTING_DECOY_OFF | SETTING_SEEDQR_OFF)));
    CHECK(settings_load() == (uint8_t)~(SETTING_DECOY_OFF | SETTING_SEEDQR_OFF));
    CHECK(settings_save(SETTINGS_DEFAULT) && settings_load() == SETTINGS_DEFAULT);
    CHECK(writes == 3 && erases == 0 && double_writes == 0);

    // Many changes: the page rotates, never writes a slot twice, keeps the last value
    fresh_page();
    for (int i = 0; i < 1000; i++) {
        uint8_t flags = (uint8_t)(0xFC | (i & 1) | ((i & 2) ? 0 : 2));
        if (flags == settings_load()) flags ^= 1;
        CHECK(settings_save(flags));
        CHECK(settings_load() == flags);
    }
    CHECK(double_writes == 0);
    CHECK(erases >= 3 && erases <= 5);          // About one erase every 256 changes
    printf("1000 changes: %d writes, %d erases, %d double writes\n", writes, erases, double_writes);

    // A record that was not completely written (power loss) is ignored
    fresh_page();
    CHECK(settings_save(0xF5));
    memcpy(page[1], (uint8_t[8]){0xA5, 0xF0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 8);    // Half record
    written[1] = 1;
    CHECK(settings_load() == 0xF5);
    CHECK(settings_save(0xF6) && settings_load() == 0xF6);      // Goes to the next blank slot
    CHECK(double_writes == 0);

    // A bad checksum or complement is ignored
    fresh_page();
    CHECK(settings_save(0xFA));
    page[1][0] = 0xA5; page[1][1] = 0x00; page[1][2] = 0x01; page[1][7] = 0x5A;   // flags != ~complement
    CHECK(settings_load() == 0xFA);

    // The KEF field and flags2 have their complements in bytes 5 and 6 (audit
    // IND-M12): a record with a KEF byte that disagrees is ignored; an older
    // record (0xFF 0xFF there) is still taken
    fresh_page();
    CHECK(settings_save(0xFFFE00F5u));
    CHECK(page[0][5] == (uint8_t)~page[0][3] && page[0][6] == (uint8_t)~page[0][4]);
    memcpy(page[1], page[0], 8);
    page[1][1] = 0xF4; page[1][2] = 0x0B; page[1][3] = 0x12;      // KEF byte without its complement
    written[1] = 1;
    CHECK(settings_load() == (0xFE00F5u & SETTINGS_DEFAULT));
    memcpy(page[2], (uint8_t[8]){0xA5, 0xF3, 0x0C, 0xF6, 0xFF, 0xFF, 0xFF, 0x5A}, 8);   // Older firmware's
    written[2] = 1;
    CHECK(settings_load() == 0xFFF6F3u);

    // A blank slot before a record is never written: the next record goes after
    // the last slot used, so the newest is always the last (audit IND-M12)
    fresh_page();
    memcpy(page[2], (uint8_t[8]){0xA5, 0xF3, 0x0C, 0xF6, 0xFF, 0xFF, 0xFF, 0x5A}, 8);
    written[2] = 1;
    CHECK(settings_save(0xFFFFF1u) && written[3] && !written[0] && settings_load() == 0xFFFFF1u);
    CHECK(double_writes == 0);

    // A write the flash refuses is reported and leaves the settings as they were
    fresh_page();
    CHECK(settings_save(0xFB));
    fail_next_write = 1;
    CHECK(!settings_save(0xFC));
    CHECK(settings_load() == 0xFB);

    // KEF iterations in the high byte: 0xFF (blank or older record) is the
    // default, 10 steps (100,000, audit IND-H13); 1 step has its own code 0x00;
    // every other count is coded as an older firmware wrote it
    CHECK(SETTING_KEF_STEPS(SETTINGS_DEFAULT) == 10 && KEF_DEFAULT_STEPS == 10);
    CHECK(SETTING_KEF_FIELD(10) == 0xFF00 && SETTING_KEF_FIELD(1) == 0x0000);
    for (unsigned steps = 1; steps <= 30; steps++) {
        uint32_t f = (SETTINGS_DEFAULT & ~SETTING_KEF_MASK) | SETTING_KEF_FIELD(steps);
        CHECK(SETTING_KEF_STEPS(f) == steps && kef_steps_from(f) == steps);
        if (steps != 1) {
            uint32_t old = (SETTINGS_DEFAULT & ~SETTING_KEF_MASK) | ((uint32_t)(uint8_t)~(steps - 1u) << 8);
            CHECK(kef_steps_from(old) == steps);                    // Older firmware's code
        }
    }
    CHECK(kef_steps_from((SETTINGS_DEFAULT & ~SETTING_KEF_MASK) | 0x8000) == 10);   // Out of range: default
    fresh_page();
    memcpy(page[0], (uint8_t[8]){0xA5, 0xF7, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x5A}, 8);   // Older firmware's record
    written[0] = 1;
    CHECK(settings_load() == 0xFFFFF7 && SETTING_KEF_STEPS(settings_load()) == 10);
    CHECK(settings_load() & SETTING_PREVTX_OFF);            // flags2 0xFF: refused, the default
    {
        uint32_t f = 0xFF00F7 | SETTING_KEF_FIELD(30);
        CHECK(settings_save(f) && settings_load() == f && SETTING_KEF_STEPS(settings_load()) == 30);
        CHECK(settings_save(f | 0x08) && SETTING_KEF_STEPS(settings_load()) == 30);   // Kept with other changes
        CHECK(settings_save(f | 0x08) && writes == 2);                                  // Same value: no write
    }

    // SIGN WITHOUT PREV TX lives in the third byte (flags2, record byte 4):
    // turned on and off it keeps every other setting, and they keep it
    fresh_page();
    {
        uint32_t f = flags_with_idle(flags_with_kef(SETTINGS_DEFAULT & ~(uint32_t)SETTING_SEEDQR_OFF, 12), 2);
        CHECK(settings_save(f & ~(uint32_t)SETTING_PREVTX_OFF));
        CHECK(page[0][4] == 0xFE && page[0][5] == (uint8_t)~page[0][3] && page[0][6] == 0x01);   // Complements (IND-M12)
        CHECK(!(settings_load() & SETTING_PREVTX_OFF) && kef_steps_from(settings_load()) == 12 &&
              idle_from_flags((uint8_t)settings_load()) == 2 && !(settings_load() & SETTING_SEEDQR_OFF));
        CHECK(settings_save(flags_with_kef(settings_load(), 3)) && !(settings_load() & SETTING_PREVTX_OFF));
        CHECK(settings_save(flags_with_idle(settings_load(), 0)) && !(settings_load() & SETTING_PREVTX_OFF));
        CHECK(settings_save(settings_load() | SETTING_PREVTX_OFF) && (settings_load() & SETTING_PREVTX_OFF) &&
              kef_steps_from(settings_load()) == 3 && !(settings_load() & SETTING_SEEDQR_OFF));
        CHECK(double_writes == 0);
    }

    // Changing AUTO UNLOAD keeps KEF ITERATIONS and every other flag, and the
    // other way round (audit IND-H2: AUTO UNLOAD used to reset KEF to 10,000)
    for (unsigned steps = 1; steps <= cKEF_STEPS_MAX; steps++) {
        for (uint8_t opt = 0; opt < cIDLE_n_opt; opt++) {
            for (unsigned low = 0; low < 0x20; low++) {      // The flag bits below the AUTO UNLOAD field
                uint32_t f = SETTING_KEF_FIELD(steps) | idle_field(opt) | low | (low & 1 ? SETTING_PREVTX_OFF : 0);
                for (uint8_t o2 = 0; o2 < cIDLE_n_opt; o2++) {
                    uint32_t g = flags_with_idle(f, o2);
                    CHECK(kef_steps_from(g) == steps && idle_from_flags((uint8_t)g) == o2 && (g & 0x1F) == low &&
                          (g & SETTING_PREVTX_OFF) == (f & SETTING_PREVTX_OFF));
                }
                for (unsigned s2 = 1; s2 <= cKEF_STEPS_MAX; s2 += 7) {
                    uint32_t g = flags_with_kef(f, (uint8_t)s2);
                    CHECK(kef_steps_from(g) == s2 && idle_from_flags((uint8_t)g) == opt && (g & 0x1F) == low &&
                          (g & SETTING_PREVTX_OFF) == (f & SETTING_PREVTX_OFF));
                }
            }
        }
    }
    {   // The whole path: saved, read back
        fresh_page();
        CHECK(settings_save(flags_with_kef(SETTINGS_DEFAULT, 20)));
        CHECK(settings_save(flags_with_idle(settings_load(), 4)));
        CHECK(kef_steps_from(settings_load()) == 20 && idle_from_flags((uint8_t)settings_load()) == 4);
    }

    if (failures == 0) printf("test_settings: all tests passed\n");
    return failures != 0;
}
