/*******************************************************************************
 * Project:     SeedMate
 * File:        settings.c
 *
 * Summary:
 *   Permanent settings in a reserved flash page (see settings.h).
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#include <string.h>
#include "settings.h"

#ifndef SETTINGS_HOST_TEST
#include <xc.h>
#endif

#define REC_TAG     0xA5u
#define REC_END     0x5Au

// Flash access layer. Implemented at the end of this file for the PIC32MM;
// the host test provides its own versions. Slot numbers only: nothing here
// can address flash outside the settings page.
static bool nvm_erase_page(void);
static bool nvm_write_slot(unsigned slot, const uint8_t rec[8]);
static void nvm_read_slot(unsigned slot, uint8_t rec[8]);

static bool is_blank(const uint8_t *r) {
    for (int i = 0; i < 8; i++) {
        if (r[i] != 0xFF) return false;
    }
    return true;
}

// Every byte checked: the flags by bytes 2, the KEF field and flags2 by bytes
// 5 and 6 (their complements since 2026-12-06, audit IND-M12). A record of an
// older firmware has 0xFF 0xFF there and is taken as before; a new one never
// has, since flags2 keeps its unused bits at 1 (its complement is 0x00 or 0x01).
static bool is_valid(const uint8_t *r) {
    bool older = r[5] == 0xFF && r[6] == 0xFF;
    return r[0] == REC_TAG && r[2] == (uint8_t)~r[1] && r[7] == REC_END &&
           (older || (r[5] == (uint8_t)~r[3] && r[6] == (uint8_t)~r[4]));
}

// Scans the page: newest valid flags (or default), and the slot after the
// last one used (SETTINGS_SLOTS if the page is full), so a blank slot before
// a record is never written and hidden by it (audit IND-M12)
static uint32_t scan(unsigned *first_blank) {
    uint32_t flags = SETTINGS_DEFAULT;
    uint8_t rec[8];

    *first_blank = 0;
    for (unsigned i = 0; i < SETTINGS_SLOTS; i++) {
        nvm_read_slot(i, rec);
        if (is_blank(rec)) continue;
        *first_blank = i + 1;
        if (is_valid(rec)) {
            flags = rec[1] | ((uint32_t)rec[3] << 8) | ((uint32_t)rec[4] << 16);   // Later slots are newer
        }
    }
    return flags;
}

uint32_t settings_load(void) {
    unsigned blank;
    return scan(&blank);
}

bool settings_save(uint32_t flags) {
    unsigned slot;
    uint32_t current = scan(&slot);
    uint8_t low = (uint8_t)flags;
    uint8_t kef = (uint8_t)(flags >> 8), flags2 = (uint8_t)(flags >> 16);
    uint8_t rec[8] = {REC_TAG, low, (uint8_t)~low, kef, flags2, (uint8_t)~kef, (uint8_t)~flags2, REC_END};

    flags &= SETTINGS_DEFAULT;                  // Three bytes are stored

    if (flags == current) return true;
    if (slot == SETTINGS_SLOTS) {               // Full: start the page over with the new value
        if (!nvm_erase_page()) return false;
        slot = 0;
    }
    if (!nvm_write_slot(slot, rec)) return false;

    nvm_read_slot(slot, rec);                   // Read it back
    return is_valid(rec) && rec[1] == low && rec[3] == (uint8_t)(flags >> 8) && rec[4] == (uint8_t)(flags >> 16);
}

#ifndef SETTINGS_HOST_TEST

#define SETTINGS_PHYS   0x1D03F800u             // Reserved page, physical address
#define SETTINGS_KSEG1  0xBD03F800u             // The same, uncached: reads see fresh writes

// Runs one NVM operation (NVMOP in op) with the unlock sequence; interrupts
// are left as they were (audit IND-M12)
static bool nvm_execute(uint32_t op) {
    NVMCON = 0x4000u | op;                      // WREN + operation
    unsigned int status = __builtin_disable_interrupts();
    NVMKEY = 0xAA996655;
    NVMKEY = 0x556699AA;
    NVMCONSET = 0x8000;                         // WR
    while (NVMCONbits.WR);
    NVMCONCLR = 0x4000;
    if (status & 1u) __builtin_enable_interrupts();
    return (NVMCON & 0x3000u) == 0;             // WRERR / LVDERR
}

static bool nvm_erase_page(void) {
    NVMADDR = SETTINGS_PHYS;
    return nvm_execute(0x4);                    // Page erase
}

static bool nvm_write_slot(unsigned slot, const uint8_t rec[8]) {
    uint32_t w0, w1;
    if (slot >= SETTINGS_SLOTS) return false;
    memcpy(&w0, rec, 4);
    memcpy(&w1, rec + 4, 4);
    NVMADDR = SETTINGS_PHYS + 8u * slot;
    NVMDATA0 = w0;
    NVMDATA1 = w1;
    return nvm_execute(0x2);                    // Double-word program
}

static void nvm_read_slot(unsigned slot, uint8_t rec[8]) {
    memcpy(rec, (const void *)(SETTINGS_KSEG1 + 8u * slot), 8);
}

#endif // SETTINGS_HOST_TEST
