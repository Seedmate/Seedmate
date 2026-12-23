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

// The flash has an ECC: a write or an erase cut by a loss of power can leave a
// double-word it cannot correct, and reading that raises a bus error exception
// (data sheet DS60001387D, section 5.0), here at every start. While this is
// set the page is being read, and the exception handler calls settings_recover().
static volatile bool page_in_use;

static bool is_blank(const uint8_t *r) {
    for (int i = 0; i < 8; i++) {
        if (r[i] != 0xFF) { return false; }
    }
    return true;
}

// Every byte checked: the flags by byte 2, the KEF field and flags2 by bytes 5
// and 6, their complements. A part of the bits of a record never passes: a bit
// not programmed yet is 1 in both. A record of a firmware before 2026-12-06,
// with 0xFF 0xFF in those two, is ignored since 2026-12-13: one of today's cut
// half way could look like it.
static bool is_valid(const uint8_t *r) {
    return r[0] == REC_TAG && r[2] == (uint8_t)~r[1] && r[7] == REC_END &&
           r[5] == (uint8_t)~r[3] && r[6] == (uint8_t)~r[4];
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
        if (is_blank(rec)) { continue; }
        *first_blank = i + 1;
        if (is_valid(rec)) {
            flags = rec[1] | ((uint32_t)rec[3] << 8) | ((uint32_t)rec[4] << 16);   // Later slots are newer
        }
    }
    return flags;
}

uint32_t settings_load(void) {
    unsigned blank;
    page_in_use = true;
    uint32_t flags = scan(&blank);
    page_in_use = false;
    return flags;
}

// For the exception handler: the page could not be read, so it is erased and
// the settings are the factory defaults, the safe ones. False if the exception
// did not come from the page, or if the erase left it unreadable (the flag is
// cleared before it is read again, so a second exception ends here): then the
// device stops, instead of erasing the page at every start.
static bool settings_recover(void) {
    uint8_t rec[8];
    if (!page_in_use) { return false; }
    page_in_use = false;
    if (!nvm_erase_page()) { return false; }
    for (unsigned i = 0; i < SETTINGS_SLOTS; i++) {
        nvm_read_slot(i, rec);
        if (!is_blank(rec)) { return false; }
    }
    return true;
}

static bool save(uint32_t flags) {
    unsigned slot;
    uint32_t current = scan(&slot);
    uint8_t low = (uint8_t)flags;
    uint8_t kef = (uint8_t)(flags >> 8), flags2 = (uint8_t)(flags >> 16);
    uint8_t rec[8] = {REC_TAG, low, (uint8_t)~low, kef, flags2, (uint8_t)~kef, (uint8_t)~flags2, REC_END};

    flags &= SETTINGS_DEFAULT;                  // Three bytes are stored

    if (flags == current) { return true; }
    if (slot == SETTINGS_SLOTS) {               // Full: start the page over with the new value
        if (!nvm_erase_page()) { return false; }
        slot = 0;
    }
    if (!nvm_write_slot(slot, rec)) { return false; }
#if SETTINGS_ECC_TEST
    static const uint8_t other[8] = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0x01};
    return nvm_write_slot(slot, other);         // Not read back: the next start finds it
#endif

    nvm_read_slot(slot, rec);                   // Read it back
    return is_valid(rec) && rec[1] == low && rec[3] == (uint8_t)(flags >> 8) && rec[4] == (uint8_t)(flags >> 16);
}

bool settings_save(uint32_t flags) {
    page_in_use = true;
    bool ok = save(flags);
    page_in_use = false;
    return ok;
}

#ifndef SETTINGS_HOST_TEST

#define SETTINGS_PHYS   0x1D03F800u             // Reserved page, physical address
#define SETTINGS_KSEG1  0xBD03F800u             // The same, uncached: reads see fresh writes

// Runs one NVM operation (NVMOP in op) with the unlock sequence; interrupts
// are left as they were (audit IND-M12)
static bool nvm_execute(uint32_t op) {
    NVMCON = 0x4000u | op;                      // WREN + operation
    unsigned int status = __builtin_disable_interrupts();
    NVMKEY = 0xAA996655U;
    NVMKEY = 0x556699AA;
    NVMCONSET = 0x8000;                         // WR
    while (NVMCONbits.WR) {; }
    NVMCONCLR = 0x4000;
    if (status & 1u) { __builtin_enable_interrupts(); }
    return (NVMCON & 0x3000u) == 0;             // WRERR / LVDERR
}

static bool nvm_erase_page(void) {
    NVMADDR = SETTINGS_PHYS;
    return nvm_execute(0x4);                    // Page erase
}

static bool nvm_write_slot(unsigned slot, const uint8_t rec[8]) {
    uint32_t w0, w1;
    if (slot >= SETTINGS_SLOTS) { return false; }
    (void)memcpy(&w0, rec, 4);
    (void)memcpy(&w1, rec + 4, 4);
    NVMADDR = SETTINGS_PHYS + 8u * slot;
    NVMDATA0 = w0;
    NVMDATA1 = w1;
    return nvm_execute(0x2);                    // Double-word program
}

static void nvm_read_slot(unsigned slot, uint8_t rec[8]) {
    (void)memcpy(rec, (const void *)(SETTINGS_KSEG1 + 8u * slot), 8);
}

// A word of the RAM outside the linker script (as the update flag next to it),
// which a restart keeps: the page was erased by settings_recover()
#define RESET_NOTICE        (*(volatile uint32_t *)0x80007FFCu)
#define RESET_NOTICE_MAGIC  0x5E771465u

bool settings_were_reset(void) {
    bool was = RESET_NOTICE == RESET_NOTICE_MAGIC;
    RESET_NOTICE = 0;
    return was;
}

// Entry of every exception, instead of the one of the compiler's library, which
// saves the registers on the stack: nothing goes back from an exception here, and
// a stack pointer that is wrong would raise another one before the handler runs.
// So the stack starts again from its top.
void __attribute__((naked, used, noinline)) _general_exception_context(void) {
    __asm__ volatile("la $sp, _stack\n\taddiu $sp, $sp, -32\n\tj _general_exception_handler\n\tnop");
}

// Replaces the weak one of exceptions.c, which stops the device for any exception
// with nothing said: this one restarts it when the settings page was the cause, and
// otherwise wipes the RAM, says so and stops (cpu_error_stop() in main.c)
void __attribute__((noreturn, used, externally_visible)) _general_exception_handler(void) {
    if (settings_recover()) {
        RESET_NOTICE = RESET_NOTICE_MAGIC;
        SYSKEY = 0x00000000;
        SYSKEY = 0xAA996655U;
        SYSKEY = 0x556699AA;
        RSWRSTSET = _RSWRST_SWRST_MASK;
        (void)RSWRST;
    }
    cpu_error_stop();
    while (true) { }
}

#endif // SETTINGS_HOST_TEST
