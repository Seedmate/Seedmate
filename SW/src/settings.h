/*******************************************************************************
 * Project:     SeedMate
 * File:        settings.h
 *
 * Summary:
 *   Permanent settings (decoy game, SeedQR, SD write) in a reserved flash page.
 *
 * Description:
 *   The last 2 KB page of the program flash (0x1D03F800) is reserved: the
 *   app's linker script does not use it and the bootloader neither erases
 *   nor writes it, so the settings survive power off and firmware updates.
 *   Only non-secret preferences go here, never seeds, keys or passphrases.
 *
 *   The page is a log of 8 byte records (one flash double-word each, written
 *   once between erases): a change appends a record, the newest valid one
 *   wins, and the page is erased only when its 256 slots are full (about
 *   250 changes per erase). A page erased or never written reads as all
 *   0xFF, which means the factory defaults: every flag is stored as 1 =
 *   factory default, so no initialization is needed and settings added in
 *   later firmware keep their default for older records.
 *
 *   Record: A5 flags ~flags kef flags2 ~kef ~flags2 5A (a record of a
 *   firmware before 2026-12-06 has FF FF for ~kef ~flags2 and is ignored
 *   since 2026-12-13: a record cut half way could look like it). kef is the KEF iteration
 *   count of the encrypted QR export, stored as SETTING_KEF_FIELD(): 0xFF
 *   (blank, or a record of an older firmware) is the default, 100,000. flags2 is a
 *   second byte of flags, 1 = factory default as the first (0xFF in a
 *   record of a firmware before 2026-12-01, so all of them default). A record that
 *   does not match (power lost while writing) is ignored. A double-word that
 *   the ECC of the flash cannot correct raises an exception when it is read:
 *   the page is erased and the device restarts with the factory defaults
 *   (settings_were_reset()), instead of stopping at every start.
 *   The only function that writes flash takes a slot number, so it cannot
 *   touch anything outside the page. Host tests in ../test/settings/.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#ifndef SETTINGS_H
#define SETTINGS_H

#include <stdint.h>
#include <stdbool.h>

// 1 only in a test build (device test SET-08): every change is programmed twice
// with different data, which leaves a double-word the ECC cannot correct, as a
// power cut may
#ifndef SETTINGS_ECC_TEST
#define SETTINGS_ECC_TEST   0
#endif

#define SETTINGS_SLOTS      256                 // 2 KB / 8 byte records

// Flags, 1 = factory default. Bit 0x01 was "decoy on" until the decoy became
// off by default: it is no longer read (kept 1), and the decoy has a new bit,
// so a record saved by an older firmware turns it off instead of meaning the
// opposite of what was chosen.
#define SETTING_LEGACY_DECOY 0x01u              // Not used any more
#define SETTING_SEEDQR_OFF  0x02u               // SeedQR disabled (default off: disabled)
#define SETTING_SDWRITE_OFF 0x04u               // Writing seeds to the SD disabled (default: disabled)
#define SETTING_DECOY_OFF   0x08u               // No snake game at power-on (default: no game)
#define SETTING_STOPWATCH_OFF 0x10u             // STOPWATCH hidden in CREATE (default: hidden)
#define SETTING_IDLE_MASK   0xE0u               // AUTO UNLOAD time: 7 = 10 minutes (default), see main.c
#define SETTING_IDLE_SHIFT  5
// High byte: KEF iterations in steps of 10,000, as ~(steps - 1); 0xFF (blank)
// is the default, 100,000 since 2026-12-05 (audit IND-H13), so 10,000 has its
// own code, 0x00 (out of range before: such a record never existed). A record
// of an older firmware reads the same, except 0xFF: 10,000 then, the default
// now. Not secret: the count is written in clear in the QR.
#define SETTING_KEF_MASK    0xFF00u
#define KEF_DEFAULT_STEPS   10u
#define SETTING_KEF_ONE     0x00u
#define SETTING_KEF_FIELD(steps) ((uint16_t)(((steps) == KEF_DEFAULT_STEPS ? 0xFFu : (steps) == 1u ? SETTING_KEF_ONE : \
                                              (uint8_t)~((steps) - 1u)) << 8))
#define SETTING_KEF_STEPS(flags) ((uint8_t)(((flags) >> 8) & 0xFFu) == 0xFFu ? (uint8_t)KEF_DEFAULT_STEPS : \
                                  (uint8_t)(((flags) >> 8) & 0xFFu) == SETTING_KEF_ONE ? (uint8_t)1 : \
                                  (uint8_t)(~((flags) >> 8) + 1u))
// Third byte (flags2 of the record), 1 = factory default
#define SETTING_PREVTX_OFF  0x10000u            // A PSBT input without its previous tx is refused (default)
#define SETTINGS_DEFAULT    0xFFFFFFu

// Flags (low byte), KEF field (second byte) and flags2 (third byte) of the
// newest valid record, or SETTINGS_DEFAULT if there is none
uint32_t settings_load(void);

// Saves flags as a new record (nothing is written if they are the current
// ones). Returns false if the flash did not take it: the settings in flash
// are then unchanged.
bool settings_save(uint32_t flags);

// Any other exception of the processor: wipes the RAM, says "DEVICE ERROR" and
// never returns. It is in main.c, next to the other stops
void cpu_error_stop(void);

// True once after the page could not be read and was erased (see above)
bool settings_were_reset(void);

#endif // SETTINGS_H
