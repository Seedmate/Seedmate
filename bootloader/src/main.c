/*******************************************************************************
  Main Source File (Bootloader)

  Summary:
    Main entry point for the bootloader.

  Description:
    Initializes system modules, checks for SD card firmware updates using 
    Petit FatFs, parses Intel Hex records, programs PIC32MM flash, and 
    provides visual LED debugging before jumping to the app.
 *******************************************************************************/

#include <stddef.h>                     
#include <stdbool.h>                    
#include <stdlib.h>                     
#include <string.h>
#include "definitions.h"                
#include <xc.h>
#include "pff.h"
#include "diskio.h"
#include "hex_flash.h"
#include "boot_ui.h"
#include "boot_sha.h"
#include "boot_lms.c"                  // Compiled here, as TFT.c in boot_ui.c

// --- Pin mapping for LED activity ---
#define LED       PORTAbits.RA2
#define LED_TRIS  TRISAbits.TRISA2

// --- Intel Hex Record Types ---
#define DATA_RECORD             0x00
#define END_OF_FILE_RECORD      0x01
#define EXT_SEG_ADRS_RECORD     0x02
#define EXT_LIN_ADRS_RECORD     0x04

// --- Bootloader state: the last page of its 12 KB. What was installed last, written
// by the update and read at every boot. Erased when an update starts; its last
// double-word goes last, so a half written record does not count.
//   Words 0..7: SHA-256 of the file. Word 8: BOOT_OFFICIAL if the signature was
//   valid. Word 9: BOOT_STATE_MAGIC. Words 10..17: SHA-256 of the app area as
//   it was in the flash after the update, checked at every boot (2026-12-02).
//   A blank page means nothing is known (the app came from a programmer):
//   treated as unofficial, and nothing to check. ---
#define BOOT_STATE_PHYS     0x1D002800u
#define BOOT_STATE          ((const volatile uint32_t *)0xBD002800u)
#define BOOT_STATE_MAGIC    0x54534D53u
#define BOOT_OFFICIAL       0x5AA5C33Cu

// --- Bootloader Shared Memory Flags ---
#define UPDATE_FLAG_ADDR ((volatile uint32_t *)0x80007FF8)    // Above the RAM of the linker scripts (audit IND-H4)
#define MAGIC_WORD_UPDATE 0x55AA1234
#define UPDATE_HEX_MAX    0x100000u     // Bytes: 1 MB, an app HEX is under 700 KB

// --- Forced update buttons: same pins as the app (active low, pull-ups set
// by SYS_Initialize): BACK = RB2 (BT1), OK = RC1 (BT_OK) ---
#define BTN_BACK  PORTBbits.RB2
#define BTN_OK    PORTCbits.RC1

// --- Hex Parser Structures ---
typedef enum {
    REC_NOT_FOUND,
    REC_FOUND_BUT_NOT_FLASHED,
    REC_FLASHED
} T_REC_STATUS;

typedef struct {
    uint8_t *start;
    uint32_t len;
    T_REC_STATUS status;
} T_REC;

// --- Global Variables for Parser ---
FATFS fs;
uint8_t asciiBuffer[2048]; // Increased buffer for safety
uint8_t hexRec[200];

// --- Function Prototypes ---
void delay_ms(unsigned int milliseconds);   // From the app's SPI.c (spi_boot.c)
void JumpToApp(void);
uint32_t ConvertAsciiToHex(const uint8_t* asciiRec, uint8_t* hexRec);

// =========================================================================
// BASIC HARDWARE CONTROL FUNCTIONS
// =========================================================================

// Writes a flash protection register (NVMPWP or NVMBWP) after the unlock
// sequence. A lock bit written as 0 stays 0 until the next reset.
__attribute__((noinline)) static void nvm_protect(volatile uint32_t *reg, uint32_t value) {
    NVMCONCLR = _NVMCON_WREN_MASK;
    NVMKEY = 0;
    NVMKEY = 0xAA996655;
    NVMKEY = 0x556699AA;
    *reg = value;
}

void JumpToApp(void)
{
    // 1. Disable bootloader interrupts to avoid crashing the main app
    __builtin_disable_interrupts();
    
    // 2. Shut down peripherals used by Bootloader
    LATBbits.LATB5 = 1;
    SPI3CON = 0; 

    // Write protection until the next reset, which always starts the
    // bootloader again: the program flash below the settings page, so its 12 KB
    // (with the state page that says "official") and the whole app (audit B2:
    // an app taken over while it runs cannot rewrite itself and stay), and the
    // boot flash pages (code and configuration words). Only the settings page
    // stays writable. Each register is set, then locked. The app shows the
    // result in SETTINGS > MCU SERIAL NUMBER (audit B3).
    nvm_protect(&NVMBWP, _NVMBWP_BWP0_MASK | _NVMBWP_BWP1_MASK | _NVMBWP_BWP2_MASK | _NVMBWP_BWPULOCK_MASK);
    nvm_protect(&NVMBWP, _NVMBWP_BWP0_MASK | _NVMBWP_BWP1_MASK | _NVMBWP_BWP2_MASK);
    nvm_protect(&NVMPWP, (HEXFLASH_APP_PHYS_END & _NVMPWP_PWP_MASK) | _NVMPWP_PWPULOCK_MASK);
    nvm_protect(&NVMPWP, HEXFLASH_APP_PHYS_END & _NVMPWP_PWP_MASK);

    // Read back (audit IND-M1): the protection and both locks must have taken.
    // If not, the app is not started: the reason, then OK restarts and tries again
    if ((NVMPWP & (_NVMPWP_PWP_MASK | _NVMPWP_PWPULOCK_MASK)) != (HEXFLASH_APP_PHYS_END & _NVMPWP_PWP_MASK) ||
        (NVMBWP & (_NVMBWP_BWP0_MASK | _NVMBWP_BWP1_MASK | _NVMBWP_BWP2_MASK | _NVMBWP_BWPULOCK_MASK)) !=
            (_NVMBWP_BWP0_MASK | _NVMBWP_BWP1_MASK | _NVMBWP_BWP2_MASK)) {
        ui_init();
        finish(6, "FLASH NOT LOCKED", UI_RED, NULL, 0);    // OK restarts
    }
    SPI1CON = 0;                    // The screen of the boot check (audit IND-M4)
    
    // 3. Turn off LED before leaving
    LED = 0;
    
    // 4. Jump using microMIPS address format (Address | 1)
    void (*fptr)(void);
    fptr = (void (*)(void))(USER_APP_RESET_ADDRESS | 1);
    fptr(); 
}

// The flash has an ECC: an erase or a write cut by a loss of power can leave
// double-words it cannot correct, and reading one raises a bus error exception
// (data sheet DS60001387D, section 5.0). Every start reads the page of the
// app's reset block (erased first and written last by an update) and the state
// page, so both are read whole here first, before anything trusts them.
static volatile uint32_t page_checked;      // Page being read, 0 none

// 1 only in a test build (device test BOOT-24): every start leaves in the state
// page a double-word the ECC cannot correct, programmed twice, as a power cut may
#ifndef BOOT_ECC_TEST
#define BOOT_ECC_TEST 0
#endif
#if BOOT_ECC_TEST               // In the boot flash with ui_hash(): the main area has no room
__attribute__((noinline, section(".text.ui_hash"))) static void tear_state_page(void) {
    (void)nvm_write_dw(BOOT_STATE_PHYS + 0x7F8u, 0x12345678u, 0x12345678u);
    (void)nvm_write_dw(BOOT_STATE_PHYS + 0x7F8u, 0x0F1E2D3Cu, 0x0F1E2D3Cu);
}
#endif

static void check_page(uint32_t phys) {
    page_checked = phys;
    nvm_read(phys, asciiBuffer, HEXFLASH_PAGE_SIZE);
    page_checked = 0;
}

// Replaces the weak one of exceptions.c, which stopped here at every start. A
// page that cannot be read is erased and the device restarts: then there is no
// app (the update is offered) or no record of what was installed (unofficial).
// Any other exception, also a page that stays unreadable after its erase, is
// told on the screen; OK restarts.
void __attribute__((noreturn)) _general_exception_handler(void) {
    uint32_t page = page_checked;
    page_checked = 0;
    if (page != 0 && nvm_erase_page(page)) {
        nvm_read(page, asciiBuffer, HEXFLASH_PAGE_SIZE);
        software_reset();
    }
    ui_init();
    ui_screen("WARNING");
    finish(6, "FLASH READ ERROR", UI_RED, NULL, 0);
    while (true);
}

// OK and BACK held together at power-on force an update from the SD card,
// so a missing or broken application (which cannot set the update flag)
// can still be replaced without a programmer. Checked twice, 50 ms apart.
static bool forced_update_requested(void) {
    delay_ms(20);                   // Let the pull-ups settle
    if (BTN_BACK != 0 || BTN_OK != 0) return false;
    delay_ms(50);
    return BTN_BACK == 0 && BTN_OK == 0;
}

// A SHA-256 as 4 lines of 2 groups of 8 hex digits, from y
__attribute__((noinline)) static void ui_hash(int y, const uint8_t hash[32], uint16_t color) {
    static const char hex[] = "0123456789ABCDEF";
    char line[18];
    for (int l = 0; l < 4; l++) {
        char *p = line;
        for (int i = 0; i < 8; i++) {
            uint8_t b = hash[l * 8 + i];
            *p++ = hex[b >> 4];
            *p++ = hex[b & 15];
            if (i == 3) *p++ = ' ';
        }
        *p = '\0';
        ui_text(y + l * 10, line, color);
    }
}

__attribute__((noinline)) static bool state_known(void) {
    return BOOT_STATE[9] == BOOT_STATE_MAGIC;
}

static bool state_official(void) {
    return state_known() && BOOT_STATE[8] == BOOT_OFFICIAL;
}

// SHA-256 of the whole app area as it is in the flash, from its vectors up to
// the settings page; read uncached (KSEG1), so right after the update no line
// read before it can stand in for what was written
#define APP_AREA_SIZE (HEXFLASH_APP_PHYS_END - HEXFLASH_APP_PHYS_BASE)    // 121 pages of 2 KB
static void flash_hash(uint8_t out[32]) {
    const uint8_t *app = (const uint8_t *)(HEXFLASH_APP_PHYS_BASE | 0xA0000000u);
    boot_sha_init();
    for (uint32_t done = 0; done < APP_AREA_SIZE; done += 0x800u) {     // With the progress bar
        ui_progress(done, APP_AREA_SIZE);
        boot_sha_update(app + done, 0x800u);
    }
    boot_sha_final(out);
}

// The file hash, the flash hash, then the double-word with the magic last
static bool state_write(const uint8_t hash[32], const uint8_t flash[32], bool official) {
    uint32_t w[16];
    memcpy(w, hash, 32);
    memcpy(&w[8], flash, 32);
    for (uint32_t i = 0; i < 16u; i += 2u) {
        if (!nvm_write_dw(BOOT_STATE_PHYS + (i < 8u ? i : i + 2u) * 4u, w[i], w[i + 1u])) return false;
    }
    return nvm_write_dw(BOOT_STATE_PHYS + 32u, official ? BOOT_OFFICIAL : 0u, BOOT_STATE_MAGIC);
}

// At every boot of an app installed by this bootloader: the app area must be
// what the update wrote. A healthy boot shows a bar and nothing else, on every
// unit: words here would say what the device is before the decoy game of the
// app is on screen, and only the units with it would be the odd ones if they
// were silent alone (audit of 2026-12-22, OP-03). Otherwise (the flash changed
// since: a programmer, a fault) it returns false after a red warning, and the
// app is not started: OK goes on to the update, which writes it again (decided
// on 2026-12-27; an app of the user's own leaves its right record when it is
// installed from the card, and none when a programmer writes the whole chip)
static bool app_check(void) {
    uint8_t h[32];
    ui_init();
    flash_hash(h);
    if (memcmp(h, (const void *)&BOOT_STATE[10], sizeof(h)) == 0) return true;
    ui_screen("");
    ui_text(14, "APP CHANGED IN FLASH", UI_RED);
    ui_text(26, "REINSTALL IT FROM SD", UI_WHITE);
    ui_grid(false, true);
    (void)wait_ok_back(false);
    return false;
}

// Shown at every boot of an app without a valid signature. OK starts it.
static void warn_unofficial(void) {
    ui_init();
    ui_screen("WARNING");
    ui_text(14, "UNOFFICIAL FIRMWARE", UI_RED);
    ui_text(26, "NOT SIGNED BY SEEDMATE", UI_WHITE);
    if (state_known()) {
        uint32_t w[8];
        for (int i = 0; i < 8; i++) w[i] = BOOT_STATE[i];
        ui_text(42, "SHA-256 OF UPDATE.HEX", UI_WHITE);
        ui_hash(52, (const uint8_t *)w, UI_YELLOW);
    } else {
        ui_text(42, "NO RECORD", UI_YELLOW);
    }
    ui_grid(false, true);
    (void)wait_ok_back(false);
}

// Why UPDATE.SIG does not make the file official; NULL if it does. asciiBuffer
// holds the signature, whose values the check overwrites.
static const char *signature_problem(const uint8_t file_hash[32]) {
    UINT got = 0;
    if (pf_open("UPDATE.SIG") != FR_OK) return "NO UPDATE.SIG";
    if (pf_read(asciiBuffer, BOOT_LMS_SIG_SIZE + 1u, &got) != FR_OK) return "CANNOT READ UPDATE.SIG";
    if (got != BOOT_LMS_SIG_SIZE) return "BAD SIGNATURE FILE";
    ui_progress(0, BOOT_LMS_CHAINS);
    if (!boot_lms_verify(boot_lms_public_key, file_hash, asciiBuffer, ui_progress)) return "BAD SIGNATURE";
    return NULL;
}

// A complete record: its checksum is right and it is as long as it claims
// ('hex_chars' = characters after the ':')
static bool record_is_valid(const uint8_t *rec, uint32_t hex_chars) {
    uint32_t bytes = (uint32_t)rec[0] + 5u;
    if (bytes * 2u > hex_chars) return false;
    uint8_t sum = 0;
    for (uint32_t i = 0; i < bytes; i++) sum += rec[i];
    return sum == 0;
}

// Reads UPDATE.HEX from its start. With 'program' false every record is only
// checked (nothing is written); with 'program' true each one goes to the
// flash writer. Returns 0, or the LED blink code of the failure.
static int process_hex_file(bool program) {
    UINT pointer = 0;
    UINT readBytes = 0;
    T_REC record = { 0 };           // Fully set: GCC cannot see that start and len are set before use
    uint32_t led_counter = 0;
    bool end_of_file_found = false;

    if (pf_open("UPDATE.HEX") != FR_OK) return 3;
    // An app HEX is under 700 KB: a bigger file (or a size made up on the card)
    // would keep this pass reading for hours (audit P2)
    if (fs.fsize > UPDATE_HEX_MAX) return 5;
    boot_sha_init();                // Hash of every byte read, in both passes
    record.status = REC_NOT_FOUND;
    ui_progress(0, fs.fsize);

    while (true)
    {
        FRESULT res = pf_read(&asciiBuffer[pointer], 512, &readBytes);
        if (res != FR_OK) return 4;
        if (readBytes == 0) break; // EOF
        boot_sha_update(&asciiBuffer[pointer], readBytes);

        for (uint32_t i = 0; i < (readBytes + pointer); i++)
        {
            switch (record.status)
            {
                case REC_FLASHED:
                case REC_NOT_FOUND:
                    if (asciiBuffer[i] == ':') {
                        record.start = &asciiBuffer[i];
                        record.len = 0;
                        record.status = REC_FOUND_BUT_NOT_FLASHED;
                    }
                    break;

                case REC_FOUND_BUT_NOT_FLASHED:
                    // 0x0A is LF, 0x0D is CR
                    if ((asciiBuffer[i] == 0x0A) || (asciiBuffer[i] == 0x0D)) {
                        // Longer than hexRec holds: damaged, not skipped (audit B5)
                        if (record.len >= 190) return HEXFLASH_ERR_RECORD;
                        if (record.len > 0) {
                            uint32_t digits = ConvertAsciiToHex(&record.start[1], hexRec);

                            if (hexRec[3] == END_OF_FILE_RECORD) {
                                end_of_file_found = true;
                            }
                            // Both passes: the card could answer differently the second time
                            if (!record_is_valid(hexRec, digits)) {
                                return HEXFLASH_ERR_RECORD;
                            } else if (program) {
                                hexflash_status_t st = hexflash_write_record(hexRec);
                                if (st != HEXFLASH_OK) return st;
                            } else {
                                hexflash_status_t st = hexflash_check_record(hexRec);
                                if (st != HEXFLASH_OK) return st;
                            }
                        }
                        record.status = REC_FLASHED;
                    }
                    break;
            }
            if (record.status == REC_FOUND_BUT_NOT_FLASHED) record.len++;
        }

        if (record.status == REC_FOUND_BUT_NOT_FLASHED) {
            if (record.len > 1000) return 5;
            for (uint32_t i = 0; i < record.len; i++) asciiBuffer[i] = record.start[i];    // Forward: start is after it
            pointer = record.len;
            record.status = REC_NOT_FOUND;
        } else {
            pointer = 0;
        }

        led_counter++;
        if ((led_counter % 2) == 0) LED = !LED;
        ui_progress(fs.fptr, fs.fsize);
    }

    return end_of_file_found ? 0 : 5;
}

// =========================================================================
// MAIN ROUTINE
// =========================================================================

int main(void)
{
    /* Initialize all Harmony modules (Clocks, Pins, Peripherals) */
    SYS_Initialize(NULL);
    
    // CS Pin Configuration 
    TRISBbits.TRISB5 = 0; 
    LATBbits.LATB5 = 1;   

    /* Configure LED pin as digital output */
    LED_TRIS = 0;
    LED = 1; 

    // --- BAREBONE SPI3 INITIALIZATION ---
    SPI3CON = 0x10000120; // Off, Master Mode, 8-bit
    SPI3CON = 0x10008120; // On
    
    // =========================================================================
    // MAGIC WORD CHECK (SHARED MEMORY)
    // =========================================================================
    // Update if the main application requested it, if OK + BACK are held,
    // if there is no app to start (factory state, failed update), or if the
    // app is not the one that was installed
    bool forced = forced_update_requested();
    check_page(HEXFLASH_APP_PHYS_RESET);
    check_page(BOOT_STATE_PHYS);
    bool no_app = app_missing();
    if (!forced && !no_app && *UPDATE_FLAG_ADDR != MAGIC_WORD_UPDATE && (!state_known() || app_check())) {
        // No update requested: the application starts, after a warning if it
        // was not installed with a valid signature
        if (!state_official()) warn_unofficial();
#if BOOT_ECC_TEST
        tear_state_page();
#endif
        JumpToApp();
    }

    // Clear the flag immediately to prevent bootloops in case the update fails
    *UPDATE_FLAG_ADDR = 0;

    // Forced update: 10 fast flickers (unlike the 200 ms result codes), so
    // the buttons can be released
    if (forced) {
        for (int i = 0; i < 10; i++) {
            LED = 0;
            delay_ms(50);
            LED = 1;
            delay_ms(50);
        }
    }

    ui_init();
    ui_screen("FIRMWARE UPDATE");
    if (forced) ui_text(20, "FORCED UPDATE", UI_CYAN);
    else if (no_app) ui_text(20, "NO APP INSTALLED", UI_YELLOW);
    delay_ms(1000);

    // =========================================================================
    // FIRMWARE UPDATE CHECK WORKFLOW
    // =========================================================================

    ui_text(82, "READING SD CARD", UI_CYAN);
    DSTATUS init_status = disk_initialize();
    if (init_status != 0) fail_app_intact(init_status, "SD CARD NOT READY");
    if (pf_mount(&fs) != FR_OK) fail_app_intact(2, "NOT FAT16 OR FAT32");

    // Pass 1: read and check the whole file without touching the flash. A
    // damaged card or file is found here, while the current app still works.
    ui_text(82, "CHECKING UPDATE.HEX", UI_CYAN);
    int err = process_hex_file(false);
    if (err != 0) fail_app_intact(err, error_text(err));
    uint8_t file_hash[32];
    boot_sha_final(file_hash);

    // Is it official? Other firmware can be installed too, but the user is told,
    // here and at every boot
    ui_text(82, "VERIFYING SIGNATURE", UI_CYAN);
    const char *problem = signature_problem(file_hash);

    // Confirmation before anything is erased (Rule 4), with the SHA-256 of
    // the file to compare with the published one
    if (problem == NULL) {
        ui_text(11, "OFFICIAL FIRMWARE", UI_GREEN);
        ui_text(20, "SIGNATURE VERIFIED", UI_GREEN);
        ui_text(82, "ERASE APP AND WRITE?", UI_WHITE);
    } else {
        ui_text(11, "UNOFFICIAL FIRMWARE", UI_RED);
        ui_text(20, problem, UI_RED);
        ui_text(82, "INSTALL IT ANYWAY?", UI_RED);
    }
    ui_text(30, "SHA-256 OF UPDATE.HEX", UI_WHITE);
    ui_hash(40, file_hash, UI_CYAN);
    ui_grid(true, true);
    if (!wait_ok_back(true)) {
        ui_screen("FIRMWARE UPDATE");
        if (no_app) finish(1, "UPDATE CANCELLED", UI_YELLOW, "NO APP: OK RETRIES", UI_YELLOW);
        finish(1, "UPDATE CANCELLED", UI_YELLOW, "APP NOT TOUCHED", UI_GREEN);
    }
    ui_screen("FIRMWARE UPDATE");

    // =========================================================================
    // FILE CHECKED AND CONFIRMED: FLASH PROCESS
    // =========================================================================

    // Pass 2: erase the app area and program it from the file
    // The state goes first: from here until the end of the update nothing is official
    ui_text(82, "ERASING THE APP", UI_CYAN);
    hexflash_status_t flash_status = nvm_erase_page(BOOT_STATE_PHYS) ? hexflash_begin() : HEXFLASH_ERR_NVM;
    if (flash_status != HEXFLASH_OK) fail_app_erased(flash_status, "FLASH ERASE FAILED");

    ui_text(82, "WRITING THE NEW APP", UI_CYAN);
    err = process_hex_file(true);
    if (err != 0) fail_app_erased(err, error_text(err));

    // What was written must be the file the user saw: the card could answer
    // differently the second time. Until the commit below the reset block is
    // blank, so a failure here or above leaves no app that can start (OK retries).
    uint8_t written_hash[32];
    boot_sha_final(written_hash);
    if (memcmp(written_hash, file_hash, sizeof(file_hash)) != 0) {
        fail_app_erased(5, "FILE CHANGED");
    }
    err = hexflash_commit();        // The reset block, last
    if (err != 0) fail_app_erased(err, error_text(err));

    // (A blank reset block after the commit needs no check of its own here: the
    // next boot finds no app and tries the update again.)

    // Recorded last, and only now: what was written is the file that was
    // checked, with the hash of the flash it left, checked at every boot
    ui_text(82, "CHECKING THE APP", UI_CYAN);
    flash_hash(written_hash);
    ui_text(82, "", UI_WHITE);
    if (!state_write(file_hash, written_hash, problem == NULL)) {
        finish(6, "UPDATE DONE", UI_GREEN, "NOT RECORDED", UI_YELLOW);
    }
    finish(7, "UPDATE DONE", UI_GREEN, "OK STARTS THE NEW APP", UI_WHITE);

    return (EXIT_FAILURE);
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

// Converts the hex digits of a record ('0'-'9', 'A'-'F', 'a'-'f' only: before,
// every character from '0' to 'f' counted, so different texts gave the same
// record, audit B5) and returns how many there were
uint32_t ConvertAsciiToHex(const uint8_t* asciiRec, uint8_t* hexRec)
{
    uint32_t i = 0;
    while (true)
    {
        uint8_t c = asciiRec[i], hex;
        if (c >= '0' && c <= '9') hex = c - '0';
        else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') hex = (c | 0x20) - 'a' + 10;
        else return i;

        if (i & 1u) hexRec[i / 2] |= hex;
        else hexRec[i / 2] = (uint8_t)(hex << 4);
        i++;
    }
}