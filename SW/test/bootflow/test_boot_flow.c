// Requirements (SRS): SR-BL-002, SR-BL-003, SR-BL-004, SR-BL-005, SR-BL-006, SR-BL-007, SR-BL-008, SR-BL-012, SR-BL-013
// Host test of the update flow of the bootloader: its own main.c, hex_flash.c,
// boot_sha.c and boot_lms.c, unchanged, over a mock flash, a mock card and a
// mock screen. Not part of the bootloader image.
//
// What it checks:
//   - the hash and the signature result are shown and OK is asked before the
//     flash is touched; BACK, a damaged file and a file for another device
//     leave it as it was;
//   - a signed update is written whole and recorded as official; the next
//     boot starts it with no warning, and a changed flash is told and never
//     started: OK goes on to the update, which installs it again;
//   - a missing, short or wrong signature is named, and installs as unofficial;
//   - a file that changes between the check and the writing is never started;
//   - a power cut at any flash operation never starts a half written app, also
//     when it leaves double-words the ECC of the flash cannot correct: reading
//     one raises an exception, which the bootloader must get out of by itself;
//   - the bootloader and the settings page are never written;
//   - an app is not started when the write protection did not take;
//   - the hex of the lab step of BOOT-22 gives the warning that test asks for.
//
// The bootloader reads the flash at its KSEG1 addresses (0xBD000000) and
// jumps to 0x9D003801: both, and the RAM flag, are mapped there with
// VirtualAlloc, so this test runs only on 64 bit Windows.
//
//   gcc -std=gnu99 -O2 -w -DHEXFLASH_HOST_TEST -Istub -I../../../bootloader/src
//       -o test_boot_flow test_boot_flow.c ../../../bootloader/src/hex_flash.c ../../../bootloader/src/boot_sha.c
//   test_boot_flow UPDATE.HEX UPDATE.SIG [BOOT-22.unified.hex]      (build_test.bat)
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#define main boot_main
#include "../../../bootloader/src/main.c"
#undef main

#define BASE  0x1D000000u
#define SIZE  0x40000u
#define OFS(phys) ((phys) - BASE)

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

// --- Registers ---
port_bits_t PORTAbits, PORTBbits, PORTCbits;
tris_bits_t TRISAbits, TRISBbits;
lat_bits_t LATBbits;
uint32_t SPI1CON, SPI3CON, NVMKEY, NVMCONCLR;
static volatile uint32_t pwp, bwp, nowhere;
static int lock_fails;                  // 1 the program flash register, 2 the boot flash one
volatile uint32_t *reg_pwp(void) { nowhere = 0; return lock_fails == 1 ? &nowhere : &pwp; }
volatile uint32_t *reg_bwp(void) { nowhere = 0; return lock_fails == 2 ? &nowhere : &bwp; }

// --- Flash ---
static uint8_t *flash;                  // At 0xBD000000
static uint8_t programmed[SIZE / 8];    // A double-word written twice without an erase breaks its ECC
static uint8_t before[SIZE], image[SIZE];
static int operations, cut_at, outside, twice;
static jmp_buf out;
static uint8_t torn[SIZE / 8];          // Double-words that cannot be read: the exception
static bool tear;                       // The cut leaves the operation half done
static int erase_fails;                 // 1 the erase says so, 2 the page stays torn
static uint32_t rng = 1;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }
enum { END_CUT = 1, END_FINISH, END_APP, END_RESET };

static void operation(uint32_t phys, uint32_t len) {
    if (phys < BOOT_STATE_PHYS || phys + len > HEXFLASH_APP_PHYS_END) outside++;
    if (cut_at != 0 && operations + 1 == cut_at) {
        if (tear) {                     // Some double-words done, some not, some torn (one at least)
            uint32_t n = len / 8, sure = rnd() % n;
            for (uint32_t i = 0; i < n; i++) {
                uint32_t at = OFS(phys) / 8 + i;
                if (i == sure || rnd() % 8 == 0) torn[at] = 1;
                else if (len == 2048 && rnd() % 2) { memset(flash + 8 * at, 0xFF, 8); torn[at] = programmed[at] = 0; }
            }
        }
        longjmp(out, END_CUT);
    }
    operations++;
}

bool nvm_erase_page(uint32_t phys) {
    operation(phys, 2048);
    if (erase_fails == 1) return false;
    if (erase_fails == 2) return true;
    memset(flash + OFS(phys), 0xFF, 2048);
    memset(torn + OFS(phys) / 8, 0, 256);
    memset(programmed + OFS(phys) / 8, 0, 256);
    return true;
}

bool nvm_write_dw(uint32_t phys, uint32_t w0, uint32_t w1) {
    operation(phys, 8);
    if (programmed[OFS(phys) / 8]++) twice++;
    memcpy(flash + OFS(phys), &w0, 4);
    memcpy(flash + OFS(phys) + 4, &w1, 4);
    return true;
}

void _general_exception_handler(void);
void nvm_read(uint32_t phys, uint8_t *dst, uint32_t len) {
    for (uint32_t i = 0; i < len; i += 8) if (torn[(OFS(phys) + i) / 8]) _general_exception_handler();
    memcpy(dst, flash + OFS(phys), len);
}
void software_reset(void) { longjmp(out, END_RESET); }
static bool any_torn(uint32_t from, uint32_t to) {
    for (uint32_t a = from; a < to; a += 8) if (torn[OFS(a) / 8]) return true;
    return false;
}

// --- Card ---
static uint8_t *hex, *sig;
static uint32_t hex_len, sig_len;       // sig_len 0: no UPDATE.SIG
static int opens;                       // Times UPDATE.HEX was opened
static uint32_t change_at;              // Byte of the second reading that differs (0 none)
static uint8_t change_to;
static uint32_t fail_at;                // Byte of the second reading where the card fails (0 none)
static int card_status;                 // disk_initialize()
static bool reading_sig;
static uint32_t pos;

DSTATUS disk_initialize(void) { return (DSTATUS)card_status; }
FRESULT pf_mount(FATFS *f) { return FR_OK; }

FRESULT pf_open(const char *name) {
    reading_sig = strcmp(name, "UPDATE.SIG") == 0;
    if (reading_sig && sig_len == 0) return FR_NO_FILE;
    if (!reading_sig) opens++;
    pos = 0;
    fs.fptr = 0;
    fs.fsize = reading_sig ? sig_len : hex_len;
    return FR_OK;
}

FRESULT pf_read(void *buff, UINT n, UINT *got) {
    uint32_t len = reading_sig ? sig_len : hex_len;
    uint32_t k = len - pos < n ? len - pos : n;
    if (!reading_sig && opens == 2 && fail_at != 0 && pos + k > fail_at) return FR_DISK_ERR;
    memcpy(buff, (reading_sig ? sig : hex) + pos, k);
    if (!reading_sig && opens == 2 && change_at >= pos && change_at < pos + k && change_at != 0) {
        ((uint8_t *)buff)[change_at - pos] = change_to;
    }
    pos += k;
    fs.fptr = pos;
    *got = k;
    return FR_OK;
}

// --- Screen and keys ---
static char screen[8192];               // Every line drawn since the start of the run
static char asked[8192];                // The screen when OK was asked
static bool press_ok;
static int questions;
static bool touched_when_asked;

static const char *color_name(uint16_t c) { return c == UI_RED ? "red" : c == UI_GREEN ? "green" : c == UI_YELLOW ? "yellow" : "-"; }
void ui_init(void) { }
void ui_screen(const char *t) { strcat(screen, t); strcat(screen, "\n"); }
void ui_text(int y, const char *t, uint16_t c) {
    if (t[0] == '\0') return;
    strcat(screen, color_name(c)); strcat(screen, " "); strcat(screen, t); strcat(screen, "\n");
}
void ui_progress(uint32_t done, uint32_t total) { }
void ui_grid(bool back, bool ok) { }
void delay_ms(unsigned int ms) { }
bool app_missing(void) {                // As boot_ui.c
    uint32_t w[2];
    if (torn[OFS(HEXFLASH_APP_PHYS_RESET) / 8]) { printf("FAIL: a torn reset block read unguarded\n"); failures++; }
    memcpy(w, flash + OFS(HEXFLASH_APP_PHYS_RESET), 8);
    return w[0] == 0xFFFFFFFF || w[1] == 0xFFFFFFFF;
}
bool wait_ok_back(bool back) {
    questions++;
    if (back) { strcpy(asked, screen); touched_when_asked = operations != 0; }
    return back ? press_ok : true;
}
const char *error_text(int code) {      // As boot_ui.c
    switch (code) {
        case 3:  return "UPDATE.HEX NOT FOUND";
        case 4:  return "SD READ ERROR";
        case 5:  return "FILE DAMAGED";
        case 6:  return "FLASH WRITE FAILED";
        case 9:  return "HEX NOT FOR THIS DEVICE";
        default: return "UPDATE ERROR";
    }
}
void finish(int blinks, const char *what, uint16_t c, const char *d, uint16_t dc) {
    ui_text(40, what, c);
    if (d != NULL) ui_text(52, d, dc);
    longjmp(out, END_FINISH);
}
void fail_app_intact(int code, const char *what) { finish(code, what, UI_RED, app_missing() ? "NO APP: OK RETRIES" : "APP NOT TOUCHED", UI_GREEN); }
void fail_app_erased(int code, const char *what) { finish(code, what, UI_RED, "APP ERASED: OK RETRIES", UI_YELLOW); }

static void app_started(void) { longjmp(out, END_APP); }

// One power-on. 'update': the application asked for an update
static int resets;                      // Restarts of the last start()
static int power_on(bool update) {
    operations = 0; opens = 0; questions = 0; screen[0] = asked[0] = '\0'; touched_when_asked = false;
    pwp = bwp = 0;
    PORTBbits.RB2 = PORTCbits.RC1 = 1;
    *UPDATE_FLAG_ADDR = update ? MAGIC_WORD_UPDATE : 0;
    int end = setjmp(out);
    if (end == 0) { boot_main(); end = END_APP; }
    return end;
}

// As power_on(false), through the restarts the bootloader does by itself
static int start(void) {
    int end;
    for (resets = 0; (end = power_on(false)) == END_RESET; resets++) {
        if (resets > 5) { printf("FAIL: it restarts for ever\n"); failures++; break; }
    }
    return end;
}

static bool says(const char *text) { return strstr(screen, text) != NULL; }
static bool app_is(const uint8_t *what) {
    return memcmp(flash + OFS(HEXFLASH_APP_PHYS_BASE), what + OFS(HEXFLASH_APP_PHYS_BASE), APP_AREA_SIZE) == 0;
}
static bool page_is(uint32_t phys, uint8_t b) {
    for (uint32_t i = 0; i < 2048; i++) if (flash[OFS(phys) + i] != b) return false;
    return true;
}

// A unit with another application installed, with no record (a programmer)
static void old_unit(void) {
    memset(flash, 0xFF, SIZE);
    memset(flash, 0xB0, OFS(BOOT_STATE_PHYS));                              // The bootloader
    memset(flash + OFS(HEXFLASH_APP_PHYS_BASE), 0xA1, APP_AREA_SIZE);       // The old application
    memset(flash + OFS(HEXFLASH_APP_PHYS_END), 0x5E, 2048);                 // The settings page
    memset(programmed, 0, sizeof(programmed));
    memset(torn, 0, sizeof(torn));
    erase_fails = 0;
    memcpy(before, flash, SIZE);
    card_status = 0; change_at = fail_at = 0; lock_fails = 0; cut_at = 0; press_ok = true;
}

static uint8_t *load(const char *path, uint32_t *len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { printf("cannot open %s\n", path); exit(2); }
    uint8_t *p = malloc(0x200000);
    *len = (uint32_t)fread(p, 1, 0x200000, f);
    fclose(f);
    return p;
}

// What the file must leave in the flash, read here with other code
static void hex_image(void) {
    uint32_t ext = 0, n;
    memset(image, 0xFF, SIZE);
    for (uint8_t *p = hex; p < hex + hex_len; p++) {
        unsigned len, ofs, type, b;
        if (*p != ':' || sscanf((char *)p, ":%2x%4x%2x", &len, &ofs, &type) != 3) continue;
        if (type == 4) { sscanf((char *)p + 9, "%4x", &b); ext = b << 16; }
        if (type != 0) continue;
        for (n = 0; n < len; n++) {
            sscanf((char *)p + 9 + 2 * n, "%2x", &b);
            uint32_t phys = (ext + ofs + n) & 0x1FFFFFFFu;
            if (phys >= BASE && phys < BASE + SIZE) image[OFS(phys)] = (uint8_t)b;
        }
    }
}

// A data byte in the middle of the file, and the checksum of its record, changed
// so that the record is still right
static uint32_t data_digit(void) {
    for (uint32_t i = hex_len / 2; i < hex_len; i++) {
        if (hex[i] == ':' && hex[i + 8] == '0' && hex[i + 7] == '0' && hex[i + 1] != '0') return i + 10;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { printf("test_boot_flow UPDATE.HEX UPDATE.SIG\n"); return 2; }
    setvbuf(stdout, NULL, _IONBF, 0);
    flash = VirtualAlloc((void *)0xBD000000ull, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint8_t *ram = VirtualAlloc((void *)0x80000000ull, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint8_t *jump = VirtualAlloc((void *)0x9D000000ull, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (flash != (void *)0xBD000000ull || ram != (void *)0x80000000ull || jump != (void *)0x9D000000ull) {
        printf("cannot map the addresses of the device\n");
        return 2;
    }
    uint64_t target = (uint64_t)app_started;        // mov rax, app_started; jmp rax
    uint8_t stub[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    memcpy(stub + 2, &target, 8);
    memcpy(jump + 0x3801, stub, 12);

    hex = load(argv[1], &hex_len);
    sig = load(argv[2], &sig_len);
    uint32_t whole_hex = hex_len, whole_sig = sig_len;
    hex_image();

    // 1. A signed update: asked first, written whole, recorded, started
    old_unit();
    CHECK(power_on(true) == END_FINISH);
    CHECK(strstr(asked, "green OFFICIAL FIRMWARE") && strstr(asked, "ERASE APP AND WRITE?"));
    {
        uint8_t h[32];
        char line[20];
        boot_sha_init(); boot_sha_update(hex, hex_len); boot_sha_final(h);
        for (int l = 0; l < 4; l++) {
            sprintf(line, "%02X%02X%02X%02X %02X%02X%02X%02X", h[8*l], h[8*l+1], h[8*l+2], h[8*l+3], h[8*l+4], h[8*l+5], h[8*l+6], h[8*l+7]);
            CHECK(strstr(asked, line) != NULL);         // The hash, before OK is asked
        }
    }
    CHECK(!touched_when_asked);
    CHECK(says("green UPDATE DONE") && app_is(image));
    CHECK(power_on(false) == END_APP && screen[0] == '\0' && questions == 0);   // A healthy boot: a bar, not one word
    CHECK((pwp & 0xFFFFFFu) == (HEXFLASH_APP_PHYS_END & 0xFFFFFFu) && pwp >> 31 == 0);
    CHECK((bwp & 0x8700u) == 0x700u);
    printf("ok   a signed update: hash and signature shown first, written, started\n");

    // 2. The flash changed afterwards
    flash[OFS(0x1D010000u)] ^= 1;
    CHECK(power_on(false) == END_FINISH && strstr(asked, "ERASE APP AND WRITE?") && questions >= 2);
    CHECK(says("green UPDATE DONE") && app_is(image));          // OK on the warning, OK on the update
    CHECK(power_on(false) == END_APP && screen[0] == '\0' && questions == 0);
    // The first and the last byte checked, and one of the record; no card, then BACK: never started
    {
        static const uint32_t at[4] = {HEXFLASH_APP_PHYS_BASE, 0x1D010000u, HEXFLASH_APP_PHYS_END - 1u, BOOT_STATE_PHYS + 40u};
        for (int i = 0; i < 4; i++) {
            flash[OFS(at[i])] ^= 1;
            card_status = 1;
            for (int again = 0; again < 2; again++) {
                CHECK(power_on(false) == END_FINISH && says("red SD CARD NOT READY") && says("APP NOT TOUCHED") && questions >= 1 && operations == 0);
            }
            card_status = 0; press_ok = false;
            CHECK(power_on(false) == END_FINISH && says("UPDATE CANCELLED") && operations == 0);
            press_ok = true;
            flash[OFS(at[i])] ^= 1;
            CHECK(power_on(false) == END_APP && screen[0] == '\0');
        }
    }
    // and a protection that does not take: not started
    for (lock_fails = 1; lock_fails <= 2; lock_fails++) CHECK(power_on(false) == END_FINISH && says("red FLASH NOT LOCKED"));
    lock_fails = 0;
    printf("ok   a changed flash is told and not started, an unlocked one does not start the app\n");

    // 3. BACK
    old_unit(); press_ok = false;
    CHECK(power_on(true) == END_FINISH && says("UPDATE CANCELLED") && operations == 0 && memcmp(flash, before, SIZE) == 0);

    // 4. Signatures that are not right: named in red, installed only as unofficial
    for (int i = 0; i < 4; i++) {
        static const char *const why[4] = {"red NO UPDATE.SIG", "red BAD SIGNATURE FILE", "red BAD SIGNATURE FILE", "red BAD SIGNATURE"};
        old_unit();
        sig_len = i == 0 ? 0 : i == 1 ? whole_sig - 1 : i == 2 ? whole_sig + 1 : whole_sig;
        if (i == 3) sig[700] ^= 1;
        CHECK(power_on(true) == END_FINISH);
        CHECK(strstr(asked, "red UNOFFICIAL FIRMWARE") && strstr(asked, why[i]) && strstr(asked, "red INSTALL IT ANYWAY?"));
        CHECK(!touched_when_asked && app_is(image));
        CHECK(power_on(false) == END_APP && says("red UNOFFICIAL FIRMWARE") && questions == 1);
        if (i == 3) sig[700] ^= 1;
    }
    printf("ok   a missing or wrong signature: unofficial, told again at every boot\n");

    // 5. Files refused before the flash is touched
    sig_len = whole_sig;
    old_unit(); hex_len = whole_hex / 2;                        // Cut short
    CHECK(power_on(true) == END_FINISH && says("red FILE DAMAGED") && operations == 0 && questions == 0);
    hex_len = whole_hex;
    old_unit();
    { uint32_t d = data_digit(); uint8_t was = hex[d]; hex[d] = was == '0' ? '1' : '0';
      CHECK(power_on(true) == END_FINISH && says("red FILE DAMAGED") && operations == 0); hex[d] = was; }
    old_unit(); hex_len = 0x100001;                             // Over 1 MB
    CHECK(power_on(true) == END_FINISH && says("red FILE DAMAGED") && operations == 0);
    hex_len = whole_hex;
    old_unit(); card_status = 1;
    CHECK(power_on(true) == END_FINISH && says("red SD CARD NOT READY") && operations == 0);
    printf("ok   a damaged file, one over 1 MB or a card that fails: the flash is not touched\n");

    // 6. The file differs while it is written: never started
    old_unit();
    {   // Two digits of one record so its checksum still holds: +1 on one byte, -1 on another
        // is more than the mock changes; one digit breaks the checksum and one in the
        // text between records does not. Both must end with no application
        change_at = data_digit(); change_to = hex[change_at] == '0' ? '1' : '0';
        CHECK(power_on(true) == END_FINISH && says("APP ERASED") && app_missing());
        CHECK(power_on(false) == END_FINISH && says("NO APP INSTALLED"));
    }
    old_unit();
    for (change_at = hex_len / 2; hex[change_at] != '\r' && hex[change_at] != '\n'; change_at++) { }
    change_to = hex[change_at] == '\r' ? '\n' : '\r';           // Same records, another file
    CHECK(power_on(true) == END_FINISH && says("red FILE CHANGED") && says("APP ERASED") && app_missing());
    change_at = 0;
    CHECK(power_on(false) == END_FINISH && says("NO APP INSTALLED") && says("UPDATE DONE"));   // And OK retries it
    CHECK(app_is(image));
    // The card fails half way
    old_unit(); fail_at = hex_len / 2;
    CHECK(power_on(true) == END_FINISH && says("red SD READ ERROR") && says("APP ERASED") && app_missing());
    printf("ok   a file that changes, or a card that fails, while writing: no app that can start\n");

    // 7. A power cut at each flash operation (a sample of them, all the first and
    // the last): nothing of the operation done, then half done and unreadable
    sig_len = 0;                                                // Unofficial: quicker, the same writes
    for (int mode = 0; mode < 2; mode++) {
        tear = false;
        old_unit();
        power_on(true);
        int total = operations, cuts = 0, started_old = 0, started_new = 0, none = 0, erased = 0;
        CHECK(total > 10000);
        tear = mode == 1;
        for (int c = 1; c <= total; c = (c < 130 || c >= total - 20) ? c + 1 : (c + 211 < total - 20) ? c + 211 : total - 20) {
            for (int again = 0; again < (tear && (c <= 2 || c >= total - 20) ? 200 : 1); again++) {
                old_unit();
                cut_at = c;
                CHECK(power_on(true) == END_CUT);
                cut_at = 0;
                press_ok = false;                               // If it offers the update again, BACK
                int end = start();
                cuts++;
                erased += resets;
                CHECK(resets <= 1 && (tear || resets == 0));
                CHECK(!any_torn(BOOT_STATE_PHYS, HEXFLASH_APP_PHYS_BASE) && !any_torn(HEXFLASH_APP_PHYS_RESET, HEXFLASH_APP_PHYS_RESET + 2048u));
                if (end == END_APP) {
                    bool is_old = app_is(before), is_new = app_is(image);
                    CHECK(is_old || is_new);                    // Never anything half written
                    CHECK(!any_torn(HEXFLASH_APP_PHYS_BASE, HEXFLASH_APP_PHYS_END));
                    CHECK(says("UNOFFICIAL"));                  // Never taken for official
                    started_old += is_old; started_new += is_new;
                } else {
                    CHECK(app_missing() && says("NO APP INSTALLED"));
                    none++;
                    press_ok = true;                            // And the update then goes through
                    if (cuts % 20 == 0) CHECK(start() == END_FINISH && says("UPDATE DONE") && app_is(image) && !any_torn(BOOT_STATE_PHYS, HEXFLASH_APP_PHYS_END));
                }
            }
        }
        CHECK(started_old >= 1 && started_new >= 1 && none > 100);
        CHECK((erased > 0) == tear);
        printf("ok   power cut at %d of %d flash operations%s: %d no app, %d the old one, %d the new one, whole%s",
               cuts, total, tear ? ", left unreadable" : "", none, started_old, started_new, tear ? "" : "\n");
        if (tear) printf("; %d pages erased by the exception\n", erased);
    }
    tear = false;
    // A page that stays unreadable, or cannot be erased: said on screen, not erased for ever
    for (erase_fails = 2; erase_fails >= 1; erase_fails--) {
        int how = erase_fails;
        old_unit();
        erase_fails = how;
        torn[OFS(BOOT_STATE_PHYS) / 8 + 7] = 1;
        CHECK(start() == END_FINISH && says("red FLASH READ ERROR") && resets == 0 && operations == 1);
        old_unit();
    }
    erase_fails = 0;
    // An unreadable page of another place, while nothing checks it: also said
    old_unit();
    if (setjmp(out) == 0) { screen[0] = '\0'; operations = 0; _general_exception_handler(); }
    CHECK(says("red FLASH READ ERROR") && operations == 0);
    // Forced update with both pages unreadable
    old_unit(); press_ok = true;
    torn[OFS(BOOT_STATE_PHYS) / 8] = torn[OFS(HEXFLASH_APP_PHYS_RESET) / 8 + 100] = 1;
    {
        int end, n = 0;
        while ((end = power_on(false)) == END_RESET && n < 5) n++;
        CHECK(n == 2 && end == END_FINISH && says("UPDATE DONE") && app_is(image));
    }
    printf("ok   a page that stays unreadable is told, and no endless erases\n");

    // 8. Never outside the application and the state page, in all of the above
    CHECK(outside == 0 && twice == 0);
    CHECK(memcmp(flash, before, OFS(BOOT_STATE_PHYS)) == 0 && page_is(HEXFLASH_APP_PHYS_END, 0x5E));
    printf("ok   the bootloader and the settings page are never written\n");

    // The lab hex of BOOT-22, as the PICkit leaves the chip: one byte of the
    // application differs from its record, and with that byte right it is healthy
    if (argc > 3) {
        hex = load(argv[3], &hex_len);
        hex_image();
        old_unit();
        memcpy(flash, image, SIZE);
        card_status = 1;
        CHECK(power_on(false) == END_FINISH && says("red APP CHANGED IN FLASH") && says("REINSTALL IT FROM SD") && !says("UNOFFICIAL") && says("red SD CARD NOT READY"));
        card_status = 0;
        uint8_t *x = NULL;
        for (uint32_t i = OFS(HEXFLASH_APP_PHYS_BASE); i < OFS(HEXFLASH_APP_PHYS_END); i++) if (memcmp(flash + i, "v2.0rcX", 8) == 0) x = flash + i + 6;
        CHECK(x != NULL);
        if (x != NULL) *x = '1';
        CHECK(power_on(false) == END_APP && screen[0] == '\0' && questions == 0);
        printf("ok   the lab hex of BOOT-22: APP CHANGED IN FLASH, by its one letter only\n");
    }

    printf(failures ? "%d of %d CHECKS FAILED\n" : "ALL TESTS PASSED (%d checks)\n", failures ? failures : checks, checks);
    return failures != 0;
}
