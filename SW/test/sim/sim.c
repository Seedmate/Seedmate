// Seedmate simulator: the hardware under the firmware, on the PC.
//
// The firmware (main.c, screens.c, TFT.c and the rest of ../../src) is built
// unchanged with definitions.h of this folder. This file is what its registers
// reach: the ST7735 display as a frame buffer, the six keys, the timers, and
// an SD card whose sectors are in memory, the settings as a file, the battery
// voltage, and stubs for what is not simulated yet (the QR scanner). It
// replaces SPI.c and settings.c.
//
// Time is simulated: it advances when the firmware reads a key, a timer or
// waits, never by the PC clock, so a run is the same every time.
//
// A script drives it (one command per line):
//   key OK|BACK|UP|DOWN|LEFT|RIGHT [ms]   press (80 ms by default) and release
//   shot NAME                             save NAME.png of the screen
//   wait MS                               let simulated time pass
//   include PATH                          run the commands of another script here
//   card blank MB | file PATH | none      put a card in the slot (an image in memory), or take it out
//   card save PATH                        write the card image to a file
//   settings PATH                         keep the permanent settings in this file
//   battery MV                            supply voltage the ADC measures (3300 by default)
// The last three kinds, when they come before any other command, are applied
// before power-on.
// Before each command the simulator waits until the firmware has only read
// keys and timers for SETTLE_US (nothing drawn, no wait, no SD or scanner), so a script needs no delays of its own.
//
// With a reference folder, every screenshot is compared with the file of the
// same name there (same scale): a difference or a missing reference is
// reported and the run ends with exit code 1.
//
// Usage: seedmate_sim SCRIPT OUTPUT_FOLDER [SCALE [REFERENCE_FOLDER]]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "definitions.h"
#include "settings.h"

#define LCD_W 160
#define LCD_H 128
#define SETTLE_US   150000u         // Only keys and timers read for this long: the firmware waits for a key
#define SETTLE_MAX  5000000u        // A screen that never stops drawing (a blinking cursor)
#define READ_US     2u              // Simulated cost of reading a pin or a timer
#define RUN_MAX_US  3600000000ull   // A script that never ends: stop after one simulated hour

// ---------------------------------------------------------------------------
// Simulated time
// ---------------------------------------------------------------------------
static uint64_t now_us;
static uint64_t last_busy_us;

static void script_step(void);

static void advance(uint32_t us) {
    now_us += us;
    script_step();
}

void sim_tick(void) { advance(READ_US); }

uint32_t sim_count(void) {
    advance(READ_US);
    return (uint32_t)(now_us * 12u);           // 12 MHz core timer
}

uint32_t sim_tmr1(void) {
    advance(READ_US);
    return (uint32_t)((now_us * 3u) & 0xFFFFu);
}

// A wait, the SD card, the scanner or the ADC in use: the firmware is doing
// something, not waiting for a key
static void busy(void) { last_busy_us = now_us; }

void delay_ms(unsigned int milliseconds) {
    while (milliseconds--) {
        advance(1000u);
        busy();
    }
}

// ---------------------------------------------------------------------------
// Display: the ST7735 commands the driver sends, into a frame buffer
// ---------------------------------------------------------------------------
static uint16_t frame[LCD_H][LCD_W];
static uint8_t lcd_cmd, lcd_n, lcd_arg[4];
static uint16_t win_x0, win_x1 = LCD_W - 1, win_y0, win_y1 = LCD_H - 1, cur_x, cur_y;
static uint8_t pixel_hi;
static bool pixel_half;

void command(unsigned char cmd) {
    lcd_cmd = cmd;
    lcd_n = 0;
    pixel_half = false;
    if (cmd == 0x2C) {                          // RAMWR: pixels follow, from the window start
        cur_x = win_x0;
        cur_y = win_y0;
    }
}

unsigned char SPI(unsigned char val) {
    if (lcd_cmd == 0x2A || lcd_cmd == 0x2B) {   // CASET / RASET: start and end, 16 bits each
        if (lcd_n < 4) lcd_arg[lcd_n++] = val;
        if (lcd_n == 4) {
            uint16_t a = (uint16_t)(lcd_arg[0] << 8 | lcd_arg[1]), b = (uint16_t)(lcd_arg[2] << 8 | lcd_arg[3]);
            if (lcd_cmd == 0x2A) { win_x0 = a; win_x1 = b; }
            else { win_y0 = a; win_y1 = b; }
        }
    } else if (lcd_cmd == 0x2C) {
        if (!pixel_half) {
            pixel_hi = val;
            pixel_half = true;
        } else {
            pixel_half = false;
            if (cur_x < LCD_W && cur_y < LCD_H) frame[cur_y][cur_x] = (uint16_t)(pixel_hi << 8 | val);
            last_busy_us = now_us;
            if (++cur_x > win_x1) {
                cur_x = win_x0;
                if (++cur_y > win_y1) cur_y = win_y0;
            }
        }
    }
    return 0;
}

void send_data(unsigned char data) { SPI(data); }

// ---------------------------------------------------------------------------
// PNG of the frame buffer (stored deflate blocks: no library needed)
// ---------------------------------------------------------------------------
static uint32_t crc_table[256];

static uint32_t crc32_of(uint32_t crc, const uint8_t *p, size_t n) {
    if (!crc_table[1]) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            crc_table[i] = c;
        }
    }
    crc = ~crc;
    while (n--) crc = crc_table[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void png_chunk(FILE *f, const char *type, const uint8_t *data, uint32_t len) {
    uint8_t head[8], tail[4];
    put32(head, len);
    memcpy(head + 4, type, 4);
    fwrite(head, 1, 8, f);
    if (len) fwrite(data, 1, len, f);
    uint32_t crc = crc32_of(0, head + 4, 4);
    if (len) crc = crc32_of(crc, data, len);
    put32(tail, crc);
    fwrite(tail, 1, 4, f);
}

// Deflate bit stream: plain values go in from the low bit, Huffman codes from
// their high bit
static uint8_t *zbuf;
static uint32_t zbits;

static void put_bits(uint32_t v, int n) {
    for (int i = 0; i < n; i++, zbits++) if (v >> i & 1) zbuf[zbits >> 3] |= (uint8_t)(1u << (zbits & 7));
}

static void put_code(uint32_t code, int n) {
    for (int i = n - 1; i >= 0; i--, zbits++) if (code >> i & 1) zbuf[zbits >> 3] |= (uint8_t)(1u << (zbits & 7));
}

static bool save_png(const char *path, int scale) {
    uint32_t w = LCD_W * (uint32_t)scale, h = LCD_H * (uint32_t)scale, row = 1 + w * 3, raw_len = row * h;
    uint8_t *raw = malloc(raw_len), *z = malloc(raw_len * 2 + 64);
    FILE *f = fopen(path, "wb");
    if (raw == NULL || z == NULL || f == NULL) return false;
    for (uint32_t y = 0; y < h; y++) {
        uint8_t *p = raw + y * row;
        *p++ = 0;                               // Filter: none
        for (uint32_t x = 0; x < w; x++) {
            uint16_t c = frame[y / scale][x / scale];       // RGB565
            uint8_t r = (uint8_t)(c >> 11), g = (uint8_t)((c >> 5) & 0x3F), b = (uint8_t)(c & 0x1F);
            *p++ = (uint8_t)(r << 3 | r >> 2);
            *p++ = (uint8_t)(g << 2 | g >> 4);
            *p++ = (uint8_t)(b << 3 | b >> 2);
        }
    }
    // One deflate block with the fixed codes: literals, and runs of the same
    // byte as matches at distance 1 (a screen is mostly runs of one color)
    uint32_t zn = 0, a = 1, b = 0;
    memset(z, 0, raw_len * 2 + 64);
    z[zn++] = 0x78; z[zn++] = 0x01;
    zbuf = z + zn;
    zbits = 0;
    put_bits(1, 1);                             // Last block
    put_bits(1, 2);                             // Fixed Huffman codes
    for (uint32_t at = 0; at < raw_len;) {
        uint8_t v = raw[at];
        if (v < 144) put_code(0x30u + v, 8);
        else put_code(0x190u + (v - 144u), 9);
        at++;
        uint32_t run = 0;
        while (at + run < raw_len && raw[at + run] == v) run++;
        while (run >= 3) {
            uint32_t len = run >= 258 ? 258 : run > 10 ? 10 : run;
            if (run < 258 && run > 10 && run - 10 < 3) len = run - 3;      // Leave a run that can be coded
            if (len == 258) put_code(0xC5, 8);  // Length code 285
            else put_code(len - 2u, 7);         // Length codes 257..264: 3..10, no extra bits
            put_code(0, 5);                     // Distance 1
            run -= len;
            at += len;
        }
    }
    put_code(0, 7);                             // End of block
    zn += (zbits + 7) / 8;
    for (uint32_t i = 0; i < raw_len; i++) { a = (a + raw[i]) % 65521; b = (b + a) % 65521; }
    put32(z + zn, b << 16 | a);
    zn += 4;
    uint8_t ihdr[13];
    put32(ihdr, w);
    put32(ihdr + 4, h);
    ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    fwrite("\x89PNG\r\n\x1a\n", 1, 8, f);
    png_chunk(f, "IHDR", ihdr, 13);
    png_chunk(f, "IDAT", z, zn);
    png_chunk(f, "IEND", NULL, 0);
    fclose(f);
    free(raw);
    free(z);
    return true;
}

// ---------------------------------------------------------------------------
// Keys and the script
// ---------------------------------------------------------------------------
static sim_porta_t porta = {0, 1};
static sim_portb_t portb = {1, 1, 1, 1, 1, 1};
static sim_portc_t portc = {1, 1, 1, 1};

typedef enum { K_OK, K_BACK, K_LEFT, K_DOWN, K_UP, K_RIGHT, K_COUNT } sim_key_t;
static const char *const key_name[K_COUNT] = {"OK", "BACK", "LEFT", "DOWN", "UP", "RIGHT"};

static void set_key(int key, bool down) {
    unsigned level = down ? 0 : 1;
    switch (key) {
        case K_OK:    portc.RC1 = level; break;
        case K_BACK:  portb.RB2 = level; break;
        case K_LEFT:  portc.RC0 = level; break;
        case K_DOWN:  portb.RB3 = level; break;
        case K_UP:    portc.RC2 = level; break;
        case K_RIGHT: porta.RA4 = level; break;
    }
}

// ---------------------------------------------------------------------------
// SD card on SPI3: an SDHC card in SPI mode, its sectors in memory
// ---------------------------------------------------------------------------
// The firmware writes SPI3BUF, polls SPI3STATbits.SPIRBF once and reads
// SPI3BUF: the byte is exchanged at that poll. Commands answered: CMD0, CMD8,
// CMD55 + ACMD41, CMD58, CMD16, CMD9 (CSD version 2), CMD17 (read one block),
// CMD24 (write one block). No card: the line stays high (0xFF).
uint32_t SPI3BUF;
static uint8_t *card;                   // NULL: no card in the slot
static uint32_t card_sectors;
static uint8_t sd_cmd[6], sd_out[520], sd_in[514];
static uint32_t sd_cmd_n, sd_out_n, sd_out_at, sd_in_n, sd_write_sector;
static int sd_write_state;              // 0 none, 1 waiting for the data token, 2 taking the block
static bool sd_idle_state;

static void sd_answer(const uint8_t *p, uint32_t n) {
    sd_out[0] = 0xFF;                   // One byte of gap, as a card may take
    memcpy(sd_out + 1, p, n);
    sd_out_n = n + 1;
    sd_out_at = 0;
}

static void sd_execute(void) {
    uint8_t cmd = sd_cmd[0] & 0x3F, r[8] = {0};
    uint32_t arg = (uint32_t)sd_cmd[1] << 24 | (uint32_t)sd_cmd[2] << 16 | (uint32_t)sd_cmd[3] << 8 | sd_cmd[4];
    switch (cmd) {
        case 0:  sd_idle_state = true; r[0] = 0x01; sd_answer(r, 1); break;
        case 8:  r[0] = 0x01; r[3] = 0x01; r[4] = 0xAA; sd_answer(r, 5); break;
        case 55: r[0] = sd_idle_state; sd_answer(r, 1); break;
        case 41: sd_idle_state = false; sd_answer(r, 1); break;
        case 58: r[1] = 0xC0; r[2] = 0xFF; r[3] = 0x80; sd_answer(r, 5); break;      // Ready, high capacity
        case 16: sd_answer(r, 1); break;
        case 9: {
            uint8_t out[20] = {0x00, 0xFE, 0x40};
            uint32_t c_size = card_sectors / 1024u - 1u;
            out[2 + 7] = (uint8_t)(c_size >> 16 & 0x3F);
            out[2 + 8] = (uint8_t)(c_size >> 8);
            out[2 + 9] = (uint8_t)c_size;
            sd_answer(out, 20);
            break;
        }
        case 17:
            if (arg >= card_sectors) { r[0] = 0x20; sd_answer(r, 1); break; }       // Address error
            sd_out[0] = 0xFF; sd_out[1] = 0x00; sd_out[2] = 0xFF; sd_out[3] = 0xFE;
            memcpy(sd_out + 4, card + (size_t)arg * 512u, 512);
            sd_out[516] = sd_out[517] = 0;
            sd_out_n = 518;
            sd_out_at = 0;
            break;
        case 24:
            if (arg >= card_sectors) { r[0] = 0x20; sd_answer(r, 1); break; }
            sd_write_sector = arg;
            sd_write_state = 1;
            sd_answer(r, 1);
            break;
        default: r[0] = 0x04; sd_answer(r, 1); break;                               // Illegal command
    }
}

static uint8_t sd_exchange(uint8_t tx) {
    if (card == NULL || portb.RB5) {            // No card, or not selected
        sd_cmd_n = sd_out_n = sd_out_at = 0;
        sd_write_state = 0;
        return 0xFF;
    }
    if (sd_out_at < sd_out_n) return sd_out[sd_out_at++];
    if (sd_write_state == 1) {
        if (tx == 0xFE) { sd_write_state = 2; sd_in_n = 0; }
        return 0xFF;
    }
    if (sd_write_state == 2) {
        sd_in[sd_in_n++] = tx;
        if (sd_in_n == 514) {                   // The block and its two CRC bytes
            static const uint8_t done[3] = {0x05, 0x00, 0xFF};      // Accepted, busy, ready
            memcpy(card + (size_t)sd_write_sector * 512u, sd_in, 512);
            memcpy(sd_out, done, 3);
            sd_out_n = 3;
            sd_out_at = 0;
            sd_write_state = 0;
        }
        return 0xFF;
    }
    if (sd_cmd_n == 0 && (tx & 0xC0) != 0x40) return 0xFF;
    sd_cmd[sd_cmd_n++] = tx;
    if (sd_cmd_n == 6) {
        sd_cmd_n = 0;
        sd_execute();
    }
    return 0xFF;
}

sim_spistat_t *sim_spi3stat(void) {
    static sim_spistat_t stat = {1};
    advance(READ_US);
    busy();
    SPI3BUF = sd_exchange((uint8_t)SPI3BUF);
    return &stat;
}

static void card_set(uint8_t *data, uint32_t sectors) {
    free(card);
    card = data;
    card_sectors = sectors;
}

// "card none", "card blank MB", "card file PATH", "card save PATH"
static void card_command(const char *what, const char *arg) {
    if (strcmp(what, "none") == 0) {
        card_set(NULL, 0);
    } else if (strcmp(what, "blank") == 0) {
        uint32_t sectors = (uint32_t)strtoul(arg, NULL, 10) * 2048u;
        if (sectors == 0 || sectors > 2048u * 2048u) { printf("sim: card size 1..2048 MB\n"); exit(3); }
        card_set(calloc(sectors, 512), sectors);
    } else if (strcmp(what, "file") == 0) {
        FILE *f = fopen(arg, "rb");
        if (f == NULL) { printf("sim: cannot open card image %s\n", arg); exit(3); }
        fseek(f, 0, SEEK_END);
        uint32_t sectors = ((uint32_t)ftell(f) + 1024u * 1024u - 1u) / (1024u * 1024u) * 2048u;     // Whole MB
        rewind(f);
        uint8_t *data = calloc(sectors, 512);
        if (data != NULL && fread(data, 1, (size_t)sectors * 512u, f) == 0) { printf("sim: empty card image\n"); exit(3); }
        fclose(f);
        card_set(data, sectors);
    } else if (strcmp(what, "save") == 0 && card != NULL) {
        FILE *f = fopen(arg, "wb");
        if (f == NULL || fwrite(card, 512, card_sectors, f) != card_sectors) { printf("sim: cannot write %s\n", arg); exit(3); }
        fclose(f);
    } else {
        printf("sim: unknown card command: %s\n", what);
        exit(3);
    }
    if (card == NULL && card_sectors != 0) { printf("sim: no memory for the card\n"); exit(3); }
}

// ---------------------------------------------------------------------------
// Settings flash: the 24 bits of settings.h. Factory defaults, kept in a file
// when the script names one ("settings PATH" before the first key)
// ---------------------------------------------------------------------------
static uint32_t settings_flags = SETTINGS_DEFAULT;
static char settings_path[300];

uint32_t settings_load(void) { return settings_flags; }

bool settings_save(uint32_t flags) {
    settings_flags = flags;
    if (settings_path[0] != '\0') {
        FILE *f = fopen(settings_path, "w");
        if (f == NULL) return false;
        fprintf(f, "%06X\n", (unsigned)(flags & 0xFFFFFFu));
        fclose(f);
    }
    return true;
}

static void settings_file(const char *path) {
    unsigned v;
    snprintf(settings_path, sizeof(settings_path), "%s", path);
    FILE *f = fopen(path, "r");
    if (f != NULL) {
        if (fscanf(f, "%x", &v) == 1) settings_flags = v & 0xFFFFFFu;
        fclose(f);
    }
}

// ---------------------------------------------------------------------------
// Battery: the ADC reads the 1.2 V band gap against VDD, 12 bits
// ---------------------------------------------------------------------------
static uint32_t battery_mv = 3300;
uint32_t sim_adc(void) { return 1200u * 4095u / battery_mv; }

// Commands that set up the device: taken before power-on when they come first
// in the script, and at any time later
static bool setup_command(const char *word, const char *arg, const char *arg2) {
    if (strcmp(word, "card") == 0) card_command(arg, arg2);
    else if (strcmp(word, "settings") == 0) settings_file(arg);
    else if (strcmp(word, "battery") == 0) battery_mv = (uint32_t)strtoul(arg, NULL, 10);
    else return false;
    if (battery_mv < 1000 || battery_mv > 4000) { printf("sim: battery 1000..4000 mV\n"); exit(3); }
    return true;
}

static FILE *script;
static FILE *outer[4];                 // Scripts that included the one being read
static int outer_n;
static const char *out_dir = ".";
static int png_scale = 1;
static int held_key = -1;
static uint64_t release_at, resume_at, wait_from;
static bool in_step;
static int shots, differences;
static const char *ref_dir;

static void finish(const char *why, int code) {
    printf("sim: %s after %llu ms simulated, %d screenshots", why, (unsigned long long)(now_us / 1000u), shots);
    if (ref_dir != NULL) printf(", %d differ from the references", differences);
    printf("\n");
    exit(code ? code : differences != 0);
}

// Is the screenshot just written the same as its reference
static bool same_file(const char *path, const char *name) {
    char ref[400];
    snprintf(ref, sizeof(ref), "%s/%s.png", ref_dir, name);
    FILE *a = fopen(path, "rb"), *b = fopen(ref, "rb");
    bool same = a != NULL && b != NULL;
    while (same) {
        int ca = fgetc(a), cb = fgetc(b);
        if (ca != cb) same = false;
        if (ca == EOF || cb == EOF) break;
    }
    if (a != NULL) fclose(a);
    if (b != NULL) fclose(b);
    return same;
}

static void script_step(void) {
    char line[500], word[32], arg[120], arg2[300];
    if (in_step) return;                        // A command that draws or waits calls back in here
    in_step = true;
    if (now_us > RUN_MAX_US) finish("TIME LIMIT", 2);
    if (held_key >= 0) {
        if (now_us >= release_at) {
            set_key(held_key, false);
            held_key = -1;
            resume_at = now_us + SETTLE_US;
            wait_from = now_us;
        }
    } else if (now_us >= resume_at &&
               (now_us - last_busy_us >= SETTLE_US || now_us - wait_from >= SETTLE_MAX)) {
        while (fgets(line, sizeof(line), script) == NULL) {
            if (outer_n == 0) finish("script done", 0);
            fclose(script);
            script = outer[--outer_n];          // Back to the script that included this one
        }
        arg[0] = arg2[0] = '\0';
        int n = sscanf(line, "%31s %119s %299s", word, arg, arg2);
        unsigned ms = 80;
        if (n >= 1 && word[0] != '#') {
            if (strcmp(word, "key") == 0) {
                int key = -1;
                for (int i = 0; i < K_COUNT; i++) if (strcmp(arg, key_name[i]) == 0) key = i;
                if (key < 0) { printf("sim: unknown key in: %s", line); exit(3); }
                sscanf(line, "%*s %*s %u", &ms);
                set_key(key, true);
                held_key = key;
                release_at = now_us + ms * 1000ull;
            } else if (strcmp(word, "shot") == 0) {
                char path[400];
                snprintf(path, sizeof(path), "%s/%s.png", out_dir, arg);
                if (!save_png(path, png_scale)) { printf("sim: cannot write %s\n", path); exit(3); }
                shots++;
                if (ref_dir != NULL && !same_file(path, arg)) {
                    printf("sim: DIFFERENT (or no reference): %s\n", arg);
                    differences++;
                }
            } else if (strcmp(word, "include") == 0) {
                FILE *f = fopen(arg, "rb");
                if (f == NULL || outer_n == 4) { printf("sim: cannot include %s", line); exit(3); }
                outer[outer_n++] = script;
                script = f;
            } else if (setup_command(word, arg, arg2)) {
                // Done
            } else if (strcmp(word, "wait") == 0) {
                resume_at = now_us + strtoul(arg, NULL, 10) * 1000ull;
            } else {
                printf("sim: unknown command: %s", line);
                exit(3);
            }
        }
        wait_from = now_us;
    }
    in_step = false;
}

sim_porta_t *sim_porta(void) { advance(READ_US); return &porta; }
sim_portb_t *sim_portb(void) { advance(READ_US); return &portb; }
sim_portc_t *sim_portc(void) { advance(READ_US); return &portc; }

// ---------------------------------------------------------------------------
// The rest of the hardware: registers and stubs
// ---------------------------------------------------------------------------
sim_t1con_t T1CONbits;
sim_pmd4_t PMD4bits;
sim_u2mode_t U2MODEbits;
sim_spistat_t SPI1STATbits = {1};
sim_ad1con3_t AD1CON3bits;
sim_ancfg_t ANCFGbits;
uint32_t PR1, U2MODE, U2BRG, U2TXREG, U2RXREG, SPI3CON, SPI3BRG, SPI1CON, SPI1BRG, SPI1BUF;
uint32_t AD1CON1, AD1CON2, AD1CON3, AD1CHS, SYSKEY, PMD1CLR, RSWRSTSET;
uint32_t UDID1 = 0x51A70001u, UDID2 = 0x5EED0000u;      // A made up serial number
uint32_t NVMPWP = 0x0003F800u, NVMBWP = 0x00000700u;    // As the bootloader leaves them: locked

sim_u2sta_t *sim_u2sta(void) {
    static sim_u2sta_t sta;
    advance(READ_US);
    busy();
    sta.URXDA = 0;
    sta.UTXBF = 0;
    sta.OERR = 0;
    return &sta;
}

bool UART2_Read(void *buffer, const size_t size) { (void)buffer; (void)size; return true; }
bool UART2_ReadAbort(void) { return true; }
void UART2_ReadCallbackRegister(UART_CALLBACK callback, uintptr_t context) { (void)callback; (void)context; }
UART_ERROR UART2_ErrorGet(void) { return UART_ERROR_NONE; }

sim_ad1con1_t *sim_ad1con1(void) {
    static sim_ad1con1_t con;
    advance(READ_US);
    busy();
    con.DONE = 1;
    return &con;
}

uint32_t sim_reset(void) {
    finish("DEVICE RESET (software reset)", 0);
    return 0;
}

// The stack the firmware measures: an array, see definitions.h
// (8,248 B as on the device, then room for what the firmware reads above it)
__asm__(".data\n.balign 16\n.globl _splim\n_splim:\n.space 8248\n.globl _stack\n_stack:\n.space 64\n.text");

// Addresses the firmware reads by number: the bootloader tag in flash and the
// update flag in RAM
static void map_fixed(uintptr_t at, const void *data, size_t len) {
    void *page = VirtualAlloc((void *)(at & ~(uintptr_t)0xFFFF), 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (page == NULL) { printf("sim: cannot map address 0x%llx\n", (unsigned long long)at); exit(3); }
    if (data != NULL) memcpy((void *)at, data, len);
}

void SYS_Initialize(void *data) { (void)data; }

int firmware_main(void);

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage: %s SCRIPT OUTPUT_FOLDER [SCALE]\n", argv[0]);
        return 3;
    }
    script = fopen(argv[1], "rb");            // Binary: ftell() and fseek() are exact
    if (script == NULL) { printf("sim: cannot open %s\n", argv[1]); return 3; }
    out_dir = argv[2];
    if (argc > 3) png_scale = atoi(argv[3]);
    if (png_scale < 1) png_scale = 1;
    if (argc > 4) ref_dir = argv[4];
    setvbuf(stdout, NULL, _IONBF, 0);
    for (;;) {                                  // Set-up commands before power-on
        char line[500], word[32] = "", arg[120] = "", arg2[300] = "";
        long at = ftell(script);
        if (fgets(line, sizeof(line), script) == NULL) break;
        if (sscanf(line, "%31s %119s %299s", word, arg, arg2) < 1 || word[0] == '#') continue;
        if (!setup_command(word, arg, arg2)) {
            fseek(script, at, SEEK_SET);
            break;
        }
    }
    map_fixed(0x9D0027F0u, "BOOT 1.0\0\0\0\0\0\0\0", 16);
    map_fixed(0x80007FF8u, NULL, 0);
    firmware_main();
    finish("firmware returned from main()", 1);
    return 1;
}
