// Requirements (SRS): SR-PERF-002 (the check of curve multiplications with nothing shown, below)
// Seedmate simulator: the hardware under the firmware, on the PC.
//
// The firmware (main.c, screens.c, TFT.c and the rest of ../../src) is built
// unchanged with definitions.h of this folder. This file is what its registers
// reach: the ST7735 display as a frame buffer, the six keys, the timers, and
// an SD card whose sectors are in memory, the settings as a file, the battery
// voltage and the GM861 QR scanner. It replaces SPI.c and settings.c.
//
// Time is simulated: it advances when the firmware reads a key, a timer or
// waits, never by the PC clock, so a run is the same every time.
//
// A script drives it (one command per line):
//   key OK|BACK|UP|DOWN|LEFT|RIGHT [ms]   press (80 ms by default) and release
//   shot NAME                             save NAME.png of the screen
//   snap NAME MS                          the same MS after the key before it, without waiting: a
//                                         message the firmware shows for a moment
//   wait MS                               let simulated time pass (from 10 s on, in bigger steps)
//   include PATH                          run the commands of another script here
//   expect update                         the run must end in a reset asked by UPDATE FIRMWARE
//   card blank MB | file PATH | none      put a card in the slot (an image in memory), or take it out
//   card save PATH                        write the card image to a file
//   card copy FROM,TO                     copy one sector of the card over another
//   card sdsc | card v1                   the card in the slot is a standard capacity one (addresses in bytes,
//                                         CSD version 1), v1 also from before CMD8; a card put in is SDHC
//   card nocrc                            the card in the slot refuses CMD59 (no CRC), as an odd one may
//   card fail KIND,N[,M]                  see sd_fail_kind below
//   later MS COMMAND                      a set-up command MS after this line, without waiting for the firmware
//                                         (written before the key that starts what it interrupts)
//   later none                            forget those still to come
//   settings damaged                      the flash page could not be read and was erased
//   settings PATH                         keep the permanent settings in this file
//   battery MV                            supply voltage the ADC measures (3300 by default)
//   fault next                            the next check of an authentication tag fails as no software can make it
//   fault cpu                             the processor raises an exception now (a data bus error)
//   hold KEY | release KEY                a key kept down, e.g. while the device is turned on
//   scan text TEXT | hex BYTES | none     the code in front of the QR scanner (text to the end of the line)
//   scan off | on | noraw                 a sensor that does not answer, or one without RAW OUTPUT
//   scan frames PATH MS                   an animated QR: the lines of the file, MS each, in a loop
//   scan lossy MISSED,DAMAGED,SEED        per cent of its frames not read, and read wrong (0,0,0 for none)
// These set-up commands, when they come before any other command, are applied
// before power-on. A code is put in front of the scanner before the key that
// starts the scan.
// Before each command the simulator waits until the firmware has only read
// keys and timers for SETTLE_US (nothing drawn, no wait, no SD or scanner), so a script needs no delays of its own.
//
// With a reference folder, every screenshot is compared with the file of the
// same name there (same scale): a difference or a missing reference is
// reported and the run ends with exit code 1.
//
// Usage: seedmate_sim SCRIPT OUTPUT_FOLDER [SCALE [REFERENCE_FOLDER]]
#include <stdio.h>
#include <io.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "definitions.h"
#include "settings.h"

#define LCD_W 160
#define LCD_H 128
#define SETTLE_US   150000u         // Only keys and timers read for this long: the firmware waits for a key
#define SETTLE_MAX  120000000u      // A screen that never stops drawing (an animated QR): go on after two minutes
#define READ_US     2u              // Simulated cost of reading a pin or a timer
#define RUN_MAX_US  3600000000ull   // A script that never ends: stop after one simulated hour

// ---------------------------------------------------------------------------
// Simulated time
// ---------------------------------------------------------------------------
static uint64_t now_us;
static bool trace;                      // SIM_TRACE set: what the scanner sends is printed
static uint64_t last_busy_us;

static void script_step(void);
static void scanner_step(void);

// A long "wait" of the script (minutes without a key): each read of a pin or
// a timer then counts for more time, so the run does not take minutes too
static bool long_wait;
static uint64_t long_wait_end;

static bool fault_cpu;                  // "fault cpu": met at the next pin, timer or wait
static void advance(uint32_t us) {
    if (long_wait && now_us < long_wait_end) us *= 50u;
    else long_wait = false;
    now_us += us;
    scanner_step();
    script_step();
    if (fault_cpu) { fault_cpu = false; cpu_error_stop(); }
}

static uint32_t n_tick, n_count, n_tmr1;       // Reads of pins, the core timer and TMR1 (SIM_CLOCK)
void sim_tick(void) {
    n_tick++;
    advance(READ_US);
}

uint32_t sim_count(void) {
    n_count++;
    advance(READ_US);
    return (uint32_t)(now_us * 12u);           // 12 MHz core timer
}

uint32_t sim_count_at(int line) {              // -DSIM_WHERE: the lines that read the core timer, in order
    static FILE *log;
    static int last, times;
    if (log == NULL) log = fopen(getenv("SIM_WHERE_LOG") != NULL ? getenv("SIM_WHERE_LOG") : "where.log", "w");
    if (line == last) {
        times++;
    } else {
        if (last != 0) { fprintf(log, "%d x%d\n", last, times); fflush(log); }
        last = line;
        times = 1;
    }
    return sim_count();
}

uint32_t sim_tmr1(void) {
    n_tmr1++;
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
// QR scanner on UART2: a GM861 as the firmware uses it
// ---------------------------------------------------------------------------
// Zone bits read and written with the 9 byte commands of its manual (7E 00 07
// read, 7E 00 08 write, both answered with 7 bytes), kept in memory only. A
// write of 1 to zone bit 0x0002 is the trigger: it is acknowledged and the
// code "in front of the scanner" follows. In continuous mode (zone bit 0x0000)
// the scanner sends what it sees by itself: each new frame of an animation,
// and the same code again only after the delay of zone bit 0x0013. The tail
// (CR) follows a code when zone bit 0x0060 enables it. Bytes arrive at 115200
// bps, into the receive register or, when the firmware asked for it, through
// the read callback (the interrupt of the device).
#define BYTE_US      87u                // One byte at 115200 bps
#define READ_CODE_US 30000u             // The scanner takes this long to read a code
#define RX_QUEUE     32768u
#define TX_IDLE      0xFFFFFFFFu        // U2TXREG holds no byte to send

uint32_t U2TXREG = TX_IDLE;
static struct { uint64_t due; uint8_t b; } rxq[RX_QUEUE];
static uint32_t rxq_head, rxq_tail;
static uint64_t rxq_last_due;
static uint8_t zone[0x800] = {0x01, 0, 0, 0, 0, 5};    // Command triggered mode, 500 ms between reads
static uint8_t tx_cmd[9];
static uint32_t tx_n;
static UART_CALLBACK rx_callback;
static uintptr_t rx_context;
static uint8_t *rx_buffer;              // A read asked with UART2_Read(), not served yet
static bool in_rx_callback;

// What is in front of the scanner: nothing, one code, or an animation
static uint8_t **codes;
static uint32_t *code_lens, code_count, code_ms;
static uint64_t anim_start_us, last_sent_us;
static int64_t last_sent = -1;

static bool rx_ready(void) { return rxq_head != rxq_tail && rxq[rxq_tail].due <= now_us; }

static void rx_push(const uint8_t *p, uint32_t n, uint64_t from_us) {
    uint64_t due = from_us > rxq_last_due ? from_us : rxq_last_due;
    for (uint32_t i = 0; i < n; i++) {
        due += BYTE_US;
        rxq[rxq_head].due = due;
        rxq[rxq_head].b = p[i];
        rxq_head = (rxq_head + 1u) % RX_QUEUE;
        if (rxq_head == rxq_tail) { printf("sim: scanner queue full\n"); exit(3); }
    }
    rxq_last_due = due;
}

static uint8_t rx_pop(void) {
    uint8_t b = rxq[rxq_tail].b;
    rxq_tail = (rxq_tail + 1u) % RX_QUEUE;
    return b;
}

// The code the scanner sees now, -1 for none
static int64_t code_seen(void) {
    if (code_count == 0) return -1;
    if (code_count == 1 || code_ms == 0) return 0;
    return (int64_t)(((now_us - anim_start_us) / (code_ms * 1000ull)) % code_count);
}

// Faults of the sensor: "scan off" (no sensor, or a factory one at another
// speed: nothing is answered) and "scan noraw" (an older sensor that has no
// RAW OUTPUT: bit 3 of zone bit 0x00BC stays clear)
// "scan bad" is a noisy line: a byte of every code (after the answer
// to the trigger) arrives with a parity error, until "scan good".
static bool scanner_off, scanner_no_raw, line_bad;
// "scan lossy MISSED,DAMAGED,SEED" reads an animation as a hand held sensor
// does: MISSED per cent of its frames are not read, DAMAGED per cent arrive
// with one character changed or cut short. Always the same ones for a SEED.
static uint32_t lossy_missed, lossy_damaged, lossy_seed;
static int64_t last_frame = -1;
static int code_bytes = -1;             // Bytes of a code taken by the interrupt, -1 outside one
static UART_ERROR rx_error;

// A number from 0 to 99 for frame n of the animation, another for each use
static uint32_t lossy_dice(int64_t n, uint32_t use) {
    uint64_t x = ((uint64_t)n + 1u) * 0x9E3779B97F4A7C15ull ^ ((uint64_t)lossy_seed << 32 | use) * 0xBF58476D1CE4E5B9ull;
    x ^= x >> 31;
    x *= 0x94D049BB133111EBull;
    return (uint32_t)((x ^ x >> 29) >> 16);
}

static void send_code(int64_t i) {
    static const uint8_t cr = 0x0D;
    uint8_t *good = codes[i], damaged[4096];
    uint32_t good_len = code_lens[i];
    int64_t n = (code_ms != 0) ? (int64_t)((now_us - anim_start_us) / (code_ms * 1000ull)) : 0;
    uint32_t body = good_len;                   // After the last '/': what its CRC protects
    while (body > 0 && good[body - 1u] != '/') body--;
    if (lossy_dice(n, 2) % 100u < lossy_damaged && body > 0 && body + 1u < good_len && good_len <= sizeof(damaged)) {
        uint32_t at = body + lossy_dice(n, 3) % (good_len - body);
        memcpy(damaged, good, good_len);
        if (trace) printf("scan: code %d damaged\n", (int)i);
        if (lossy_dice(n, 4) & 1u) damaged[at] = ((damaged[at] | 0x20) == 'a') ? 'E' : 'A';
        else code_lens[i] = at;
        codes[i] = damaged;
    }
    if (trace) printf("scan: code %d at %llu ms, %u bytes\n", (int)i, (unsigned long long)(now_us / 1000u), (unsigned)code_lens[i]);
    rx_push(codes[i], code_lens[i], now_us + READ_CODE_US);
    if (zone[0x60] & 0x01) rx_push(&cr, 1, 0);
    code_bytes = 0;
    codes[i] = good;
    code_lens[i] = good_len;
    last_sent = i;
    last_sent_us = now_us;
}

static void scanner_command(void) {
    static const uint8_t ack[7] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x33, 0x31};
    uint8_t reply[7];
    uint32_t addr = ((uint32_t)tx_cmd[4] << 8 | tx_cmd[5]) % sizeof(zone);
    memcpy(reply, ack, 7);
    if (tx_cmd[2] == 0x07) {                    // Read one zone byte
        reply[4] = zone[addr];
        rx_push(reply, 7, now_us + 1000u);
    } else if (tx_cmd[2] == 0x08) {             // Write, or the trigger
        if (addr == 0x0002) {
            rx_push(reply, 7, now_us + 1000u);
            if (tx_cmd[6] == 0x01 && code_seen() >= 0) send_code(code_seen());
        } else {
            if (addr == 0x0000 && ((zone[0] ^ tx_cmd[6]) & 0x03)) last_sent = -1;      // Mode changed
            zone[addr] = tx_cmd[6];
            if (scanner_no_raw) zone[0xBC] &= (uint8_t)~0x08u;
            rx_push(reply, 7, now_us + 1000u);
        }
    }
}

// Called whenever simulated time advances
static void scanner_step(void) {
    if (U2TXREG != TX_IDLE) {                   // A byte the firmware sent
        uint8_t b = (uint8_t)U2TXREG;
        U2TXREG = TX_IDLE;
        if (tx_n == 0 && b != 0x7E) return;
        tx_cmd[tx_n++] = b;
        if (tx_n == 9) {
            tx_n = 0;
            if (!scanner_off) scanner_command();
        }
    }
    bool continuous = (zone[0] & 0x03) == 0x02 && code_count != 0 && !scanner_off;
    if (continuous && rxq_head == rxq_tail) {
        int64_t i = code_seen();
        uint64_t again_us = (zone[0x13] & 0x80) ? (zone[0x13] & 0x7Fu) * 100000ull : 0;
        int64_t n = (code_ms != 0) ? (int64_t)((now_us - anim_start_us) / (code_ms * 1000ull)) : 0;
        if (lossy_dice(n, 1) % 100u < lossy_missed) {
            if (trace && n != last_frame) printf("scan: frame %d missed\n", (int)n);
            last_frame = n;
        } else if (i != last_sent || now_us - last_sent_us >= again_us + READ_CODE_US) {
            send_code(i);
        }
    }
    if (continuous || rxq_head != rxq_tail) busy();
    while (rx_callback != NULL && rx_buffer != NULL && !in_rx_callback && rx_ready()) {
        in_rx_callback = true;
        *rx_buffer = rx_pop();
        rx_buffer = NULL;
        rx_error = (line_bad && code_bytes >= 0 && ++code_bytes == 12) ? UART_ERROR_PARITY : UART_ERROR_NONE;
        rx_callback(rx_context);
        in_rx_callback = false;
    }
}

sim_u2sta_t *sim_u2sta(void) {
    static sim_u2sta_t sta;
    advance(READ_US);
    busy();
    sta.URXDA = rx_ready();
    sta.UTXBF = 0;
    sta.OERR = 0;
    return &sta;
}

uint32_t sim_u2rx(void) {
    advance(READ_US);
    return rx_ready() ? rx_pop() : 0;
}

bool UART2_Read(void *buffer, const size_t size) { (void)size; rx_buffer = buffer; return true; }
bool UART2_ReadAbort(void) { rx_buffer = NULL; return true; }
void UART2_ReadCallbackRegister(UART_CALLBACK callback, uintptr_t context) { rx_callback = callback; rx_context = context; }
UART_ERROR UART2_ErrorGet(void) { return rx_error; }

static void codes_clear(void) {
    for (uint32_t i = 0; i < code_count; i++) free(codes[i]);
    free(codes);
    free(code_lens);
    codes = NULL;
    code_lens = NULL;
    code_count = 0;
    last_sent = -1;
}

static void codes_add(const uint8_t *p, uint32_t n) {
    codes = realloc(codes, (code_count + 1u) * sizeof(*codes));
    code_lens = realloc(code_lens, (code_count + 1u) * sizeof(*code_lens));
    codes[code_count] = malloc(n + 1u);
    memcpy(codes[code_count], p, n);
    code_lens[code_count++] = n;
}

// "scan none", "scan text TEXT TO THE END OF THE LINE", "scan hex BYTES",
// "scan frames PATH MS" (one code per line, each shown for MS, in a loop)
static void scan_command(const char *what, const char *arg, const char *line) {
    if (strcmp(what, "off") == 0 || strcmp(what, "on") == 0) { scanner_off = what[1] == 'f'; return; }
    if (strcmp(what, "noraw") == 0) { scanner_no_raw = true; return; }
    if (strcmp(what, "bad") == 0 || strcmp(what, "good") == 0) { line_bad = what[0] == 'b'; return; }
    if (strcmp(what, "lossy") == 0) {
        unsigned missed, bad, seed;
        if (sscanf(arg, "%u,%u,%u", &missed, &bad, &seed) != 3 || missed > 99 || bad > 99) { printf("sim: scan lossy MISSED,DAMAGED,SEED\n"); exit(3); }
        lossy_missed = missed;
        lossy_damaged = bad;
        lossy_seed = seed;
        return;
    }
    codes_clear();
    anim_start_us = now_us;
    code_ms = 0;
    if (strcmp(what, "none") == 0) return;
    if (strcmp(what, "text") == 0) {
        const char *t = strstr(line, "text") + 4;
        while (*t == ' ') t++;
        uint32_t n = (uint32_t)strcspn(t, "\r\n");
        codes_add((const uint8_t *)t, n);
    } else if (strcmp(what, "hex") == 0) {
        uint8_t bin[2048];
        uint32_t n = 0;
        unsigned v;
        for (const char *h = arg; h[0] && h[1] && n < sizeof(bin) && sscanf(h, "%2x", &v) == 1; h += 2) bin[n++] = (uint8_t)v;
        codes_add(bin, n);
    } else if (strcmp(what, "frames") == 0) {
        static char text[4096];
        FILE *f = fopen(arg, "rb");
        if (f == NULL) { printf("sim: cannot open the frames %s\n", arg); exit(3); }
        while (fgets(text, sizeof(text), f) != NULL) {
            uint32_t n = (uint32_t)strcspn(text, "\r\n");
            if (n > 0) codes_add((const uint8_t *)text, n);
        }
        fclose(f);
        const char *ms = strstr(line, arg) + strlen(arg);
        code_ms = (uint32_t)strtoul(ms, NULL, 10);
        if (code_count == 0 || code_ms == 0) { printf("sim: scan frames PATH MS: %s", line); exit(3); }
    } else {
        printf("sim: unknown scan command: %s", line);
        exit(3);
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

// Work the user cannot see (rule 4). A curve multiplication takes about 1.3 s
// on the device (HOST-15) but nothing here, where time only advances on a pin
// or timer read: a screen that derives a key without saying so passes every
// screenshot. The three entry points of ecdsa.c that the other files call are
// wrapped (-Wl,--wrap) and counted; one met before the activity LED was seen
// lit since the last key (led_busy() of a progress bar or a message, sampled
// at every access to port A) is reported with that key, and fails the run. Found on
// the device on 2026-12-17: a single sig address took a second with nothing
// on screen.
#include "crypto/ecdsa.h"
#include "crypto/fault_handler.h"
static unsigned slow_hidden;                // Since the last key, before the LED
static bool slow_led_seen;
static char slow_key[160];
static char last_shot[48] = "power on";      // The last screenshot, to place a report
static int slow_reports;
static void slow_op(void *caller) {
    if (porta.RA2) slow_led_seen = true;
    if (!slow_led_seen) {
        slow_hidden++;
        // SIM_SLOW_TRACE: the caller, for addr2line -f -e seedmate_sim.exe
        if (getenv("SIM_SLOW_TRACE") != NULL) {
            void *frames[8];
            USHORT n = CaptureStackBackTrace(1, 8, frames, NULL);
            printf("sim: hidden multiplication from %p", caller);
            for (USHORT i = 0; i < n; i++) printf(" %p", frames[i]);
            printf("\n");
        }
    }
}
int __real_point_multiply(const ecdsa_curve *curve, const bignum256 *k, const curve_point *p, curve_point *res);
int __real_scalar_multiply(const ecdsa_curve *curve, const bignum256 *k, curve_point *res);
int __real_ecdsa_get_public_key33(const ecdsa_curve *curve, const uint8_t *priv_key, uint8_t *pub_key);
int __wrap_point_multiply(const ecdsa_curve *curve, const bignum256 *k, const curve_point *p, curve_point *res) {
    slow_op(__builtin_return_address(0));
    return __real_point_multiply(curve, k, p, res);
}
int __wrap_scalar_multiply(const ecdsa_curve *curve, const bignum256 *k, curve_point *res) {
    slow_op(__builtin_return_address(0));
    return __real_scalar_multiply(curve, k, res);
}
int __wrap_ecdsa_get_public_key33(const ecdsa_curve *curve, const uint8_t *priv_key, uint8_t *pub_key) {
    slow_op(__builtin_return_address(0));
    return __real_ecdsa_get_public_key33(curve, priv_key, pub_key);
}
// "fault": the next comparison of an authentication tag meets the fault that only
// broken hardware or a glitch gives, as consteq() reports it
static bool fault_next;
bool __real_consteq(const void *s1, const void *s2, size_t n);
bool __wrap_consteq(const void *s1, const void *s2, size_t n) {
    if (fault_next) tc_fault_handler("simulated");
    return __real_consteq(s1, s2, n);
}
// Before the next key, and at the end: what the last one started
static void slow_check(void) {
    if (slow_hidden > 0) {
        printf("sim: %u curve multiplication%s (about %u.%u s on the device) with nothing shown, after: %s",
               slow_hidden, slow_hidden > 1 ? "s" : "", (slow_hidden * 13u) / 10u, (slow_hidden * 13u) % 10u,
               slow_key[0] ? slow_key : "power on\n");
        slow_reports++;
    }
    slow_hidden = 0;
    slow_led_seen = false;
}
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
// CMD24 (write one block), CMD59 (CRC on or off; CMD0 turns it off). With the CRC
// on it refuses a command or a block whose CRC is wrong and sends the CRC of what is
// read; off, it sends zeros. No card: the line stays high (0xFF).
uint32_t SPI3BUF;
static uint8_t *card;                   // NULL: no card in the slot
static uint32_t card_sectors;
static uint8_t sd_cmd[6], sd_out[520], sd_in[514];
static uint32_t sd_cmd_n, sd_out_n, sd_out_at, sd_in_n, sd_write_sector;
static int sd_write_state;              // 0 none, 1 waiting for the data token, 2 taking the block
static bool sd_idle_state;
// "card fail KIND,N[,M]": the Nth read (CMD17) or write (CMD24) from now goes wrong,
// and the M after it too.
// read: a data error token instead of the block; write: the card answers
// "write error" and keeps the old data; garble: it answers "accepted" but
// stores the block with its first byte changed (only a read back finds it); pull:
// the card is taken out as the block arrives (nothing written, no answer).
// flip: the block read arrives with one bit changed (byte 66, the key of a seed slot),
// its CRC as it was; addr: the command of the Nth read or write arrives with one bit
// of its address changed; wflip: the block written arrives with one bit changed.
// cut: the power fails as the block arrives (nothing of it written); torn: it fails
// half way (its first 256 bytes new, the rest old). Both end the run at once, the
// card image written to OUT_DIR/cut.img, for a run that powers on again with it.
enum { FAIL_NONE, FAIL_READ, FAIL_FLIP, FAIL_ADDR, FAIL_WRITE, FAIL_GARBLE, FAIL_PULL, FAIL_CUT, FAIL_TORN, FAIL_WFLIP };
static void finish(const char *why, int code);
static const char *out_dir = ".";
static int sd_fail_kind;
static uint32_t sd_fail_left, sd_fail_more;  // sd_fail_more: how many more after it fail too
static bool card_pulled;
static bool card_started;               // Got a CMD0 since it has power: until then a card does not answer in SPI mode
// A card just put in is in its native mode: it ignores a command with a wrong CRC,
// but one with a right CRC that is not for that state is an illegal command, which
// the answer to the next CMD0 reports (0x05, not 0x01)
static bool card_illegal;
static uint32_t card_lazy;              // "card lazy N": the next N CMD0 get no answer

static bool card_sdsc, card_v1;         // Standard capacity; made before version 2.00 (CMD8 unknown)
static bool card_crc, card_nocrc;       // CMD59 turned it on; the card does not know CMD59
static uint32_t sd_block_len;           // CMD16 of a standard capacity card

// READ_BL_LEN of a standard capacity card: 512 bytes up to 1 GB, 1024 over it
static uint32_t sdsc_bl_len(void) { return (card_sectors > 2097152u) ? 10 : 9; }

static void sd_answer(const uint8_t *p, uint32_t n) {
    sd_out[0] = 0xFF;                   // One byte of gap, as a card may take
    memcpy(sd_out + 1, p, n);
    sd_out_n = n + 1;
    sd_out_at = 0;
}

// The CRC of a list of bytes, bit by bit as the specification draws it: a shift
// register of 'width' bits with the polynomial 'poly' (CRC7 0x09, CRC16 0x1021)
static uint32_t sd_crc_bits(const uint8_t *p, size_t n, int width, uint32_t poly) {
    uint32_t reg = 0;
    for (size_t i = 0; i < n * 8u; i++) {
        uint32_t in = (p[i / 8u] >> (7u - i % 8u)) & 1u, out = (reg >> (width - 1)) & 1u;
        reg = (reg << 1) & ((1u << width) - 1u);
        if (in ^ out) reg ^= poly;
    }
    return reg;
}

static void sd_answer_csd(uint8_t out[20]) {    // R1, token, 16 bytes, CRC16
    uint32_t crc = card_crc ? sd_crc_bits(out + 2, 16, 16, 0x1021) : 0;
    out[18] = (uint8_t)(crc >> 8);
    out[19] = (uint8_t)crc;
    sd_answer(out, 20);
}

// The whole card to a file; the blank sectors at its end only as its length, so
// the image of a large card is not hundreds of MB of zeros written to the disk
static void card_save(const char *path) {
    uint32_t n = card_sectors;
    while (n > 0 && card[(size_t)n * 512u - 1u] == 0 && memcmp(&card[(size_t)(n - 1u) * 512u], &card[(size_t)(n - 1u) * 512u + 1u], 511) == 0) n--;
    FILE *f = fopen(path, "wb");
    if (f == NULL || fwrite(card, 512, n, f) != n || fflush(f) != 0 ||
        _lseeki64(_fileno(f), (int64_t)card_sectors * 512, SEEK_SET) < 0 || !SetEndOfFile((void *)_get_osfhandle(_fileno(f)))) {
        printf("sim: cannot write %s\n", path);
        exit(3);
    }
    fclose(f);
}

static bool sd_fail_now(int kind) {     // The one of "card fail", when its turn comes
    if (sd_fail_kind != kind || --sd_fail_left != 0) return false;
    if (sd_fail_more > 0) { sd_fail_more--; sd_fail_left = 1; } else sd_fail_kind = FAIL_NONE;
    return true;
}

static void sd_execute(void) {
    if (((sd_cmd[0] & 0x3F) == 17 || (sd_cmd[0] & 0x3F) == 24) && sd_fail_now(FAIL_ADDR)) {
        sd_cmd[4] ^= card_sdsc ? 0 : 0x04;              // Four sectors away
        sd_cmd[3] ^= card_sdsc ? 0x08 : 0;
        printf("sim: an address arrived with a wrong bit (card fail addr)\n");
    }
    uint8_t cmd = sd_cmd[0] & 0x3F, r[8] = {0};
    if (card_started && (card_crc || cmd == 0 || cmd == 8) &&
        sd_cmd[5] != (uint8_t)(sd_crc_bits(sd_cmd, 5, 7, 0x09) << 1 | 1u)) {
        r[0] = 0x08; sd_answer(r, 1); return;           // Command CRC error
    }
    uint32_t arg = (uint32_t)sd_cmd[1] << 24 | (uint32_t)sd_cmd[2] << 16 | (uint32_t)sd_cmd[3] << 8 | sd_cmd[4];
    if (cmd == 0 && card_lazy > 0) { card_lazy--; return; }
    if (!card_started && cmd != 0) {
        if (sd_cmd[5] == (uint8_t)(sd_crc_bits(sd_cmd, 5, 7, 0x09) << 1 | 1u)) card_illegal = true;
        return;
    }
    if (cmd == 0) card_started = true;
    if (card_sdsc && (cmd == 17 || cmd == 24)) {            // Its addresses are in bytes
        if (arg % 512u != 0 || sd_block_len != 512u) { r[0] = 0x20; sd_answer(r, 1); return; }
        arg /= 512u;
    }
    switch (cmd) {
        case 59:
            if (card_nocrc) { r[0] = 0x04; sd_answer(r, 1); break; }                // Illegal command
            card_crc = (arg & 1u) != 0; sd_answer(r, 1); break;
        case 0:  sd_idle_state = true; card_crc = false; sd_block_len = card_sdsc ? 1u << sdsc_bl_len() : 512u; r[0] = card_illegal ? 0x05 : 0x01; card_illegal = false; sd_answer(r, 1); break;
        case 8:
            if (card_v1) { r[0] = 0x05; sd_answer(r, 1); break; }                  // Illegal command
            r[0] = 0x01; r[3] = 0x01; r[4] = 0xAA; sd_answer(r, 5); break;
        case 55: r[0] = sd_idle_state; sd_answer(r, 1); break;
        case 41: sd_idle_state = false; sd_answer(r, 1); break;
        case 58: r[1] = card_sdsc ? 0x80 : 0xC0; r[2] = 0xFF; r[3] = 0x80; sd_answer(r, 5); break;      // Ready, and its capacity
        case 16: if (card_sdsc) sd_block_len = arg; sd_answer(r, 1); break;
        case 9: {
            uint8_t out[20] = {0x00, 0xFE, 0x40};
            uint32_t c_size = card_sectors / 1024u - 1u;
            if (card_sdsc) {                    // CSD version 1: (C_SIZE + 1) * 2^(C_SIZE_MULT 7 + 2) blocks
                c_size = card_sectors / (512u << (sdsc_bl_len() - 9u)) - 1u;
                out[2] = 0x00;
                out[2 + 5] = (uint8_t)(0x50 | sdsc_bl_len());
                out[2 + 6] = (uint8_t)(c_size >> 10 & 0x03);
                out[2 + 7] = (uint8_t)(c_size >> 2);
                out[2 + 8] = (uint8_t)(c_size << 6);
                out[2 + 9] = 0x03;
                out[2 + 10] = 0x80;
                sd_answer_csd(out);
                break;
            }
            out[2 + 7] = (uint8_t)(c_size >> 16 & 0x3F);
            out[2 + 8] = (uint8_t)(c_size >> 8);
            out[2 + 9] = (uint8_t)c_size;
            sd_answer_csd(out);
            break;
        }
        case 17:
            if (arg >= card_sectors) { r[0] = 0x20; sd_answer(r, 1); break; }       // Address error
            if (sd_fail_kind == FAIL_READ && --sd_fail_left == 0) {
                if (sd_fail_more > 0) { sd_fail_more--; sd_fail_left = 1; } else sd_fail_kind = FAIL_NONE;
                r[1] = 0xFF; r[2] = 0x08;           // R1 ready, then a data error token (out of range)
                sd_answer(r, 3);
                printf("sim: card read of sector %u failed (card fail read)\n", (unsigned)arg);
                break;
            }
            sd_out[0] = 0xFF; sd_out[1] = 0x00; sd_out[2] = 0xFF; sd_out[3] = 0xFE;
            memcpy(sd_out + 4, card + (size_t)arg * 512u, 512);
            {
                uint32_t crc = card_crc ? sd_crc_bits(sd_out + 4, 512, 16, 0x1021) : 0;
                sd_out[516] = (uint8_t)(crc >> 8);
                sd_out[517] = (uint8_t)crc;
            }
            if (sd_fail_now(FAIL_FLIP)) {
                sd_out[4 + 66] ^= 0x01;
                printf("sim: sector %u read with a wrong bit (card fail flip)\n", (unsigned)arg);
            }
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
    if (card == NULL || card_pulled || portb.RB5) {     // No card, or not selected
        sd_cmd_n = sd_out_n = sd_out_at = 0;
        sd_write_state = 0;
        if (card_pulled) card_started = false;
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
            static const uint8_t error[3] = {0x0D, 0x00, 0xFF};     // Write error, busy, ready
            static const uint8_t wrong_crc[2] = {0x0B, 0xFF};
            if (sd_fail_now(FAIL_WFLIP)) {
                sd_in[66] ^= 0x01;
                printf("sim: the block for sector %u arrived with a wrong bit (card fail wflip)\n", (unsigned)sd_write_sector);
            }
            if (card_crc && sd_crc_bits(sd_in, 512, 16, 0x1021) != ((uint32_t)sd_in[512] << 8 | sd_in[513])) {
                memcpy(sd_out, wrong_crc, 2);           // Refused, nothing stored
                sd_out_n = 2;
                sd_out_at = 0;
                sd_write_state = 0;
                return 0xFF;
            }
            int fail = FAIL_NONE;
            if (sd_fail_kind >= FAIL_WRITE && sd_fail_kind <= FAIL_TORN && --sd_fail_left == 0) {
                fail = sd_fail_kind;
                if (sd_fail_more > 0) { sd_fail_more--; sd_fail_left = 1; } else sd_fail_kind = FAIL_NONE;
            }
            if (fail == FAIL_CUT || fail == FAIL_TORN) {
                if (fail == FAIL_TORN) memcpy(card + (size_t)sd_write_sector * 512u, sd_in, 256);
                char path[400];
                snprintf(path, sizeof(path), "%s/cut.img", out_dir);
                card_save(path);
                printf("sim: power cut while sector %u was written%s\n", (unsigned)sd_write_sector, fail == FAIL_TORN ? ", half of it new" : "");
                finish("POWER CUT", 0);
            }
            if (fail == FAIL_PULL) {
                card_pulled = true;
                sd_write_state = 0;
                printf("sim: card taken out while sector %u was written (card fail pull)\n", (unsigned)sd_write_sector);
                return 0xFF;
            }
            if (fail != FAIL_WRITE) memcpy(card + (size_t)sd_write_sector * 512u, sd_in, 512);
            if (fail == FAIL_GARBLE) card[(size_t)sd_write_sector * 512u] ^= 0x10;
            if (fail != FAIL_NONE) printf("sim: card write of sector %u %s\n", (unsigned)sd_write_sector,
                                          fail == FAIL_WRITE ? "refused (card fail write)" : "stored changed (card fail garble)");
            memcpy(sd_out, fail == FAIL_WRITE ? error : done, 3);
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
    card_sdsc = card_v1 = card_nocrc = card_crc = false;
    card_illegal = false;
    card_lazy = 0;
    card_pulled = card_started = false;     // A card just put in: what the other was doing is gone
    sd_cmd_n = sd_out_n = sd_out_at = 0;
    sd_write_state = 0;
    sd_fail_kind = FAIL_NONE;
    free(card);
    card = data;
    card_sectors = sectors;
}

// "card none", "card blank MB", "card file PATH", "card save PATH", "card copy FROM,TO",
// "card fail read|write|garble|pull|cut|torn,N[,M]", "card back", "card lazy N"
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
    } else if (strcmp(what, "sdsc") == 0 || strcmp(what, "v1") == 0) {
        card_sdsc = true;
        card_v1 = what[0] == 'v';
        card_started = false;
    } else if (strcmp(what, "nocrc") == 0) {
        card_nocrc = true;
        card_started = false;
    } else if (strcmp(what, "lazy") == 0) {
        card_lazy = (uint32_t)strtoul(arg, NULL, 10);
    } else if (strcmp(what, "fail") == 0) {
        char kind[16];
        unsigned n, more = 0;
        static const char *names[] = {"", "read", "flip", "addr", "write", "garble", "pull", "cut", "torn", "wflip"};
        if (sscanf(arg, "%15[^,],%u,%u", kind, &n, &more) < 2 || n == 0) { printf("sim: card fail KIND,N[,M]\n"); exit(3); }
        sd_fail_kind = FAIL_NONE;
        for (int k = FAIL_READ; k <= FAIL_WFLIP; k++) if (strcmp(kind, names[k]) == 0) sd_fail_kind = k;
        if (sd_fail_kind == FAIL_NONE) { printf("sim: card fail read|flip|addr|write|garble|pull|cut|torn|wflip,N\n"); exit(3); }
        sd_fail_left = n;
        sd_fail_more = more;
    } else if (strcmp(what, "back") == 0) {
        if (card_pulled) card_started = false;          // The pulled card put back as it is, without power meanwhile
        card_pulled = false;
    } else if (strcmp(what, "copy") == 0 && card != NULL) {
        unsigned from, to;                              // One sector over another: a legacy slot 1
        if (sscanf(arg, "%u,%u", &from, &to) != 2 || from >= card_sectors || to >= card_sectors) {
            printf("sim: card copy FROM,TO\n"); exit(3);
        }
        memcpy(card + (size_t)to * 512u, card + (size_t)from * 512u, 512);
    } else if (strcmp(what, "save") == 0 && card != NULL) {
        card_save(arg);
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

static bool settings_reset;
uint32_t settings_load(void) { return settings_flags; }
bool settings_were_reset(void) { bool was = settings_reset; settings_reset = false; return was; }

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
// "ram PATH": every variable of the program (.data and .bss, the firmware's and
// this file's) and, after them, the stack in use (the variables of main() and of
// the functions running) into a file, for check_ram.py to look for secrets in it
extern char __data_start__[], __data_end__[], __bss_start__[], __bss_end__[];
extern char _splim[];                        // The lowest word of the stack the firmware guards
extern char _stack_top[] __asm__("_stack");   // And its top

// The top of the block that stands for the stack, for stack_paint(), which wipes
// the dead frames of the device: those of the PC are cleared here, 128 KB below
// the caller. A live frame (main() and what runs in it) is not touched.
void __attribute__((noinline)) *sim_stack_top(void) {
    volatile char dead[128 * 1024];
    for (size_t i = 0; i < sizeof(dead); i++) dead[i] = 0;
    return _stack_top;
}

static void ram_command(const char *path) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) { printf("sim: cannot write %s\n", path); exit(3); }
    fwrite(__data_start__, 1, (size_t)(__data_end__ - __data_start__), f);
    fseek(f, (long)(__bss_start__ - __data_start__), SEEK_SET);
    fwrite(__bss_start__, 1, (size_t)(__bss_end__ - __bss_start__), f);
    const char *top = (const char *)((NT_TIB *)NtCurrentTeb())->StackBase;
    const char *here = (const char *)&f;
    fwrite(here, 1, (size_t)(top - here), f);
    fclose(f);
}

static bool setup_command(const char *word, const char *arg, const char *arg2, const char *line) {
    if (strcmp(word, "card") == 0) card_command(arg, arg2);
    else if (strcmp(word, "scan") == 0) scan_command(arg, arg2, line);
    else if (strcmp(word, "ram") == 0) ram_command(arg);
    else if (strcmp(word, "stack") == 0 && strcmp(arg, "break") == 0) *(volatile uint32_t *)_splim = 0;  // As an overflow
    else if (strcmp(word, "fault") == 0 && strcmp(arg, "cpu") == 0) fault_cpu = true;
    else if (strcmp(word, "fault") == 0) fault_next = true;
    else if (strcmp(word, "settings") == 0 && strcmp(arg, "damaged") == 0) settings_reset = true;
    else if (strcmp(word, "settings") == 0) settings_file(arg);
    else if (strcmp(word, "battery") == 0) battery_mv = (uint32_t)strtoul(arg, NULL, 10);
    else if (strcmp(word, "hold") == 0 || strcmp(word, "release") == 0) {
        int key = -1;
        for (int i = 0; i < K_COUNT; i++) if (strcmp(arg, key_name[i]) == 0) key = i;
        if (key < 0) { printf("sim: unknown key in: %s", line); exit(3); }
        set_key(key, word[0] == 'h');
    }
    else return false;
    if (battery_mv < 1000 || battery_mv > 4000) { printf("sim: battery 1000..4000 mV\n"); exit(3); }
    return true;
}

static FILE *script;
static FILE *outer[4];                 // Scripts that included the one being read
static int outer_n;
static int png_scale = 1;
static int held_key = -1;
static uint64_t release_at, resume_at, wait_from;
static bool in_step;
static int shots, differences;
static bool expect_update;              // "expect update": see sim_reset()
static const char *ref_dir;

// SIM_MONKEY set (random key runs): a screen that never settles is left after 5 s, the run may
// take ten simulated hours
static uint64_t settle_max = SETTLE_MAX, run_max_us = RUN_MAX_US;

static void finish(const char *why, int code) {
    slow_check();
    if (slow_reports > 0 && code == 0) code = 5;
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

static void take_shot(const char *name) {
    char path[400];
    snprintf(last_shot, sizeof(last_shot), "%.47s", name);
    snprintf(path, sizeof(path), "%s/%s.png", out_dir, name);
    if (!save_png(path, png_scale)) { printf("sim: cannot write %s\n", path); exit(3); }
    shots++;
    if (ref_dir != NULL && !same_file(path, name)) {
        printf("sim: DIFFERENT (or no reference): %s\n", name);
        differences++;
    }
}

// The next command is read ahead: "snap" does not wait for the firmware to be
// waiting for a key, the others do
static char next_line[2000], snap_name[120];
static bool have_next, at_end;
static uint64_t snap_at;

// "later MS COMMAND": a set-up command (hold, release, battery, card, scan) that
// runs MS after its line, whatever the firmware is doing then: a key in the
// middle of a derivation, the cells failing in the middle of a write
#define LATER_MAX 8
// "later Nt COMMAND" counts progress steps instead (calls of SYS_Tasks(), which the progress
// callbacks make and the waits for a key do not): the Nth step of the next long operation
static struct { uint64_t due; uint32_t due_tick; char word[32], arg[120], arg2[300]; } later[LATER_MAX];

static void script_step(void) {
    char word[32], arg[120], arg2[300];
    if (in_step) return;                        // A command that draws or waits calls back in here
    in_step = true;
    if (now_us > run_max_us) finish("TIME LIMIT", 2);
    for (int i = 0; i < LATER_MAX; i++) {
        if (later[i].due != 0 && (later[i].due_tick != 0 ? n_tick >= later[i].due_tick : now_us >= later[i].due)) {
            later[i].due = 0;
            if (getenv("SIM_CLOCK") != NULL) printf("%llu us: (later) %s %s\n", (unsigned long long)now_us, later[i].word, later[i].arg);
            if (!setup_command(later[i].word, later[i].arg, later[i].arg2, later[i].word)) {
                printf("sim: later takes a set-up command, not: %s\n", later[i].word);
                exit(3);
            }
        }
    }
    if (held_key >= 0) {
        if (now_us >= release_at) {
            set_key(held_key, false);
            held_key = -1;
            resume_at = now_us + SETTLE_US;
            wait_from = now_us;
        }
    } else if (snap_at != 0) {
        if (now_us >= snap_at) {
            take_shot(snap_name);
            snap_at = 0;
            wait_from = now_us;
        }
    } else {
        while (!have_next && !at_end) {
            if (fgets(next_line, sizeof(next_line), script) != NULL) {
                have_next = true;
            } else if (outer_n == 0) {
                at_end = true;
            } else {
                fclose(script);
                script = outer[--outer_n];      // Back to the script that included this one
            }
        }
        const char *line = next_line;
        word[0] = arg[0] = arg2[0] = '\0';
        int n = have_next ? sscanf(line, "%31s %119s %299s", word, arg, arg2) : 0;
        bool is_snap = strcmp(word, "snap") == 0;
        // The limit for a screen that never stops drawing counts from the end
        // of a "wait", or a long one would end it at once, in the middle of a screen
        uint64_t since = wait_from > resume_at ? wait_from : resume_at;
        bool waiting = now_us - last_busy_us >= SETTLE_US || (now_us >= since && now_us - since >= settle_max);
        if (now_us >= resume_at && (waiting || (is_snap && now_us >= resume_at - SETTLE_US + 1000u))) {
            if (at_end) finish("script done", 0);
            have_next = false;
            if (getenv("SIM_CLOCK") != NULL && n >= 1) printf("%llu us, %u pin %u core %u tmr1 reads: %s", (unsigned long long)now_us, n_tick, n_count, n_tmr1, line);
            unsigned ms = 80;
            if (n >= 1 && word[0] != '#') {
                if (strcmp(word, "key") == 0) {
                    int key = -1;
                    for (int i = 0; i < K_COUNT; i++) if (strcmp(arg, key_name[i]) == 0) key = i;
                    if (key < 0) { printf("sim: unknown key in: %s", line); exit(3); }
                    sscanf(line, "%*s %*s %u", &ms);
                    slow_check();
                    snprintf(slow_key, sizeof(slow_key), "%.*s (after shot %.40s)\n", (int)strcspn(line, "\r\n") > 100 ? 100 : (int)strcspn(line, "\r\n"), line, last_shot);
                    set_key(key, true);
                    held_key = key;
                    release_at = now_us + ms * 1000ull;
                } else if (strcmp(word, "shot") == 0) {
                    take_shot(arg);
                } else if (is_snap) {
                    snprintf(snap_name, sizeof(snap_name), "%s", arg);
                    snap_at = now_us + strtoul(arg2, NULL, 10) * 1000ull + 1u;
                } else if (strcmp(word, "include") == 0) {
                    FILE *f = fopen(arg, "rb");
                    if (f == NULL || outer_n == 4) { printf("sim: cannot include %s", line); exit(3); }
                    outer[outer_n++] = script;
                    script = f;
                } else if (setup_command(word, arg, arg2, line)) {
                    if (strcmp(word, "hold") == 0 || strcmp(word, "release") == 0) {
                        last_busy_us = now_us;          // A key changed: the firmware settles again first
                        resume_at = now_us + SETTLE_US;
                    }
                } else if (strcmp(word, "expect") == 0 && strcmp(arg, "update") == 0) {
                    expect_update = true;
                } else if (strcmp(word, "later") == 0 && strcmp(arg, "none") == 0) {
                    for (int i = 0; i < LATER_MAX; i++) later[i].due = 0;
                } else if (strcmp(word, "later") == 0) {
                    int slot = 0;
                    unsigned after = 0;
                    char unit = 0;
                    while (slot < LATER_MAX && later[slot].due != 0) slot++;
                    if (slot == LATER_MAX) { printf("sim: too many later commands pending\n"); exit(3); }
                    later[slot].arg[0] = later[slot].arg2[0] = '\0';
                    if (sscanf(line, "%*s %u%c %31s %119s %299s", &after, &unit, later[slot].word, later[slot].arg, later[slot].arg2) < 3) {
                        printf("sim: later MS COMMAND: %s", line);
                        exit(3);
                    }
                    later[slot].due = now_us + after * 1000ull + 1u;
                    later[slot].due_tick = (unit == 't') ? n_tick + after : 0;
                } else if (strcmp(word, "wait") == 0) {
                    resume_at = now_us + strtoul(arg, NULL, 10) * 1000ull;
                    long_wait = resume_at - now_us >= 10000000u;
                    long_wait_end = resume_at;
                } else {
                    printf("sim: unknown command: %s", line);
                    exit(3);
                }
            }
            wait_from = now_us;
        }
    }
    in_step = false;
}

sim_porta_t *sim_porta(void) { advance(READ_US); if (porta.RA2) slow_led_seen = true; return &porta; }   // The LED lit since the last key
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
uint32_t PR1, U2MODE, U2BRG, SPI3CON, SPI3BRG, SPI1CON, SPI1BRG, SPI1BUF;
uint32_t AD1CON1, AD1CON2, AD1CON3, AD1CHS, SYSKEY, PMD1CLR, RSWRSTSET;
uint32_t UDID1 = 0x51A70001u, UDID2 = 0x5EED0000u;      // A made up serial number
uint32_t NVMPWP = 0x0003F800u, NVMBWP = 0x00000700u;    // As the bootloader leaves them: locked


sim_ad1con1_t *sim_ad1con1(void) {
    static sim_ad1con1_t con;
    advance(READ_US);
    busy();
    con.DONE = 1;
    return &con;
}

// A software reset ends the run. UPDATE FIRMWARE leaves a word for the
// bootloader in RAM first: it is printed, and "expect update" in a script
// makes the run fail unless that word is there at the reset.
uint32_t sim_reset(void) {
    uint32_t flag = *(volatile uint32_t *)0x80007FF8u;
    printf("sim: software reset, bootloader flag %08X%s\n", (unsigned)flag,
           flag == 0x55AA1234u ? " (UPDATE FIRMWARE asked)" : "");
    finish("DEVICE RESET", expect_update && flag != 0x55AA1234u);
    return 0;
}

// The stack the firmware measures: an array, see definitions.h
// (8,752 B as on the device, then room for what the firmware reads above it)
__asm__(".data\n.balign 16\n.globl _splim\n_splim:\n.space 8752\n.globl _stack\n_stack:\n.space 64\n.text");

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
    if (getenv("SIM_MONKEY") != NULL) { settle_max = 5000000u; run_max_us = 10u * RUN_MAX_US; }
    script = fopen(argv[1], "rb");            // Binary: ftell() and fseek() are exact
    if (script == NULL) { printf("sim: cannot open %s\n", argv[1]); return 3; }
    out_dir = argv[2];
    if (argc > 3) png_scale = atoi(argv[3]);
    if (png_scale < 1) png_scale = 1;
    if (argc > 4) ref_dir = argv[4];
    setvbuf(stdout, NULL, _IONBF, 0);
    trace = getenv("SIM_TRACE") != NULL;
    for (;;) {                                  // Set-up commands before power-on
        char line[2000], word[32] = "", arg[120] = "", arg2[300] = "";
        long at = ftell(script);
        if (fgets(line, sizeof(line), script) == NULL) break;
        if (sscanf(line, "%31s %119s %299s", word, arg, arg2) < 1 || word[0] == '#') continue;
        if (!setup_command(word, arg, arg2, line)) {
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
