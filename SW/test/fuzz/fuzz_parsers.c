// Requirements (SRS): SR-MS-001, SR-MS-004, SR-BAK-005, SR-QR-004, SR-SIG-001
// Mutated inputs through the firmware's readers of data that comes from
// outside: multisig descriptors (text, Coldcard file, UR crypto-output CBOR and
// the packed vault copy), KEF envelopes (base43 and the envelope check, and
// the decryption with a wrong key), BBQr parts, single part UR codes, base64
// PSBT files and the addresses of SEED RECOVERY. The psbt parser and signing
// decision have their own run, ../psbt/test_malicious.c --fuzz.
//
// Each input is placed so that its last byte is the last one before a page
// that cannot be read: a read past its end stops the program. Built with the
// undefined behaviour checks as traps, so an overflow, a shift too far or an
// index out of a known array stops it too. Besides not stopping, a reader
// must give the same answer twice and, where it says yes, a result that
// holds together (a descriptor of 1..7 keys with 1 <= m <= n, a length that
// fits what was given).
//
// Build and run from this folder: build_test.bat (gcc, 64 bit Windows)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <windows.h>
#include "descriptor.h"
#include "ur_encode.h"
#include "kef.h"
#include "bbqr.h"
#include "psbt.h"
#include "recovery.h"
#include "sha256.h"
#include "crypto/ripemd160.h"

// What recovery.c takes from main.c
const char *get_word(int index) { (void)index; return "abandon"; }
void recovery_hash160(const uint8_t *data, uint32_t len, uint8_t out[20]) {
    uint8_t h[32];
    SHA256_CTX c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, h);
    ripemd160(h, 32, out);
}

static uint8_t *page;
static uint8_t *place(const uint8_t *data, uint32_t len) {
    if (page == NULL) {
        page = VirtualAlloc(NULL, 65536 + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD old;
        VirtualProtect(page + 65536, 4096, PAGE_NOACCESS, &old);
    }
    memcpy(page + 65536 - len, data, len);
    return page + 65536 - len;
}

static uint64_t rng_state;
static uint32_t rnd(void) {
    rng_state = rng_state * 6364136223846793005ull + 1442695040888963407ull;
    return (uint32_t)(rng_state >> 33);
}

#define MAX_IN 12000
typedef struct { uint8_t d[MAX_IN]; uint32_t n; } blob_t;
static blob_t seeds[64];
static int n_seeds;

static void add_seed(const void *d, uint32_t n) {
    if (n_seeds < 64 && n > 0 && n < MAX_IN) {
        memcpy(seeds[n_seeds].d, d, n);
        seeds[n_seeds++].n = n;
    }
}

static uint32_t read_file(const char *name, uint8_t *out, uint32_t cap) {
    FILE *f = fopen(name, "rb");
    if (!f) { printf("cannot open %s\n", name); exit(1); }
    uint32_t n = (uint32_t)fread(out, 1, cap, f);
    fclose(f);
    return n;
}

// One to six changes of the kinds that break readers: bits, bytes, lengths,
// cuts, bytes put in or taken out, pieces repeated or taken from another seed
static uint32_t mutate(uint8_t *d, uint32_t n, bool text) {
    int muts = rnd() % 4 == 0 ? 2 + (int)(rnd() % 5) : 1;
    for (int m = 0; m < muts && n > 0; m++) {
        uint32_t at = rnd() % n, kind = rnd() % 8;
        uint8_t any = text ? (uint8_t)(0x20 + rnd() % 95) : (uint8_t)rnd();
        if (kind == 0) d[at] ^= (uint8_t)(1u << (rnd() % 8));
        else if (kind == 1) d[at] = any;
        else if (kind == 2) {
            static const uint8_t odd[] = {0x00, 0x01, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1F, 0x7F, 0x80, 0x9F, 0xBF, 0xFF, '/', '*', ',', '<', '>', ';', '(', ')', '[', ']', '\'', 'h', '0', '9'};
            d[at] = odd[rnd() % sizeof(odd)];
        } else if (kind == 3) n = at + 1;
        else if (kind == 4 && n < MAX_IN - 64) {
            uint32_t c = 1 + rnd() % 40;
            memmove(d + at + c, d + at, n - at);
            for (uint32_t i = 0; i < c; i++) d[at + i] = text ? (uint8_t)(0x20 + rnd() % 95) : (uint8_t)rnd();
            n += c;
        } else if (kind == 5) {
            uint32_t c = 1 + rnd() % 40;
            if (at + c > n) c = n - at;
            memmove(d + at, d + at + c, n - at - c);
            n -= c;
        } else if (kind == 6 && n < MAX_IN - 600) {
            uint32_t c = 1 + rnd() % 300;
            if (at + c > n) c = n - at;
            memmove(d + at + c, d + at, n - at);
            n += c;
        } else if (kind == 7) {
            const blob_t *o = &seeds[rnd() % (uint32_t)n_seeds];
            uint32_t from = rnd() % o->n, c = 1 + rnd() % 100;
            if (from + c > o->n) c = o->n - from;
            if (at + c <= n) memcpy(d + at, o->d + from, c);
        }
    }
    return n;
}

static int problems;
static void problem(const char *what, int it) {
    printf("PROBLEM %s at iteration %d\n", what, it);
    problems++;
}

static bool wallet_holds(const desc_wallet_t *w) {
    return w->key_count >= 1 && w->key_count <= DESC_MAX_KEYS && w->threshold >= 1 && w->threshold <= w->key_count;
}

// --- One reader each ----------------------------------------------------------
static uint8_t out_a[MAX_IN + 64], out_b[MAX_IN + 64];

static void run_desc_text(const uint8_t *d, uint32_t n, int it) {
    desc_wallet_t a, b;
    desc_result_t ra = desc_parse((const char *)place(d, n), n, &a);
    desc_result_t rb = desc_parse((const char *)place(d, n), n, &b);
    if (ra != rb) problem("desc_parse not the same twice", it);
    if (ra == DESC_OK) {
        if (!wallet_holds(&a)) problem("desc_parse took a wallet that does not hold", it);
        uint32_t len = desc_pack(&a, out_a);           // Its vault copy unpacks to the same keys
        desc_wallet_t c;
        if (!desc_unpack(out_a, len, &c) || c.key_count != a.key_count || c.threshold != a.threshold) problem("desc_pack / desc_unpack round trip", it);
        uint32_t cb = ur_output_cbor(&a, out_b, sizeof(out_b));
        desc_wallet_t e;
        if (cb == 0 || desc_parse_cbor(out_b, cb, &e) != DESC_OK || e.key_count != a.key_count || e.threshold != a.threshold) problem("ur_output_cbor round trip", it);
    }
}

static void run_desc_cbor(const uint8_t *d, uint32_t n, int it) {
    desc_wallet_t a, b;
    desc_result_t ra = desc_parse_cbor(place(d, n), n, &a);
    desc_result_t rb = desc_parse_cbor(place(d, n), n, &b);
    if (ra != rb) problem("desc_parse_cbor not the same twice", it);
    if (ra == DESC_OK && !wallet_holds(&a)) problem("desc_parse_cbor took a wallet that does not hold", it);
}

static void run_desc_unpack(const uint8_t *d, uint32_t n, int it) {
    desc_wallet_t a;
    if (desc_unpack(place(d, n), n, &a) && !wallet_holds(&a)) problem("desc_unpack took a wallet that does not hold", it);
}

static void run_kef(const uint8_t *d, uint32_t n, int it) {
    uint32_t la = kef_base43_decode((const char *)place(d, n), n, out_a, sizeof(out_a));
    uint32_t lb = kef_base43_decode((const char *)place(d, n), n, out_b, sizeof(out_b));
    if (la != lb || memcmp(out_a, out_b, la) != 0) problem("kef_base43_decode not the same twice", it);
    if (la > sizeof(out_a)) problem("kef_base43_decode longer than its buffer", it);
    if (la == 0) return;
    uint8_t *env_data = place(out_a, la);
    kef_envelope_t env;
    if (kef_unwrap(env_data, la, &env) == KEF_OK) {
        static const uint8_t key[KEF_KEY_SIZE] = {1};
        uint8_t plain[KEF_PLAIN_MAX];
        uint32_t plen = 0;
        if (kef_open(key, &env, plain, &plen) == KEF_OK) problem("kef_open opened with a wrong key", it);
    }
}

static void run_bbqr(const uint8_t *d, uint32_t n, int it) {
    // The mutated text as one part, after the valid parts of a series
    static uint8_t buf[12000];
    bbqr_init(buf, sizeof(buf), 'P');
    bbqr_result_t r = bbqr_add_part((const char *)place(d, n), n);
    if (r == BBQR_COMPLETE) {
        uint32_t len = 0;
        if (bbqr_finish(sizeof(buf), &len) == BBQR_COMPLETE && len > sizeof(buf)) problem("bbqr_finish longer than its buffer", it);
    }
}

static void run_ur(const uint8_t *d, uint32_t n, int it) {
    static char text[MAX_IN + 1];
    memcpy(text, d, n);
    text[n] = 0;                                    // ur_decode_single reads a C string
    char *at = (char *)place((const uint8_t *)text, n + 1);
    uint32_t la = ur_decode_single(at, out_a, sizeof(out_a));
    if (la > sizeof(out_a)) problem("ur_decode_single longer than its buffer", it);
    uint32_t lb = ur_decode_single((char *)place((const uint8_t *)text, n + 1), (uint8_t *)at, n + 1);   // In place
    if (lb > n + 1) problem("ur_decode_single in place longer than its text", it);
}

static void run_base64(const uint8_t *d, uint32_t n, int it) {
    psbt_base64_t b;
    uint32_t len = 0;
    psbt_base64_init(&b);
    const char *t = (const char *)place(d, n);
    uint32_t half = n / 2;                          // In two pieces, as a file read in sectors
    bool ok = psbt_base64_feed(&b, t, half, out_a, 8750, &len) && psbt_base64_feed(&b, t + half, n - half, out_a, 8750, &len);
    if (len > 8750) problem("base64 longer than its buffer", it);
    (void)ok;
}

static void run_address(const uint8_t *d, uint32_t n, int it) {
    static char text[MAX_IN + 1];
    if (n > 400) n = 400;
    memcpy(text, d, n);
    text[n] = 0;
    rec_target_t t;
    int err;
    char *at = (char *)place((const uint8_t *)text, n + 1);
    char *addr = recovery_parse_address(at, &t, &err);
    if (addr != NULL && (addr < at || addr > at + n)) problem("recovery_parse_address outside its text", it);
}

// --- Seeds ----------------------------------------------------------------------
typedef struct {
    const char *name;
    void (*run)(const uint8_t *, uint32_t, int);
    bool text;
} reader_t;

int main(int argc, char **argv) {
    int iterations = argc > 1 ? atoi(argv[1]) : 20000;
    rng_state = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
    static uint8_t file[MAX_IN];
    static const char *desc_files[] = {"MSDESC.TXT", "MSNDESC.TXT", "MSCOLD.TXT", "MSNCOLD.TXT", "MSTDESC.TXT", "MSTNDESC.TXT",
                                       "MSTCOLD.TXT", "MSTNCOLD.TXT", "MSACCBIG.TXT", "MSTHRBIG.TXT"};
    static const reader_t readers[] = {
        {"descriptor text", run_desc_text, true}, {"descriptor CBOR", run_desc_cbor, false},
        {"vault descriptor copy", run_desc_unpack, false}, {"KEF envelope", run_kef, true}, {"BBQr part", run_bbqr, true},
        {"single part UR", run_ur, true}, {"base64 PSBT", run_base64, true}, {"recovery address", run_address, true}};
    int total = 0;
    for (int r = 0; r < (int)(sizeof(readers) / sizeof(readers[0])); r++) {
        n_seeds = 0;
        if (r <= 2) {                               // The descriptors of ../psbt, as text, CBOR or packed
            for (int i = 0; i < 10; i++) {
                char path[64];
                snprintf(path, sizeof(path), "../psbt/%s", desc_files[i]);
                uint32_t n = read_file(path, file, sizeof(file));
                desc_wallet_t w;
                if (r == 0) add_seed(file, n);
                else if (desc_parse((const char *)file, n, &w) == DESC_OK) {
                    uint32_t len = r == 1 ? ur_output_cbor(&w, out_a, sizeof(out_a)) : desc_pack(&w, out_a);
                    add_seed(out_a, len);
                }
            }
        } else if (r == 3) {
            add_seed("51GFLSCA:VCUKT7+T6E.60FDF3+GZOWP7G62+1H7*TT/01ZVXBML+F*:CW/Q/+:K+Y", 67);
        } else if (r == 4 || r == 5) {              // The frames the simulator scans
            uint32_t n = read_file(r == 4 ? "../sim/out/bbqr_taproot.txt" : "../sim/out/ur_high_r.txt", file, sizeof(file));
            for (uint32_t s = 0, e; s < n; s = e + 1) {
                for (e = s; e < n && file[e] != '\n' && file[e] != '\r'; e++) { }
                uint32_t start = s;
                if (r == 5) {                       // The Bytewords after the last '/'
                    for (uint32_t k = s; k < e; k++) if (file[k] == '/') start = k + 1;
                }
                if (e > start) add_seed(file + start, e - start);
            }
        } else if (r == 6) {
            add_seed(file, read_file("../psbt/abandon_bip84.psbt.txt", file, sizeof(file)));
        } else {
            static const char *addrs[] = {"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
                                          "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                                          "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl", "bitcoin:bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu?amount=0.1",
                                          "bc1qwqdg6squsna38e46795at95yu9atm8azzmyvckulcc7kytlcckxswvvzej"};
            for (int i = 0; i < 7; i++) add_seed(addrs[i], (uint32_t)strlen(addrs[i]));
        }
        if (n_seeds == 0) { printf("no seeds for %s\n", readers[r].name); return 1; }
        static uint8_t d[MAX_IN];
        for (int it = 0; it < iterations; it++) {
            const blob_t *s = &seeds[rnd() % (uint32_t)n_seeds];
            memcpy(d, s->d, s->n);
            uint32_t n = it < n_seeds ? s->n : mutate(d, s->n, readers[r].text);    // The seeds as they are first
            if (n == 0) continue;
            readers[r].run(d, n, it);
            total++;
        }
        printf("%-22s %d inputs from %d seeds\n", readers[r].name, iterations, n_seeds);
    }
    printf("%d inputs, %d problems\n", total, problems);
    printf(problems ? "NOT RIGHT\n" : "ALL TESTS PASSED\n");
    return problems != 0;
}
