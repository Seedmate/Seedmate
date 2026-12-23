// Requirements (SRS): SR-ENT-006, SR-ENT-007, SR-ENT-010, SR-ENT-012, SR-SSS-001, SR-OBF-001, SR-CRD-001, SR-BAK-011, SR-VLT-009
// Writes backup_vectors.json: what the firmware computes for the functions the
// backup HTML page (Seedmate_HTML_backup) also offers, with the firmware's own
// code (backup_extract.inc, copied from src/main.c by extract_backup.py, plus
// SSS/shamir.c and sha256.c). check_page.js runs the page's core script on the
// same inputs and compares.
//
//   python extract_backup.py
//   gcc ... gen_backup_vectors.c -o gen_backup_vectors.exe   (build_test.bat)
//   gen_backup_vectors.exe backup_vectors.json
//   node check_page.js <path of the page's index.html>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include "sha256.h"
#include "SSS/shamir.h"
#include "SSS/memzero.h"
#include "app_defs.h"
#include "kdf.h"
#include "kef.h"
#include "vault.h"
#include "descriptor.h"
#include "../kef/kef_vectors.h"
#include "../psbt/descriptor_vectors.h"
#include "../psbt/ms_nested_vectors.h"

// State of main.c that the extracted functions use
BYTE data_array_256b[36];
int size_pointer = cSIZE_12;
int bit_count_dice = 0;
size_t last_input_len = 0;
uint8_t card_sequence[132];
int card_sequence_len = 0;
int card_decks_needed = 0;
int card_view_page = 0;
static void SYS_Tasks(void) {}

#include "backup_extract.inc"

// Deterministic test data (not entropy)
static uint32_t lcg_state = 0x5EED0001u;
static uint32_t lcg(void) {
    lcg_state = lcg_state * 1664525u + 1013904223u;
    return lcg_state >> 8;
}

static FILE *out;
static bool first_item;

static void hex(const uint8_t *b, int n) {
    fputc('"', out);
    for (int i = 0; i < n; i++) fprintf(out, "%02x", b[i]);
    fputc('"', out);
}

static void item_start(void) {
    fputs(first_item ? "\n    " : ",\n    ", out);
    first_item = false;
}

static void section(const char *name, bool first) {
    fprintf(out, "%s\n  \"%s\": [", first ? "" : "\n  ],", name);
    first_item = true;
}

#define N_SEEDS 28
static uint8_t seeds[N_SEEDS][32];
static int seed_len[N_SEEDS];

static void make_seeds(void) {
    int s = 0;
    // abandon x11 about, legal winner, letter advice, zoo x11 wrong, and their 24 word forms
    const uint8_t fill[4] = {0x00, 0x7f, 0x80, 0xff};
    for (int f = 0; f < 4; f++) {
        for (int size = 16; size <= 32; size += 16) {
            memset(seeds[s], fill[f], 32);
            seed_len[s++] = size;
        }
    }
    while (s < N_SEEDS) {
        seed_len[s] = (s & 1) ? 32 : 16;
        for (int i = 0; i < 32; i++) seeds[s][i] = (uint8_t)lcg();
        s++;
    }
}

static void load(int s) {
    memset(data_array_256b, 0, sizeof(data_array_256b));
    memcpy(data_array_256b, seeds[s], seed_len[s]);
    size_pointer = (seed_len[s] == 16) ? cSIZE_12 : cSIZE_24;
}

static void obf_item(int s, const char *op, const char *param) {
    item_start();
    fputs("{\"in\": ", out);
    hex(seeds[s], seed_len[s]);
    fprintf(out, ", \"op\": \"%s\"%s, \"out\": ", op, param);
    hex(data_array_256b, seed_len[s]);
    fputc('}', out);
}

static void gen_obfuscation(void) {
    static const int shifts[] = {1, 5, 11, 64, 127, 128, 200, 256, 300};
    static const int amounts[] = {1, 7, 1024, 2047, 2048, 3000};
    static const int words[] = {0, 1, 3, 1234, 2047};
    char param[48];

    for (int s = 0; s < N_SEEDS; s++) {
        int n = seed_len[s];
        load(s); not_operator(data_array_256b, n); obf_item(s, "not", "");
        load(s); byte_swap_pairs(data_array_256b, n); obf_item(s, "swap", "");
        for (unsigned i = 0; i < sizeof(shifts) / sizeof(shifts[0]); i++) {
            for (int dir = 0; dir < 2; dir++) {
                load(s);
                for (int k = 0; k < shifts[i]; k++) {
                    if (dir == 0) shift_left(data_array_256b, n);
                    else shift_right(data_array_256b, n);
                }
                sprintf(param, ", \"dir\": \"%s\", \"n\": %d", dir ? "right" : "left", shifts[i]);
                obf_item(s, "shift", param);
            }
        }
        for (unsigned i = 0; i < sizeof(amounts) / sizeof(amounts[0]); i++) {
            for (int dir = 0; dir < 2; dir++) {
                load(s);
                addsub_11bit_groups((size_t)n, amounts[i], dir);
                sprintf(param, ", \"dir\": \"%s\", \"n\": %d", dir ? "sub" : "add", amounts[i]);
                obf_item(s, "addsub", param);
            }
        }
        for (unsigned i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
            load(s);
            apply_1word_xor(words[i], size_pointer);
            sprintf(param, ", \"word\": %d", words[i]);
            obf_item(s, "wordxor", param);
        }
    }
}

static void gen_cards(void) {
    for (int s = 0; s < N_SEEDS; s++) {
        load(s);
        calculate_card_encoding();
        item_start();
        fputs("{\"in\": ", out);
        hex(seeds[s], seed_len[s]);
        fputs(", \"seq\": [", out);
        for (int i = 0; i < card_sequence_len; i++) fprintf(out, "%s%d", i ? "," : "", card_sequence[i]);
        fprintf(out, "], \"decks\": %d}", card_decks_needed);
    }
}

// POKER CARDS: card_entropy_map bits appended as append_selected_card_entropy()
// does, until the size is reached; the entropy is the first 16 or 32 bytes
static void gen_poker(void) {
    for (int t = 0; t < 20; t++) {
        int target = (t & 1) ? 256 : 128;
        int cards[140], count = 0;
        memset(data_array_256b, 0, sizeof(data_array_256b));
        bit_count_dice = 0;
        while (bit_count_dice < target) {
            int c = (int)(lcg() % 52);
            cards[count++] = c;
            append_entropy_bits(card_entropy_map[c], strlen(card_entropy_map[c]));
        }
        item_start();
        fputs("{\"cards\": [", out);
        for (int i = 0; i < count; i++) fprintf(out, "%s%d", i ? "," : "", cards[i]);
        fprintf(out, "], \"bytes\": %d, \"out\": ", target / 8);
        hex(data_array_256b, target / 8);
        fputc('}', out);
    }
}

// Raw dice of CREATE: the bits each face enters (ROLL_DICE1 in main.c: BACK
// "01", UP "10", OK "11", LEFT "0", DOWN "1", RIGHT "00"), until the size is
// reached; a last roll of 2 bits may give one bit more, which is not used
static const char *const dice_bits[6] = {"01", "10", "11", "0", "1", "00"};

static void gen_dice(void) {
    for (int t = 0; t < 20; t++) {
        int target = (t & 1) ? 256 : 128;
        char rolls[300];
        int count = 0;
        memset(data_array_256b, 0, sizeof(data_array_256b));
        bit_count_dice = 0;
        while (bit_count_dice < target) {
            int f = (int)(lcg() % 6);
            rolls[count++] = (char)('1' + f);
            append_entropy_bits(dice_bits[f], strlen(dice_bits[f]));
        }
        rolls[count] = '\0';
        item_start();
        fprintf(out, "{\"rolls\": \"%s\", \"bytes\": %d, \"out\": ", rolls, target / 8);
        hex(data_array_256b, target / 8);
        fputc('}', out);
    }
}

// STRING HASH (DICE_STRING_INPUT in main.c): SHA-256 of the faces as typed,
// '6' written as '0' in the 0-5 (Keystone) mode; the first 16 or 32 bytes
static void gen_dice_hash(void) {
    static const int lengths[] = {50, 51, 99, 100, 150, 500};
    for (unsigned l = 0; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
        for (int keystone = 0; keystone < 2; keystone++) {
            for (int bytes = 16; bytes <= 32; bytes += 16) {
                char rolls[char_hash_limit];
                int len = lengths[l];
                if (bytes == 32 && len < c24_rolls) continue;
                for (int i = 0; i < len; i++) rolls[i] = (char)('1' + lcg() % 6);
                rolls[len] = '\0';
                item_start();
                fprintf(out, "{\"rolls\": \"%s\", \"keystone\": %s, \"bytes\": %d, \"out\": ",
                        rolls, keystone ? "true" : "false", bytes);
                if (keystone) for (int i = 0; i < len; i++) if (rolls[i] == '6') rolls[i] = '0';
                BYTE hash[SHA256_BLOCK_SIZE];
                SHA256_CTX ctx;
                sha256_init(&ctx);
                sha256_update(&ctx, (BYTE *)rolls, (size_t)len);
                sha256_final(&ctx, hash);
                hex(hash, bytes);
                fputc('}', out);
            }
        }
    }
}

// RANDOM WORD PICK: the indexes of the words written one after another, the last
// one's checksum bits included, as the word entry does
static void gen_word_pick(void) {
    for (int t = 0; t < 12; t++) {
        int count = (t & 1) ? 24 : 12;
        memset(data_array_256b, 0, sizeof(data_array_256b));
        item_start();
        fputs("{\"words\": [", out);
        for (int i = 0; i < count; i++) {
            int w = (t < 2) ? (i == count - 1 ? 2047 : 0) : (int)(lcg() % 2048);   // NEW-06, NEW-08
            fprintf(out, "%s%d", i ? "," : "", w);
            write_11bit_value(data_array_256b, i + 1, w);
        }
        fputs("], \"out\": ", out);
        hex(data_array_256b, count * 4 / 3);
        fputc('}', out);
    }
}

// STOPWATCH (TMR_INPUT of main.c): SHA-256 of "SEEDMATE STOPWATCH" and each
// value of the 16 bit timer as it is in memory (low byte first), one per 8 bits
static void gen_stopwatch(void) {
    for (int t = 0; t < 8; t++) {
        int target = (t & 1) ? 256 : 128;
        BYTE hash[SHA256_BLOCK_SIZE];
        SHA256_CTX ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, (const BYTE *)"SEEDMATE STOPWATCH", 18);
        item_start();
        fputs("{\"samples\": \"", out);
        for (int bits = 0; bits < target; bits += 8) {
            uint16_t time_now = (uint16_t)lcg();
            fprintf(out, "%s%04X", bits ? " " : "", time_now);
            sha256_update(&ctx, (const BYTE *)&time_now, sizeof(time_now));
        }
        sha256_final(&ctx, hash);
        fprintf(out, "\", \"bytes\": %d, \"out\": ", target / 8);
        hex(hash, target / 8);
        fputc('}', out);
    }
}

// TRIPLE MNEMONIC: triple_search() of the firmware on 24 words
static void gen_triple(void) {
    for (int t = 0; t < 24; t++) {
        BYTE start[32], half[36];
        for (int i = 0; i < 32; i++) start[i] = (t == 0) ? 0 : (t == 1) ? 0xFF : (BYTE)lcg();
        memset(data_array_256b, 0, sizeof(data_array_256b));
        memcpy(data_array_256b, start, 32);
        data_array_256b[32] = (BYTE)lcg();              // The checksum given is not used
        triple_search(data_array_256b);
        memset(half, 0, sizeof(half));
        for (int b = 0; b < 128; b++) set_bit(half, b, read_entropy_bit(data_array_256b, 132 + b));
        item_start();
        fputs("{\"in\": ", out);
        hex(start, 32);
        fputs(", \"all\": ", out);
        hex(data_array_256b, 32);
        fputs(", \"first\": ", out);
        hex(data_array_256b, 16);
        fputs(", \"second\": ", out);
        hex(half, 16);
        fputc('}', out);
    }
}

static void gen_shamir(void) {
    static const int kn[][2] = {{2, 2}, {2, 3}, {3, 5}, {4, 6}, {5, 9}, {6, 9}, {2, 9}};
    for (int s = 0; s < N_SEEDS; s += 3) {
        for (unsigned c = 0; c < sizeof(kn) / sizeof(kn[0]); c++) {
            int k = kn[c][0], n = kn[c][1], len = seed_len[s];
            uint8_t coeff[cK_MAX - 1][32];
            const uint8_t *coeffs[cK_MAX - 1];
            uint8_t share_buf[cN_MAX][32];
            uint8_t *shares[cN_MAX];
            for (int i = 0; i < k - 1; i++) {
                for (int j = 0; j < 32; j++) coeff[i][j] = (uint8_t)lcg();
                coeffs[i] = coeff[i];
            }
            for (int i = 0; i < n; i++) shares[i] = share_buf[i];
            if (!sss_split_kofm(seeds[s], coeffs, (size_t)k, (size_t)len, (size_t)n, shares)) {
                fprintf(stderr, "split failed\n");
                exit(1);
            }
            // The firmware's merge (shamir_interpolate) gives the secret back
            // from a subset of k shares taken from the end
            uint8_t idx[cN_MAX], *values[cN_MAX], result[32];
            for (int i = 0; i < k; i++) {
                idx[i] = (uint8_t)(n - i);
                values[i] = shares[n - 1 - i];
            }
            if (!shamir_interpolate(result, 0, idx, values, (uint8_t)k, (size_t)len) ||
                memcmp(result, seeds[s], (size_t)len) != 0) {
                fprintf(stderr, "merge does not give the secret back\n");
                exit(1);
            }
            item_start();
            fputs("{\"secret\": ", out);
            hex(seeds[s], len);
            fprintf(out, ", \"k\": %d, \"n\": %d, \"coeffs\": [", k, n);
            for (int i = 0; i < k - 1; i++) { if (i) fputc(',', out); hex(coeff[i], len); }
            fputs("], \"shares\": [", out);
            for (int i = 0; i < n; i++) { if (i) fputc(',', out); hex(shares[i], len); }
            fputs("]}", out);
        }
    }
}

// SHAMIR split size (audit IND-H8): every UP / DOWN sequence keeps 2 <= K <= N,
// K <= cK_MAX, 3 <= N <= cN_MAX, both limits reachable; and a split with K over N
// is refused by sss_split_kofm()
static void check_kn(void) {
    int k = 2, n = 9, bad = 0, max_k = 0, min_n = 9;
    uint32_t r = 12345;                     // Its own sequence: the seeds stay as published
    for (int step = 0; step < 200000; step++) {
        r = r * 1103515245u + 12345u;
        sss_kn_step(&k, &n, ((r >> 16) & 1) != 0, ((r >> 17) & 1) != 0);
        if (k < 2 || k > cK_MAX || n < 3 || n > cN_MAX || k > n) bad++;
        if (k > max_k) max_k = k;
        if (n < min_n) min_n = n;
    }
    // From K 2, N 3: K up raises N with it; N down to 3 brings K down
    k = 2; n = 3;
    sss_kn_step(&k, &n, false, true);
    if (k != 3 || n != 3) bad++;
    k = 6; n = 9;
    for (int i = 0; i < 9; i++) sss_kn_step(&k, &n, true, false);
    if (k != 3 || n != 3) bad++;
    uint8_t s[16] = {0}, b[9][32], *shares[9];
    const uint8_t *coeffs[5] = {s, s, s, s, s};
    for (int i = 0; i < 9; i++) shares[i] = b[i];
    if (sss_split_kofm(s, coeffs, 4, 16, 3, shares)) bad++;
    if (!sss_split_kofm(s, coeffs, 3, 16, 3, shares)) bad++;
    if (bad || max_k != cK_MAX || min_n != 3) {
        fprintf(stderr, "Shamir K / N limits broken (%d)\n", bad);
        exit(1);
    }
    printf("Shamir K / N limits hold\n");
}

// ---- The SD card: seed slots, encrypted seeds (KEF) and the vault, written by the
// firmware's own code on a card in memory (sd_seed_encode(), kef.c, vault.c)
#define ABANDON "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
static uint8_t card[2048][512];

bool vault_io_read(uint32_t sector, uint8_t buf[512]) {
    if (sector >= 2048) return false;
    memcpy(buf, card[sector], 512);
    return true;
}
bool vault_io_write(uint32_t sector, const uint8_t buf[512]) {
    if (sector >= 2048) return false;
    memcpy(card[sector], buf, 512);
    return true;
}
bool vault_io_marker_valid(const uint8_t buf[512]) { return memcmp(buf, "SEEDMATE", 8) == 0; }

static void need(bool ok, const char *what) {
    if (!ok) { fprintf(stderr, "card vectors: %s\n", what); exit(1); }
}

static void json_text(const char *s) {
    fputc('"', out);
    for (; *s; s++) {
        if (*s == '\n') fputs("\\n", out);
        else if (*s == '"' || *s == '\\') fprintf(out, "\\%c", *s);
        else fputc(*s, out);
    }
    fputc('"', out);
}

// The text of an envelope of 'ent' with the firmware's kef.c, opened again
static void kef_text_of(const char *key, const char *id, uint32_t iterations, const uint8_t *ent, int len, char *text) {
    uint8_t k[32], iv[12], env[KEF_ENVELOPE_MAX], back[KEF_PLAIN_MAX];
    kef_envelope_t e;
    uint32_t n, m;
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)lcg();
    kef_derive_key((const uint8_t *)key, (uint32_t)strlen(key), (const uint8_t *)id, (uint32_t)strlen(id), iterations, k, NULL);
    need(kef_seal_v20(k, (const uint8_t *)id, (uint32_t)strlen(id), iterations, iv, ent, (uint32_t)len, env, sizeof(env), &n) == KEF_OK, "seal");
    need(kef_unwrap(env, n, &e) == KEF_OK && kef_open(k, &e, back, &m) == KEF_OK && (int)m == len && memcmp(back, ent, m) == 0, "open");
    n = kef_base43_encode(env, n, text, 495);
    need(n > 0, "base43");
    text[n] = '\0';
}

static void gen_kef(void) {
    static const struct { const char *key, *id; uint32_t iterations; int seed; } c[] = {
        {"abc", "73c5da0a", 10000, 0}, {" a key, with 'spaces' ", "0f1e2d3c", 104321, 9}, {"X", "", 20000, 8}};
    char text[500];
    for (unsigned i = 0; i < 3; i++) {
        kef_text_of(c[i].key, c[i].id, c[i].iterations, seeds[c[i].seed], seed_len[c[i].seed], text);
        item_start();
        fputs("{\"text\": ", out); json_text(text);
        fputs(", \"key\": ", out); json_text(c[i].key);
        fputs(", \"id\": ", out); json_text(c[i].id);
        fprintf(out, ", \"version\": 20, \"iterations\": %u, \"out\": ", (unsigned)c[i].iterations);
        hex(seeds[c[i].seed], seed_len[c[i].seed]);
        fputc('}', out);
    }
    // Made by Krux: AES-GCM and AES-CTR (test/kef/gen_kef.py)
    for (int i = 0; i < 2; i++) {
        const uint8_t *env = i ? krux_ctr : krux_gcm, *want = i ? krux_ctr_plain : krux_gcm_plain;
        uint32_t n = i ? sizeof(krux_ctr) : sizeof(krux_gcm), m;
        uint8_t k[32], back[KEF_PLAIN_MAX];
        kef_envelope_t e;
        need(kef_unwrap(env, n, &e) == KEF_OK, "Krux unwrap");
        kef_derive_key((const uint8_t *)KEY_TEXT, strlen(KEY_TEXT), e.id, e.id_len, e.iterations, k, NULL);
        need(kef_open(k, &e, back, &m) == KEF_OK && memcmp(back, want, m) == 0, "Krux open");
        n = kef_base43_encode(env, n, text, 495);
        text[n] = '\0';
        item_start();
        fputs("{\"text\": ", out); json_text(text);
        fprintf(out, ", \"key\": \"%s\", \"id\": \"%s\", \"version\": %d, \"iterations\": %u, \"out\": ", KEY_TEXT, ID_TEXT, e.version, (unsigned)e.iterations);
        hex(want, (int)m);
        fputc('}', out);
    }
}

// Seed slots: with and without a Shamir share ID, 12 and 24 words, encrypted
static void gen_slots(void) {
    static const struct { int sector, seed, share; const char *key; } c[] = {
        {0, 8, 0, NULL}, {1, 9, 0, NULL}, {2, 10, 3, NULL}, {199, 0, 9, NULL}, {5, 11, 0, "abc"}, {6, 12, 1, "abc"}};
    for (unsigned i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        uint8_t *s = card[c[i].sector], back[32];
        const uint8_t *ent = seeds[c[i].seed];
        int len = seed_len[c[i].seed];
        if (c[i].key == NULL) {
            sd_seed_encode(s, ent, len == 32 ? cSIZE_24 : cSIZE_12, (BYTE)lcg());
            s[cSD_ID_ADDR] = sd_share_id_code((uint8_t)c[i].share);
            need(sd_seed_decode(s, back) == (len == 32 ? cSIZE_24 : cSIZE_12) && memcmp(back, ent, (size_t)len) == 0, "slot");
        } else {                                        // As sd_write_kef()
            char text[500];
            kef_text_of(c[i].key, "73c5da0a", 10000, ent, len, text);
            uint32_t n = (uint32_t)strlen(text);
            memcpy(s, SD_KEF_MAGIC, SD_KEF_MAGIC_LEN);
            s[12] = SD_KEF_VERSION;
            s[13] = (uint8_t)(n >> 8);
            s[14] = (uint8_t)n;
            s[SD_KEF_ID_AT] = sd_share_id_code((uint8_t)c[i].share);
            memcpy(&s[SD_KEF_TEXT_AT], text, n);
            need(sd_sector_is_kef(s), "KEF slot");
        }
        need(sd_slot_share_id(s) == c[i].share, "share ID");
        item_start();
        fprintf(out, "{\"slot\": %d, \"share\": %d, \"key\": \"%s\", \"out\": ", c[i].sector + 1, c[i].share, c[i].key ? c[i].key : "");
        hex(ent, len);
        fputc('}', out);
    }
}

// The key of the vault of a seed and passphrase, as bip84_derive_keys() makes it
static void vault_key_of(const char *words, const char *passphrase, uint8_t key[32]) {
    char salt[80] = "mnemonic";
    uint8_t seed[64], I[64];
    strcat(salt, passphrase);
    PBKDF2_HMAC_SHA512(words, salt, 2048, seed, 64, NULL);
    HmacSha512((const uint8_t *)"Bitcoin seed", 12, seed, 64, I);
    vault_derive_key(I, I + 32, key);
}

// An entry in one record, or two for a wallet of 5 keys or more, as vault_save_descriptor()
static int save_entry(const uint8_t key[32], uint8_t type, const char *title, const uint8_t *body, int len, uint16_t sec[2]) {
    uint8_t s[512], *pt = &s[VAULT_REC_DATA];
    uint64_t counter;
    int first = VAULT_BODY_MAX - (type == VAULT_TYPE_DESCRIPTOR ? 2 : 0), parts = len > first ? 2 : 1;
    need(vault_reserve(s, (uint8_t)parts, sec, &counter) == VAULT_OK, "reserve");
    for (int p = 0; p < parts; p++) {
        int off = p ? first : 0, n = p ? len - first : (parts == 2 ? first : len), at = VAULT_PT_BODY;
        memset(s, 0, 512);
        pt[VAULT_PT_TYPE] = type;
        pt[VAULT_PT_TITLE_LEN] = (uint8_t)strlen(title);
        memcpy(&pt[VAULT_PT_TITLE], title, strlen(title));
        if (type == VAULT_TYPE_DESCRIPTOR && p == 0) {
            pt[at++] = parts == 2 ? (uint8_t)(sec[1] >> 8) : 0;
            pt[at++] = parts == 2 ? (uint8_t)sec[1] : 0;
        }
        memcpy(&pt[at], body + off, (size_t)n);
        n += at - (int)VAULT_PT_BODY;
        pt[VAULT_PT_BODY_LEN] = (uint8_t)(n >> 8);
        pt[VAULT_PT_BODY_LEN + 1] = (uint8_t)n;
        need(vault_write_record(s, key, sec[p], counter + (uint64_t)p, VAULT_PART(p + 1, parts)) == VAULT_OK, "write");
    }
    need(vault_commit(s, sec, (uint8_t)parts, NULL, 0) == VAULT_OK, "commit");
    return parts;
}

static size_t b58check(const uint8_t *data, size_t len, char *text, size_t cap) {
    static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    uint8_t b[96], h[32], digits[140];
    SHA256_CTX c;
    size_t nd = 0, k = 0;
    memcpy(b, data, len);
    sha256_init(&c); sha256_update(&c, data, len); sha256_final(&c, h);
    sha256_init(&c); sha256_update(&c, h, 32); sha256_final(&c, h);
    memcpy(b + len, h, 4);
    for (size_t i = 0; i < len + 4; i++) {              // No leading zero: an xpub starts with 04
        unsigned carry = b[i];
        for (size_t j = 0; j < nd; j++) { carry += (unsigned)digits[j] << 8; digits[j] = (uint8_t)(carry % 58); carry /= 58; }
        while (carry) { digits[nd++] = (uint8_t)(carry % 58); carry /= 58; }
    }
    if (nd + 1 > cap) return 0;
    while (nd) text[k++] = alphabet[digits[--nd]];
    text[k] = 0;
    return k + 1;
}

// A descriptor text into its packed copy, and the line the firmware exports for it
static int pack_text(const char *text, uint8_t *packed, char *line) {
    desc_wallet_t w, w2;
    need(desc_parse(text, (uint32_t)strlen(text), &w) == DESC_OK, "descriptor");
    int n = (int)desc_pack(&w, packed);
    need(desc_unpack(packed, (uint32_t)n, &w2) && desc_format(&w2, line, DESC_FORMAT_CAP, b58check) > 0, "export");
    return n;
}

static void vault_item(const char *passphrase, const char *type, const char *title, const char *text) {
    item_start();
    fputs("{\"passphrase\": ", out); json_text(passphrase);
    fprintf(out, ", \"type\": \"%s\", \"title\": ", type); json_text(title);
    fputs(", \"text\": ", out); json_text(text);
    fputc('}', out);
}

static void gen_vault(void) {
    static const uint8_t id[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const char *const pass[2] = {"", "TREZOR  two"};
    static char big[2000];
    uint8_t s[512], key[2][32], packed[DESC_PACK_MAX];
    char line[DESC_FORMAT_CAP], full[401];
    uint16_t sec[2], old[2];
    memset(card[2047], 0, 512);
    memcpy(card[2047], "SEEDMATE", 8);
    card[2047][8] = cSD_FORMAT_VERSION;
    uint8_t sum = 0;
    for (int i = 0; i < 9; i++) sum += card[2047][i];
    card[2047][9] = (uint8_t)~sum;
    need(vault_header_create(s, id, 0x0123456789ABCDEFull) == VAULT_OK && vault_open(s, NULL) == VAULT_OK, "header");
    for (int i = 0; i < 2; i++) vault_key_of(ABANDON, pass[i], key[i]);

#define TEXT(k, type, name, title, text) do { save_entry(key[k], type, title, (const uint8_t *)(text), (int)strlen(text), sec); \
                                              vault_item(pass[k], name, title, text); } while (0)
    save_entry(key[0], VAULT_TYPE_NOTE, "OLD", (const uint8_t *)"deleted", 7, old);
    TEXT(0, VAULT_TYPE_NOTE, "NOTE", "test note", "hello vault\nsecond line");
    TEXT(1, VAULT_TYPE_PASSPHRASE, "PASSPHRASE", "PASSPHRASE", " two  spaces ");
    TEXT(0, VAULT_TYPE_LOGIN, "LOGIN", "MAIL", "SITE: example.com\nUSER: satoshi\nPASSWORD: \"quote\\slash\"");
    need(vault_delete(s, old, 1) == VAULT_OK, "delete");
    memset(full, 'x', 400);
    full[400] = '\0';
    TEXT(0, VAULT_TYPE_CARD, "CREDIT CARD", "TWENTY CHARACTERS OK", full);
    TEXT(1, VAULT_TYPE_NOTE, "NOTE", "", "");
    int n = pack_text(desc_text, packed, line);
    save_entry(key[0], VAULT_TYPE_DESCRIPTOR, "MULTISIG 2 OF 3", packed, n, sec);
    vault_item(pass[0], "MULTISIG DESCRIPTOR", "MULTISIG 2 OF 3", line);
    n = pack_text(msn_desc_text, packed, line);
    save_entry(key[1], VAULT_TYPE_DESCRIPTOR, "NESTED", packed, n, sec);
    vault_item(pass[1], "MULTISIG DESCRIPTOR", "NESTED", line);
    n = pack_text(desc_testnet, packed, line);
    save_entry(key[0], VAULT_TYPE_DESCRIPTOR, "TESTNET", packed, n, sec);
    vault_item(pass[0], "MULTISIG DESCRIPTOR", "TESTNET", line);
    FILE *f = fopen("out/MS7.TXT", "r");
    need(f != NULL && fgets(big, sizeof(big), f) != NULL, "out/MS7.TXT (../sim/ms_big.py)");
    fclose(f);
    big[strcspn(big, "\r\n")] = '\0';
    n = pack_text(big, packed, line);
    need(save_entry(key[0], VAULT_TYPE_DESCRIPTOR, "MULTISIG 4 OF 7", packed, n, sec) == 2, "two records");
    vault_item(pass[0], "MULTISIG DESCRIPTOR", "MULTISIG 4 OF 7", line);
    vault_close();
}

// Packed wallets alone, also as firmware before 2026-11-18 kept them (format 1, without the xpub data)
static void gen_wallets(void) {
    const char *const text[4] = {desc_text, desc_multi, msn_desc_text, desc_testnet};
    uint8_t packed[DESC_PACK_MAX], old[DESC_PACK_MAX];
    char line[DESC_FORMAT_CAP];
    for (int i = 0; i < 4; i++) {
        desc_wallet_t w;
        int n = pack_text(text[i], packed, line), keys = packed[2];
        memcpy(old, packed, DESC_PACK_HEADER);
        old[0] = 1;
        for (int k = 0; k < keys; k++) memcpy(&old[DESC_PACK_HEADER + DESC_PACK_KEY_V1 * k], &packed[DESC_PACK_HEADER + DESC_PACK_KEY * k], DESC_PACK_KEY_V1);
        need(desc_unpack(old, DESC_PACK_HEADER + DESC_PACK_KEY_V1 * (uint32_t)keys, &w), "format 1");
        item_start();
        fputs("{\"packed\": ", out); hex(packed, n);
        fputs(", \"old\": ", out); hex(old, (int)DESC_PACK_HEADER + (int)DESC_PACK_KEY_V1 * keys);
        fputs(", \"text\": ", out); json_text(line);
        fputc('}', out);
    }
}

// Every sector of the card that is not blank
static void gen_card(void) {
    static const uint8_t blank[512];
    for (int i = 0; i < 2048; i++) {
        if (memcmp(card[i], blank, 512) == 0) continue;
        item_start();
        fprintf(out, "{\"sector\": %d, \"data\": ", i);
        hex(card[i], 512);
        fputc('}', out);
    }
}

int main(int argc, char **argv) {
    out = fopen(argc > 1 ? argv[1] : "backup_vectors.json", "w");
    if (!out) return 1;
    check_kn();
    make_seeds();
    fputs("{", out);
    section("obfuscation", true); gen_obfuscation();
    section("cards", false); gen_cards();
    section("poker", false); gen_poker();
    section("dice", false); gen_dice();
    section("dicehash", false); gen_dice_hash();
    section("shamir", false); gen_shamir();
    // Added later, at the end, so the test data of the sections above stay as published
    section("wordpick", false); gen_word_pick();
    section("stopwatch", false); gen_stopwatch();
    section("triple", false); gen_triple();
    section("kef", false); gen_kef();
    section("slots", false); gen_slots();
    section("vault", false); gen_vault();
    section("card", false); gen_card();
    section("wallets", false); gen_wallets();
    fputs("\n  ]\n}\n", out);
    fclose(out);
    printf("wrote backup vectors\n");
    return 0;
}
