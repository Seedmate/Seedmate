// Requirements (SRS): SR-ENT-006, SR-SEED-002, SR-SEED-003, SR-DAT-003
// Host test of the packed BIP39 list (../../src/words_opt.h, wordpack.h) and of
// the word functions of main.c that use it, copied by extract_words.py:
//   - the list rebuilds the official english.txt (SHA-256)
//   - get_word() and find_word_index() agree with the list, for every word
//   - get_valid_next_letters() and search_unique_prefix() give, for every prefix
//     of every word and for prefixes of no word, what a search of the plain list
//     gives
//   - the Compact SeedQR checks of validate_and_load_qr() (audit A5): line end
//     bytes only after the 16 / 32, and printable text refused
//   - RANDOM WORD PICK: the last word with the right checksum is the only one
//     matches_last_word_checksum() takes (SR-ENT-006)
// Build and run from this folder (one line for gcc):
//   python extract_words.py
//   gcc -std=c99 -O1 -Wall -Wextra -I../../src -I../../src/SSS -o test_wordlists test_wordlists.c
//       ../../src/EFF_short.c ../../src/sha256.c ../../src/SSS/memzero.c
//   ./test_wordlists
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include "sha256.h"
#include "memzero.h"
#include "EFF_short.h"
#include "words_opt.h"

const char *get_word(int index);
int find_word_index(const char *word);
// State of main.c that validate_and_load_qr() uses
#define cSIZE_12 0
#define cSIZE_24 1
BYTE data_array_256b[36];
int size_pointer;
#include "words_extract.inc"

static const char official_sha256[] = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static char plain[2048][9];

// What the firmware did on the plain list, as the reference
static void ref_valid(const char *prefix, bool *valid) {
    size_t n = strlen(prefix);
    memset(valid, 0, 26);
    for (int i = 0; i < 2048; i++) {
        if (strncmp(plain[i], prefix, n) == 0 && plain[i][n] >= 'a' && plain[i][n] <= 'z') {
            valid[plain[i][n] - 'a'] = true;
        }
    }
}

static const char *ref_unique(const char *prefix) {
    size_t n = strlen(prefix);
    const char *match = NULL;
    int count = 0;
    if (n == 0) return NULL;
    for (int i = 0; i < 2048; i++) {
        if (strncmp(plain[i], prefix, n) == 0) {
            if (plain[i][n] == '\0') return plain[i];
            match = plain[i];
            if (++count > 1) return NULL;
        }
    }
    return match;
}

static long checks = 0;

static void check_prefix(const char *p) {
    bool got[26], want[26];
    char result[32];

    get_valid_next_letters(p, got);
    ref_valid(p, want);
    CHECK(memcmp(got, want, 26) == 0);
    const char *u = search_unique_prefix(p, result, sizeof(result));
    const char *r = ref_unique(p);
    CHECK((u == NULL) == (r == NULL));
    if (u != NULL && r != NULL) CHECK(strcmp(u, r) == 0);
    checks++;
}

int main(void) {
    SHA256_CTX ctx;
    BYTE hash[SHA256_BLOCK_SIZE];
    char hex[2 * SHA256_BLOCK_SIZE + 1], line[16];
    wordlist_iter_t it;

    // Sequential walk: the official file
    sha256_init(&ctx);
    wordlist_seek(&it, &bip39_list, 0);
    for (int i = 0; i < 2048; i++) {
        CHECK(wordlist_next(&it));
        CHECK(strlen(it.word) >= 3 && strlen(it.word) <= 8);
        strcpy(plain[i], it.word);
        snprintf(line, sizeof(line), "%s\n", it.word);
        sha256_update(&ctx, (const BYTE *)line, strlen(line));
    }
    CHECK(!wordlist_next(&it));
    sha256_final(&ctx, hash);
    for (int i = 0; i < SHA256_BLOCK_SIZE; i++) sprintf(&hex[2 * i], "%02x", hash[i]);
    CHECK(strcmp(hex, official_sha256) == 0);

    // Random access and search, every word
    for (int i = 0; i < 2048; i++) {
        CHECK(strcmp(get_word(i), plain[i]) == 0);
        CHECK(find_word_index(plain[i]) == i);
    }
    CHECK(get_word(-1) == NULL && get_word(2048) == NULL);

    // Two words in use at the same time (the entropy screens do this)
    const char *a = get_word(0), *b = get_word(2047);
    CHECK(strcmp(a, "abandon") == 0 && strcmp(b, "zoo") == 0);

    // Not in the list
    static const char *const none[] = {"", "a", "abando", "abandonn", "aaaa", "xylophone", "zzz", "zoom", "zooo"};
    for (size_t i = 0; i < sizeof(none) / sizeof(none[0]); i++) {
        int want = -1;
        for (int k = 0; k < 2048; k++) if (strcmp(plain[k], none[i]) == 0) want = k;
        CHECK(find_word_index(none[i]) == want);
    }

    // Every prefix of every word, and prefixes of no word
    for (int i = 0; i < 2048; i++) {
        char p[9];
        for (size_t n = 1; n <= strlen(plain[i]); n++) {
            memcpy(p, plain[i], n);
            p[n] = '\0';
            check_prefix(p);
        }
    }
    for (char c1 = 'a'; c1 <= 'z'; c1++) {
        for (char c2 = 'a'; c2 <= 'z'; c2++) {
            char p[3] = {c1, c2, 0};
            check_prefix(p);
        }
    }
    check_prefix("zzzz");

    // Compact SeedQR checks of validate_and_load_qr() (audit A5)
    {
        uint8_t b[40];
        for (int i = 0; i < 40; i++) b[i] = (uint8_t)(0x80 + i);   // Binary entropy
        CHECK(compact_seedqr_len(b, 15) == 0);
        CHECK(compact_seedqr_len(b, 16) == 16);
        CHECK(compact_seedqr_len(b, 32) == 32);
        CHECK(compact_seedqr_len(b, 17) == 0);         // A 17th byte that is not a line end
        CHECK(compact_seedqr_len(b, 37) == 0);
        b[16] = '\r'; b[17] = '\n'; b[18] = 0; b[19] = '\r';
        CHECK(compact_seedqr_len(b, 17) == 16);
        CHECK(compact_seedqr_len(b, 20) == 16);
        b[15] = '\r';                                   // Entropy may end in a CR: still 16
        CHECK(compact_seedqr_len(b, 17) == 16);
        b[32] = '\n'; b[33] = 'x';
        CHECK(compact_seedqr_len(b, 33) == 32);
        CHECK(compact_seedqr_len(b, 34) == 0);
        CHECK(!compact_is_text(b, 16));
        const uint8_t *t = (const uint8_t *)"https://seedmate.net/x\r";
        CHECK(compact_seedqr_len(t, 17) == 0);          // 17 bytes of text: not a seed
        CHECK(compact_seedqr_len(t, 16) == 16 && compact_is_text(t, 16));   // 16 of text: refused as text
        uint8_t m[16];
        memcpy(m, "abcdefghijklmno", 15);
        m[15] = 0x7F;                                   // One byte outside printable ASCII
        CHECK(!compact_is_text(m, 16));
    }

    // A SeedQR of words, in lower, upper and mixed case (audit IND-L1: upper case
    // letters became '!' and the code was refused), and wrong ones refused
    {
        static const char *const seeds[][2] = {
            {"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "00000000000000000000000000000000"},
            {"ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABOUT", "00000000000000000000000000000000"},
            {"Legal Winner Thank Year Wave Sausage Worth Useful Legal Winner Thank Yellow\r\n", "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f"},
            {"ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO VOTE",
             "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
        };
        for (unsigned s = 0; s < sizeof(seeds) / sizeof(seeds[0]); s++) {
            uint8_t qr[200];
            size_t n = strlen(seeds[s][0]);
            memcpy(qr, seeds[s][0], n + 1);
            CHECK(validate_and_load_qr(qr, (int)n));
            char hexent[65];
            int bytes = (size_pointer == cSIZE_12) ? 16 : 32;
            for (int i = 0; i < bytes; i++) sprintf(&hexent[i * 2], "%02x", data_array_256b[i]);
            CHECK(strcmp(hexent, seeds[s][1]) == 0);
        }
        uint8_t bad1[] = "ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON";
        CHECK(!validate_and_load_qr(bad1, (int)strlen((char *)bad1)));      // Wrong checksum
        uint8_t bad2[] = "ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON AB!UT";
        CHECK(!validate_and_load_qr(bad2, (int)strlen((char *)bad2)));      // Not a word
        // A refused code leaves nothing of the words read before (audit IND-L1)
        uint8_t bad3[] = "ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO ZOO";
        memset(data_array_256b, 0x5A, sizeof(data_array_256b));
        CHECK(!validate_and_load_qr(bad3, (int)strlen((char *)bad3)));      // Wrong checksum
        bool clear = true;
        for (size_t i = 0; i < sizeof(data_array_256b); i++) if (data_array_256b[i]) clear = false;
        CHECK(clear);
    }

    // RANDOM WORD PICK (SR-ENT-006): the words picked go in with
    // write_11bit_value(); of all 2048 words, matches_last_word_checksum() takes
    // only the one with the entropy bits of the word picked and the checksum of
    // the seed (computed here on its own); the abandon seeds end in about / art
    {
        uint32_t r = 7;
        long picks = 0;
        for (int round = 0; round < 400; round++) {
            int sel = round & 1, words = 12 + 12 * sel, n = 16 + 16 * sel, cs = 4 + 4 * sel;
            int idx[24];
            for (int w = 0; w < words; w++) {
                r ^= r << 13; r ^= r >> 17; r ^= r << 5;
                idx[w] = (round < 2) ? 0 : (int)(r % 2048);      // rounds 0, 1: abandon only
            }
            memset(data_array_256b, 0, sizeof(data_array_256b));
            for (int w = 0; w < words; w++) write_11bit_value(data_array_256b, w + 1, idx[w]);
            // Own computation: entropy bits of the word picked, then the checksum
            BYTE ent[32] = {0}, h[32];
            for (int bit = 0; bit < n * 8; bit++) {
                int v = (idx[bit / 11] >> (10 - bit % 11)) & 1;
                if (v) ent[bit / 8] |= (BYTE)(0x80 >> (bit % 8));
            }
            CHECK(memcmp(ent, data_array_256b, (size_t)n) == 0);
            sha256_init(&ctx);
            sha256_update(&ctx, ent, (size_t)n);
            sha256_final(&ctx, h);
            int want = (idx[words - 1] & ~((1 << cs) - 1)) | (h[0] >> (8 - cs));
            int matches = 0, which = -1;
            for (int k = 0; k < 2048; k++) {
                char wbuf[9];
                strcpy(wbuf, plain[k]);
                if (matches_last_word_checksum(data_array_256b, wbuf, sel)) { matches++; which = k; }
            }
            CHECK(matches == 1 && which == want);
            if (round == 0) CHECK(strcmp(plain[which], "about") == 0);
            if (round == 1) CHECK(strcmp(plain[which], "art") == 0);
            picks++;
        }
        printf("random word pick: %ld seeds, one last word each\n", picks);
    }

    if (failures == 0) {
        printf("test_wordlists: %ld prefixes, list matches the official BIP39 file (SHA-256 %s)\n", checks, hex);
    }
    return failures != 0;
}
