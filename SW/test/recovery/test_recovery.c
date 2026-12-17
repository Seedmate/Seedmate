// Requirements (SRS): SR-TOOL-003, SR-TOOL-004
// Host test of SEED RECOVERY (../../src/recovery.c), with the firmware's own
// BIP39 list (words_opt.h, checked against the official file by
// ../words/test_wordlists.c):
//   - the address parser: the four script types on mainnet and testnet, upper
//     case, payment URIs, and the refusals (P2WSH, segwit v2, another Base58
//     version, a wrong checksum, an extra leading 1, garbage)
//   - the 11 bit word unpacking and the checksum
//   - the candidate order against an independent enumeration (every swap,
//     then every word of the same first letter, then every other word, only
//     those with a right checksum) for random and repeated words, 12 and 24
//   - whole searches against the vectors of gen_recovery.py (an independent
//     Python implementation): what is found, in which phase, at which index,
//     the cases that must not be found, and BACK stopping a search
// Build and run: build_test.bat
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "recovery.h"
#include "words_opt.h"
#include "recovery_vectors.h"
#include "sha256.h"
#include "crypto/ripemd160.h"

const char desc_b58_alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// main.c's, the same lines (the hostile PSBT bench runs that one)
void recovery_hash160(const uint8_t *data, uint32_t len, uint8_t out[20]) {
    uint8_t sha[32];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, sha);
    ripemd160(sha, 32, out);
}

static char word_ring[2][WORDLIST_WORD_MAX + 1];

// As main.c: two buffers in turn
const char *get_word(int index) {
    static int next;
    if (index < 0 || index >= 2048) return NULL;
    char *w = word_ring[next];
    next ^= 1;
    wordlist_get(&bip39_list, (uint32_t)index, w);
    return w;
}

static char plain[2048][9];
static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static int index_of(const char *w) {
    for (int i = 0; i < 2048; i++) if (strcmp(plain[i], w) == 0) return i;
    return -1;
}

static int words_of(const char *text, uint16_t *w) {
    char buf[300];
    int n = 0;
    strcpy(buf, text);
    for (char *t = strtok(buf, " "); t; t = strtok(NULL, " ")) w[n++] = (uint16_t)index_of(t);
    return n;
}

static void test_parse(void) {
    rec_target_t t;
    int err;
    char text[200];
    for (int i = 0; i < 8; i++) {
        strcpy(text, rec_addr[i]);
        char *a = recovery_parse_address(text, &t, &err);
        CHECK(a != NULL && err == 0 && strcmp(a, rec_addr[i]) == 0);
        CHECK(t.type == (i & 3) && t.testnet == (i >= 4) && t.len == ((i & 3) == 3 ? 32 : 20));
    }
    // Upper case bech32 and a payment URI with spaces and a line end
    strcpy(text, rec_addr[2]);
    for (char *p = text; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
    CHECK(recovery_parse_address(text, &t, &err) != NULL && t.type == REC_P2WPKH);
    sprintf(text, " bitcoin:%s?amount=0.1&label=x\r\n", rec_addr[1]);
    char *a = recovery_parse_address(text, &t, &err);
    CHECK(a != NULL && strcmp(a, rec_addr[1]) == 0 && t.type == REC_P2SH_P2WPKH);
    sprintf(text, "BITCOIN:%s", rec_addr[3]);
    CHECK(recovery_parse_address(text, &t, &err) != NULL && t.type == REC_P2TR);
    // Refusals
    strcpy(text, rec_p2wsh);
    CHECK(recovery_parse_address(text, &t, &err) == NULL && err == REC_ERR_MULTISIG);
    strcpy(text, rec_v2);
    CHECK(recovery_parse_address(text, &t, &err) == NULL && err == REC_ERR_TYPE);
    strcpy(text, rec_other_b58);
    CHECK(recovery_parse_address(text, &t, &err) == NULL && err == REC_ERR_NOT_ADDRESS);
    for (int i = 0; i < 8; i++) {               // One character changed: the checksum fails
        strcpy(text, rec_addr[i]);
        size_t k = strlen(text) - 3;
        text[k] = (text[k] == 'q') ? 'p' : (text[k] == '2') ? '3' : 'q';
        CHECK(recovery_parse_address(text, &t, &err) == NULL && err == REC_ERR_NOT_ADDRESS);
    }
    sprintf(text, "1%s", rec_addr[0]);          // An extra leading 1
    CHECK(recovery_parse_address(text, &t, &err) == NULL);
    // Witness programs of 40 bytes, a valid version 1 bech32m and a version 0
    // that segwit_addr_decode() refuses only after decoding it: nothing may be
    // written past the 32 bytes of prog (audit Neon AUD-H1)
    const char *long_prog[] = {"bc1pgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzmtkyu6",
                               "bc1q2424242424242424242424242424242424242424242424242424242424242424ucp43e"};
    for (int i = 0; i < 2; i++) {
        struct { rec_target_t t; uint8_t guard[8]; } g;
        memset(g.guard, 0xAA, sizeof(g.guard));
        strcpy(text, long_prog[i]);
        CHECK(recovery_parse_address(text, &g.t, &err) == NULL && err == (i == 0 ? REC_ERR_TYPE : REC_ERR_NOT_ADDRESS));
        for (int k = 0; k < 8; k++) CHECK(g.guard[k] == 0xAA);
    }
    const char *bad[] = {"", "hello world", "bc1", "1111111111111111111111111", "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShg0"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        strcpy(text, bad[i]);
        CHECK(recovery_parse_address(text, &t, &err) == NULL && err == REC_ERR_NOT_ADDRESS);
    }
}

static void test_words(void) {
    uint16_t w[24], u[24];
    uint8_t ent[32], packed[33];
    int n = words_of(rec_cases[0].correct, w);
    CHECK(n == 12 && recovery_entropy(w, 12, ent));
    for (int i = 0; i < 16; i++) CHECK(ent[i] == 0);
    n = words_of(rec_cases[0].typed, w);
    CHECK(!recovery_entropy(w, 12, ent));       // "zoo" breaks the checksum
    // Pack by hand, unpack with the firmware's code
    for (int round = 0; round < 100; round++) {
        int nw = (round & 1) ? 24 : 12;
        memset(packed, 0, sizeof(packed));
        for (int i = 0; i < nw; i++) {
            w[i] = (uint16_t)(rand() & 2047);
            for (int b = 0; b < 11; b++)
                if (w[i] & (1 << (10 - b))) packed[(i * 11 + b) / 8] |= (uint8_t)(0x80 >> ((i * 11 + b) % 8));
        }
        recovery_unpack(packed, (uint8_t)nw, u);
        CHECK(memcmp(w, u, nw * 2) == 0);
    }
}

// The candidates in their order, enumerated independently
static void test_order(const uint16_t *typed, int n) {
    rec_iter_t it;
    uint16_t cand[24], ref[24];
    uint8_t ent[32], rent[32];
    uint32_t count = 0;
    recovery_iter_init(&it, (uint8_t)n);
    CHECK(it.total == 1u + (uint32_t)(n * (n - 1) / 2) + (uint32_t)n * 2047u);
    for (int phase = 0; phase < 4; phase++) {
        int pmax = (phase == 0) ? 1 : n;
        for (int a = 0; a < pmax; a++) {
            int bmax = (phase == 1) ? n : (phase == 0 ? 1 : 2048);
            for (int b = (phase == 1) ? a + 1 : 0; b < bmax; b++) {
                memcpy(ref, typed, n * 2);
                if (phase == 1) {
                    if (typed[a] == typed[b]) continue;
                    ref[a] = typed[b];
                    ref[b] = typed[a];
                } else if (phase >= 2) {
                    bool same = plain[b][0] == plain[typed[a]][0];
                    if (b == typed[a] || same != (phase == 2)) continue;
                    ref[a] = (uint16_t)b;
                }
                if (!recovery_entropy(ref, (uint8_t)n, rent)) continue;
                bool got = recovery_next(&it, typed, cand, ent);
                CHECK(got);
                if (!got) return;
                CHECK(memcmp(cand, ref, n * 2) == 0 && memcmp(ent, rent, n == 12 ? 16 : 32) == 0);
                CHECK(it.kind == phase && it.pos1 == (phase == 0 ? 0 : a) && (phase != 1 || it.pos2 == b));
                count++;
            }
        }
    }
    CHECK(!recovery_next(&it, typed, cand, ent));
    CHECK(it.done == it.total && it.phase == REC_DONE);
    printf("     order %d words: %u candidates of %u\n", n, (unsigned)count, (unsigned)it.total);
}

static int stop_after, calls;
static bool cb_count(uint32_t done, uint32_t total) {
    (void)done;
    (void)total;
    calls++;
    return stop_after < 0 || stop_after-- > 0;
}

static void test_search(const rec_case_t *c) {
    rec_target_t t;
    rec_iter_t it;
    uint16_t typed[24], cand[24], right[24];
    uint8_t ent[32];
    char addr[100];
    int err, n = words_of(c->typed, typed);
    words_of(c->correct, right);
    strcpy(addr, c->address);
    CHECK(recovery_parse_address(addr, &t, &err) != NULL);
    CHECK(t.type == c->type && t.testnet == c->testnet);
    recovery_iter_init(&it, (uint8_t)n);
    int r = 0;
    uint32_t found = 0, checks = 0;
    stop_after = -1;
    while (r == 0 && recovery_next(&it, typed, cand, ent)) {
        checks++;
        r = recovery_test(cand, (uint8_t)n, c->passphrase, &t, (uint32_t)c->account, c->chain,
                          (uint32_t)c->given_index, cb_count, &found);
    }
    if (c->kind < 0) {
        CHECK(r == 0 && it.phase == REC_DONE && it.done == it.total);
    } else {
        CHECK(r == 1 && memcmp(cand, right, n * 2) == 0);
        CHECK(it.kind == c->kind && it.pos1 == c->pos1 && (c->kind != REC_SWAP || it.pos2 == c->pos2));
        CHECK(found == (uint32_t)c->index);
    }
    printf("     %-30.30s %s after %u checks\n", c->address, r == 1 ? "found" : "not found", (unsigned)checks);
}

int main(void) {
    for (int i = 0; i < 2048; i++) strcpy(plain[i], get_word(i));
    for (int i = 1; i < 2048; i++) CHECK(strcmp(plain[i - 1], plain[i]) < 0);     // Sorted: first letters in runs

    test_parse();
    test_words();

    uint16_t typed[24];
    srand(7);
    for (int round = 0; round < 6; round++) {
        int n = (round & 1) ? 24 : 12;
        for (int i = 0; i < n; i++) typed[i] = (uint16_t)(rand() & 2047);
        if (round >= 4) for (int i = 0; i < n; i += 2) typed[i] = typed[0];     // Repeated words
        if (round == 5) typed[3] = 2047;                                        // "zoo": a short run
        test_order(typed, n);
    }

    for (unsigned i = 0; i < sizeof(rec_cases) / sizeof(rec_cases[0]); i++) test_search(&rec_cases[i]);

    // BACK during the PBKDF2 and between the addresses: -1
    {
        rec_target_t t;
        uint16_t w[24];
        uint32_t found;
        int err;
        char addr[100];
        strcpy(addr, rec_cases[5].address);
        recovery_parse_address(addr, &t, &err);
        words_of(rec_cases[5].correct, w);
        stop_after = -1;
        calls = 0;
        CHECK(recovery_test(w, 12, "", &t, 0, -1, 0, cb_count, &found) == 1 && found == 7);
        int pbkdf2_calls = calls - 8;           // Then one call before each of receive 0..7
        CHECK(pbkdf2_calls > 100);
        stop_after = 50;                        // In the PBKDF2
        CHECK(recovery_test(w, 12, "", &t, 0, -1, 0, cb_count, &found) == -1);
        stop_after = pbkdf2_calls + 3;          // Before receive 3 (the right one is 7)
        CHECK(recovery_test(w, 12, "", &t, 0, -1, 0, cb_count, &found) == -1);
    }

    printf(failures ? "\n%d FAILURES\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
