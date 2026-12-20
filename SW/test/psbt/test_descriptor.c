// Requirements (SRS): SR-MS-001, SR-MS-004, SR-MS-006, SR-WAL-004, SR-DAT-002
// Host tests for descriptor.c and psbt_public_ckd() (psbt_sign.c).
// Data from gen_descriptor.py: a 2-of-3 P2WSH wallet whose keys come from
// private BIP32 derivation in Python.
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "descriptor.h"
#include "psbt_sign.h"
#include "descriptor_vectors.h"
#include "ms_nested_vectors.h"
#include "long_script_vectors.h"
#include "ur_encode.h"
#include "sha256.h"
#include "crypto/ripemd160.h"

static int failures = 0;

#define CHECK(cond, what) do { \
    if (!(cond)) { printf("FAIL: %s (line %d)\n", what, __LINE__); failures++; } \
} while (0)

static void check_keys(const desc_wallet_t *w, const int *order, const char *name) {
    char what[64];
    CHECK(w->threshold == 2 && w->key_count == 3, name);
    for (int i = 0; i < 3 && i < w->key_count; i++) {
        int v = order[i];
        snprintf(what, sizeof(what), "%s key %d", name, i);
        CHECK(memcmp(w->keys[i].fingerprint, vec_fp[v], 4) == 0, what);
        CHECK(memcmp(w->keys[i].chain_code, vec_chain[v], 32) == 0, what);
        CHECK(memcmp(w->keys[i].public_key, vec_pub[v], 33) == 0, what);
        CHECK(w->keys[i].origin_len == 4 && w->keys[i].origin[0] == (48 | 0x80000000u) &&
              w->keys[i].origin[3] == (2 | 0x80000000u), what);
    }
}

// Derives every cosigner key at change/index from its xpub and builds the script
static uint32_t wallet_script(const desc_wallet_t *w, uint32_t change, uint32_t index, uint8_t *out) {
    uint8_t keys[DESC_MAX_KEYS][33];
    uint8_t chain[32];
    for (int i = 0; i < w->key_count; i++) {
        if (!psbt_public_ckd(w->keys[i].chain_code, w->keys[i].public_key, change, chain, keys[i]) ||
            !psbt_public_ckd(chain, keys[i], index, chain, keys[i])) {
            return 0;
        }
    }
    return desc_witness_script((const uint8_t (*)[33])keys, w->key_count, w->threshold, w->sorted, out);
}

// Finds 'pat' in buf (first occurrence) or returns -1
static long find_bytes(const uint8_t *buf, uint32_t len, const uint8_t *pat, uint32_t pat_len) {
    for (uint32_t i = 0; i + pat_len <= len; i++) {
        if (memcmp(&buf[i], pat, pat_len) == 0) return (long)i;
    }
    return -1;
}

// UR crypto-output CBOR of the same wallet: keys, script, and refusals of altered copies
static void test_crypto_output(void) {
    static const int abc[3] = {0, 1, 2};
    static uint8_t copy[sizeof(vec_output_cbor)];
    uint8_t script[3 + 34 * DESC_MAX_KEYS];
    desc_wallet_t w;
    uint32_t len = sizeof(copy);

    CHECK(desc_parse_cbor(vec_output_cbor, len, &w) == DESC_OK, "crypto-output parses");

    // As a single part UR (the static QR of Sparrow's PDF): encode, decode
    // in place in the text as the scanner path does, parse
    {
        static char text[2 * sizeof(vec_output_cbor) + 64];
        ur_encoder_t e;
        CHECK(ur_encoder_init_type(&e, "crypto-output", vec_output_cbor, sizeof(vec_output_cbor), false,
                                   sizeof(vec_output_cbor)) && e.seq_len == 1, "single part crypto-output");
        CHECK(ur_encoder_part(&e, 1, text, sizeof(text)) > 0, "single part text");
        uint32_t got = ur_decode_single(text + strlen("UR:CRYPTO-OUTPUT/"), (uint8_t *)text, sizeof(text));
        CHECK(got == sizeof(vec_output_cbor) && memcmp(text, vec_output_cbor, got) == 0, "single part decodes");
        CHECK(desc_parse_cbor((const uint8_t *)text, got, &w) == DESC_OK, "single part parses");
        check_keys(&w, abc, "single part crypto-output");
    }
    CHECK(w.sorted && w.has_checksum, "crypto-output is sortedmulti");
    check_keys(&w, abc, "crypto-output");
    uint32_t n = wallet_script(&w, VEC_CHANGE, VEC_INDEX, script);
    CHECK(n == sizeof(vec_script_sorted) && memcmp(script, vec_script_sorted, n) == 0, "crypto-output change script");
    CHECK(desc_parse_cbor(vec_output_cbor_v2, sizeof(vec_output_cbor_v2), &w) == DESC_OK, "crypto-output v2 tags parse");
    check_keys(&w, abc, "crypto-output v2");

    memcpy(copy, vec_output_cbor, len);
    CHECK(desc_parse_cbor(copy, len - 1, &w) == DESC_ERR_FORMAT && w.key_count == 0, "truncated CBOR refused");
    static const uint8_t wsh_tag[3] = {0xd9, 0x01, 0x91}, mainnet[5] = {0xa2, 0x01, 0x00, 0x02, 0x00};
    static const uint8_t not_private[2] = {0x02, 0xf4};
    long at = find_bytes(copy, len, wsh_tag, 3);
    CHECK(at == 0, "starts with wsh tag");
    copy[2] = 0x94;                                         // wpkh (404)
    CHECK(desc_parse_cbor(copy, len, &w) == DESC_ERR_SCRIPT, "wpkh refused");
    copy[2] = 0x91;
    at = find_bytes(copy, len, mainnet, 5);
    CHECK(at > 0, "use-info found");
    if (at > 0) {
        copy[at + 4] = 0x01;                                // One key on testnet, the others not
        CHECK(desc_parse_cbor(copy, len, &w) == DESC_ERR_NETWORK && w.key_count == 0, "mixed networks refused");
        copy[at + 4] = 0x02;                                // No such network
        CHECK(desc_parse_cbor(copy, len, &w) == DESC_ERR_KEY, "network 2 refused");
        copy[at + 4] = 0x00;
        // Every key on testnet: a testnet wallet with the same keys
        int keys_on_testnet = 0;
        for (uint32_t k = 0; k + 5 <= len; k++) {
            if (memcmp(&copy[k], mainnet, 5) == 0) {
                copy[k + 4] = 0x01;
                keys_on_testnet++;
            }
        }
        CHECK(keys_on_testnet == 3 && desc_parse_cbor(copy, len, &w) == DESC_OK && w.testnet, "testnet wallet parses");
        check_keys(&w, abc, "testnet crypto-output");
        for (uint32_t k = 0; k + 5 <= len; k++) {
            if (copy[k] == 0xa2 && copy[k + 1] == 0x01 && copy[k + 2] == 0x00 && copy[k + 3] == 0x02 && copy[k + 4] == 0x01) {
                copy[k + 4] = 0x00;
            }
        }
    }
    at = find_bytes(copy, len, not_private, 2);
    CHECK(at > 0, "is-private found");
    if (at > 0) {
        copy[at + 1] = 0xf5;                                // private key
        CHECK(desc_parse_cbor(copy, len, &w) == DESC_ERR_KEY, "private key refused");
        copy[at + 1] = 0xf4;
    }
    CHECK(desc_parse_cbor(copy, len, &w) == DESC_OK, "restored copy parses");
}

// The children keypath of every key (CBOR key 7) as the text keys: <0;1>/* or
// 0/*, the same for every key; anything else refused as a path, never taken
// as <0;1>/* (audit 2026-12-20, F-004)
static void test_cbor_children(void) {
    for (uint32_t i = 0; i < sizeof(vec_children) / sizeof(vec_children[0]); i++) {
        desc_wallet_t w;
        char what[96];
        desc_result_t r = desc_parse_cbor(vec_children[i].cbor, vec_children[i].len, &w);
        snprintf(what, sizeof(what), "children %s: %s", vec_children[i].name,
                 vec_children[i].refused ? "refused as a path" : "parses");
        CHECK(vec_children[i].refused ? (r == DESC_ERR_PATH && w.key_count == 0) : r == DESC_OK, what);
    }
}

// A crypto-output map that repeats the key array (two arrays of 7 keys) wrote
// past desc_wallet_t (security audit C1): it must be refused, the wallet left
// empty and nothing written after it
static uint8_t rep_cbor[2048];
static uint32_t rep_n;
static void rep_put(uint8_t b) { rep_cbor[rep_n++] = b; }
static void rep_head(uint8_t major, uint32_t v) {
    if (v < 24) rep_put((uint8_t)(major << 5 | v));
    else if (v < 256) { rep_put((uint8_t)(major << 5 | 24)); rep_put((uint8_t)v); }
    else { rep_put((uint8_t)(major << 5 | 25)); rep_put((uint8_t)(v >> 8)); rep_put((uint8_t)v); }
}

static void check_repeated_key_array(void) {
    struct { desc_wallet_t w; uint8_t canary[1024]; } s;
    rep_n = 0;
    rep_head(6, 401);                       // wsh
    rep_head(6, 407);                       // sortedmulti
    rep_head(5, 3);                         // threshold, keys, keys again
    rep_head(0, 1);
    rep_head(0, 2);
    for (int rep = 0; rep < 2; rep++) {
        rep_head(0, 2);
        rep_head(4, 7);
        for (int k = 0; k < 7; k++) {
            rep_head(6, 303);
            rep_head(5, 2);
            rep_head(0, 3);
            rep_head(2, 33);
            rep_put(0x02);
            for (int i = 0; i < 32; i++) rep_put((uint8_t)(0x41 + rep * 7 + k));
            rep_head(0, 4);
            rep_head(2, 32);
            for (int i = 0; i < 32; i++) rep_put((uint8_t)(0x41 + rep * 7 + k));
        }
    }
    memset(&s, 0, sizeof(s));
    memset(s.canary, 0xEE, sizeof(s.canary));
    CHECK(desc_parse_cbor(rep_cbor, rep_n, &s.w) == DESC_ERR_FORMAT && s.w.key_count == 0,
          "repeated key array refused");
    bool intact = true;
    for (uint32_t i = 0; i < sizeof(s.canary); i++) intact = intact && s.canary[i] == 0xEE;
    CHECK(intact, "nothing written past the wallet");
}

// Nested multisig (sh(wsh()), m/48h/0h/0h/1h) from gen_ms_nested.py: the
// descriptor, the Coldcard file with Ypub keys and the UR CBOR give the same
// wallet, flagged nested, whose change script and P2SH output match Python's
static void check_nested_wallet(const desc_wallet_t *w, const char *name) {
    char what[64];
    uint8_t script[3 + 34 * DESC_MAX_KEYS], sha[32], redeem[34], hash[20];
    SHA256_CTX ctx;

    snprintf(what, sizeof(what), "%s: nested 2 of 3 sortedmulti", name);
    CHECK(w->nested && w->sorted && w->threshold == 2 && w->key_count == 3, what);
    for (int i = 0; i < 3 && i < w->key_count; i++) {
        snprintf(what, sizeof(what), "%s key %d", name, i);
        CHECK(memcmp(w->keys[i].fingerprint, msn_fp[i], 4) == 0 && memcmp(w->keys[i].chain_code, msn_chain[i], 32) == 0 &&
              memcmp(w->keys[i].public_key, msn_pub[i], 33) == 0 && w->keys[i].origin_len == 4 &&
              w->keys[i].origin[3] == (1 | 0x80000000u), what);
    }
    uint32_t len = wallet_script(w, MSN_CHANGE, MSN_INDEX, script);
    snprintf(what, sizeof(what), "%s change script", name);
    CHECK(len == sizeof(msn_change_ws) && memcmp(script, msn_change_ws, len) == 0, what);
    // P2SH of OP_0 <sha256(ws)>, as ms_script_matches() in main.c builds it
    sha256_init(&ctx);
    sha256_update(&ctx, script, len);
    sha256_final(&ctx, &redeem[2]);
    redeem[0] = 0x00;
    redeem[1] = 0x20;
    sha256_init(&ctx);
    sha256_update(&ctx, redeem, sizeof(redeem));
    sha256_final(&ctx, sha);
    ripemd160(sha, 32, hash);
    snprintf(what, sizeof(what), "%s change P2SH output", name);
    CHECK(memcmp(hash, &msn_change_spk[2], 20) == 0, what);
}

static void test_nested_multisig(void) {
    desc_wallet_t w, w2;
    uint8_t blob[DESC_PACK_MAX];

    CHECK(desc_parse(msn_desc_text, (uint32_t)strlen(msn_desc_text), &w) == DESC_OK, "nested descriptor parses");
    CHECK(w.has_checksum, "nested descriptor checksum");
    check_nested_wallet(&w, "nested descriptor");
    uint32_t n = desc_pack(&w, blob);
    CHECK(desc_unpack(blob, n, &w2) && w2.nested, "nested flag kept in the vault copy");
    check_nested_wallet(&w2, "nested unpacked");

    CHECK(desc_parse(msn_cold_text, (uint32_t)strlen(msn_cold_text), &w) == DESC_OK, "nested coldcard file parses");
    check_nested_wallet(&w, "nested coldcard (Ypub)");

    CHECK(desc_parse_cbor(msn_output_cbor, sizeof(msn_output_cbor), &w) == DESC_OK, "nested crypto-output parses");
    check_nested_wallet(&w, "nested crypto-output");

    // The native descriptor of gen_descriptor.py is not nested
    CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK && !w.nested, "native is not nested");
    printf("nested multisig: descriptor, Coldcard and CBOR agree\n");
}

// The single sig wallet descriptors the XPUB page saves to the SD card, with
// the checksums of the BIP380 reference code (gen_descriptor.py)
static void test_single_sig_checksums(void) {
    static const char *const descs[3] = {
        "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh",
        "sh(wpkh([73c5da0a/49h/0h/0h]xpub6C6nQwHaWbSrzs5tZ1q7m5R9cPK9eYpNMFesiXsYrgc1P8bvLLAet9JfHjYXKjToD8cBRswJXXbbFpXgwsswVPAZzKMa1jUp2kVkGVUaJa7/<0;1>/*))#zmygnj3e",
        "tr([73c5da0a/86h/0h/0h]xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/<0;1>/*)#xf07c0qd",
    };
    for (int i = 0; i < 3; i++) {
        char sum[8];
        uint32_t n = (uint32_t)(strchr(descs[i], '#') - descs[i]);
        CHECK(desc_checksum(descs[i], n, sum) && memcmp(sum, descs[i] + n + 1, 8) == 0, "single sig descriptor checksum");
    }
}

// Base58Check for desc_format(), written here from the spec (the firmware
// passes its own base58_encode_check() of main.c): length and NUL, or 0
static size_t b58check(const uint8_t *data, size_t len, char *out, size_t cap) {
    static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    uint8_t buf[96], h1[32], h2[32], digits[140];
    SHA256_CTX c;
    size_t n = len + 4, nd = 0, zeros = 0, k = 0;
    if (n > sizeof(buf)) return 0;
    memcpy(buf, data, len);
    sha256_init(&c); sha256_update(&c, data, len); sha256_final(&c, h1);
    sha256_init(&c); sha256_update(&c, h1, 32); sha256_final(&c, h2);
    memcpy(buf + len, h2, 4);
    while (zeros < n && buf[zeros] == 0) zeros++;
    for (size_t i = zeros; i < n; i++) {
        unsigned carry = buf[i];
        for (size_t j = 0; j < nd; j++) {
            carry += (unsigned)digits[j] << 8;
            digits[j] = (uint8_t)(carry % 58);
            carry /= 58;
        }
        while (carry) { digits[nd++] = (uint8_t)(carry % 58); carry /= 58; }
    }
    if (zeros + nd + 1 > cap) return 0;
    for (size_t i = 0; i < zeros; i++) out[k++] = '1';
    while (nd) out[k++] = alphabet[digits[--nd]];
    out[k] = 0;
    return k + 1;
}

// The descriptor line of a test file: from its first "wsh(" or "sh(wsh(" to the end of the line
static void first_descriptor(const char *text, char *out, size_t cap) {
    const char *a = strstr(text, "sh(wsh(");
    const char *b = strstr(text, "wsh(");
    const char *p = (a != NULL && a < b) ? a : b;
    size_t n = strcspn(p, "\r\n");
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

// Two wallets with the same policy, keys, origins and xpub data
static bool same_wallet(const desc_wallet_t *a, const desc_wallet_t *b) {
    if (a->threshold != b->threshold || a->key_count != b->key_count || a->sorted != b->sorted ||
        a->nested != b->nested || a->testnet != b->testnet) return false;
    for (int i = 0; i < a->key_count; i++) {
        const desc_key_t *x = &a->keys[i], *y = &b->keys[i];
        if (memcmp(x->fingerprint, y->fingerprint, 4) || x->origin_len != y->origin_len ||
            memcmp(x->origin, y->origin, sizeof(x->origin)) || memcmp(x->chain_code, y->chain_code, 32) ||
            memcmp(x->public_key, y->public_key, 33) || x->depth != y->depth || x->child != y->child ||
            memcmp(x->parent_fp, y->parent_fp, 4) || !x->has_xpub_data || !y->has_xpub_data) return false;
    }
    return true;
}

// EXPORT DESCRIPTOR: every test wallet written back by desc_format() is the
// same text as the BIP389 descriptor of its file, checksum included; the
// Coldcard files and the CBOR give the same text as their descriptor
static void test_export(void) {
    static char out[DESC_FORMAT_CAP], want[DESC_FORMAT_CAP];
    desc_wallet_t w, w2;
    struct { const char *text; const uint8_t *cbor; uint32_t cbor_len; const char *ref; const char *name; } cases[] = {
        {desc_text, NULL, 0, desc_text, "native descriptor"},
        {cold_text, NULL, 0, desc_text, "native Coldcard (Zpub)"},
        {NULL, vec_output_cbor, sizeof(vec_output_cbor), desc_text, "native CBOR"},
        {NULL, vec_output_cbor_v2, sizeof(vec_output_cbor_v2), desc_text, "native CBOR v2 tags"},
        {msn_desc_text, NULL, 0, msn_desc_text, "nested descriptor"},
        {msn_cold_text, NULL, 0, msn_desc_text, "nested Coldcard (Ypub)"},
        {NULL, msn_output_cbor, sizeof(msn_output_cbor), msn_desc_text, "nested CBOR"},
        {desc_testnet, NULL, 0, desc_testnet, "testnet descriptor"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char what[80];
        desc_result_t r = cases[i].text ? desc_parse(cases[i].text, (uint32_t)strlen(cases[i].text), &w)
                                        : desc_parse_cbor(cases[i].cbor, cases[i].cbor_len, &w);
        uint32_t n = (r == DESC_OK) ? desc_format(&w, out, sizeof(out), b58check) : 0;
        first_descriptor(cases[i].ref, want, sizeof(want));
        snprintf(what, sizeof(what), "export %s: the same text", cases[i].name);
        CHECK(n == strlen(want) && strcmp(out, want) == 0, what);
        if (n != strlen(want) || strcmp(out, want) != 0) printf("  got  %s\n  want %s\n", out, want);
        snprintf(what, sizeof(what), "export %s: parses back to the same wallet", cases[i].name);
        CHECK(desc_parse(out, n, &w2) == DESC_OK && same_wallet(&w, &w2) && w2.has_checksum, what);
        // The same wallet as a ur:crypto-output QR reads back to the same text
        static uint8_t cbor[1024];
        uint32_t clen = (r == DESC_OK) ? ur_output_cbor(&w, cbor, sizeof(cbor)) : 0;
        snprintf(what, sizeof(what), "export %s: crypto-output reads back the same", cases[i].name);
        CHECK(clen > 0 && desc_parse_cbor(cbor, clen, &w2) == DESC_OK && same_wallet(&w, &w2) &&
              desc_format(&w2, out, sizeof(out), b58check) == strlen(want) && strcmp(out, want) == 0, what);
        snprintf(what, sizeof(what), "export %s: crypto-output tags", cases[i].name);
        static const uint8_t wsh_sorted[6] = {0xD9, 0x01, 0x91, 0xD9, 0x01, 0x97}, sh[3] = {0xD9, 0x01, 0x90};
        CHECK(clen > 9 && (!w.nested || memcmp(cbor, sh, 3) == 0) && memcmp(cbor + (w.nested ? 3 : 0), wsh_sorted, 6) == 0, what);
        CHECK(ur_output_cbor(&w, cbor, clen - 1) == 0, "crypto-output: a buffer one byte short is refused");
    }

    // multi() keeps its key order; /0/* keys are written as /<0;1>/*
    CHECK(desc_parse(desc_multi, (uint32_t)strlen(desc_multi), &w) == DESC_OK, "multi parses");
    uint32_t n = desc_format(&w, out, sizeof(out), b58check);
    CHECK(n > 0 && strncmp(out, "wsh(multi(2,[bdc140de/", 22) == 0 && strstr(out, "/0/*") == NULL, "multi exported in order");
    CHECK(desc_parse(out, n, &w2) == DESC_OK && same_wallet(&w, &w2), "multi parses back");
    uint8_t cbor[1024];
    uint32_t clen = ur_output_cbor(&w, cbor, sizeof(cbor));
    CHECK(clen > 6 && cbor[5] == 0x96 && desc_parse_cbor(cbor, clen, &w2) == DESC_OK && same_wallet(&w, &w2) && !w2.sorted,
          "multi as crypto-output keeps its tag and key order");

    // Through the vault copy (format 2) the export is unchanged; a format 1
    // copy loads without xpub data and is not exported; a small buffer is refused
    uint8_t blob[DESC_PACK_MAX];
    CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "descriptor for the vault copy");
    uint32_t len = desc_pack(&w, blob);
    CHECK(blob[0] == 2 && len == DESC_PACK_LEN(3) && desc_unpack(blob, len, &w2) && same_wallet(&w, &w2), "format 2 keeps the xpub data");
    first_descriptor(desc_text, want, sizeof(want));
    CHECK(desc_format(&w2, out, sizeof(out), b58check) == strlen(want) && strcmp(out, want) == 0, "export after the vault copy");
    uint8_t v1[DESC_PACK_HEADER + DESC_PACK_KEY_V1 * 3];
    memcpy(v1, blob, DESC_PACK_HEADER);
    v1[0] = 1;
    for (int k = 0; k < 3; k++) {
        memcpy(&v1[DESC_PACK_HEADER + DESC_PACK_KEY_V1 * k], &blob[DESC_PACK_HEADER + DESC_PACK_KEY * k], DESC_PACK_KEY_V1);
    }
    CHECK(desc_unpack(v1, sizeof(v1), &w2) && !w2.keys[0].has_xpub_data, "format 1 still loads");
    CHECK(desc_format(&w2, out, sizeof(out), b58check) == 0, "format 1 is not exported");
    CHECK(ur_output_cbor(&w2, cbor, sizeof(cbor)) == 0, "format 1 is not exported as a QR either");
    CHECK(desc_format(&w, out, 200, b58check) == 0, "a small buffer is refused");
    blob[DESC_PACK_HEADER + DESC_PACK_KEY_V1] = 2;  // The known flag of key 1 must be 0 or 1
    CHECK(!desc_unpack(blob, len, &w2), "bad xpub data flag refused");
    blob[DESC_PACK_HEADER + DESC_PACK_KEY_V1] = 1;
    CHECK(desc_unpack(blob, len, &w2), "flag back to 1 loads again");
    blob[DESC_PACK_HEADER + 4] = DESC_ORIGIN_MAX;   // Origin length of key 0 (audit I1)
    CHECK(desc_unpack(blob, len, &w2), "an origin of the full length loads");
    blob[DESC_PACK_HEADER + 4] = DESC_ORIGIN_MAX + 1;
    CHECK(!desc_unpack(blob, len, &w2) && w2.key_count == 0, "an origin longer than the array is refused");
    printf("export: %u test wallets written back identical\n", (unsigned)(sizeof(cases) / sizeof(cases[0])));
}

// A number of 10 digits in a descriptor used to wrap around 2^32 and be taken
// as a small one (audit IND-H6): a threshold of 4294967298 read as 2, a path
// element of 4294967344 as 48. Both are refused now; the line has no checksum,
// which would not match.
static void replace_once(char *s, const char *from, const char *to) {
    char *p = strstr(s, from), rest[1100];
    if (!p) return;
    strcpy(rest, p + strlen(from));
    strcpy(p, to);
    strcat(p, rest);
}

static void test_number_overflow(void) {
    const char *line = strstr(desc_text, "wsh(");
    char base[1100], t[1100];
    size_t n = 0;
    while (line && line[n] && line[n] != '\n' && line[n] != '#' && n < sizeof(base) - 1) { base[n] = line[n]; n++; }
    base[n] = '\0';
    desc_wallet_t w;
    CHECK(desc_parse(base, (uint32_t)strlen(base), &w) == DESC_OK, "the line without its checksum parses");
    strcpy(t, base);
    replace_once(t, "sortedmulti(2,", "sortedmulti(4294967298,");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) != DESC_OK, "threshold of 10 digits refused, not wrapped to 2");
    strcpy(t, base);
    replace_once(t, "/48h/", "/4294967344h/");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) != DESC_OK, "path element of 10 digits refused, not wrapped to 48");
    strcpy(t, base);
    replace_once(t, "/48h/", "/2147483647h/");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_OK, "2^31 - 1 is still a path element");
}

// Audit IND-M9: SLIP-132 key type against the script type, Policy and Format
// once, origins longer than the wallet keeps, duplicates in a vault copy, a
// file without a final line end, and the bounds of the library functions
static void test_strictness(void) {
    static char t[2200];
    desc_wallet_t w;
    uint8_t blob[DESC_PACK_MAX];

    strcpy(t, cold_text);
    replace_once(t, "Format: P2WSH", "Format: P2SH-P2WSH");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_KEY_TYPE, "Zpub keys in a nested Coldcard file refused");
    strcpy(t, msn_cold_text);
    replace_once(t, "Format: P2SH-P2WSH", "Format: P2WSH");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_KEY_TYPE, "Ypub keys in a native Coldcard file refused");
    strcpy(t, cold_text);
    replace_once(t, "Format: P2WSH\n", "Format: P2WSH\nFormat: P2SH-P2WSH\n");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_FORMAT, "Format given twice refused");
    strcpy(t, cold_text);
    replace_once(t, "Policy: 2 of 3\n", "Policy: 2 of 3\nPolicy: 1 of 3\n");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_FORMAT, "Policy given twice refused");
    strcpy(t, cold_text);
    size_t n = strlen(t);
    while (n > 0 && t[n - 1] == '\n') t[--n] = '\0';
    CHECK(desc_parse(t, (uint32_t)n, &w) == DESC_OK, "Coldcard file without a final line end parses");

    const char *line = strstr(desc_text, "wsh(");
    size_t k = 0;
    while (line[k] && line[k] != '#' && line[k] != '\n') { t[k] = line[k]; k++; }
    t[k] = '\0';
    replace_once(t, "/48h/0h/0h/2h]", "/48h/0h/0h/2h/0h]");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_ORIGIN, "origin of 5 steps refused");

    CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "descriptor parses");
    w.keys[1] = w.keys[0];
    uint32_t len = desc_pack(&w, blob);
    desc_wallet_t w2;
    CHECK(len > 0 && !desc_unpack(blob, len, &w2), "vault copy with the same key twice refused");

    uint8_t keys[DESC_MAX_KEYS + 1][33];
    uint8_t script[3 + 34 * (DESC_MAX_KEYS + 1)];
    memset(keys, 2, sizeof(keys));
    CHECK(desc_witness_script(keys, DESC_MAX_KEYS + 1, 2, true, script) == 0, "witness script of 8 keys refused");
    CHECK(desc_witness_script(keys, 3, 0, true, script) == 0 && desc_witness_script(keys, 3, 4, true, script) == 0,
          "witness script with m = 0 or m > n refused");
    printf("strictness: key types, repeated lines, long origins, vault duplicates, bounds\n");
}

// Decision coverage of descriptor.c (2026-12-12): a file with a byte order
// mark, every error text, and the refusals of desc_format()
static size_t b58_fails(const uint8_t *data, size_t len, char *out, size_t cap) {
    (void)data; (void)len; (void)out; (void)cap;
    return 0;
}

static void test_edges(void) {
    desc_wallet_t w;
    static char bom[1400];
    static char out[DESC_FORMAT_CAP];
    size_t n = strlen(desc_text);
    bom[0] = (char)0xEF; bom[1] = (char)0xBB; bom[2] = (char)0xBF;
    memcpy(bom + 3, desc_text, n);
    CHECK(desc_parse(bom, (uint32_t)(n + 3), &w) == DESC_OK, "a file that starts with a UTF-8 byte order mark");
    static const desc_result_t codes[] = {DESC_OK, DESC_ERR_SCRIPT, DESC_ERR_CHECKSUM, DESC_ERR_KEY, DESC_ERR_NETWORK,
                                          DESC_ERR_TOO_MANY, DESC_ERR_THRESHOLD, DESC_ERR_PATH, DESC_ERR_DUPLICATE,
                                          DESC_ERR_KEY_TYPE, DESC_ERR_ORIGIN, DESC_ERR_FORMAT};
    for (unsigned i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        const char *t = desc_error_text(codes[i]);
        CHECK(t != NULL && t[0] != 0, "every result has a text");
        for (unsigned j = 0; j < i; j++) CHECK(strcmp(t, desc_error_text(codes[j])) != 0, "and they differ");
    }
    {
        // Branches: every key /<0;1>/* or every key /0/*; mixed, or /1/*, refused
        // (audit Carbon SM-KNOWN-01). The checksum is left out, it would fail first
        static char t[1400], u[1400];
        const char *start = strstr(desc_text, "wsh(");          // The BIP389 line, after its comment
        const char *hash = strchr(start, '#');
        size_t body = (size_t)(hash - start);
        memcpy(t, start, body); t[body] = 0;
        int keys = 0;
        for (char *p = strstr(t, "/<0;1>/*"); p; p = strstr(p + 1, "/<0;1>/*")) keys++;
        CHECK(keys >= 2, "the test descriptor has /<0;1>/* keys");
        for (int form = 0; form < 3; form++) {
            // 0: the first key /0/*, 1: every key /0/*, 2: every key /1/*
            char *o = u; const char *p = t; int k = 0;
            for (const char *q; (q = strstr(p, "/<0;1>/*")) != NULL; p = q + 8, k++) {
                memcpy(o, p, (size_t)(q - p)); o += q - p;
                const char *rep = (form == 0 && k > 0) ? "/<0;1>/*" : (form == 2) ? "/1/*" : "/0/*";
                strcpy(o, rep); o += strlen(rep);
            }
            strcpy(o, p);
            desc_result_t want = (form == 1) ? DESC_OK : DESC_ERR_PATH;
            CHECK(desc_parse(u, (uint32_t)strlen(u), &w) == want, form == 0 ? "mixed branches refused" : form == 1 ? "every key /0/* taken" : "/1/* refused");
        }
    }
    CHECK(desc_parse(desc_text, (uint32_t)n, &w) == DESC_OK, "parse for desc_format");
    CHECK(desc_format(&w, out, 100, b58check) == 0, "desc_format: buffer under DESC_FORMAT_CAP refused");
    {
        desc_wallet_t bad = w;
        bad.key_count = 0;
        CHECK(desc_format(&bad, out, sizeof(out), b58check) == 0, "desc_format: no key refused");
        bad = w;
        bad.keys[1].has_xpub_data = false;
        CHECK(desc_format(&bad, out, sizeof(out), b58check) == 0, "desc_format: a key without its xpub data refused");
        bad = w;
        bad.keys[0].origin_len = DESC_ORIGIN_MAX + 1;
        CHECK(desc_format(&bad, out, sizeof(out), b58check) == 0, "desc_format: an origin too long refused");
        bad = w;
        bad.keys[0].origin_len = 0;
        memset(bad.keys[0].fingerprint, 0, 4);
        CHECK(desc_format(&w, out, sizeof(out), b58_fails) == 0, "desc_format: a Base58 that fails refused");
        CHECK(desc_format(&bad, out, sizeof(out), b58check) > 0 && strncmp(strchr(out, ',') + 1, "xpub", 4) == 0,
              "desc_format: a key with no origin is written bare");
    }
}


// Found by the mutation tests of 2026-12-15: changes to descriptor.c that every
// check above passed. The descriptor line without its checksum, changed here.
static void base_line(char *t) {
    const char *line = strstr(desc_text, "wsh(");
    size_t k = 0;
    while (line[k] && line[k] != '#' && line[k] != '\n') { t[k] = line[k]; k++; }
    t[k] = '\0';
}

// The xpub text of key i (0..2) of the base line
static void key_text(const char *t, int i, char *out) {
    const char *p = t;
    for (int j = 0; j <= i; j++) { p = strstr(p, "]xpub") + 1; }
    size_t n = strcspn(p, "/,)");
    memcpy(out, p, n);
    out[n] = '\0';
}

// An extended key of the given version and public key (the rest from key 0 of the vectors)
static void make_xkey(uint32_t version, const uint8_t pub[33], char *out) {
    uint8_t raw[78] = {0};
    raw[0] = (uint8_t)(version >> 24); raw[1] = (uint8_t)(version >> 16); raw[2] = (uint8_t)(version >> 8); raw[3] = (uint8_t)version;
    raw[4] = 4;
    raw[12] = 2; raw[9] = 0x80;
    memcpy(&raw[13], vec_chain[0], 32);
    memcpy(&raw[45], pub, 33);
    CHECK(b58check(raw, 78, out, 120) > 0, "make an extended key");
}

static void test_mutation_found(void) {
    static char t[2400], x0[130], x1[130], other[130], out[DESC_FORMAT_CAP];
    desc_wallet_t w;
    char cs[8];

    base_line(t);
    key_text(t, 0, x0);
    key_text(t, 1, x1);

    // An xpub whose Base58Check checksum is wrong (its last character changed)
    strcpy(other, x0);
    other[strlen(other) - 1] = other[strlen(other) - 1] == 'f' ? 'e' : 'f';
    replace_once(t, x0, other);
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_KEY, "an xpub with a wrong checksum refused");

    // A private extended key (xprv version, 0x00 before the key) and an unknown version
    {
        uint8_t priv[33] = {0x00, 1, 2, 3};
        base_line(t);
        make_xkey(0x0488ADE4u, priv, other);
        replace_once(t, x0, other);
        CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_KEY, "an xprv refused");
        base_line(t);
        make_xkey(0x0488B21Fu, vec_pub[0], other);        // xpub version plus one
        replace_once(t, x0, other);
        CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_KEY, "an extended key of unknown version refused");
        base_line(t);
        uint8_t odd[33];
        memcpy(odd, vec_pub[0], 33);
        odd[0] = 0x04;
        make_xkey(0x0488B21Eu, odd, other);
        replace_once(t, x0, other);
        CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_KEY, "an xpub whose key starts with 04 refused");
        base_line(t);
        make_xkey(0x0488B21Eu, vec_pub[0], other);
        replace_once(t, x0, other);
        CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_OK, "the same key rebuilt here is read (control)");
    }

    // The same key in two neighbouring places
    base_line(t);
    replace_once(t, x1, x0);
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_ERR_DUPLICATE, "the same key first and second refused");

    // 2^31 as a path element refused (2^31 - 1 is read, test_number_overflow)
    base_line(t);
    replace_once(t, "/48h/", "/2147483648h/");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) != DESC_OK, "2^31 as a path element refused");

    // A fingerprint of 7 digits, or with a character that is not hexadecimal
    base_line(t);
    replace_once(t, "[73c5da0a/", "[73c5da0/");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) != DESC_OK, "fingerprint of 7 digits refused");
    base_line(t);
    replace_once(t, "[73c5da0a/", "[73c5da0g/");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) != DESC_OK, "fingerprint with a g refused");
    base_line(t);
    t[strstr(t, "[73c5da0a") - t + 6] = '\0';                  // Text that ends inside the fingerprint
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) != DESC_OK, "text ending in a fingerprint refused");

    // An origin step that is not hardened is written back without its h
    base_line(t);
    replace_once(t, "[73c5da0a/48h/0h/0h/2h]", "[73c5da0a/48h/0h/0h/2]");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_OK && w.keys[0].origin[3] == 2, "unhardened origin step read");
    CHECK(desc_format(&w, out, sizeof(out), b58check) > 0 && strstr(out, "[73c5da0a/48h/0h/0h/2]") != NULL,
          "and written back without h");

    // A character that the descriptor checksum does not take
    CHECK(!desc_checksum("wsh(\x01)", 6, cs), "checksum of a text with a control character refused");

    // Seven cosigners and m = n read; eight refused; m = n + 1 and m = 0 refused
    {
        static char line[4000];
        char keys[8][130];
        for (int i = 0; i < 8; i++) {
            uint8_t pub[33];
            memcpy(pub, vec_pub[i % 3], 33);
            pub[32] ^= (uint8_t)(i + 1);                        // Distinct keys (parsing does not check the curve)
            make_xkey(0x0488B21Eu, pub, keys[i]);
        }
        for (int n = 7; n <= 8; n++) {
            for (int m = 0; m <= n + 1; m += (m == 0 ? n : 1)) {
                sprintf(line, "wsh(sortedmulti(%d", m);
                for (int i = 0; i < n; i++) {
                    strcat(line, ",[73c5da0a/48h/0h/0h/2h]");
                    strcat(line, keys[i]);
                    strcat(line, "/<0;1>/*");
                }
                strcat(line, "))");
                desc_result_t r = desc_parse(line, (uint32_t)strlen(line), &w);
                desc_result_t want = (n == 8) ? DESC_ERR_TOO_MANY : ((m == 0 || m > n) ? DESC_ERR_THRESHOLD : DESC_OK);
                if (r != want) { printf("FAIL %d of %d: %d, wanted %d\n", m, n, r, want); failures++; }
            }
        }
        uint8_t k7[7][33], script[3 + 34 * 7];
        for (int i = 0; i < 7; i++) { memcpy(k7[i], vec_pub[i % 3], 33); k7[i][32] ^= (uint8_t)(i + 1); }
        CHECK(desc_witness_script(k7, 7, 7, true, script) == 3 + 34 * 7, "witness script of 7 of 7");
        CHECK(desc_witness_script(k7, 7, 1, false, script) == 3 + 34 * 7, "witness script of 1 of 7");
    }
    printf("mutation tests: xpub checksum, version and prefix, neighbour duplicate, 2^31, fingerprints, unhardened origin, 7 keys\n");
}


// Second round of the mutation tests (2026-12-15): refusals that can be reached
// and no test reached, in the text, Coldcard, CBOR and vault copy readers
static int parse_n(const char *t) { desc_wallet_t w; return desc_parse(t, (uint32_t)strlen(t), &w); }

static void cbor_insert(uint8_t *buf, uint32_t *len, uint32_t at, const uint8_t *ins, uint32_t n) {
    memmove(&buf[at + n], &buf[at], *len - at);
    memcpy(&buf[at], ins, n);
    *len += n;
}

static void test_mutation_round2(void) {
    static char t[3000], cold[3000], key[130];
    desc_wallet_t w;

    // Text descriptors
    base_line(t); replace_once(t, "/48h/0h/0h/2h]xpub6DkF", "/48h//0h/2h]xpub6DkF");
    CHECK(parse_n(t) != DESC_OK, "an empty path element refused");
    base_line(t); replace_once(t, "[73c5da0a/", "[F9F9F9F9/");
    CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_OK && w.keys[0].fingerprint[0] == 0xF9 && w.keys[0].fingerprint[3] == 0xF9,
          "fingerprint with 9 and upper case F read");
    base_line(t); replace_once(t, "wsh(", "zz(");
    CHECK(parse_n(t) == DESC_ERR_SCRIPT, "a script zz() is a script we do not read");
    base_line(t); replace_once(t, "wsh(", "(");
    CHECK(parse_n(t) == DESC_ERR_FORMAT, "a parenthesis without a name is not a descriptor");
    base_line(t); strcat(t, ")");
    CHECK(parse_n(t) == DESC_ERR_FORMAT, "a closing parenthesis too many refused");
    base_line(t); t[strlen(t) - 1] = '\0';
    CHECK(parse_n(t) == DESC_ERR_FORMAT, "a closing parenthesis missing refused");
    base_line(t); replace_once(t, "wsh(", "sh(wsh("); strcat(t, ")");
    CHECK(parse_n(t) == DESC_ERR_KEY_TYPE || parse_n(t) == DESC_OK, "sh(wsh()) with xpub keys read (xpub has no script type)");
    {
        // A Zpub (native) in a nested descriptor, a Ypub (nested) in a native one
        const char *z = strstr(cold_text, "Zpub");
        size_t zn = strcspn(z, "\n");
        memcpy(key, z, zn); key[zn] = '\0';
        base_line(t); key_text(t, 0, cold);
        replace_once(t, cold, key);
        CHECK(parse_n(t) == DESC_OK, "a Zpub in wsh() read");
        replace_once(t, "wsh(", "sh(wsh("); strcat(t, ")");
        CHECK(parse_n(t) == DESC_ERR_KEY_TYPE, "a Zpub in sh(wsh()) refused");
        const char *y = strstr(msn_cold_text, "Ypub");
        size_t yn = strcspn(y, "\n");
        memcpy(key, y, yn); key[yn] = '\0';
        base_line(t); key_text(t, 0, cold);
        replace_once(t, cold, key);
        CHECK(parse_n(t) == DESC_ERR_KEY_TYPE, "a Ypub in wsh() refused");
    }
    CHECK(desc_parse(desc_testnet, (uint32_t)strlen(desc_testnet), &w) == DESC_OK && w.testnet && w.keys[0].testnet,
          "tpub keys make a testnet wallet");
    CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK && !w.testnet, "xpub keys a mainnet one");
    {
        // A byte order mark cut short is not one; spaces and tabs around lines and comments are taken
        static char b[3200];
        size_t n = strlen(desc_text);
        b[0] = (char)0xEF; b[1] = (char)0xBB; memcpy(b + 2, desc_text, n);
        CHECK(desc_parse(b, (uint32_t)(n + 2), &w) != DESC_OK, "half a byte order mark refused");
        base_line(t);
        snprintf(b, sizeof(b), "# comment\n\t  %s \t\n# another\n", t);
        CHECK(desc_parse(b, (uint32_t)strlen(b), &w) == DESC_OK && w.key_count == 3, "spaces, tabs and comments around the line");
    }

    // Coldcard files
    static const struct { const char *from, *to; int want; const char *what; } cc[] = {
        {"Policy: 2 of 3", "policy: 2 of 3", DESC_OK, "lower case label read"},
        {"Policy: 2 of 3", "Policy: 2 of 3 \t", DESC_OK, "spaces and a tab after a value read"},
        {"Policy: 2 of 3", "Policy: 2 of 3x", DESC_ERR_FORMAT, "junk after the policy refused"},
        {"Policy: 2 of 3", "Policy: 0 of 3", DESC_ERR_THRESHOLD, "0 of 3 refused"},
        {"Policy: 2 of 3", "Policy: 3 of 3", DESC_OK, "3 of 3 read"},
        {"Policy: 2 of 3", "Policy: 4 of 3", DESC_ERR_THRESHOLD, "4 of 3 refused"},
        {"Policy: 2 of 3", "Policy: 2 of 4", DESC_ERR_THRESHOLD, "2 of 4 with three keys refused"},
        {"Policy: 2 of 3\n", "", DESC_ERR_FORMAT, "no policy refused"},
        {"Format: P2WSH", "Format: P2WSH x", DESC_ERR_SCRIPT, "junk after the format refused"},
        {"Derivation: m/48'/0'/0'/2'\n73C5DA0A", "Derivation: m/48'/0'/0'/2'x\n73C5DA0A", DESC_ERR_FORMAT, "junk after a derivation refused"},
    };
    for (unsigned i = 0; i < sizeof(cc) / sizeof(cc[0]); i++) {
        strcpy(cold, cold_text);
        replace_once(cold, cc[i].from, cc[i].to);
        int r = parse_n(cold);
        if (r != cc[i].want) { printf("FAIL Coldcard: %s (%d, wanted %d)\n", cc[i].what, r, cc[i].want); failures++; }
    }
    strcpy(cold, cold_text);
    {
        char *k = strstr(cold, "Zpub74Jru6");
        size_t kn = strcspn(k, "\n");
        memmove(k + kn + 2, k + kn, strlen(k + kn) + 1);
        k[kn] = ' '; k[kn + 1] = 'x';
    }
    CHECK(parse_n(cold) != DESC_OK, "junk after an xpub refused");
    {
        // Eight keys in a Coldcard file (the three blocks again, then two more)
        static char big[8000];
        strcpy(big, cold_text);
        replace_once(big, "Policy: 2 of 3", "Policy: 2 of 8");
        const char *block = strstr(cold_text, "Derivation:");
        strcat(big, block);
        strncat(big, block, strlen(block) * 2 / 3);
        CHECK(parse_n(big) == DESC_ERR_TOO_MANY, "eight keys in a Coldcard file: too many");
    }

    // CBOR (UR crypto-output)
    {
        static uint8_t c[1200];
        uint32_t n = sizeof(vec_output_cbor);
        static const uint8_t extras[][12] = {
            {0x0A, 0x82, 0x01, 0x02},                   // key 10: an array of two numbers
            {0x0B, 0xA1, 0x01, 0x02},                   // key 11: a map {1: 2}
            {0x0C, 0xC1, 0x05},                         // key 12: tag 1 around 5
            {0x0D, 0x42, 0x00, 0x01},                   // key 13: two bytes
            {0x0E, 0x61, 0x78},                         // key 14: the text "x"
            {0x0F, 0x20},                               // key 15: -1
        };
        static const uint8_t elen[] = {4, 4, 3, 4, 3, 2};
        CHECK(desc_parse_cbor(vec_output_cbor, n, &w) == DESC_OK, "the vector CBOR reads");
        uint32_t second = 0;
        for (uint32_t i = 20; i + 2 < n; i++) { if (vec_output_cbor[i] == 0xd9 && vec_output_cbor[i + 1] == 0x01 && vec_output_cbor[i + 2] == 0x2f) { second = i; break; } }
        CHECK(second > 0 && vec_output_cbor[14] == 0xa7, "the second key found");
        for (unsigned e = 0; e < sizeof(elen); e++) {
            uint32_t len = n;
            memcpy(c, vec_output_cbor, n);
            c[14] = 0xa8;                               // One more entry in the first key's map
            cbor_insert(c, &len, second, extras[e], elen[e]);
            desc_wallet_t w2;
            if (desc_parse_cbor(c, len, &w2) != DESC_OK || memcmp(w2.keys[0].public_key, w.keys[0].public_key, 33) != 0) {
                printf("FAIL CBOR: unknown entry %u not skipped\n", e); failures++;
            }
        }
        {
            static const uint8_t bad[][6] = {
                {0x0A, 0x9A, 0x00, 0x01, 0x00, 0x00},   // an array of 65,536 items: cannot fit
                {0x0A, 0xBA, 0x7F, 0x00, 0x00, 0x00},   // a map of 2^31 entries
                {0x0A, 0x5A, 0x00, 0x01, 0x00, 0x00},   // 65,536 bytes
                {0x0A, 0x1C, 0, 0, 0, 0},               // a head of a reserved form
            };
            for (unsigned e = 0; e < 4; e++) {
                uint32_t len = n;
                memcpy(c, vec_output_cbor, n);
                c[14] = 0xa8;
                cbor_insert(c, &len, second, bad[e], 6);
                CHECK(desc_parse_cbor(c, len, &w) != DESC_OK, "an entry that cannot fit or a reserved head refused");
            }
        }
        // The policy and the byte after it, the key, the origin
        memcpy(c, vec_output_cbor, n);
        c[8] = 0x00; CHECK(desc_parse_cbor(c, n, &w) == DESC_ERR_THRESHOLD, "CBOR 0 of 3 refused");
        c[8] = 0x04; CHECK(desc_parse_cbor(c, n, &w) == DESC_ERR_THRESHOLD, "CBOR 4 of 3 refused");
        c[8] = 0x03; CHECK(desc_parse_cbor(c, n, &w) == DESC_OK && w.threshold == 3, "CBOR 3 of 3 read");
        memcpy(c, vec_output_cbor, n);
        c[n] = 0x00; CHECK(desc_parse_cbor(c, n + 1, &w) == DESC_ERR_FORMAT, "a byte after the CBOR refused");
        CHECK(desc_parse_cbor(c, n - 1, &w) != DESC_OK, "CBOR cut by one byte refused");
        memcpy(c, vec_output_cbor, n);
        c[20] = 0x04; CHECK(desc_parse_cbor(c, n, &w) == DESC_ERR_KEY, "CBOR key starting with 04 refused");
        memcpy(c, vec_output_cbor, n);
        c[4] = 0x98; CHECK(desc_parse_cbor(c, n, &w) != DESC_OK, "a script tag of no wallet refused");
        uint32_t org = 0;
        for (uint32_t i = 0; i < n; i++) { if (vec_output_cbor[i] == 0x88 && vec_output_cbor[i + 1] == 0x18 && vec_output_cbor[i + 2] == 0x30) { org = i; break; } }
        CHECK(org > 0, "the origin array found");
        memcpy(c, vec_output_cbor, n);
        c[org + 3] = 0x01; CHECK(desc_parse_cbor(c, n, &w) != DESC_OK, "a hardened flag that is not true or false refused");
        memcpy(c, vec_output_cbor, n);
        c[org] = 0x87; CHECK(desc_parse_cbor(c, n, &w) != DESC_OK, "an origin of an odd count refused");
        memcpy(c, vec_output_cbor, n);
        c[org + 3] = 0xf4;                               // 48 not hardened
        CHECK(desc_parse_cbor(c, n, &w) == DESC_OK && w.keys[0].origin[0] == 48, "an origin step not hardened read without its h");
    }

    // The vault copy: headers that are not one, and a key without its xpub data
    {
        uint8_t blob[DESC_PACK_MAX], bad[DESC_PACK_MAX];
        desc_wallet_t w2;
        CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "parse for desc_pack");
        uint32_t len = desc_pack(&w, blob);
        CHECK(len > 0 && desc_unpack(blob, len, &w2) && same_wallet(&w, &w2), "packed and unpacked");
        static const struct { int at; uint8_t v; } h[] = { {0, 0}, {0, 3}, {2, 0}, {2, 8}, {1, 0}, {1, 4}, {3, 0x10}, {3, 0x80} };
        for (unsigned i = 0; i < sizeof(h) / sizeof(h[0]); i++) {
            memcpy(bad, blob, len);
            bad[h[i].at] = h[i].v;
            if (desc_unpack(bad, len, &w2)) { printf("FAIL vault copy with byte %d = %u read\n", h[i].at, h[i].v); failures++; }
        }
        CHECK(!desc_unpack(blob, len - 1, &w2) && !desc_unpack(blob, len + 1, &w2), "a vault copy of the wrong length refused");
        w.keys[2].has_xpub_data = false;
        len = desc_pack(&w, blob);
        CHECK(len > 0 && desc_unpack(blob, len, &w2) && !w2.keys[2].has_xpub_data && w2.keys[0].has_xpub_data,
              "a key without its xpub data stays so");
        static char out[DESC_FORMAT_CAP];
        CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "parse again");
        w.keys[0].origin_len = 0;
        CHECK(desc_format(&w, out, sizeof(out), b58check) > 0 && strstr(out, "[73c5da0a]xpub") != NULL,
              "a fingerprint without origin steps written as [fingerprint]");
    }
    printf("mutation round 2: text, Coldcard, CBOR and vault copy refusals\n");
}


// Third round of the mutation tests (2026-12-15)
static int parse_file(const char *name, desc_wallet_t *w) {
    static char b[4000];
    FILE *f = fopen(name, "rb");
    if (!f) { printf("FAIL cannot open %s\n", name); failures++; return -1; }
    size_t n = fread(b, 1, sizeof(b), f);
    fclose(f);
    return desc_parse(b, (uint32_t)n, w);
}

static void test_mutation_round3(void) {
    static uint8_t c[1200];
    static char t[3000], out[DESC_FORMAT_CAP];
    uint32_t n = sizeof(vec_output_cbor), len;
    desc_wallet_t w;

    // Testnet Coldcard files: Vpub (native) and Upub (nested) keys make a testnet wallet
    CHECK(parse_file("MSTCOLD.TXT", &w) == DESC_OK && w.testnet && !w.nested, "Vpub Coldcard file: testnet native");
    CHECK(parse_file("MSTNCOLD.TXT", &w) == DESC_OK && w.testnet && w.nested, "Upub Coldcard file: testnet nested");

    // Coldcard: a damaged xpub, Zpub and Ypub mixed, 1 of 1, and the first line not Name:
    strcpy(t, cold_text);
    { char *k = strstr(t, "Zpub74Jru6"); k[20] = (k[20] == 'a') ? 'b' : 'a'; }
    CHECK(parse_n(t) == DESC_ERR_KEY, "a damaged xpub in a Coldcard file refused");
    strcpy(t, cold_text);
    {
        const char *y = strstr(msn_cold_text, "Ypub");
        char yk[130];
        size_t yn = strcspn(y, "\n");
        memcpy(yk, y, yn); yk[yn] = '\0';
        char *z = strstr(t, "Zpub75AzE");
        size_t zn = strcspn(z, "\n");
        memmove(z + yn, z + zn, strlen(z + zn) + 1);
        memcpy(z, yk, yn);
    }
    CHECK(parse_n(t) != DESC_OK, "a Ypub among Zpubs in a Coldcard file refused");
    {
        static const char one[] = "Name: one\nPolicy: 1 of 1\nFormat: P2WSH\n\nDerivation: m/48'/0'/0'/2'\n73C5DA0A: ";
        strcpy(t, one);
        const char *z = strstr(cold_text, "Zpub74Jru6");
        strncat(t, z, strcspn(z, "\n"));
        strcat(t, "\n");
        CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_OK && w.threshold == 1 && w.key_count == 1, "a Coldcard 1 of 1 read");
    }
    static const char *const firsts[] = {"Policy:", "Format:", "Derivation:", "73C5DA0A:"};
    for (int i = 0; i < 4; i++) {
        const char *from = strstr(cold_text, firsts[i]);
        if (i == 3) {                                            // A key line first: Policy and Format after it
            strcpy(t, "73C5DA0A: ");
            const char *z = strstr(cold_text, "Zpub74Jru6");
            strncat(t, z, strcspn(z, "\n"));
            strcat(t, "\n");
            CHECK(parse_n(t) != DESC_ERR_SCRIPT && parse_n(t) != DESC_ERR_CHECKSUM, "a file starting with a key line is read as a Coldcard file");
            continue;
        }
        strcpy(t, from);
        if (i == 0) { CHECK(parse_n(t) == DESC_OK, "a Coldcard file starting with Policy:"); }
        else { CHECK(parse_n(t) != DESC_ERR_SCRIPT, "a Coldcard file starting with Format: or Derivation: is read as one"); }
    }

    // CBOR: use-info network 1, coin type 1, network 2; a key without chain code; an origin
    // of 5 steps; a step of 2^31; an unknown key in the top map
    {
        uint32_t ui[3], k = 0;
        for (uint32_t i = 0; i + 4 < n && k < 3; i++) {
            if (vec_output_cbor[i] == 0xa2 && vec_output_cbor[i + 1] == 0x01 && vec_output_cbor[i + 2] == 0x00 &&
                vec_output_cbor[i + 3] == 0x02 && vec_output_cbor[i + 4] == 0x00) { ui[k++] = i; }
        }
        CHECK(k == 3, "the three use-info maps found");
        memcpy(c, vec_output_cbor, n);
        for (int i = 0; i < 3; i++) c[ui[i] + 4] = 0x01;
        CHECK(desc_parse_cbor(c, n, &w) == DESC_OK && w.testnet && w.keys[2].testnet, "use-info network 1: testnet");
        memcpy(c, vec_output_cbor, n); c[ui[0] + 2] = 0x01;
        CHECK(desc_parse_cbor(c, n, &w) == DESC_ERR_KEY, "use-info coin type 1 refused");
        memcpy(c, vec_output_cbor, n); c[ui[0] + 4] = 0x02;
        CHECK(desc_parse_cbor(c, n, &w) == DESC_ERR_KEY, "use-info network 2 refused");
        memcpy(c, vec_output_cbor, n); c[ui[0] + 3] = 0x03;  // Key 3 instead of 2: skipped
        CHECK(desc_parse_cbor(c, n, &w) == DESC_OK && !w.keys[0].testnet, "an unknown use-info key skipped");
        uint32_t cc = 0;
        for (uint32_t i = 0; i + 2 < n; i++) { if (vec_output_cbor[i] == 0x04 && vec_output_cbor[i + 1] == 0x58 && vec_output_cbor[i + 2] == 0x20) { cc = i; break; } }
        memcpy(c, vec_output_cbor, n); c[cc] = 0x0A;            // The chain code under an unknown key
        CHECK(desc_parse_cbor(c, n, &w) == DESC_ERR_KEY, "a key without chain code refused");
        uint32_t org = 0;
        for (uint32_t i = 0; i + 2 < n; i++) { if (vec_output_cbor[i] == 0x88 && vec_output_cbor[i + 1] == 0x18 && vec_output_cbor[i + 2] == 0x30) { org = i; break; } }
        len = n;
        memcpy(c, vec_output_cbor, n);
        c[org] = 0x8A;                                           // 10 items: one step more
        { static const uint8_t step[2] = {0x05, 0xf5}; cbor_insert(c, &len, org + 1 + 9, step, 2); }
        CHECK(desc_parse_cbor(c, len, &w) != DESC_OK, "an origin of 5 steps refused");
        len = n;
        memcpy(c, vec_output_cbor, n);
        { static const uint8_t big[5] = {0x1a, 0x80, 0x00, 0x00, 0x00}; c[org + 1] = 0x00; c[org + 2] = 0xF4;
          memmove(&c[org + 1], &c[org + 3], len - org - 3); len -= 2; cbor_insert(c, &len, org + 1, big, 5); }
        CHECK(desc_parse_cbor(c, len, &w) != DESC_OK, "an origin step of 2^31 refused");
        len = n;
        memcpy(c, vec_output_cbor, n);
        c[6] = 0xa3;                                             // The top map: one entry more, key 3
        { static const uint8_t e[2] = {0x03, 0x00}; cbor_insert(c, &len, n, e, 2); }
        CHECK(desc_parse_cbor(c, len, &w) == DESC_OK && w.key_count == 3, "an unknown key of the top map skipped");
    }

    // desc_format: seven keys written back; a fingerprint whose only byte is the last
    {
        static char line[4000];
        char keys[7][130];
        for (int i = 0; i < 7; i++) {
            uint8_t pub[33];
            memcpy(pub, vec_pub[i % 3], 33);
            pub[32] ^= (uint8_t)(i + 1);
            make_xkey(0x0488B21Eu, pub, keys[i]);
        }
        strcpy(line, "wsh(sortedmulti(2");
        for (int i = 0; i < 7; i++) { strcat(line, ",[73c5da0a/48h/0h/0h/2h]"); strcat(line, keys[i]); strcat(line, "/<0;1>/*"); }
        strcat(line, "))");
        CHECK(desc_parse(line, (uint32_t)strlen(line), &w) == DESC_OK && desc_format(&w, out, sizeof(out), b58check) > 0,
              "seven keys written back");
        CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "parse");
        w.keys[0].origin_len = 0;
        memset(w.keys[0].fingerprint, 0, 4);
        w.keys[0].fingerprint[3] = 0x01;
        CHECK(desc_format(&w, out, sizeof(out), b58check) > 0 && strstr(out, "[00000001]xpub") != NULL, "fingerprint 00000001 written");
        w.keys[0].fingerprint[3] = 0; w.keys[0].fingerprint[2] = 0x01;
        CHECK(desc_format(&w, out, sizeof(out), b58check) > 0 && strstr(out, "[00000100]xpub") != NULL, "fingerprint 00000100 written");
        w.keys[0].fingerprint[2] = 0; w.keys[0].fingerprint[1] = 0x01;
        CHECK(desc_format(&w, out, sizeof(out), b58check) > 0 && strstr(out, "[00010000]xpub") != NULL, "fingerprint 00010000 written");
    }
    // Round 4: a CBOR origin of 3 steps; an unknown use-info key with a value; Coldcard
    // files starting with Format: or Derivation:, and one of plain xpub keys
    {
        uint32_t org = 0;
        for (uint32_t i = 0; i + 2 < n; i++) { if (vec_output_cbor[i] == 0x88 && vec_output_cbor[i + 1] == 0x18 && vec_output_cbor[i + 2] == 0x30) { org = i; break; } }
        len = n;
        memcpy(c, vec_output_cbor, n);
        c[org] = 0x86;                                           // 6 items: three steps
        memmove(&c[org + 1 + 6], &c[org + 1 + 8], len - (org + 1 + 8)); len -= 2;
        CHECK(desc_parse_cbor(c, len, &w) == DESC_OK && w.keys[0].origin_len == 3, "a CBOR origin of three steps read");
        uint32_t ui = 0;
        for (uint32_t i = 0; i + 4 < n; i++) { if (vec_output_cbor[i] == 0xa2 && vec_output_cbor[i + 1] == 0x01 && vec_output_cbor[i + 2] == 0x00 && vec_output_cbor[i + 3] == 0x02) { ui = i; break; } }
        memcpy(c, vec_output_cbor, n);
        c[ui + 3] = 0x03; c[ui + 4] = 0x05;                      // Key 3 = 5: an unknown key, skipped
        CHECK(desc_parse_cbor(c, n, &w) == DESC_OK, "an unknown use-info key with a value skipped");
    }
    {
        const char *pol = strstr(cold_text, "Policy:"), *der = strstr(cold_text, "\nDerivation:") + 1;
        static char a2[3000];
        snprintf(a2, sizeof(a2), "Format: P2WSH\nPolicy: 2 of 3\n%s", der);
        CHECK(parse_n(a2) == DESC_OK, "a Coldcard file starting with Format: read");
        snprintf(a2, sizeof(a2), "%sPolicy: 2 of 3\nFormat: P2WSH\n", der);
        CHECK(parse_n(a2) == DESC_OK, "a Coldcard file starting with Derivation: read");
        (void)pol;
        char xk[3][130];
        for (int i = 0; i < 3; i++) make_xkey(0x0488B21Eu, vec_pub[i], xk[i]);
        snprintf(a2, sizeof(a2), "Name: x\nPolicy: 2 of 3\nFormat: P2WSH\n\nDerivation: m/48'/0'/0'/2'\n73C5DA0A: %s\n\n"
                 "Derivation: m/48'/0'/0'/2'\n010535A1: %s\n\nDerivation: m/48'/0'/0'/2'\nBDC140DE: %s\n", xk[0], xk[1], xk[2]);
        CHECK(parse_n(a2) == DESC_OK, "a Coldcard file of plain xpub keys read");
    }
    // Round 5: every byte of a child number, of an origin step and of a public
    // derivation index (the vectors had zeros in the middle bytes)
    {
        uint8_t raw[78] = {0}, cpub[33], ccc[32];
        raw[0] = 0x04; raw[1] = 0x88; raw[2] = 0xB2; raw[3] = 0x1E; raw[4] = 4;
        raw[9] = 0x81; raw[10] = 0x02; raw[11] = 0x03; raw[12] = 0x04;
        memcpy(&raw[13], vec_chain[0], 32); memcpy(&raw[45], vec_pub[0], 33);
        char xk[130];
        CHECK(b58check(raw, 78, xk, sizeof(xk)) > 0, "xpub with child 81020304");
        base_line(t);
        { char k0[130]; key_text(t, 0, k0); replace_once(t, k0, xk); }
        replace_once(t, "[73c5da0a/48h/0h/0h/2h]", "[73c5da0a/48h/0h/66051h/2h]");
        CHECK(desc_parse(t, (uint32_t)strlen(t), &w) == DESC_OK && w.keys[0].child == 0x81020304u &&
              w.keys[0].origin[2] == (0x80000000u | 66051u), "child number and origin step of every byte read");
        uint8_t blob[DESC_PACK_MAX];
        desc_wallet_t w2;
        uint32_t bl = desc_pack(&w, blob);
        CHECK(bl > 0 && desc_unpack(blob, bl, &w2) && same_wallet(&w, &w2) && w2.keys[0].child == 0x81020304u &&
              w2.keys[0].origin[2] == (0x80000000u | 66051u), "and kept by the vault copy");
        CHECK(psbt_public_ckd(vec_chain[0], vec_pub[0], 0x7F010203u, ccc, cpub) &&
              memcmp(cpub, ckd_index_pub, 33) == 0 && memcmp(ccc, ckd_index_chain, 32) == 0,
              "public derivation at index 0x7F010203 as the Python one");
    }
    printf("mutation round 3: testnet Coldcard files, Coldcard first lines, CBOR use-info, chain code, origins, top map, desc_format\n");
}

int main(void) {
    check_repeated_key_array();
    test_mutation_found();
    test_mutation_round2();
    test_mutation_round3();
    test_number_overflow();
    test_nested_multisig();
    test_strictness();
    test_single_sig_checksums();
    test_edges();
    desc_wallet_t w;
    uint8_t script[3 + 34 * DESC_MAX_KEYS];
    static const int abc[3] = {0, 1, 2}, cab[3] = {2, 0, 1};

    // Sparrow style file: comments, BIP389 descriptor first
    CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "descriptor file parses");
    CHECK(w.sorted && w.has_checksum, "sortedmulti with checksum");
    check_keys(&w, abc, "descriptor");
    uint32_t len = wallet_script(&w, VEC_CHANGE, VEC_INDEX, script);
    CHECK(len == sizeof(vec_script_sorted) && memcmp(script, vec_script_sorted, len) == 0, "sortedmulti change script");

    // Only the descriptor line, as in the static QR of Sparrow's PDF export
    {
        const char *line = strstr(desc_text, "wsh(");
        char one[1100];
        size_t n = 0;
        while (line != NULL && line[n] != '\0' && line[n] != '\n' && line[n] != '\r' && n < sizeof(one) - 1) {
            one[n] = line[n];
            n++;
        }
        one[n] = '\0';
        CHECK(line != NULL && desc_parse(one, (uint32_t)n, &w) == DESC_OK, "one line descriptor parses");
        CHECK(w.sorted && w.has_checksum, "one line: sortedmulti with checksum");
        check_keys(&w, abc, "one line");
    }

    // multi(): keys in the given order
    CHECK(desc_parse(desc_multi, (uint32_t)strlen(desc_multi), &w) == DESC_OK, "multi parses");
    CHECK(!w.sorted, "multi is not sorted");
    check_keys(&w, cab, "multi");
    len = wallet_script(&w, VEC_CHANGE, VEC_INDEX, script);
    CHECK(len == sizeof(vec_script_multi) && memcmp(script, vec_script_multi, len) == 0, "multi change script");

    // Coldcard file with Zpub keys
    CHECK(desc_parse(cold_text, (uint32_t)strlen(cold_text), &w) == DESC_OK, "coldcard file parses");
    CHECK(w.sorted && !w.has_checksum, "coldcard is sortedmulti, no checksum");
    check_keys(&w, abc, "coldcard");
    len = wallet_script(&w, VEC_CHANGE, VEC_INDEX, script);
    CHECK(len == sizeof(vec_script_sorted) && memcmp(script, vec_script_sorted, len) == 0, "coldcard change script");

    // Refusals, each with its reason; the wallet is left empty
    for (size_t i = 0; i < sizeof(desc_neg) / sizeof(desc_neg[0]); i++) {
        char what[64];
        desc_result_t r = desc_parse(desc_neg[i].text, (uint32_t)strlen(desc_neg[i].text), &w);
        snprintf(what, sizeof(what), "negative case %u: got %d (%s)", (unsigned)i, r, desc_error_text(r));
        CHECK(r == desc_neg[i].expected, what);
        CHECK(w.key_count == 0, "wallet cleared on error");
    }

    // Testnet: the same keys as tpubs give a testnet wallet; the flag survives the vault copy
    {
        uint8_t blob[DESC_PACK_MAX];
        desc_wallet_t w2;
        CHECK(desc_parse(desc_testnet, (uint32_t)strlen(desc_testnet), &w) == DESC_OK && w.testnet, "tpub descriptor parses");
        check_keys(&w, abc, "testnet descriptor");
        CHECK(w.keys[0].origin[1] == 0x80000001u, "testnet origin 48h/1h");
        uint32_t n = desc_pack(&w, blob);
        CHECK(desc_unpack(blob, n, &w2) && w2.testnet && w2.keys[2].testnet, "testnet flag unpacked");
        CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK && !w.testnet, "xpub descriptor is mainnet");
    }

    test_export();
    test_crypto_output();
    test_cbor_children();

    // Vault copy: pack, unpack, same keys and scripts; strict refusals
    {
        uint8_t blob[DESC_PACK_MAX + 1];
        desc_wallet_t w2;
        CHECK(desc_parse(desc_text, (uint32_t)strlen(desc_text), &w) == DESC_OK, "descriptor for pack");
        uint32_t n = desc_pack(&w, blob);
        CHECK(n == DESC_PACK_LEN(3), "pack length 4 + 86 per key");
        CHECK(desc_unpack(blob, n, &w2), "unpack");
        check_keys(&w2, abc, "unpacked");
        CHECK(w2.sorted && w2.has_checksum, "unpacked flags");
        for (int i = 0; i < 3; i++) {
            CHECK(memcmp(w2.keys[i].origin, w.keys[i].origin, sizeof(w.keys[i].origin)) == 0, "unpacked origin");
        }
        len = wallet_script(&w2, VEC_CHANGE, VEC_INDEX, script);
        CHECK(len == sizeof(vec_script_sorted) && memcmp(script, vec_script_sorted, len) == 0, "unpacked change script");
        CHECK(DESC_PACK_LEN(4) <= 450 && DESC_PACK_LEN(5) > 450 && DESC_PACK_MAX <= 450 + 452, "4 keys fit one vault record, 7 fit two");

        CHECK(!desc_unpack(blob, n - 1, &w2) && w2.key_count == 0, "truncated refused, cleared");
        CHECK(!desc_unpack(blob, n + 1, &w2), "too long refused");
        blob[0] = 3;
        CHECK(!desc_unpack(blob, n, &w2), "other format refused");
        blob[0] = 1;
        CHECK(!desc_unpack(blob, n, &w2), "format 1 with the length of format 2 refused");
        blob[0] = 2; blob[1] = 0;
        CHECK(!desc_unpack(blob, n, &w2), "threshold 0 refused");
        blob[1] = 4;
        CHECK(!desc_unpack(blob, n, &w2), "threshold above keys refused");
        blob[1] = 2; blob[3] = 16;
        CHECK(!desc_unpack(blob, n, &w2), "unknown flag refused");
        blob[3] = 3; blob[DESC_PACK_HEADER + 4 + 1 + 16 + 32] = 0x04;
        CHECK(!desc_unpack(blob, n, &w2), "uncompressed key refused");
    }

    // Hardened public derivation is impossible
    uint8_t chain[32], key[33];
    CHECK(!psbt_public_ckd(vec_chain[0], vec_pub[0], 0x80000000u, chain, key), "hardened index refused");

    if (failures == 0) printf("test_descriptor: all tests passed\n");
    return failures != 0;
}
