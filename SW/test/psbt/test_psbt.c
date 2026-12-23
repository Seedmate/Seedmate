// Requirements (SRS): SR-SIG-001, SR-SIG-002
// Host-side tests for psbt.c and fountain_assemble_message(). Not part of the firmware.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "psbt.h"
#include "fountain.h"
#include "test_vectors.h"

static int failures = 0;
static const uint8_t P2WPKH_SCRIPT[22] = {0x00, 0x14, 0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54,
                                         0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6};
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void check_address(const uint8_t *script, uint32_t len, const char *expected) {
    char addr[PSBT_ADDRESS_MAX_LEN];
    CHECK(psbt_segwit_address(script, len, "bc", addr, sizeof(addr)));
    if (strcmp(addr, expected) != 0) {
        printf("FAIL address: got %s expected %s\n", addr, expected);
        failures++;
    }
}

static void check_btc(uint64_t sats, const char *expected) {
    char s[PSBT_BTC_STR_LEN];
    psbt_format_btc(sats, s);
    if (strcmp(s, expected) != 0) {
        printf("FAIL btc(%llu): got %s expected %s\n", (unsigned long long)sats, s, expected);
        failures++;
    }
}

static void test_v1(const uint8_t *data, uint32_t len) {
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    uint64_t sum_in, sum_out, fee;
    char txid[65];

    CHECK(psbt_parse(data, len, &p) == PSBT_OK);
    CHECK(p.tx_version == 2 && p.locktime == 850000);
    CHECK(p.input_count == 2 && p.output_count == 2);

    CHECK(psbt_get_input(&p, 0, &in));
    CHECK(in.prev_vout == 1 && in.sequence == 0xfffffffd);
    CHECK(in.has_amount && in.amount_from_witness && in.amount == 100000);
    CHECK(psbt_script_type(in.script, in.script_len) == PSBT_SCRIPT_P2WPKH);
    psbt_format_txid(in.prev_txid, txid);
    CHECK(strcmp(txid, expected_txid_v1_in0) == 0);

    CHECK(psbt_get_input(&p, 1, &in));
    CHECK(in.has_amount && in.amount == 50000);
    CHECK(psbt_script_type(in.script, in.script_len) == PSBT_SCRIPT_P2WSH);
    check_address(in.script, in.script_len, "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3");
    CHECK(!psbt_get_input(&p, 2, &in));

    CHECK(psbt_get_output(&p, 0, &out));
    CHECK(out.amount == 120000);
    check_address(out.script, out.script_len, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    CHECK(psbt_get_output(&p, 1, &out));
    CHECK(out.amount == 29000 && psbt_script_type(out.script, out.script_len) == PSBT_SCRIPT_P2TR);
    check_address(out.script, out.script_len, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
    CHECK(!psbt_get_output(&p, 2, &out));

    CHECK(psbt_get_totals(&p, &sum_in, &sum_out));
    CHECK(sum_in == 150000 && sum_out == 149000);
    CHECK(psbt_get_fee(&p, &fee) && fee == 1000);
}

static void test_fountain_assemble(void) {
    // Pure frames (seq 1..total) carry fragment seq-1 directly
    uint8_t msg[700];
    const uint32_t frag = 250, total = 3;
    for (uint32_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 7 + 3);

    fountain_init();
    bool done = false;
    for (uint32_t seq = 1; seq <= total; seq++) {
        uint8_t part[250] = {0};
        uint32_t ofs = (seq - 1) * frag;
        uint32_t n = (sizeof(msg) - ofs < frag) ? sizeof(msg) - ofs : frag;
        memcpy(part, &msg[ofs], n);      // Last fragment is zero padded
        done = fountain_process_frame(seq, total, sizeof(msg), 0x12345678, part, frag);
    }
    CHECK(done);
    uint8_t *joined = fountain_assemble_message(sizeof(msg));
    CHECK(joined != NULL && memcmp(joined, msg, sizeof(msg)) == 0);
    CHECK(fountain_get_part(0) == NULL);                       // Parts invalidated
    CHECK(fountain_assemble_message(total * frag + 1) == NULL); // Longer than the parts
}

static void check_path(const psbt_keypath_t *kp, const char *expected) {
    char s[PSBT_PATH_STR_LEN];
    psbt_format_path(kp, s);
    if (strcmp(s, expected) != 0) {
        printf("FAIL path: got %s expected %s\n", s, expected);
        failures++;
    }
}

// Derivations, sighash, partial sigs, finalized inputs, multisig, RBF
// Duplicate outpoints, nLockTime that binds and BIP68 relative locks, on a
// copy of v4 (three inputs) with its tx bytes changed in place (AI audit of
// 2026-12-20, F-008 and F-002)
static void test_locks_and_duplicates(void) {
    static uint8_t b[sizeof(v4)];
    psbt_t p;
    uint32_t value = 0;
    bool time = false;
    memcpy(b, v4, sizeof(v4));
    CHECK(psbt_parse(b, sizeof(b), &p) == PSBT_OK && p.input_count == 3);
    uint8_t *ins = b + p.tx_inputs_ofs;             // 41 bytes per input
    CHECK(!psbt_has_duplicate_input(&p));
    memcpy(ins + 82, ins, 36);                      // Input 2 spends what input 0 spends
    CHECK(psbt_has_duplicate_input(&p));
    memcpy(b, v4, sizeof(v4));
    memcpy(ins + 41, ins, 36);                      // Another vout of the same tx is no duplicate
    ins[41 + 32] ^= 1u;
    CHECK(!psbt_has_duplicate_input(&p));
    memcpy(b, v4, sizeof(v4));

    // nLockTime 850000 binds while some sequence is not final
    CHECK(psbt_locktime_active(&p));
    for (int i = 0; i < 3; i++) { memset(ins + 41 * i + 37, 0xFF, 4); }
    CHECK(!psbt_locktime_active(&p) && !psbt_relative_lock(&p, &value, &time));
    // BIP68: version 2, bit 31 clear, 144 blocks; then 10 units of 512 s
    p.tx_version = 2;                               // As parsed: the field is what the checks read
    ins[41 + 37] = 144; ins[41 + 38] = 0; ins[41 + 39] = 0; ins[41 + 40] = 0;
    CHECK(psbt_relative_lock(&p, &value, &time) && value == 144 && !time);
    ins[41 + 37] = 10; ins[41 + 39] = 0x40;
    CHECK(psbt_relative_lock(&p, &value, &time) && value == 10 && time);
    ins[41 + 40] = 0x80;                            // Bit 31 set: no lock
    CHECK(!psbt_relative_lock(&p, &value, &time));
    ins[41 + 40] = 0; ins[41 + 37] = 0; ins[41 + 39] = 0;  // A value of 0: no lock
    CHECK(!psbt_relative_lock(&p, &value, &time));
    ins[41 + 37] = 144; p.tx_version = 1;           // Version 1: BIP68 does not apply
    CHECK(!psbt_relative_lock(&p, &value, &time));
    // The longest of several counts, in any order, a block as 600 s (audit
    // of 2026-12-22, OP-01)
    p.tx_version = 2;
    static const struct { uint32_t seq[3], value; bool time; } locks[] = {
        { { 1, 65535, 0xFFFFFFFFu }, 65535, false },
        { { 65535, 1, 2 }, 65535, false },
        { { 0xFFFFFFFDu, 7, 0 }, 7, false },
        { { 0x00400000u | 200, 100, 1 }, 200, true },       // 102,400 s against 60,000 s
        { { 100, 0x00400000u | 200, 1 }, 200, true },
        { { 0x00400000u | 117, 100, 1 }, 100, false },      // 59,904 s against 60,000 s
        { { 100, 0x00400000u | 118, 1 }, 118, true },       // 60,416 s
        { { 0x00400000u | 65535, 65535, 1 }, 65535, false },
        { { 1, 1, 1 }, 1, false },
    };
    for (size_t k = 0; k < sizeof(locks) / sizeof(locks[0]); k++) {
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 4; j++) { ins[41 * i + 37 + j] = (uint8_t)(locks[k].seq[i] >> (8 * j)); }
        }
        value = 0;
        CHECK(psbt_relative_lock(&p, &value, &time) && value == locks[k].value && time == locks[k].time);
    }
}

static void test_metadata(void) {
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    psbt_keypath_t kp;
    uint8_t m = 0, n = 0;
    char fp[9];

    CHECK(psbt_parse(v4, sizeof(v4), &p) == PSBT_OK);
    CHECK(psbt_signals_rbf(&p));
    CHECK(p.locktime == 850000);

    // Global xpub
    CHECK(psbt_global_xpub(&p, 0, &kp) && kp.key_len == 78 && kp.fingerprint == 0x73C5DA0A);
    check_path(&kp, "m/84'/0'/0'");
    CHECK(!psbt_global_xpub(&p, 1, &kp));

    // Input 0: own single-sig key, explicit SIGHASH_ALL
    CHECK(psbt_get_input(&p, 0, &in));
    CHECK(in.keypath_count == 1 && in.has_sighash && in.sighash == PSBT_SIGHASH_ALL);
    CHECK(!in.finalized && in.partial_sig_count == 0 && in.witness_script == NULL);
    CHECK(psbt_input_keypath(&p, 0, 0, &kp) && kp.key_len == 33 && kp.key[0] == 0x03 && kp.key[1] == 0x30);
    CHECK(kp.fingerprint == 0x73C5DA0A && kp.path_len == 5);
    CHECK(psbt_path_element(&kp, 0) == (84 | PSBT_HARDENED) && psbt_path_element(&kp, 3) == 0);
    check_path(&kp, "m/84'/0'/0'/0/0");
    CHECK(!psbt_input_keypath(&p, 0, 1, &kp));

    // Input 1: 2-of-3 multisig, one signature, non-default sighash
    CHECK(psbt_get_input(&p, 1, &in));
    CHECK(in.keypath_count == 3 && in.partial_sig_count == 1);
    CHECK(in.has_sighash && strcmp(psbt_sighash_name(in.sighash), "NONE|ACP") == 0);
    CHECK(psbt_multisig_info(in.witness_script, in.witness_script_len, &m, &n) && m == 2 && n == 3);
    CHECK(psbt_input_keypath(&p, 1, 2, &kp) && kp.fingerprint == 0x22222222);
    check_path(&kp, "m/48'/0'/0'/2'/0/0");
    CHECK(!psbt_input_keypath(&p, 1, 3, &kp));

    // Input 2: already finalized, no derivations
    CHECK(psbt_get_input(&p, 2, &in));
    CHECK(in.finalized && in.keypath_count == 0 && !in.has_sighash);
    CHECK(!psbt_input_keypath(&p, 2, 0, &kp));

    // Outputs: external, own change, multisig change
    CHECK(psbt_get_output(&p, 0, &out) && out.keypath_count == 0 && out.witness_script == NULL);
    CHECK(psbt_get_output(&p, 1, &out) && out.keypath_count == 1);
    CHECK(psbt_output_keypath(&p, 1, 0, &kp) && kp.fingerprint == 0x73C5DA0A && kp.key[1] == 0x02);
    check_path(&kp, "m/84'/0'/0'/1/0");
    CHECK(psbt_get_output(&p, 2, &out) && out.keypath_count == 3);
    CHECK(psbt_multisig_info(out.witness_script, out.witness_script_len, &m, &n) && m == 2 && n == 3);
    CHECK(psbt_output_keypath(&p, 2, 1, &kp) && kp.fingerprint == 0x11111111);
    check_path(&kp, "m/48'/0'/0'/2'/1/0");

    // Amounts still add up with all the extra fields: 130000 in, 120000 out
    uint64_t fee;
    CHECK(psbt_get_fee(&p, &fee) && fee == 10000);

    // The device test PSBT parses and carries the expected derivations
    CHECK(psbt_parse(abandon, sizeof(abandon), &p) == PSBT_OK);
    CHECK(psbt_input_keypath(&p, 0, 0, &kp) && kp.fingerprint == 0x73C5DA0A);
    CHECK(psbt_output_keypath(&p, 1, 0, &kp));
    check_path(&kp, "m/84'/0'/0'/1/0");

    // RBF: v1 uses 0xFFFFFFFD, v2 uses final sequences
    CHECK(psbt_parse(v1, sizeof(v1), &p) == PSBT_OK && psbt_signals_rbf(&p));
    CHECK(psbt_parse(v2, sizeof(v2), &p) == PSBT_OK && !psbt_signals_rbf(&p));

    // Helpers
    psbt_format_fingerprint(0x73C5DA0A, fp);
    CHECK(strcmp(fp, "73C5DA0A") == 0);
    CHECK(strcmp(psbt_sighash_name(PSBT_SIGHASH_ALL), "ALL") == 0);
    CHECK(strcmp(psbt_sighash_name(0x42), "UNKNOWN") == 0);
    CHECK(!psbt_multisig_info(P2WPKH_SCRIPT, sizeof(P2WPKH_SCRIPT), &m, &n));

    // A path too long for the buffer is cut with "..."
    uint8_t long_path[4 * 12];
    memset(long_path, 0xFF, sizeof(long_path));
    psbt_keypath_t big = { NULL, 0, 0, long_path, 12, 0 };
    char s[PSBT_PATH_STR_LEN];
    psbt_format_path(&big, s);
    CHECK(strlen(s) < PSBT_PATH_STR_LEN && strcmp(s + strlen(s) - 3, "...") == 0);
}

// Decodes text in chunks of 'step' chars; returns the decoded length or -1
static int32_t b64_decode(const char *text, uint32_t step, uint8_t *out, uint32_t out_size) {
    psbt_base64_t b;
    uint32_t len = 0, total = (uint32_t)strlen(text);
    psbt_base64_init(&b);
    for (uint32_t i = 0; i < total; i += step) {
        uint32_t n = (total - i < step) ? total - i : step;
        if (!psbt_base64_feed(&b, &text[i], n, out, out_size, &len)) return -1;
    }
    return psbt_base64_finish(&b) ? (int32_t)len : -1;
}

static void test_base64(void) {
    uint8_t out[600];
    psbt_t p;

    // Line-wrapped text, any chunking, decodes to the binary PSBT
    for (uint32_t step = 1; step <= 70; step += 3) {
        CHECK(b64_decode(abandon_b64, step, out, sizeof(out)) == (int32_t)sizeof(abandon));
        CHECK(memcmp(out, abandon, sizeof(abandon)) == 0);
    }
    CHECK(psbt_parse(out, sizeof(abandon), &p) == PSBT_OK);

    // Padding variants
    CHECK(b64_decode("TWE=", 4, out, sizeof(out)) == 2 && out[0] == 'M' && out[1] == 'a');
    CHECK(b64_decode("TQ==", 4, out, sizeof(out)) == 1 && out[0] == 'M');
    CHECK(b64_decode("TWFu", 2, out, sizeof(out)) == 3 && memcmp(out, "Man", 3) == 0);

    // Errors: bad char, incomplete group, data after padding, overflow
    CHECK(b64_decode("TW-u", 4, out, sizeof(out)) == -1);
    CHECK(b64_decode("TWF", 4, out, sizeof(out)) == -1);
    CHECK(b64_decode("TQ==TWFu", 4, out, sizeof(out)) == -1);
    CHECK(b64_decode("TWFuTWFu", 8, out, 5) == -1);
    CHECK(b64_decode("TWFuTWFu", 8, out, 6) == 6);
    // Audit IND-L2: padding only as the 3rd / 4th character, and no bits set
    // after the last byte
    CHECK(b64_decode("====", 4, out, sizeof(out)) == -1);
    CHECK(b64_decode("T===", 4, out, sizeof(out)) == -1);
    CHECK(b64_decode("TWFu====", 4, out, sizeof(out)) == -1);
    CHECK(b64_decode("TR==", 4, out, sizeof(out)) == -1);      // 'R' leaves bits set: not canonical
    CHECK(b64_decode("TWF=", 4, out, sizeof(out)) == -1);
}

// Audit IND-M9: nothing after the last map, SIGHASH_TYPE of 4 bytes only, and
// a signature never added as a 65th entry of an input map
static void test_strict(void) {
    static uint8_t buf[sizeof(v1) + 1200];
    psbt_t p;
    uint32_t len = sizeof(v1);

    memcpy(buf, v1, len);
    buf[len] = 0x00;
    CHECK(psbt_parse(buf, len + 1, &p) == PSBT_ERR_FORMAT);         // A byte after the last map
    CHECK(psbt_parse(buf, len, &p) == PSBT_OK);

    static const uint8_t three[3] = {1, 0, 0};
    uint32_t n = psbt_add_input_field(buf, sizeof(buf), &p, 0, 0x03, NULL, 0, three, 3);
    CHECK(n > 0 && psbt_parse(buf, n, &p) == PSBT_ERR_FORMAT);      // SIGHASH_TYPE of 3 bytes

    memcpy(buf, v1, len);
    CHECK(psbt_parse(buf, len, &p) == PSBT_OK);
    uint32_t start = psbt_input_field_count(&p, 0);
    CHECK(start > 0 && start < PSBT_MAP_MAX_ENTRIES);
    for (uint8_t i = 0; psbt_input_field_count(&p, 0) < PSBT_MAP_MAX_ENTRIES; i++) {
        uint8_t key[2] = {0x00, i};                                 // Proprietary entries, each its own key
        uint8_t val[1] = {i};
        uint32_t m = psbt_add_input_field(buf, sizeof(buf), &p, 0, 0xFC, key, 2, val, 1);
        if (m == 0 || psbt_parse(buf, m, &p) != PSBT_OK) { CHECK(0); break; }
        len = m;
    }
    CHECK(psbt_input_field_count(&p, 0) == PSBT_MAP_MAX_ENTRIES);
    uint8_t sig[71] = {0x30};
    uint8_t pub[33] = {0x02};
    CHECK(psbt_add_partial_sig(buf, sizeof(buf), &p, 0, pub, 33, sig, 71) == 0);  // A 65th entry: refused
    CHECK(psbt_parse(buf, len, &p) == PSBT_OK);
}

// Decision coverage of psbt.c (2026-12-12): the edges a PSBT from a wallet
// rarely has, each with the answer it must give
static void replace8(uint8_t *buf, uint32_t len, uint64_t from, uint64_t to) {
    for (uint32_t i = 0; i + 8 <= len; i++) {
        uint64_t v = 0;
        for (int k = 7; k >= 0; k--) v = (v << 8) | buf[i + k];
        if (v == from) {
            for (int k = 0; k < 8; k++) buf[i + k] = (uint8_t)(to >> (8 * k));
            return;
        }
    }
    printf("FAIL replace8: %llu not found\n", (unsigned long long)from);
    failures++;
}

static void test_edges(void) {
    static uint8_t buf[400];
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    uint64_t a, b;
    uint8_t m, n;
    char addr[PSBT_ADDRESS_MAX_LEN];

    // Arguments a caller never passes: no PSBT, an index past the end
    CHECK(!psbt_get_input(NULL, 0, &in));
    CHECK(psbt_parse(v1, sizeof(v1), &p) == PSBT_OK);
    CHECK(!psbt_get_input(&p, 9, &in) && !psbt_get_output(&p, 9, &out));
    CHECK(!psbt_get_output(NULL, 0, &out));
    CHECK(!psbt_input_has_sig_from(NULL, 0, buf, 33) && !psbt_input_has_sig_from(&p, 9, buf, 33));
    // Amounts over the 21 million BTC limit: an input, an output, outputs that together pass it
    memcpy(buf, v1, sizeof(v1));
    replace8(buf, sizeof(v1), 100000, 2100000000000001ULL);
    CHECK(psbt_parse(buf, sizeof(v1), &p) == PSBT_OK && !psbt_get_totals(&p, &a, &b));
    memcpy(buf, v1, sizeof(v1));
    replace8(buf, sizeof(v1), 120000, 2100000000000001ULL);
    CHECK(psbt_parse(buf, sizeof(v1), &p) == PSBT_OK && !psbt_get_totals(&p, &a, &b));
    memcpy(buf, v1, sizeof(v1));
    replace8(buf, sizeof(v1), 120000, 1500000000000000ULL);
    replace8(buf, sizeof(v1), 29000, 1500000000000000ULL);
    CHECK(psbt_parse(buf, sizeof(v1), &p) == PSBT_OK && !psbt_get_totals(&p, &a, &b));
    CHECK(psbt_parse(v1, sizeof(v1), &p) == PSBT_OK && psbt_get_totals(&p, NULL, NULL));
    // Scripts one byte off each standard form: not taken as that type
    {
        uint8_t s[34];
        static const uint8_t pkh[25] = {0x76, 0xA9, 0x14, [23] = 0x88, 0xAC};
        static const uint8_t sh[23] = {0xA9, 0x14, [22] = 0x87};
        static const int pkh_at[] = {0, 1, 2, 23, 24}, sh_at[] = {0, 1, 22};
        for (int i = 0; i < 5; i++) {
            memcpy(s, pkh, 25);
            s[pkh_at[i]] ^= 1;
            CHECK(psbt_script_type(s, 25) == PSBT_SCRIPT_UNKNOWN);
        }
        for (int i = 0; i < 3; i++) {
            memcpy(s, sh, 23);
            s[sh_at[i]] ^= 1;
            CHECK(psbt_script_type(s, 23) == PSBT_SCRIPT_UNKNOWN);
        }
        memset(s, 0, 34);
        s[1] = 0x20;
        CHECK(psbt_script_type(s, 34) == PSBT_SCRIPT_P2WSH);
        s[0] = 0x01;
        CHECK(psbt_script_type(s, 34) == PSBT_SCRIPT_UNKNOWN);
        s[0] = 0x00;
        s[1] = 0x21;
        CHECK(psbt_script_type(s, 34) == PSBT_SCRIPT_UNKNOWN);
        CHECK(psbt_script_type(NULL, 0) == PSBT_SCRIPT_UNKNOWN && psbt_script_type(s, 0) == PSBT_SCRIPT_UNKNOWN);
    }
    // Every name of a script type and of a sighash type
    CHECK(strcmp(psbt_script_type_name(PSBT_SCRIPT_P2PKH), "P2PKH") == 0 && strcmp(psbt_script_type_name(PSBT_SCRIPT_P2SH), "P2SH") == 0);
    CHECK(strcmp(psbt_script_type_name(PSBT_SCRIPT_P2WPKH), "P2WPKH") == 0 && strcmp(psbt_script_type_name(PSBT_SCRIPT_P2WSH), "P2WSH") == 0);
    CHECK(strcmp(psbt_script_type_name(PSBT_SCRIPT_P2TR), "P2TR") == 0 && strcmp(psbt_script_type_name(PSBT_SCRIPT_OP_RETURN), "OP_RETURN") == 0);
    CHECK(strcmp(psbt_script_type_name(PSBT_SCRIPT_UNKNOWN), "UNKNOWN") == 0);
    CHECK(strcmp(psbt_sighash_name(PSBT_SIGHASH_DEFAULT), "DEFAULT") == 0 && strcmp(psbt_sighash_name(PSBT_SIGHASH_NONE), "NONE") == 0);
    CHECK(strcmp(psbt_sighash_name(PSBT_SIGHASH_SINGLE), "SINGLE") == 0);
    CHECK(strcmp(psbt_sighash_name(PSBT_SIGHASH_ALL | PSBT_SIGHASH_ANYONECANPAY), "ALL|ACP") == 0);
    CHECK(strcmp(psbt_sighash_name(PSBT_SIGHASH_NONE | PSBT_SIGHASH_ANYONECANPAY), "NONE|ACP") == 0);
    CHECK(strcmp(psbt_sighash_name(PSBT_SIGHASH_SINGLE | PSBT_SIGHASH_ANYONECANPAY), "SINGLE|ACP") == 0);
    CHECK(strcmp(psbt_sighash_name(0x42), "UNKNOWN") == 0);
    // An address buffer too small
    CHECK(!psbt_segwit_address(P2WPKH_SCRIPT, sizeof(P2WPKH_SCRIPT), "bc", addr, 10));
    // Multisig scripts that are not quite one
    {
        uint8_t s[3 + 34 * 2];
        s[0] = 0x51;                                    // 1 of 2
        for (int i = 0; i < 2; i++) {
            s[1 + 34 * i] = 0x21;
            s[2 + 34 * i] = 0x02;
            memset(&s[3 + 34 * i], 0x11 * (i + 1), 32);
        }
        s[69] = 0x52;
        s[70] = 0xAE;
        CHECK(psbt_multisig_info(s, sizeof(s), &m, &n) && m == 1 && n == 2);
        CHECK(psbt_multisig_has_key(s, sizeof(s), &s[36]) && !psbt_multisig_has_key(s, sizeof(s), P2WPKH_SCRIPT));
        CHECK(!psbt_multisig_info(NULL, 71, &m, &n) && !psbt_multisig_info(s, 2, &m, &n));
        s[0] = 0x50; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));          // OP_0 is no count
        s[0] = 0x61; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));
        s[0] = 0x53; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));          // 3 of 2
        s[0] = 0x51;
        s[69] = 0x50; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));
        s[69] = 0x61; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));
        s[69] = 0x52;
        s[70] = 0xAD; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));         // Not OP_CHECKMULTISIG
        s[70] = 0xAE;
        CHECK(!psbt_multisig_info(s, sizeof(s) - 1, &m, &n));                  // Length does not match
        s[35] = 0x20; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));        // A push that is not 33 bytes
        s[35] = 0x21;
        s[36] = 0x04; CHECK(!psbt_multisig_info(s, sizeof(s), &m, &n));        // Not a compressed key
        CHECK(!psbt_multisig_has_key(s, sizeof(s), &s[2]));
    }
    // Base64 that stops with bits left over, or after a group of 2 or 3
    {
        psbt_base64_t b64;
        uint32_t got = 0;
        psbt_base64_init(&b64);
        CHECK(psbt_base64_feed(&b64, "cHM", 3, buf, sizeof(buf), &got) && !psbt_base64_finish(&b64));
        psbt_base64_init(&b64);
        got = 0;
        CHECK(psbt_base64_feed(&b64, "cB==", 4, buf, sizeof(buf), &got) && !psbt_base64_finish(&b64));    // Bits left that are not zero
        psbt_base64_init(&b64);
        got = 0;
        CHECK(!psbt_base64_feed(&b64, "cHNidA==", 8, buf, 2, &got));                                 // Does not fit
    }
}

int main(void) {
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    uint64_t fee, sum_in, sum_out;

    test_v1(v1, sizeof(v1));
    test_v1(v1_cbor, sizeof(v1_cbor));
    test_strict();
    test_edges();
    test_locks_and_duplicates();

    // NON_WITNESS_UTXO input, legacy outputs and OP_RETURN
    CHECK(psbt_parse(v2, sizeof(v2), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in));
    CHECK(in.has_amount && !in.amount_from_witness && in.amount == 777777 && in.prev_vout == 2);
    CHECK(psbt_get_fee(&p, &fee) && fee == 7777);
    CHECK(psbt_get_output(&p, 0, &out) && psbt_script_type(out.script, out.script_len) == PSBT_SCRIPT_P2PKH);
    CHECK(psbt_get_output(&p, 1, &out) && psbt_script_type(out.script, out.script_len) == PSBT_SCRIPT_P2SH);
    CHECK(psbt_get_output(&p, 2, &out) && psbt_script_type(out.script, out.script_len) == PSBT_SCRIPT_OP_RETURN);
    {
        char addr[PSBT_ADDRESS_MAX_LEN];
        CHECK(!psbt_segwit_address(out.script, out.script_len, "bc", addr, sizeof(addr)));
    }

    // No UTXO data: fee unknown, totals reported as incomplete
    CHECK(psbt_parse(v3, sizeof(v3), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && !in.has_amount);
    CHECK(!psbt_get_totals(&p, &sum_in, &sum_out) && sum_out == 770000);
    CHECK(!psbt_get_fee(&p, &fee));

    // Error cases
    CHECK(psbt_parse(bad_magic, sizeof(bad_magic), &p) == PSBT_ERR_MAGIC);
    CHECK(psbt_parse(truncated, sizeof(truncated), &p) == PSBT_ERR_TRUNCATED);
    CHECK(psbt_parse(v2_global, sizeof(v2_global), &p) == PSBT_ERR_UNSUPPORTED);
    CHECK(psbt_parse(script_sig, sizeof(script_sig), &p) == PSBT_ERR_FORMAT);
    CHECK(psbt_parse(missing_maps, sizeof(missing_maps), &p) == PSBT_ERR_TRUNCATED);
    CHECK(psbt_parse(NULL, 0, &p) == PSBT_ERR_MAGIC);
    for (uint32_t cut = 0; cut < sizeof(v1); cut++) {   // Every truncation must fail cleanly
        CHECK(psbt_parse(v1, cut, &p) != PSBT_OK);
    }

    // BTC formatting
    check_btc(0, "0.00000000");
    check_btc(1, "0.00000001");
    check_btc(123456789, "1.23456789");
    check_btc(2100000000000000ULL, "21000000.00000000");
    check_btc(UINT64_MAX, "184467440737.09551615");

    test_fountain_assemble();
    test_metadata();
    test_base64();

    printf(failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
