// Requirements (SRS): SR-SIG-005, SR-SIG-010, SR-SIG-014, SR-IF-002
// Host-side tests for psbt_sign.c and psbt_add_partial_sig(). Not part of the
// firmware. The firmware signing code must produce exactly the PSBT that the
// independent Python signer (sign_abandon.py) produced.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "psbt.h"
#include "psbt_sign.h"
#include "test_vectors.h"
#include "ur_test_psbt.h"
#include "nested_vectors.h"
#include "high_r_vectors.h"
#include "descriptor.h"
#include "ms_nested_vectors.h"
#include "taproot_vectors.h"
#include "legacy_vectors.h"
#include "sha256.h"
#include "crypto/ripemd160.h"

static int failures = 0;

// Public key of m/84h/0h/0h/0/0 for "abandon x11 about" (BIP84 test vector)
static const uint8_t pub_0_0[33] = {
    0x03, 0x30, 0xd5, 0x4f, 0xd0, 0xdd, 0x42, 0x0a, 0x6e, 0x5f, 0x8d, 0x36, 0x24, 0xf5, 0xf3, 0x48, 0x2c,
    0xae, 0x35, 0x0f, 0x79, 0xd5, 0xf0, 0x75, 0x3b, 0xf5, 0xbe, 0xef, 0x9c, 0x2d, 0x91, 0xaf, 0x3c};
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void hex32(const char *hex, uint8_t *out) {
    for (int i = 0; i < 32; i++) {
        unsigned v;
        sscanf(&hex[2 * i], "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void test_bip143_vector(void) {
    psbt_t p;
    uint8_t digest[32], expected[32];
    static const uint8_t pkh[20] = {0x1d, 0x0f, 0x17, 0x2a, 0x0e, 0xcb, 0x48, 0xae, 0xe1, 0xbe,
                                    0x1f, 0x26, 0x87, 0xd2, 0x96, 0x3a, 0xe3, 0x3f, 0x71, 0xa1};

    CHECK(psbt_parse(bip143_psbt, sizeof(bip143_psbt), &p) == PSBT_OK);
    CHECK(psbt_sighash_p2wpkh(&p, 1, pkh, 600000000ULL, PSBT_SIGHASH_ALL, digest));
    hex32("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670", expected);
    CHECK(memcmp(digest, expected, 32) == 0);
    CHECK(!psbt_sighash_p2wpkh(&p, 1, pkh, 600000000ULL, PSBT_SIGHASH_NONE, digest));
    CHECK(!psbt_sighash_p2wpkh(&p, 2, pkh, 600000000ULL, PSBT_SIGHASH_ALL, digest));
}

static void test_prev_tx(void) {
    psbt_t p;
    psbt_input_t in;

    CHECK(psbt_parse(prev_ok, sizeof(prev_ok), &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
    CHECK(psbt_prev_tx_matches(&in));                       // SegWit serialization, real txid
    CHECK(psbt_parse(prev_ok_legacy, sizeof(prev_ok_legacy), &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
    CHECK(psbt_prev_tx_matches(&in));                       // Legacy serialization
    CHECK(psbt_parse(prev_bad, sizeof(prev_bad), &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
    CHECK(!psbt_prev_tx_matches(&in));                      // Amount tampered
    CHECK(psbt_parse(v2, sizeof(v2), &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
    CHECK(!psbt_prev_tx_matches(&in));                      // prev_txid is not the txid
    CHECK(psbt_parse(v1, sizeof(v1), &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
    CHECK(!psbt_prev_tx_matches(&in));                      // No NON_WITNESS_UTXO
}

static void test_sign_abandon(void) {
    static uint8_t buf[1024];
    psbt_t p;
    psbt_input_t in;
    psbt_keypath_t kp;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN];
    uint32_t sig_len = 0, len;

    memcpy(buf, abandon, sizeof(abandon));
    CHECK(psbt_parse(buf, sizeof(abandon), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && in.script_len == 22);
    CHECK(psbt_input_keypath(&p, 0, 0, &kp) && kp.key_len == 33 && memcmp(kp.key, pub_0_0, 33) == 0);

    CHECK(psbt_sighash_p2wpkh(&p, 0, &in.script[2], in.amount, PSBT_SIGHASH_ALL, digest));
    CHECK(psbt_ecdsa_sign(ur_test_priv_0_0, pub_0_0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    CHECK(sig_len >= 9 && sig_len <= PSBT_SIG_MAX_LEN && sig[sig_len - 1] == PSBT_SIGHASH_ALL);

    uint8_t pubkey[33];
    memcpy(pubkey, kp.key, 33);                 // kp points into buf, which is about to move
    len = psbt_add_partial_sig(buf, sizeof(buf), &p, 0, pubkey, 33, sig, sig_len);
    CHECK(len == sizeof(ur_test_signed_psbt));
    CHECK(memcmp(buf, ur_test_signed_psbt, sizeof(ur_test_signed_psbt)) == 0);

    CHECK(psbt_parse(buf, len, &p) == PSBT_OK && psbt_get_input(&p, 0, &in) && in.partial_sig_count == 1);
    CHECK(psbt_add_partial_sig(buf, len + 10, &p, 0, pubkey, 33, sig, sig_len) == 0);   // No room

    // Deterministic: signing again gives the same signature
    uint8_t sig2[PSBT_SIG_MAX_LEN];
    uint32_t sig2_len = 0;
    CHECK(psbt_ecdsa_sign(ur_test_priv_0_0, pub_0_0, digest, PSBT_SIGHASH_ALL, sig2, &sig2_len, NULL));
    CHECK(sig2_len == sig_len && memcmp(sig, sig2, sig_len) == 0);

    // Invalid private keys are refused
    static const uint8_t zero_key[32] = {0};
    CHECK(!psbt_ecdsa_sign(zero_key, pub_0_0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));

    // Verify-after-sign: a signature that does not check out against the
    // given public key is never released (here the key is another one)
    uint8_t other_pub[33];
    memcpy(other_pub, pub_0_0, 33);
    other_pub[0] ^= 0x01;                       // Same x, opposite y: a valid but different key
    sig_len = 0;
    memset(sig, 0xAA, sizeof(sig));
    CHECK(!psbt_ecdsa_sign(ur_test_priv_0_0, other_pub, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    CHECK(sig_len == 0 && sig[0] == 0xAA);      // Nothing written
    static const uint8_t bad_pub[33] = {0x05};  // Not a public key at all
    CHECK(!psbt_ecdsa_sign(ur_test_priv_0_0, bad_pub, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
}

// 2-of-3 P2WSH: the firmware must sign exactly like the Python signer
static void test_sign_multisig(void) {
    static uint8_t buf[2048];
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    psbt_keypath_t kp;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN], pubkey[33];
    uint32_t sig_len = 0, len;

    memcpy(buf, ur_test_ms_psbt, sizeof(ur_test_ms_psbt));
    CHECK(psbt_parse(buf, sizeof(ur_test_ms_psbt), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && in.witness_script != NULL);
    CHECK(psbt_p2wsh_matches(in.script, in.script_len, in.witness_script, in.witness_script_len));

    // Our key: the derivation carrying the abandon fingerprint
    bool found = false;
    for (uint32_t n = 0; psbt_input_keypath(&p, 0, n, &kp); n++) {
        if (kp.fingerprint == 0x73C5DA0A) { found = true; break; }
    }
    CHECK(found && kp.key_len == 33 && kp.path_len == 6);
    memcpy(pubkey, kp.key, 33);
    CHECK(psbt_multisig_has_key(in.witness_script, in.witness_script_len, pubkey));
    CHECK(!psbt_input_has_sig_from(&p, 0, pubkey, 33));

    // The change script is not the input's witness script, and has another key of ours
    CHECK(psbt_get_output(&p, 1, &out) && out.witness_script != NULL);
    CHECK(!psbt_p2wsh_matches(in.script, in.script_len, out.witness_script, out.witness_script_len));
    CHECK(psbt_p2wsh_matches(out.script, out.script_len, out.witness_script, out.witness_script_len));
    CHECK(!psbt_multisig_has_key(out.witness_script, out.witness_script_len, pubkey));

    CHECK(psbt_sighash_segwit_v0(&p, 0, in.witness_script, in.witness_script_len, in.amount,
                                 PSBT_SIGHASH_ALL, digest));
    CHECK(psbt_ecdsa_sign(ur_test_ms_priv_0_0, pubkey, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    len = psbt_add_partial_sig(buf, sizeof(buf), &p, 0, pubkey, 33, sig, sig_len);
    CHECK(len == sizeof(ur_test_ms_signed_psbt));
    CHECK(memcmp(buf, ur_test_ms_signed_psbt, sizeof(ur_test_ms_signed_psbt)) == 0);

    CHECK(psbt_parse(buf, len, &p) == PSBT_OK && psbt_input_has_sig_from(&p, 0, pubkey, 33));
    CHECK(!psbt_input_has_sig_from(&p, 0, ur_test_ms_priv_0_0, 33));   // Not a key in the map
}

// Nested segwit (BIP49, P2SH-P2WPKH): the output is the P2SH of OP_0 <key
// hash>, the scriptCode the P2PKH of the key hash (as main.c computes them),
// and the firmware must sign exactly like the Python signer (gen_nested.py)
static void test_sign_nested(void) {
    static uint8_t buf[1024];
    psbt_t p;
    psbt_input_t in;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN], sha[32], redeem[22], script_hash[20];
    uint32_t sig_len = 0, len;
    SHA256_CTX ctx;

    memcpy(buf, nested_psbt, sizeof(nested_psbt));
    CHECK(psbt_parse(buf, sizeof(nested_psbt), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && in.amount == 250000);
    CHECK(psbt_script_type(in.script, in.script_len) == PSBT_SCRIPT_P2SH);
    CHECK(in.prev_tx != NULL && psbt_prev_tx_matches(&in));

    // Key hash, redeem script and its script hash, from the public key
    sha256_init(&ctx);
    sha256_update(&ctx, nested_pub_0_0, 33);
    sha256_final(&ctx, sha);
    ripemd160(sha, 32, &redeem[2]);
    redeem[0] = 0x00;
    redeem[1] = 0x14;
    sha256_init(&ctx);
    sha256_update(&ctx, redeem, sizeof(redeem));
    sha256_final(&ctx, sha);
    ripemd160(sha, 32, script_hash);
    CHECK(memcmp(&in.script[2], script_hash, 20) == 0);

    CHECK(psbt_sighash_p2wpkh(&p, 0, &redeem[2], in.amount, PSBT_SIGHASH_ALL, digest));
    CHECK(psbt_ecdsa_sign(nested_priv_0_0, nested_pub_0_0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    len = psbt_add_partial_sig(buf, sizeof(buf), &p, 0, nested_pub_0_0, 33, sig, sig_len);
    CHECK(len == sizeof(nested_signed_psbt));
    CHECK(memcmp(buf, nested_signed_psbt, sizeof(nested_signed_psbt)) == 0);
    printf("Nested segwit: signed PSBT identical to the Python signer (%u bytes)\n", len);
}

// A P2WPKH PSBT whose first nonce gives a high R and a 31 byte S: the firmware
// keeps that signature, as embit does (gen_high_r.py), where Bitcoin Core
// would retry; the file signed must be the one of the Python signer
static void test_sign_high_r(void) {
    static uint8_t buf[1024];
    psbt_t p;
    psbt_input_t in;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN];
    uint32_t sig_len = 0, len;

    memcpy(buf, high_r_psbt, sizeof(high_r_psbt));
    CHECK(psbt_parse(buf, sizeof(high_r_psbt), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && in.amount == 300000);
    CHECK(in.prev_tx != NULL && psbt_prev_tx_matches(&in));
    CHECK(psbt_sighash_p2wpkh(&p, 0, &in.script[2], in.amount, PSBT_SIGHASH_ALL, digest));
    CHECK(psbt_ecdsa_sign(high_r_priv_0_0, high_r_pub_0_0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    CHECK(sig_len == 71 && sig[3] == 33 && sig[4] == 0x00 && sig[2 + 2 + 33 + 1] == 31);
    len = psbt_add_partial_sig(buf, sizeof(buf), &p, 0, high_r_pub_0_0, 33, sig, sig_len);
    CHECK(len == sizeof(high_r_signed_psbt));
    CHECK(memcmp(buf, high_r_signed_psbt, sizeof(high_r_signed_psbt)) == 0);
    printf("High R: signed PSBT identical to the Python signer (%u bytes)\n", len);
}

// Nested multisig (P2SH-P2WSH): the input pays to the P2SH of OP_0
// <sha256(witness script)>, the scriptCode is the witness script, and the
// firmware must sign like the Python signer (gen_ms_nested.py)
static void test_sign_ms_nested(void) {
    static uint8_t buf[2048];
    psbt_t p;
    psbt_input_t in;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN], sha[32], redeem[34], hash[20];
    uint32_t sig_len = 0, len;
    SHA256_CTX ctx;

    memcpy(buf, msn_psbt, sizeof(msn_psbt));
    CHECK(psbt_parse(buf, sizeof(msn_psbt), &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && in.witness_script != NULL);
    CHECK(psbt_script_type(in.script, in.script_len) == PSBT_SCRIPT_P2SH);
    CHECK(in.prev_tx != NULL && psbt_prev_tx_matches(&in));
    CHECK(psbt_multisig_has_key(in.witness_script, in.witness_script_len, msn_pub_a0));

    sha256_init(&ctx);
    sha256_update(&ctx, in.witness_script, in.witness_script_len);
    sha256_final(&ctx, &redeem[2]);
    redeem[0] = 0x00;
    redeem[1] = 0x20;
    sha256_init(&ctx);
    sha256_update(&ctx, redeem, sizeof(redeem));
    sha256_final(&ctx, sha);
    ripemd160(sha, 32, hash);
    CHECK(memcmp(hash, &in.script[2], 20) == 0);

    CHECK(psbt_sighash_segwit_v0(&p, 0, in.witness_script, in.witness_script_len, in.amount,
                                 PSBT_SIGHASH_ALL, digest));
    CHECK(psbt_ecdsa_sign(msn_priv_a0, msn_pub_a0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    len = psbt_add_partial_sig(buf, sizeof(buf), &p, 0, msn_pub_a0, 33, sig, sig_len);
    CHECK(len == sizeof(msn_signed_psbt));
    CHECK(memcmp(buf, msn_signed_psbt, sizeof(msn_signed_psbt)) == 0);
    printf("Nested multisig: signed PSBT identical to the Python signer (%u bytes)\n", len);
}

// A public key from a descriptor or a PSBT with the uncompressed prefix 0x04 in
// a 33 byte field is refused, not read for 65 bytes (audit IND-H5); a real
// compressed key still derives
static void test_pubkey_prefix(void) {
    uint8_t chain[32] = {1}, key[33], child_chain[32], child[33];
    // The generator point G, compressed
    static const char g[] = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (int i = 0; i < 33; i++) sscanf(&g[i * 2], "%2hhx", &key[i]);
    CHECK(psbt_public_ckd(chain, key, 0, child_chain, child));
    key[0] = 0x04;
    CHECK(!psbt_public_ckd(chain, key, 0, child_chain, child));
    key[0] = 0x00;
    CHECK(!psbt_public_ckd(chain, key, 0, child_chain, child));
}

// Low R grinding: same signatures as the reference (embit's DER length rule),
// including retried ones
static void test_low_r_grinding(void) {
    uint8_t sig[PSBT_SIG_MAX_LEN];
    uint32_t sig_len = 0;
    uint32_t retried = 0;

    for (int i = 0; i < UR_TEST_GRIND_COUNT; i++) {
        CHECK(psbt_ecdsa_sign(ur_test_priv_0_0, pub_0_0, ur_test_grind_digest[i], PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
        CHECK(sig_len == ur_test_grind_sig_len[i] + 1u);
        CHECK(memcmp(sig, ur_test_grind_sig[i], ur_test_grind_sig_len[i]) == 0);
        CHECK(sig_len <= 71);                           // DER of at most 70 bytes, as embit
        if (ur_test_grind_retries[i] > 0) retried++;
    }
    CHECK(retried > 0);
    // The last vector: a high R (0x00 pad) and a 31 byte S, kept as embit keeps
    // it, where Bitcoin Core would retry
    CHECK(sig[3] == 33 && sig[4] == 0x00 && sig[5] >= 0x80 && sig[2 + 2 + 33 + 1] == 31);
    printf("Low R: %d signatures match embit's rule, %u needed retries, 1 high R kept\n", UR_TEST_GRIND_COUNT, retried);
}

static void hexn(const char *hex, uint8_t *out, int n) {
    for (int i = 0; i < n; i++) {
        unsigned v;
        sscanf(&hex[2 * i], "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

// BIP340 test vectors: every signing vector byte-identical, every
// verification result as expected
static void test_bip340_vectors(void) {
    uint8_t sk[32], pk[32], aux[32], msg[32], sig[64], out[64];
    int signs = 0;
    for (size_t i = 0; i < sizeof(bip340_vectors) / sizeof(bip340_vectors[0]); i++) {
        const bip340_vector_t *v = &bip340_vectors[i];
        hexn(v->pk, pk, 32);
        hexn(v->msg, msg, 32);
        hexn(v->sig, sig, 64);
        if (v->sk[0]) {
            hexn(v->sk, sk, 32);
            hexn(v->aux, aux, 32);
            CHECK(psbt_bip340_sign(sk, msg, aux, out));
            CHECK(memcmp(out, sig, 64) == 0);
            signs++;
        }
        bool ok = psbt_bip340_verify(pk, msg, sig);
        if (ok != (v->valid != 0)) {
            printf("FAIL BIP340 vector %u: verify %d\n", (unsigned)i, ok);
            failures++;
        }
    }
    printf("BIP340: %d signing vectors, %u verifications\n", signs,
           (unsigned)(sizeof(bip340_vectors) / sizeof(bip340_vectors[0])));
}

// BIP341 key path vectors: the sighash of SIGHASH_ALL and SIGHASH_DEFAULT
// inputs of a 9 input transaction, and their signatures from the tweaked key
static void test_bip341_vectors(void) {
    static const uint8_t zero[32];
    uint8_t want[32], key[32], digest[32], sig[65], out[64];
    psbt_t p;
    CHECK(psbt_parse(bip341_psbt, sizeof(bip341_psbt), &p) == PSBT_OK);
    for (size_t i = 0; i < sizeof(bip341_cases) / sizeof(bip341_cases[0]); i++) {
        const bip341_case_t *c = &bip341_cases[i];
        hexn(c->sighash, want, 32);
        CHECK(psbt_sighash_taproot(&p, c->index, c->hash_type, digest));
        CHECK(memcmp(digest, want, 32) == 0);
        hexn(c->tweaked, key, 32);
        hexn(c->sig, sig, c->hash_type ? 65 : 64);
        CHECK(psbt_bip340_sign(key, digest, zero, out));
        CHECK(memcmp(out, sig, 64) == 0);
    }
    CHECK(!psbt_sighash_taproot(&p, 0, PSBT_SIGHASH_NONE, digest));    // Only DEFAULT and ALL
}

// The abandon taproot PSBT: output key of m/86'/0'/0'/0/0 (BIP86 vector),
// then both inputs signed exactly as the Python signer did
static void test_sign_taproot(void) {
    uint8_t buf[sizeof(taproot_signed_psbt) + 16];
    uint8_t digest[32], qx[32], sig[64];
    uint32_t len = sizeof(taproot_psbt);
    psbt_t p;
    psbt_input_t in;
    psbt_keypath_t kp;

    CHECK(psbt_taproot_output_key(taproot_pub_0_0, qx));
    CHECK(memcmp(qx, &taproot_spk_0_0[2], 32) == 0);

    memcpy(buf, taproot_psbt, len);
    CHECK(psbt_parse(buf, len, &p) == PSBT_OK);
    CHECK(psbt_get_input(&p, 0, &in) && in.tap_internal_key != NULL && in.tap_merkle_root == NULL && !in.tap_key_sig);
    CHECK(memcmp(in.tap_internal_key, &taproot_pub_0_0[1], 32) == 0);
    CHECK(in.keypath_count == 1 && psbt_input_keypath(&p, 0, 0, &kp) && kp.key_len == 32 && kp.leaf_count == 0);
    CHECK(kp.fingerprint == 0x73c5da0a && kp.path_len == 5 && psbt_path_element(&kp, 0) == (86 | PSBT_HARDENED));
    CHECK(memcmp(kp.key, &taproot_pub_0_0[1], 32) == 0);
    CHECK(!psbt_input_keypath(&p, 0, 1, &kp));
    CHECK(psbt_output_keypath(&p, 1, 0, &kp) && kp.key_len == 32 && psbt_path_element(&kp, 3) == 1);

    const uint8_t *priv[2] = {taproot_priv_0_0, taproot_priv_0_1};
    const uint8_t *pub[2] = {taproot_pub_0_0, taproot_pub_0_1};
    for (uint32_t i = 0; i < 2; i++) {
        CHECK(psbt_sighash_taproot(&p, i, PSBT_SIGHASH_DEFAULT, digest));
        if (i == 0) CHECK(memcmp(digest, taproot_sighash_0, 32) == 0);
        CHECK(!psbt_taproot_sign(priv[i], pub[1 - i], digest, sig, NULL));     // Not its key: refused
        CHECK(psbt_taproot_sign(priv[i], pub[i], digest, sig, NULL));
        len = psbt_add_tap_key_sig(buf, sizeof(buf), &p, i, sig, 64);
        CHECK(len != 0);
        CHECK(psbt_parse(buf, len, &p) == PSBT_OK);
    }
    CHECK(len == sizeof(taproot_signed_psbt));
    CHECK(memcmp(buf, taproot_signed_psbt, sizeof(taproot_signed_psbt)) == 0);
    CHECK(psbt_get_input(&p, 1, &in) && in.tap_key_sig);
    printf("Taproot: BIP341 vectors and the signed PSBT identical to the Python signer (%u bytes)\n", len);
}

// Legacy (BIP44, P2PKH): two inputs with only their previous transactions;
// the legacy signature hash of each must be the Python signer's (gen_legacy.py,
// itself checked against Bitcoin Core's sighash.json), and the firmware must
// sign both byte-identically
static void test_sign_legacy(void) {
    static uint8_t buf[2048];
    psbt_t p;
    psbt_input_t in;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN], sha[32], spk[25] = {0x76, 0xA9, 0x14};
    uint32_t sig_len = 0, len = sizeof(legacy_psbt);
    SHA256_CTX ctx;

    memcpy(buf, legacy_psbt, sizeof(legacy_psbt));
    for (uint32_t i = 0; i < 2; i++) {
        const uint8_t *pub = &legacy_pub[33 * i];
        CHECK(psbt_parse(buf, len, &p) == PSBT_OK && p.input_count == 2);
        CHECK(psbt_get_input(&p, i, &in) && in.has_amount && !in.amount_from_witness);
        CHECK(in.prev_tx != NULL && psbt_prev_tx_matches(&in));
        CHECK(psbt_script_type(in.script, in.script_len) == PSBT_SCRIPT_P2PKH);
        sha256_init(&ctx);
        sha256_update(&ctx, pub, 33);
        sha256_final(&ctx, sha);
        ripemd160(sha, 32, &spk[3]);
        spk[23] = 0x88;
        spk[24] = 0xAC;
        CHECK(in.script_len == 25 && memcmp(in.script, spk, 25) == 0);
        CHECK(psbt_sighash_legacy(&p, i, spk, sizeof(spk), PSBT_SIGHASH_ALL, digest));
        CHECK(memcmp(digest, &legacy_sighash[32 * i], 32) == 0);
        CHECK(!psbt_sighash_legacy(&p, i, spk, sizeof(spk), PSBT_SIGHASH_NONE, digest));
        CHECK(!psbt_sighash_legacy(&p, 2, spk, sizeof(spk), PSBT_SIGHASH_ALL, digest));
        CHECK(psbt_sighash_legacy(&p, i, spk, sizeof(spk), PSBT_SIGHASH_ALL, digest));
        CHECK(psbt_ecdsa_sign(&legacy_priv[32 * i], pub, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
        len = psbt_add_partial_sig(buf, sizeof(buf), &p, i, pub, 33, sig, sig_len);
        CHECK(len > 0);
    }
    CHECK(len == sizeof(legacy_signed_psbt));
    CHECK(memcmp(buf, legacy_signed_psbt, sizeof(legacy_signed_psbt)) == 0);
    printf("Legacy: both sighashes and the signed PSBT identical to the Python signer (%u bytes)\n", len);
}

// Refusals of the signing code for arguments a caller should never pass, and
// signatures out of range (decision coverage, 2026-12-12): each must be false,
// never a digest or a signature
static void test_refusals(void) {
    static uint8_t buf[1024];
    static const uint8_t big[0x10001] = {0};
    psbt_t p;
    psbt_input_t in;
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN], sig64[64], q[32], cc[32], key[33];
    uint32_t sig_len;
    static const uint8_t zero32[32] = {0};
    static const uint8_t n_order[32] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
                                        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
    const uint8_t script[25] = {0x76, 0xA9, 0x14};

    memcpy(buf, abandon, sizeof(abandon));
    CHECK(psbt_parse(buf, sizeof(abandon), &p) == PSBT_OK);
    // Script code absent, empty or longer than 65535 bytes; an input that does not exist
    CHECK(!psbt_sighash_segwit_v0(&p, 0, NULL, 25, 1000, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_segwit_v0(&p, 0, script, 0, 1000, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_segwit_v0(&p, 0, big, sizeof(big), 1000, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_segwit_v0(&p, 7, script, 25, 1000, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_legacy(&p, 0, NULL, 25, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_legacy(&p, 0, script, 0, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_legacy(&p, 0, big, sizeof(big), PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_legacy(&p, 7, script, 25, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_taproot(&p, 7, 0, digest));
    // The previous tx: absent or too short to be one
    CHECK(psbt_get_input(&p, 0, &in));
    in.prev_tx = NULL;
    CHECK(!psbt_prev_tx_matches(&in));
    in.prev_tx = script;
    in.prev_tx_len = 9;
    CHECK(!psbt_prev_tx_matches(&in));
    // A P2WSH check with something else than a P2WSH output, or no witness script
    CHECK(!psbt_p2wsh_matches(script, sizeof(script), script, sizeof(script)));
    {
        uint8_t wsh[34] = {0x00, 0x20};
        CHECK(!psbt_p2wsh_matches(wsh, sizeof(wsh), NULL, 0));
    }
    // A public key that is not on the curve, or of an unknown prefix
    memcpy(key, pub_0_0, 33);
    key[0] = 0x05;
    CHECK(!psbt_taproot_output_key(key, q));
    memset(key + 1, 0xFF, 32);                          // x >= p
    key[0] = 0x02;
    CHECK(!psbt_taproot_output_key(key, q));
    memcpy(cc, zero32, 32);
    CHECK(!psbt_public_ckd(cc, key, 0, cc, key));
    CHECK(!psbt_public_ckd(cc, pub_0_0, 0x80000000u, cc, key));     // Hardened: never from a public key
    // Secret keys 0 and n refused; signatures with r or s 0 or >= n refused
    memset(digest, 0x11, 32);
    CHECK(!psbt_taproot_sign(zero32, pub_0_0, digest, sig64, NULL));
    CHECK(!psbt_taproot_sign(n_order, pub_0_0, digest, sig64, NULL));
    CHECK(!psbt_ecdsa_sign(zero32, pub_0_0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, NULL));
    CHECK(!psbt_bip340_sign(zero32, digest, zero32, sig64));
    {
        uint8_t px[32];
        CHECK(psbt_taproot_output_key(pub_0_0, px));
        memset(sig64, 0, 64);                           // r = 0 is not an x on the curve, s = 0
        CHECK(!psbt_bip340_verify(px, digest, sig64));
        memset(sig64, 0xFF, 64);                        // r >= p, s >= n
        CHECK(!psbt_bip340_verify(px, digest, sig64));
        memset(sig64 + 32, 0, 32);
        memcpy(sig64 + 32, n_order, 32);                // s = n
        CHECK(!psbt_bip340_verify(px, digest, sig64));
        memset(key, 0xFF, 32);                          // A public x >= p
        CHECK(!psbt_bip340_verify(key, digest, sig64));
    }
}

int main(void) {
    (void)expected_txid_v1_in0;     // Shared vector file; unused here
    test_bip143_vector();
    test_prev_tx();
    test_sign_abandon();
    test_sign_multisig();
    test_sign_nested();
    test_sign_ms_nested();
    test_pubkey_prefix();
    test_low_r_grinding();
    test_sign_high_r();
    test_bip340_vectors();
    test_bip341_vectors();
    test_sign_taproot();
    test_sign_legacy();
    test_refusals();
    printf(failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
