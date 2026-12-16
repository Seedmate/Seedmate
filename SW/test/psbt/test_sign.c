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
#include "long_script_vectors.h"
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

// ---------------------------------------------------------------------------
// Parser limits found by the mutation tests of 2026-12-15, on PSBTs built here
// ---------------------------------------------------------------------------
typedef struct { uint8_t b[2048]; uint32_t n; } bld_t;
static void put(bld_t *x, const void *d, uint32_t len) { memcpy(&x->b[x->n], d, len); x->n += len; }
static void put8(bld_t *x, uint8_t v) { x->b[x->n++] = v; }
static void put32(bld_t *x, uint32_t v) { for (int i = 0; i < 4; i++) put8(x, (uint8_t)(v >> (8 * i))); }
static void put64(bld_t *x, uint64_t v) { for (int i = 0; i < 8; i++) put8(x, (uint8_t)(v >> (8 * i))); }
static void putvar(bld_t *x, uint32_t v) {
    if (v < 0xFD) { put8(x, (uint8_t)v); }
    else if (v <= 0xFFFF) { put8(x, 0xFD); put8(x, (uint8_t)v); put8(x, (uint8_t)(v >> 8)); }
    else { put8(x, 0xFE); put32(x, v); }
}
static void putkv(bld_t *x, const uint8_t *key, uint32_t klen, const uint8_t *val, uint32_t vlen) {
    putvar(x, klen); put(x, key, klen); putvar(x, vlen); put(x, val, vlen);
}
static void putkv1(bld_t *x, uint8_t type, const uint8_t *val, uint32_t vlen) { putkv(x, &type, 1, val, vlen); }

static const uint8_t SPK22[22] = {0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
#define MAX_MONEY 2100000000000000ull

// Previous tx: one input, two outputs (1,000 sats, and amount1), legacy or with a witness
static uint32_t prev_tx(uint8_t *out, bool segwit, uint64_t amount1) {
    bld_t x = {{0}, 0};
    put32(&x, 2);
    if (segwit) { put8(&x, 0x00); put8(&x, 0x01); }
    putvar(&x, 1);
    for (int i = 0; i < 32; i++) put8(&x, (uint8_t)(0xA0 + i));
    put32(&x, 3); putvar(&x, 0); put32(&x, 0xFFFFFFFF);
    putvar(&x, 2);
    put64(&x, 1000); putvar(&x, 22); put(&x, SPK22, 22);
    put64(&x, amount1); putvar(&x, 22); put(&x, SPK22, 22);
    if (segwit) { putvar(&x, 2); putvar(&x, 3); put(&x, "abc", 3); putvar(&x, 2); put(&x, "de", 2); }
    put32(&x, 0);
    memcpy(out, x.b, x.n);
    return x.n;
}

// txid of a previous tx, from its legacy serialization (written here, not by the firmware)
static void txid_of(const uint8_t *legacy, uint32_t len, uint8_t txid[32]) {
    SHA256_CTX c;
    uint8_t h[32];
    sha256_init(&c); sha256_update(&c, legacy, len); sha256_final(&c, h);
    sha256_init(&c); sha256_update(&c, h, 32); sha256_final(&c, txid);
}

// Unsigned tx spending txid:vout with 'seq', and its outputs; returns its length
static uint32_t unsigned_tx(uint8_t *out, const uint8_t txid[32], uint32_t vout, uint32_t seq,
                            const uint64_t *amounts, uint32_t n_out) {
    bld_t x = {{0}, 0};
    put32(&x, 2); putvar(&x, 1); put(&x, txid, 32); put32(&x, vout); putvar(&x, 0); put32(&x, seq);
    putvar(&x, n_out);
    for (uint32_t i = 0; i < n_out; i++) { put64(&x, amounts[i]); putvar(&x, 22); put(&x, SPK22, 22); }
    put32(&x, 0);
    memcpy(out, x.b, x.n);
    return x.n;
}

// A PSBT of one input: its global map (tx, plus 'gextra'), the input map 'in', and empty output maps
static uint32_t make_psbt(uint8_t *out, const uint8_t *tx, uint32_t tx_len, const bld_t *gextra, const bld_t *in,
                          const bld_t *outs, uint32_t n_out) {
    bld_t x = {{0}, 0};
    put(&x, "psbt\xff", 5);
    putkv1(&x, 0x00, tx, tx_len);
    if (gextra) put(&x, gextra->b, gextra->n);
    put8(&x, 0);
    if (in) put(&x, in->b, in->n);
    put8(&x, 0);
    for (uint32_t i = 0; i < n_out; i++) { if (outs) put(&x, outs[i].b, outs[i].n); put8(&x, 0); }
    memcpy(out, x.b, x.n);
    return x.n;
}

static psbt_status_t parse_with(const bld_t *gextra, const bld_t *in, const bld_t *out0, psbt_t *p, uint8_t *buf) {
    static const uint8_t txid[32] = {7};
    uint8_t tx[256];
    uint64_t amt = 5000;
    uint32_t tl = unsigned_tx(tx, txid, 0, 0xFFFFFFFF, &amt, 1);
    uint32_t n = make_psbt(buf, tx, tl, gextra, in, out0, 1);
    return psbt_parse(buf, n, p);
}

static void test_parser_limits(void) {
    static uint8_t buf[4096], prev_l[256], prev_s[256], tx[256];
    uint8_t txid[32];
    psbt_t p;
    psbt_input_t in;
    uint64_t fee, a, b;
    const uint64_t big = 0x100000000ull + 777u;          // High word 1

    // A previous tx with a witness (as wallets send it) and without: the same txid and output
    uint32_t ll = prev_tx(prev_l, false, big), sl = prev_tx(prev_s, true, big);
    txid_of(prev_l, ll, txid);
    uint64_t amt = 5000;
    uint32_t tl = unsigned_tx(tx, txid, 1, 0xFFFFFFFD, &amt, 1);
    for (int w = 0; w < 2; w++) {
        bld_t i0 = {{0}, 0};
        putkv1(&i0, 0x00, w ? prev_s : prev_l, w ? sl : ll);
        uint32_t n = make_psbt(buf, tx, tl, NULL, &i0, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK);
        CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && !in.amount_from_witness && !in.utxo_conflict);
        CHECK(in.amount == big && in.script_len == 22 && memcmp(in.script, SPK22, 22) == 0);
        CHECK(psbt_prev_tx_matches(&in));
        CHECK(psbt_signals_rbf(&p));                    // 0xFFFFFFFD
    }
    // An output the previous tx does not have
    tl = unsigned_tx(tx, txid, 2, 0xFFFFFFFE, &amt, 1);
    {
        bld_t i0 = {{0}, 0};
        putkv1(&i0, 0x00, prev_s, sl);
        uint32_t n = make_psbt(buf, tx, tl, NULL, &i0, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK && psbt_get_input(&p, 0, &in) && in.utxo_conflict);
        CHECK(!psbt_signals_rbf(&p));                   // 0xFFFFFFFE does not signal RBF
    }
    // A WITNESS_UTXO with the previous tx: equal, or differing in amount, script or script length
    tl = unsigned_tx(tx, txid, 1, 0xFFFFFFFF, &amt, 1);
    for (int k = 0; k < 4; k++) {
        bld_t i0 = {{0}, 0}, wu = {{0}, 0};
        uint8_t spk[23];
        memcpy(spk, SPK22, 22);
        if (k == 2) spk[21] ^= 1;
        put64(&wu, k == 1 ? big + 1 : big);
        putvar(&wu, k == 3 ? 23 : 22);
        spk[22] = 0;
        put(&wu, spk, k == 3 ? 23 : 22);
        putkv1(&i0, 0x00, prev_l, ll);
        putkv1(&i0, 0x01, wu.b, wu.n);
        uint32_t n = make_psbt(buf, tx, tl, NULL, &i0, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
        CHECK(in.utxo_conflict == (k != 0));
    }

    // Amounts at 21 million BTC: an input or output of exactly that, one sat more, two outputs over it; a fee of 0
    for (int k = 0; k < 5; k++) {
        static const uint8_t t7[32] = {7};
        uint64_t in_amt = (k == 1) ? MAX_MONEY + 1 : MAX_MONEY;
        uint64_t outs[2] = { k == 2 ? MAX_MONEY + 1 : (k == 3 ? MAX_MONEY / 2 + 1 : (k == 4 ? MAX_MONEY : 1000)),
                             k == 3 ? MAX_MONEY / 2 + 1 : 0 };
        uint32_t n_out = (k == 3) ? 2 : 1;
        bld_t i0 = {{0}, 0}, wu = {{0}, 0};
        put64(&wu, in_amt); putvar(&wu, 22); put(&wu, SPK22, 22);
        putkv1(&i0, 0x01, wu.b, wu.n);
        tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, outs, n_out);
        uint32_t n = make_psbt(buf, tx, tl, NULL, &i0, NULL, n_out);
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK && psbt_get_input(&p, 0, &in));
        CHECK(in.has_amount == (k != 1));
        bool totals = psbt_get_totals(&p, &a, &b);
        CHECK(totals == (k == 0 || k == 4));
        if (k == 4) CHECK(psbt_get_fee(&p, &fee) && fee == 0);
    }

    // PSBT version: 0 read, any other refused (a byte set in any position)
    for (int k = 0; k < 5; k++) {
        bld_t g = {{0}, 0};
        uint8_t v[4] = {0};
        if (k > 0) v[k - 1] = 1;
        putkv1(&g, 0xFB, v, 4);
        CHECK(parse_with(&g, NULL, NULL, &p, buf) == (k == 0 ? PSBT_OK : PSBT_ERR_UNSUPPORTED));
    }

    // Field forms of BIP174 and BIP371: type, key length, value length, accepted?
    static const struct { uint8_t scope, type; uint32_t klen, vlen; bool ok; } f[] = {
        {1, 0x13, 1, 64, true}, {1, 0x13, 1, 65, true}, {1, 0x13, 1, 63, false}, {1, 0x13, 1, 66, false}, {1, 0x13, 2, 64, false},
        {1, 0x14, 65, 64, true}, {1, 0x14, 65, 65, true}, {1, 0x14, 65, 66, false}, {1, 0x14, 65, 63, false}, {1, 0x14, 64, 64, false}, {1, 0x14, 66, 64, false},
        {1, 0x16, 33, 5, true}, {1, 0x16, 34, 5, false}, {1, 0x16, 32, 5, false},
        {1, 0x17, 1, 32, true}, {1, 0x17, 1, 31, false}, {1, 0x17, 2, 32, false},
        {1, 0x18, 1, 32, true}, {1, 0x18, 1, 33, false}, {1, 0x18, 2, 32, false},
        {1, 0x06, 34, 8, true}, {1, 0x06, 66, 8, true}, {1, 0x06, 35, 8, false}, {1, 0x06, 33, 8, false},
        {1, 0x02, 34, 9, true}, {1, 0x02, 66, 9, true}, {1, 0x02, 67, 9, false},
        {1, 0x07, 1, 3, true}, {1, 0x07, 2, 3, false}, {1, 0x19, 2, 3, true},       // FINAL_SCRIPTSIG; an unknown type
        {2, 0x05, 1, 32, true}, {2, 0x05, 1, 33, false}, {2, 0x05, 2, 32, false},
        {2, 0x07, 33, 5, true}, {2, 0x07, 34, 5, false},
        {2, 0x02, 34, 8, true}, {2, 0x02, 35, 8, false}, {2, 0x00, 2, 3, false}, {2, 0x03, 2, 3, true},  // REDEEM_SCRIPT key 2; type 3 unknown
        {0, 0x01, 79, 8, true}, {0, 0x01, 78, 8, false}, {0, 0xFB, 2, 4, false}, {0, 0x02, 2, 3, true},
    };
    for (unsigned i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
        bld_t m = {{0}, 0};
        uint8_t key[80], val[80];
        memset(key, 0x02, sizeof(key));
        key[0] = f[i].type;
        memset(val, 0, sizeof(val));
        val[0] = (f[i].type == 0x16 || f[i].type == 0x07) && f[i].scope ? 0 : val[0];   // No leaf hashes
        putkv(&m, key, f[i].klen, val, f[i].vlen);
        psbt_status_t st = parse_with(f[i].scope == 0 ? &m : NULL, f[i].scope == 1 ? &m : NULL, f[i].scope == 2 ? &m : NULL, &p, buf);
        if ((st == PSBT_OK) != f[i].ok) {
            printf("FAIL field scope %u type 0x%02x key %u value %u: status %d\n", f[i].scope, f[i].type, f[i].klen, f[i].vlen, st);
            failures++;
        }
    }

    // CBOR byte string around the PSBT, with 1, 2 and 4 length bytes, and lengths past the data
    {
        uint8_t raw[512], wrap[600];
        static const uint8_t t7[32] = {7};
        tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, &amt, 1);
        uint32_t n = make_psbt(raw, tx, tl, NULL, NULL, NULL, 1);
        static const uint8_t hdrs[3] = {0x58, 0x59, 0x5A};
        for (int h = 0; h < 3; h++) {
            uint32_t hl = (h == 0) ? 2 : (h == 1 ? 3 : 5);
            for (int extra = 0; extra < 2; extra++) {
                uint32_t blen = n + (uint32_t)extra;
                wrap[0] = hdrs[h];
                if (h == 0) wrap[1] = (uint8_t)blen;
                if (h == 1) { wrap[1] = (uint8_t)(blen >> 8); wrap[2] = (uint8_t)blen; }
                if (h == 2) { wrap[1] = 0; wrap[2] = 0; wrap[3] = (uint8_t)(blen >> 8); wrap[4] = (uint8_t)blen; }
                memcpy(&wrap[hl], raw, n);
                CHECK(psbt_parse(wrap, hl + n, &p) == (extra ? PSBT_ERR_TRUNCATED : PSBT_OK));
            }
        }
        wrap[0] = 0x5B;                                   // 8 length bytes: not read
        CHECK(psbt_parse(wrap, n + 9, &p) == PSBT_ERR_FORMAT);
        CHECK(psbt_parse(raw, 4, &p) == PSBT_ERR_MAGIC && psbt_parse(raw, 5, &p) != PSBT_OK);
    }

    // CompactSize: 253 with the 3 byte form read; 65,536 with the 5 byte form read, 65,535 refused; 8 bytes refused
    {
        bld_t m = {{0}, 0};
        static uint8_t v[70000];
        uint8_t k = 0x30;                                 // An unknown input type
        putvar(&m, 1); put(&m, &k, 1); putvar(&m, 253); put(&m, v, 253);
        CHECK(parse_with(NULL, &m, NULL, &p, buf) == PSBT_OK);
        static uint8_t big_buf[70200];
        bld_t g = {{0}, 0};
        uint8_t gk = 0x30;
        putvar(&g, 1); put(&g, &gk, 1);
        put8(&g, 0xFE); put32(&g, 0xFFFF);
        static const uint8_t t7[32] = {7};
        tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, &amt, 1);
        uint32_t n = 0;
        memcpy(big_buf, "psbt\xff", 5); n = 5;
        { bld_t t = {{0}, 0}; putkv1(&t, 0x00, tx, tl); memcpy(&big_buf[n], t.b, t.n); n += t.n; }
        memcpy(&big_buf[n], g.b, g.n); n += g.n;
        memset(&big_buf[n], 0, 0xFFFF); n += 0xFFFF;
        big_buf[n++] = 0; big_buf[n++] = 0; big_buf[n++] = 0;
        CHECK(psbt_parse(big_buf, n, &p) != PSBT_OK);              // 65,535 in 5 bytes: not the shortest form
        uint32_t at = 5 + 3 + tl + 2;                     // The length of that value
        big_buf[at] = 0xFE; big_buf[at + 1] = 0x00; big_buf[at + 2] = 0x00; big_buf[at + 3] = 0x01; big_buf[at + 4] = 0x00;
        n = at + 5;
        memset(&big_buf[n], 0, 0x10000); n += 0x10000;
        big_buf[n++] = 0; big_buf[n++] = 0; big_buf[n++] = 0;
        CHECK(psbt_parse(big_buf, n, &p) == PSBT_OK);               // 65,536 in 5 bytes
        big_buf[at] = 0xFF;
        CHECK(psbt_parse(big_buf, n, &p) != PSBT_OK);               // 8 byte form
    }

    // Script types and multisig scripts at their limits
    {
        uint8_t s22[22];
        memcpy(s22, SPK22, 22);
        s22[1] = 0x15;
        CHECK(psbt_script_type(s22, 22) == PSBT_SCRIPT_UNKNOWN);
        s22[0] = 0x01; s22[1] = 0x14;
        CHECK(psbt_script_type(s22, 22) == PSBT_SCRIPT_UNKNOWN);
        uint8_t ms[3 + 34 * 16], m, n;
        for (int keys = 1; keys <= 16; keys += 15) {
            uint32_t len = 3u + 34u * (uint32_t)keys;
            ms[0] = 0x51;
            for (int i = 0; i < keys; i++) { ms[1 + 34 * i] = 0x21; ms[2 + 34 * i] = 0x02; memset(&ms[3 + 34 * i], i + 1, 32); }
            ms[len - 2] = (uint8_t)(0x50 + keys);
            ms[len - 1] = 0xAE;
            CHECK(psbt_multisig_info(ms, len, &m, &n) && m == 1 && n == keys);
            ms[0] = (uint8_t)(0x50 + keys);                // m = n
            CHECK(psbt_multisig_info(ms, len, &m, &n) && m == keys);
            ms[0] = (uint8_t)(0x51 + keys);                // m > n
            CHECK(!psbt_multisig_info(ms, len, &m, &n));
            ms[0] = 0x50;                                  // OP_RESERVED is not OP_0..16
            CHECK(!psbt_multisig_info(ms, len, &m, &n));
            ms[0] = 0x51;
            ms[len - 2] = 0x61;                            // n past OP_16
            CHECK(!psbt_multisig_info(ms, len, &m, &n));
            ms[len - 2] = 0x50;
            CHECK(!psbt_multisig_info(ms, len, &m, &n));
            ms[len - 2] = (uint8_t)(0x50 + keys);
            ms[len - 1] = 0xAF;                            // CHECKMULTISIGVERIFY
            CHECK(!psbt_multisig_info(ms, len, &m, &n));
        }
    }
    printf("Parser limits: previous tx with and without witness, conflicts, 21M, version, field forms, CBOR, CompactSize, multisig\n");
}

// Second round of the mutation tests (2026-12-15): more parser limits
static void test_parser_round2(void) {
    static uint8_t buf[4096], tx[256], prev[256];
    uint8_t txid[32];
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    psbt_keypath_t kp;
    uint64_t amt = 5000, a, b;
    static const uint8_t t7[32] = {7};

    // A legacy previous tx whose spent txid starts with 01 (after a count of 1:
    // the bytes 01 01 must not be read as the segwit marker and flag)
    {
        bld_t x = {{0}, 0};
        put32(&x, 2); putvar(&x, 1);
        put8(&x, 0x01); for (int i = 1; i < 32; i++) put8(&x, (uint8_t)i);
        put32(&x, 0); putvar(&x, 0); put32(&x, 0xFFFFFFFF);
        putvar(&x, 1); put64(&x, 77777); putvar(&x, 22); put(&x, SPK22, 22);
        put32(&x, 0);
        memcpy(prev, x.b, x.n);
        txid_of(prev, x.n, txid);
        uint32_t tl = unsigned_tx(tx, txid, 0, 0xFFFFFFFF, &amt, 1);
        bld_t i0 = {{0}, 0};
        putkv1(&i0, 0x00, prev, x.n);
        uint32_t n = make_psbt(buf, tx, tl, NULL, &i0, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK && psbt_get_input(&p, 0, &in) && in.has_amount && in.amount == 77777 &&
              !in.utxo_conflict && psbt_prev_tx_matches(&in));
        // The same previous tx with one byte more is no transaction
        uint32_t ofs, len;
        prev[x.n] = 0;
        CHECK(psbt_tx_txid_body(prev, x.n, &ofs, &len) && !psbt_tx_txid_body(prev, x.n + 1, &ofs, &len));
        // Two inputs of 15 million BTC each: the sum is over 21 million
        bld_t y = {{0}, 0};
        uint64_t big = 1500000000000000ull;
        put32(&y, 2); putvar(&y, 2);
        put(&y, t7, 32); put32(&y, 0); putvar(&y, 0); put32(&y, 0xFFFFFFFF);
        put(&y, t7, 32); put32(&y, 1); putvar(&y, 0); put32(&y, 0xFFFFFFFF);
        putvar(&y, 1); put64(&y, 1000); putvar(&y, 22); put(&y, SPK22, 22); put32(&y, 0);
        bld_t m = {{0}, 0}, wu = {{0}, 0};
        put64(&wu, big); putvar(&wu, 22); put(&wu, SPK22, 22);
        n = 0;
        memcpy(buf, "psbt\xff", 5); n = 5;
        { bld_t g = {{0}, 0}; putkv1(&g, 0x00, y.b, y.n); memcpy(&buf[n], g.b, g.n); n += g.n; }
        buf[n++] = 0;
        putkv1(&m, 0x01, wu.b, wu.n);
        memcpy(&buf[n], m.b, m.n); n += m.n; buf[n++] = 0;
        memcpy(&buf[n], m.b, m.n); n += m.n; buf[n++] = 0;
        buf[n++] = 0;
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK && !psbt_get_totals(&p, &a, &b));
    }

    // CBOR: a header with the length in the byte itself, and the reserved form 27 with the exact length
    {
        uint8_t w[600], raw[512];
        uint32_t tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, &amt, 1);
        uint32_t n = make_psbt(raw, tx, tl, NULL, NULL, NULL, 1);
        w[0] = 0x45; memcpy(&w[1], "psbt\xff", 5);
        CHECK(psbt_parse(w, 6, &p) == PSBT_ERR_TRUNCATED);         // A PSBT of only its magic, wrapped
        w[0] = 0x5B; w[1] = 0; w[2] = 0; w[3] = 0; w[4] = (uint8_t)n; memcpy(&w[5], raw, n);
        CHECK(psbt_parse(w, 5 + n, &p) == PSBT_ERR_FORMAT);
    }

    // The unsigned tx: no input, cut short, a byte too many; the version field of 3 bytes; the tx twice
    {
        bld_t g = {{0}, 0};
        uint32_t tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, &amt, 1);
        uint8_t t0[8] = {2, 0, 0, 0, 0, 1, 0, 0};
        uint32_t n = make_psbt(buf, t0, 8, NULL, NULL, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) != PSBT_OK);
        n = make_psbt(buf, tx, tl - 1, NULL, NULL, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_ERR_TRUNCATED);
        tx[tl] = 0;
        n = make_psbt(buf, tx, tl + 1, NULL, NULL, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_ERR_FORMAT);
        uint8_t v3[3] = {0};
        putkv1(&g, 0xFB, v3, 3);
        CHECK(parse_with(&g, NULL, NULL, &p, buf) == PSBT_ERR_FORMAT);
        g.n = 0;
        putkv1(&g, 0x00, tx, tl);
        CHECK(parse_with(&g, NULL, NULL, &p, buf) == PSBT_ERR_FORMAT);
    }

    // BIP32 derivations: an uncompressed key, a fingerprint alone; Taproot ones with a leaf,
    // with more leaves than the value holds, with a path not of whole elements
    {
        bld_t m = {{0}, 0}, o = {{0}, 0};
        uint8_t key[66], val[48];
        key[0] = 0x06; key[1] = 0x04; memset(&key[2], 0x11, 64);
        memset(val, 0, sizeof(val)); val[0] = 0x73; val[4] = 84;
        putkv(&m, key, 66, val, 8);                              // Uncompressed key, m/84
        key[1] = 0x02;
        putkv(&m, key, 34, val, 4);                              // Fingerprint alone
        uint8_t tk[33]; tk[0] = 0x16; memset(&tk[1], 0x22, 32);
        uint8_t tv[1 + 32 + 8]; tv[0] = 1; memset(&tv[1], 0x33, 32); memset(&tv[33], 0, 8); tv[33] = 0x73;
        putkv(&m, tk, 33, tv, sizeof(tv));                       // One leaf, then fingerprint and one element
        tk[1] = 0x23; tv[0] = 2;
        putkv(&m, tk, 33, tv, sizeof(tv));                       // Two leaves but room for one
        tk[1] = 0x24; tv[0] = 0;
        putkv(&m, tk, 33, tv, 7);                                // No leaf, a path of 3 bytes
        uint8_t ik[1] = {0x17}, mr[1] = {0x18}, iv[32], rv[32];
        memset(iv, 0x44, 32); memset(rv, 0x55, 32);
        putkv(&m, ik, 1, iv, 32);
        putkv(&m, mr, 1, rv, 32);
        uint8_t ok7[33]; ok7[0] = 0x07; memset(&ok7[1], 0x66, 32);
        putkv(&o, ok7, 33, tv, 9);                               // Output Taproot derivation, no leaf, one element
        uint8_t oik[1] = {0x05}, ors[1] = {0x00}, ows[1] = {0x01};
        putkv(&o, oik, 1, iv, 32);
        putkv(&o, ors, 1, SPK22, 22);
        putkv(&o, ows, 1, SPK22, 20);
        CHECK(parse_with(NULL, &m, &o, &p, buf) == PSBT_OK);
        CHECK(psbt_get_input(&p, 0, &in) && in.keypath_count == 3);
        CHECK(psbt_input_keypath(&p, 0, 0, &kp) && kp.key_len == 65 && kp.path_len == 1 && kp.fingerprint == 0x73000000u);
        CHECK(psbt_input_keypath(&p, 0, 1, &kp) && kp.key_len == 33 && kp.path_len == 0);
        CHECK(psbt_input_keypath(&p, 0, 2, &kp) && kp.key_len == 32 && kp.leaf_count == 1 && kp.path_len == 1);
        CHECK(!psbt_input_keypath(&p, 0, 3, &kp));
        CHECK(in.tap_internal_key != NULL && in.tap_internal_key[0] == 0x44 && in.tap_merkle_root != NULL && in.tap_merkle_root[0] == 0x55);
        CHECK(psbt_get_output(&p, 0, &out) && out.keypath_count == 1 && out.tap_internal_key != NULL && out.tap_internal_key[0] == 0x44);
        CHECK(out.redeem_script != NULL && out.redeem_script_len == 22 && out.witness_script != NULL && out.witness_script_len == 20);
        CHECK(psbt_output_keypath(&p, 0, 0, &kp) && kp.key_len == 32 && kp.leaf_count == 0 && kp.path_len == 1);
        // A long path is cut with "..." in the text
        uint32_t path[10];
        for (int i = 0; i < 10; i++) path[i] = 0xFFFFFFFFu;
        kp.path = (const uint8_t *)path; kp.path_len = 10;
        char text[PSBT_PATH_STR_LEN];
        psbt_format_path(&kp, text);
        CHECK(strlen(text) < PSBT_PATH_STR_LEN && strstr(text, "...") != NULL);
        kp.path_len = 3;
        psbt_format_path(&kp, text);
        CHECK(strstr(text, "...") == NULL && strcmp(text, "m/2147483647'/2147483647'/2147483647'") == 0);
    }

    // A field added to an input map: exactly the room it needs, and an empty key
    {
        uint32_t tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, &amt, 1);
        uint32_t n = make_psbt(buf, tx, tl, NULL, NULL, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) == PSBT_OK);
        uint8_t v[4] = {1, 2, 3, 4};
        uint32_t need = n + 1 + 1 + 1 + 4;                       // key length, type, value length, value
        CHECK(psbt_add_input_field(buf, need - 1, &p, 0, 0x30, NULL, 0, v, 4) == 0);
        CHECK(psbt_add_input_field(buf, need, &p, 0, 0x30, NULL, 0, v, 4) == need);
        CHECK(psbt_parse(buf, need, &p) == PSBT_OK && psbt_input_field_count(&p, 0) == 1);
    }

    // Base64 with spaces, tabs and line ends between the characters
    {
        static const char b64[] = "cHNi\r\n dP8\t=";
        psbt_base64_t d;
        uint8_t o8[16];
        uint32_t ol = 0;
        psbt_base64_init(&d);
        CHECK(psbt_base64_feed(&d, b64, (uint32_t)strlen(b64), o8, sizeof(o8), &ol) && psbt_base64_finish(&d) &&
              ol == 5 && memcmp(o8, "psbt\xff", 5) == 0);
    }
    printf("Parser limits, round 2: legacy prev tx starting 01, CBOR heads, the unsigned tx, derivation forms, adding a field, base64\n");
}

// Third round of the mutation tests (2026-12-15)
static void test_parser_round3(void) {
    static uint8_t buf[4096], tx[256];
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;
    psbt_keypath_t kp;
    uint64_t amt = 5000;
    static const uint8_t t7[32] = {7};

    // A BIP32 derivation whose value is not whole path elements, and a Taproot one of a
    // fingerprint alone, and one with two leaves where 63 bytes hold one
    {
        bld_t m = {{0}, 0};
        uint8_t key[34], val[64] = {0x73};
        key[0] = 0x06; key[1] = 0x02; memset(&key[2], 0x11, 32);
        putkv(&m, key, 34, val, 6);
        uint8_t tk[33]; tk[0] = 0x16; memset(&tk[1], 0x22, 32);
        uint8_t tv[64] = {0};
        tv[0] = 0; tv[1] = 0x73;
        putkv(&m, tk, 33, tv, 5);                                // No leaf, fingerprint alone
        tk[1] = 0x23;
        uint8_t t2[63] = {2};
        putkv(&m, tk, 33, t2, 63);                               // Two leaves in 62 bytes
        uint8_t unk[2] = {0x30, 0x01};
        putkv(&m, unk, 2, val, 32);                              // An unknown field of 32 bytes
        bld_t o = {{0}, 0};
        putkv(&o, unk, 2, val, 32);
        CHECK(parse_with(NULL, &m, &o, &p, buf) == PSBT_OK && psbt_get_input(&p, 0, &in));
        CHECK(in.keypath_count == 1);
        CHECK(psbt_input_keypath(&p, 0, 0, &kp) && kp.key_len == 32 && kp.path_len == 0 && kp.leaf_count == 0);
        CHECK(!psbt_input_keypath(&p, 0, 1, &kp));
        CHECK(in.tap_merkle_root == NULL && in.tap_internal_key == NULL);
        CHECK(psbt_get_output(&p, 0, &out) && out.tap_internal_key == NULL && out.keypath_count == 0);
    }
    // Unknown fields with a key of one byte, at the end of the chain of known types, and an
    // output derivation whose value is not whole elements: none of them read as something else
    {
        bld_t m = {{0}, 0}, o = {{0}, 0};
        uint8_t k1[1] = {0x30}, val[32] = {0x77};
        putkv(&m, k1, 1, val, 32);
        putkv(&o, k1, 1, val, 32);
        uint8_t ok[34]; ok[0] = 0x02; ok[1] = 0x02; memset(&ok[2], 0x11, 32);
        putkv(&o, ok, 34, val, 6);
        CHECK(parse_with(NULL, &m, &o, &p, buf) == PSBT_OK && psbt_get_input(&p, 0, &in));
        CHECK(in.tap_merkle_root == NULL && in.tap_internal_key == NULL && in.redeem_script == NULL && in.witness_script == NULL);
        CHECK(psbt_get_output(&p, 0, &out) && out.tap_internal_key == NULL && out.keypath_count == 0 &&
              out.redeem_script == NULL && out.witness_script == NULL);
    }
    // A WITNESS_UTXO with a byte after its script is no amount
    {
        bld_t m = {{0}, 0}, wu = {{0}, 0};
        put64(&wu, 9000); putvar(&wu, 22); put(&wu, SPK22, 22); put8(&wu, 0);
        putkv1(&m, 0x01, wu.b, wu.n);
        CHECK(parse_with(NULL, &m, NULL, &p, buf) == PSBT_OK && psbt_get_input(&p, 0, &in) && !in.has_amount);
    }
    // A SIGHASH_TYPE with every byte set, and the CBOR wrapper with a length of 3 bytes
    // (a PSBT over 65,535 bytes: a long unknown global field)
    {
        bld_t m = {{0}, 0};
        uint8_t sh[4] = {0x01, 0x02, 0x03, 0x04};
        putkv1(&m, 0x03, sh, 4);
        CHECK(parse_with(NULL, &m, NULL, &p, buf) == PSBT_OK && psbt_get_input(&p, 0, &in) && in.has_sighash &&
              in.sighash == 0x04030201u);
        static uint8_t big[70000 + 600];
        uint32_t tl = unsigned_tx(tx, t7, 0, 0xFFFFFFFF, &amt, 1);
        uint32_t n = 5;
        memcpy(&big[5], "psbt\xff", 5); n += 5;
        { bld_t g = {{0}, 0}; putkv1(&g, 0x00, tx, tl); memcpy(&big[n], g.b, g.n); n += g.n; }
        big[n++] = 1; big[n++] = 0x30;                       // An unknown global field of 66,000 bytes
        big[n++] = 0xFE; big[n++] = 0xD0; big[n++] = 0x01; big[n++] = 0x01; big[n++] = 0x00;
        memset(&big[n], 0, 66000); n += 66000;
        big[n++] = 0; big[n++] = 0; big[n++] = 0;
        uint32_t blen = n - 5;
        big[0] = 0x5A; big[1] = (uint8_t)(blen >> 24); big[2] = (uint8_t)(blen >> 16); big[3] = (uint8_t)(blen >> 8); big[4] = (uint8_t)blen;
        CHECK(psbt_parse(big, n, &p) == PSBT_OK && p.len == blen);
        CHECK(psbt_parse(&big[5], blen, &p) == PSBT_OK);
    }
    // An unsigned tx of its version alone
    {
        uint8_t v[4] = {2, 0, 0, 0};
        uint32_t n = make_psbt(buf, v, 4, NULL, NULL, NULL, 1);
        CHECK(psbt_parse(buf, n, &p) != PSBT_OK);
    }
    // A path whose text just fits before the next element: 3 elements of 12 characters and
    // one of 11 make 48, so a fifth still goes in, a sixth is cut
    {
        uint32_t path[6] = {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 214748364u | PSBT_HARDENED, 1, 2};
        char text[PSBT_PATH_STR_LEN];
        kp.path = (const uint8_t *)path; kp.path_len = 5;
        psbt_format_path(&kp, text);
        CHECK(strcmp(text, "m/2147483647'/2147483647'/2147483647'/214748364'/1") == 0);
        kp.path_len = 6;
        psbt_format_path(&kp, text);
        CHECK(strcmp(text, "m/2147483647'/2147483647'/2147483647'/214748364'/1/2") == 0 || strstr(text, "...") != NULL);
    }
    (void)tx; (void)amt; (void)t7;
    printf("Parser limits, round 3: derivation values, a WITNESS_UTXO too long, unknown fields, the path text\n");
}

// Found by the mutation tests of 2026-12-15: scripts of 253 bytes or more in
// a signature hash (the 0xFD length prefix), amounts over 2^32 sats, a taproot
// input whose amount is missing, the input count as an index, and the
// verifying step of the interface (gen_long_scripts.py, from the Python signers)
static int verify_calls;
static void on_verify_count(void) { verify_calls++; }

static void test_long_scripts(void) {
    static uint8_t buf[sizeof(long_psbt)];
    uint8_t digest[32], sig[PSBT_SIG_MAX_LEN], sig64[64];
    uint32_t sig_len;
    uint64_t in_total, out_total, fee;
    psbt_t p;
    psbt_input_t in;
    psbt_output_t out;

    memcpy(buf, long_psbt, sizeof(long_psbt));
    CHECK(psbt_parse(buf, sizeof(buf), &p) == PSBT_OK && p.input_count == 2 && p.output_count == 2);
    CHECK(psbt_get_input(&p, 0, &in) && in.has_amount && in.amount == LONG_AMOUNT0);
    CHECK(psbt_get_output(&p, 0, &out) && out.amount == LONG_OUT0 && out.script_len == 300);
    CHECK(psbt_get_output(&p, 1, &out) && out.amount == LONG_OUT1);
    CHECK(psbt_get_totals(&p, &in_total, &out_total) && in_total == LONG_AMOUNT0 + LONG_AMOUNT1 &&
          out_total == LONG_OUT0 + LONG_OUT1);
    CHECK(psbt_get_fee(&p, &fee) && fee == LONG_AMOUNT0 + LONG_AMOUNT1 - LONG_OUT0 - LONG_OUT1);

    CHECK(psbt_sighash_segwit_v0(&p, 0, long_code, sizeof(long_code), LONG_AMOUNT0, PSBT_SIGHASH_ALL, digest) &&
          memcmp(digest, long_sighash_v0, 32) == 0);
    CHECK(psbt_sighash_legacy(&p, 0, long_code, sizeof(long_code), PSBT_SIGHASH_ALL, digest) &&
          memcmp(digest, long_sighash_legacy, 32) == 0);
    CHECK(psbt_sighash_taproot(&p, 0, PSBT_SIGHASH_DEFAULT, digest) && memcmp(digest, long_sighash_tap0, 32) == 0);
    CHECK(psbt_sighash_taproot(&p, 1, PSBT_SIGHASH_ALL, digest) && memcmp(digest, long_sighash_tap1, 32) == 0);
    // The exact limit of the one byte length prefix: 252 bytes in one byte, 253 in three
    CHECK(psbt_sighash_segwit_v0(&p, 0, long_code, 252, LONG_AMOUNT0, PSBT_SIGHASH_ALL, digest) &&
          memcmp(digest, long_sighash_v0_252, 32) == 0);
    CHECK(psbt_sighash_segwit_v0(&p, 0, long_code, 253, LONG_AMOUNT0, PSBT_SIGHASH_ALL, digest) &&
          memcmp(digest, long_sighash_v0_253, 32) == 0);
    CHECK(psbt_sighash_legacy(&p, 0, long_code, 253, PSBT_SIGHASH_ALL, digest) && memcmp(digest, long_sighash_legacy_253, 32) == 0);
    {
        static uint8_t b2[sizeof(long_psbt2)];
        psbt_t p2;
        memcpy(b2, long_psbt2, sizeof(b2));
        CHECK(psbt_parse(b2, sizeof(b2), &p2) == PSBT_OK && psbt_sighash_taproot(&p2, 0, PSBT_SIGHASH_DEFAULT, digest) &&
              memcmp(digest, long_sighash_tap253, 32) == 0);
    }
    {
        static uint8_t b3[sizeof(long_psbt3)];
        psbt_t p3;
        memcpy(b3, long_psbt3, sizeof(b3));
        CHECK(psbt_parse(b3, sizeof(b3), &p3) == PSBT_OK && psbt_sighash_taproot(&p3, 0, PSBT_SIGHASH_DEFAULT, digest) &&
              memcmp(digest, long_sighash_tap300, 32) == 0);
    }
    // The input count is not an input
    CHECK(!psbt_sighash_segwit_v0(&p, 2, long_code, sizeof(long_code), LONG_AMOUNT0, PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_legacy(&p, 2, long_code, sizeof(long_code), PSBT_SIGHASH_ALL, digest));
    CHECK(!psbt_sighash_taproot(&p, 2, PSBT_SIGHASH_DEFAULT, digest));

    // The WITNESS_UTXO of input 1 turned into an unknown field (type 0x1F): its
    // amount is no longer known, so no taproot signature hash, for either input
    {
        uint32_t at = 0;
        CHECK(psbt_get_input(&p, 1, &in) && in.script != NULL);
        at = (uint32_t)(in.script - buf) - 11;           // key length, type, value length, amount, script length
        CHECK(buf[at - 1] == 0x01 && buf[at] == 0x01);
        buf[at] = 0x1F;
        CHECK(psbt_parse(buf, sizeof(buf), &p) == PSBT_OK);
        CHECK(psbt_get_input(&p, 1, &in) && !in.has_amount);
        CHECK(!psbt_sighash_taproot(&p, 0, PSBT_SIGHASH_DEFAULT, digest));
        CHECK(!psbt_sighash_taproot(&p, 1, PSBT_SIGHASH_DEFAULT, digest));
    }

    // The verifying step is announced once per signature
    memset(digest, 0x22, 32);
    verify_calls = 0;
    CHECK(psbt_ecdsa_sign(taproot_priv_0_0, taproot_pub_0_0, digest, PSBT_SIGHASH_ALL, sig, &sig_len, on_verify_count));
    CHECK(verify_calls == 1);
    CHECK(psbt_taproot_sign(taproot_priv_0_0, taproot_pub_0_0, digest, sig64, on_verify_count));
    CHECK(verify_calls == 2);
    printf("Long scripts: 300 byte output, 260 byte script code, amounts over 2^32: the Python signature hashes\n");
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
    test_long_scripts();
    test_parser_limits();
    test_parser_round2();
    test_parser_round3();
    printf(failures ? "\n%d FAILURE(S)\n" : "\nALL TESTS PASSED\n", failures);
    return failures != 0;
}
