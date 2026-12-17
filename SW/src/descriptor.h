/*******************************************************************************
 * Project:     SeedMate
 * File:        descriptor.h
 *
 * Summary:
 *   Multisig wallet descriptor parser (cosigner xpubs, threshold, order).
 *
 * Description:
 *   Reads the two text formats that wallets export for a P2WSH multisig
 *   signer, as found in a file or a QR code (examples below):
 *
 *   - Output descriptor (BIP380/381/383/389), the first non-comment line.
 *     multi() is accepted too (keys kept in their order). Each key must end
 *     with the receive/change branches 0 and 1 and the wildcard. The
 *     checksum is verified when present.
 *   - Coldcard multisig setup file (also written by Sparrow). Always
 *     sortedmulti; no checksum.
 *   - UR "crypto-output" CBOR (BCR-2020-010), the animated "Output
 *     Descriptor" QR of Sparrow read by Krux, SeedSigner and Jade:
 *     wsh(sortedmulti/multi(hdkey...)), also with the v2 tags (40303...).
 *     Children paths are not stored: branches 0 and 1 are assumed, and a
 *     wallet that used others would simply never match a PSBT.
 *
 *   Only P2WSH and P2SH-P2WSH (sh(wsh()), Coldcard "Format:
 *   P2SH-P2WSH", Ypub keys; 'nested' is set) are accepted: the multisig
 *   types the signer signs. Mainnet or testnet keys (tpub, Upub, Vpub;
 *   'testnet' is set), not both.
 *   No elliptic curve code here: keys are stored as given and derived by
 *   the caller (psbt_public_ckd() in psbt_sign.c). Host tests in
 *   ../test/psbt/test_descriptor.c.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

// Accepted texts:
//   wsh(sortedmulti(2,[b0b0b0b0/48h/0h/0h/2h]xpub.../<0;1>/*,...))#checksum
//   sh(wsh(sortedmulti(2,[b0b0b0b0/48h/0h/0h/1h]xpub.../<0;1>/*,...)))#checksum
//   keys ending in /<0;1>/*, /0/* or /1/*
//
//   Policy: 2 of 3
//   Format: P2WSH
//   Derivation: m/48'/0'/0'/2'
//   B0B0B0B0: xpub... (or Zpub...)

#ifndef DESCRIPTOR_H
#define DESCRIPTOR_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define DESC_MAX_KEYS   7       // Cosigners kept in RAM (86 bytes each)
#define DESC_ORIGIN_MAX 4       // Origin path elements kept (BIP48: 4)

typedef struct {
    uint8_t fingerprint[4];     // Master fingerprint of the key origin (0 if none)
    uint8_t origin_len;         // Origin path elements given (may exceed DESC_ORIGIN_MAX)
    bool testnet;               // tpub / Upub / Vpub, or CBOR use-info network 1
    bool has_xpub_data;         // depth, parent_fp and child known (to write the xpub back)
    uint8_t depth;              // Of the serialized xpub
    uint32_t origin[DESC_ORIGIN_MAX];
    uint32_t child;             // Child number of the serialized xpub
    uint8_t parent_fp[4];       // Parent fingerprint of the serialized xpub
    uint8_t chain_code[32];
    uint8_t public_key[33];
} desc_key_t;

typedef struct {
    uint8_t threshold;          // m of m-of-n
    uint8_t key_count;          // n
    bool sorted;                // sortedmulti (BIP67 key order) instead of multi
    bool has_checksum;          // A descriptor checksum was present (and matched)
    bool nested;                // sh(wsh(...)): P2SH-P2WSH, BIP48 script type 1'
    bool testnet;               // Every key is a testnet key (mixed networks are refused)
    desc_key_t keys[DESC_MAX_KEYS];
} desc_wallet_t;

typedef enum {
    DESC_OK = 0,
    DESC_ERR_FORMAT,            // Not a descriptor / setup file we understand
    DESC_ERR_SCRIPT,            // Not wsh() or sh(wsh()) multisig (sh, wpkh, tr...)
    DESC_ERR_CHECKSUM,          // Descriptor checksum does not match
    DESC_ERR_KEY,               // Bad xpub (base58 checksum, length, prefix)
    DESC_ERR_NETWORK,           // Mainnet and testnet keys mixed
    DESC_ERR_TOO_MANY,          // More than DESC_MAX_KEYS cosigners
    DESC_ERR_THRESHOLD,         // m is 0, larger than n, or Policy disagrees
    DESC_ERR_PATH,              // Key derivation not /<0;1>/* on every key, nor /0/* on every key
    DESC_ERR_DUPLICATE,         // The same key twice
    DESC_ERR_KEY_TYPE,          // A Ypub / Upub key in a native wallet, or Zpub / Vpub in a nested one
    DESC_ERR_ORIGIN,            // A key origin of more than DESC_ORIGIN_MAX steps
} desc_result_t;

// Parses 'len' bytes of text (a whole file or QR payload) into *out.
// *out is cleared first, and again on error.
desc_result_t desc_parse(const char *text, uint32_t len, desc_wallet_t *out);

// The same for the CBOR of a UR "crypto-output" (already checked by its CRC32,
// so has_checksum is set)
desc_result_t desc_parse_cbor(const uint8_t *data, uint32_t len, desc_wallet_t *out);

// Short reason for the screen (at most 20 characters)
const char *desc_error_text(desc_result_t r);

// The Base58 alphabet (also the encoder's in main.c)
extern const char desc_b58_alphabet[];

// A CBOR reader over [p, end): desc_cbor_head() reads one item head, its
// major type and argument (up to 32 bits), and moves p past it; false at the
// end of the data or for a form it does not take
typedef struct {
    const uint8_t *p;
    const uint8_t *end;
} desc_cbor_t;
bool desc_cbor_head(desc_cbor_t *c, uint8_t *major, uint32_t *arg);

// Witness script "OP_m <keys> OP_n OP_CHECKMULTISIG" of n compressed keys,
// sorted (BIP67) if 'sorted'. out must hold 3 + 34 * n bytes. Returns its length.
uint32_t desc_witness_script(const uint8_t keys[][33], uint8_t n, uint8_t m, bool sorted, uint8_t *out);

// Compact binary copy of a wallet, for the vault: format (2), threshold (1),
// key count (1), flags (1: bit 0 sorted, bit 1 had a checksum, bit 2 nested
// sh(wsh()), bit 3 testnet), then per key
// fingerprint (4), origin_len (1), origin (4 x 4, big endian), chain code
// (32), public key (33), then the xpub data: known (1), depth (1), parent
// fingerprint (4), child number (4, big endian). Returns its length
// (DESC_PACK_LEN(key_count)). Format 1 (before 2026-11-18) stopped at the
// public key (DESC_PACK_KEY_V1): it unpacks without the xpub data.
#define DESC_PACK_HEADER    4u
#define DESC_PACK_KEY_V1    86u
#define DESC_PACK_KEY       96u
#define DESC_PACK_LEN(n)    (DESC_PACK_HEADER + DESC_PACK_KEY * (n))
#define DESC_PACK_MAX       DESC_PACK_LEN(DESC_MAX_KEYS)
uint32_t desc_pack(const desc_wallet_t *w, uint8_t *out);

// Output descriptor text of w, as wallets write it: [sh(]wsh(sortedmulti|multi(
// m,[fingerprint/48h/0h/0h/2h]xpub.../<0;1>/*,...))[)]#checksum, keys in the
// order given, xpub or tpub. NUL terminated; returns its length, or 0 when a
// key lacks its xpub data (a vault entry of format 1), has an origin longer
// than DESC_ORIGIN_MAX, or cap is below DESC_FORMAT_CAP (the longest text:
// 7 keys, origins of 4 steps of 10 digits, and the checksum).
// b58check is the firmware's Base58Check encoder (base58_encode_check() in
// main.c): it returns the length of the text plus its NUL, or 0.
#define DESC_FORMAT_CAP 1300u
typedef size_t (*desc_b58check_fn)(const uint8_t *data, size_t len, char *out, size_t cap);
uint32_t desc_format(const desc_wallet_t *w, char *out, uint32_t cap, desc_b58check_fn b58check);

// The reverse, strict: exact length, format 1 or 2, 1 <= threshold <= keys <= 7,
// compressed keys. On false *out is cleared.
bool desc_unpack(const uint8_t *in, uint32_t len, desc_wallet_t *out);

// BIP380 checksum of the descriptor text s[0..n) (8 characters, no NUL).
// False if s has a character descriptors cannot hold.
bool desc_checksum(const char *s, uint32_t n, char out[8]);

#endif // DESCRIPTOR_H
