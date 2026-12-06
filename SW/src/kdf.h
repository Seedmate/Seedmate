/*******************************************************************************
 * Project:     SeedMate
 * File:        kdf.h
 *
 * Summary:
 *   HMAC-SHA512 and PBKDF2-HMAC-SHA512 (BIP39 seed, BIP32, BIP85).
 *
 * Description:
 *   No fixed-size copies of the inputs: the passphrase (salt) can have any
 *   length. Intermediate values that depend on the secret are wiped.
 *   The display is not touched here; long runs report progress through a
 *   callback so the caller can draw a bar and keep the MCU tasks running.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#ifndef KDF_H
#define KDF_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define KDF_SHA512_SIZE 64

#include "sha256.h"

// HMAC-SHA256 in two steps, shared by RFC6979 (psbt_sign.c), the vault nonce
// and PBKDF2-HMAC-SHA256 (kef.c) (flash audit A10 of 2026-12-06): the
// contexts after the inner and outer key blocks (a key over 64 bytes is
// hashed first), then the message goes into *inner and hmac_sha256_finish()
// gives the MAC. The caller wipes both contexts.
void hmac_sha256_keys(SHA256_CTX *inner, SHA256_CTX *outer, const uint8_t *key, size_t key_len);
void hmac_sha256_finish(SHA256_CTX *inner, SHA256_CTX *outer, uint8_t out[32]);

// HMAC-SHA512 (RFC 2104). out may be the same buffer as data.
void HmacSha512(const uint8_t *key, size_t keyLen,
                const uint8_t *data, size_t dataLen,
                uint8_t *out);

// Called by PBKDF2 every few iterations with (iteration, iterations); may be
// NULL. Returning false cancels the computation.
typedef bool (*kdf_progress_t)(uint32_t done, uint32_t total);

// PBKDF2-HMAC-SHA512 (RFC 8018). For BIP39: password = mnemonic,
// salt = "mnemonic" + passphrase, 2048 iterations, 64-byte output.
// Returns false if the progress callback cancelled it; output is then zeroed.
bool PBKDF2_HMAC_SHA512(const char *password, const char *salt,
                        uint32_t iterations, uint8_t *output, size_t dkLen,
                        kdf_progress_t progress);

#endif // KDF_H
