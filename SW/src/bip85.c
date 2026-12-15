/*******************************************************************************
 * Project:     SeedMate
 * File:        bip85.c
 *
 * Summary:
 *   BIP85 entropy from a BIP32 master key (see bip85.h). Hardened private
 *   derivation only, so no elliptic curve point is needed: each step is an
 *   HMAC-SHA512 and an addition mod n. Host tests in ../test/vault/.
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#include <string.h>
#include <stdbool.h>
#include "bip85.h"
#include "kdf.h"
#include "memzero.h"

// out = (a + b) mod n, n the secp256k1 group order (big endian, 32 bytes)
static void add_256_mod_n(uint8_t *out, const uint8_t *a, const uint8_t *b) {
    static const uint8_t n[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
        0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
    };
    uint32_t carry = 0, borrow = 0;
    uint8_t res[32], sub[32];

    for (int i = 31; i >= 0; i--) {
        carry += (uint32_t)a[i] + b[i];
        res[i] = (uint8_t)carry;
        carry >>= 8;
    }
    // res - n always, and the one kept chosen by a mask: a + b >= n (a carry
    // out of 256 bits, or no borrow) takes the difference, so a + b == n
    // gives 0, and the time does not depend on the key (audit IND-M10)
    for (int i = 31; i >= 0; i--) {
        uint32_t diff = (uint32_t)res[i] - n[i] - borrow;
        sub[i] = (uint8_t)diff;
        borrow = (diff >> 8) & 1u;
    }
    uint8_t mask = (uint8_t)(0u - ((carry | (borrow ^ 1u)) & 1u));
    for (int i = 0; i < 32; i++) { out[i] = (uint8_t)((sub[i] & mask) | (res[i] & (uint8_t)~mask)); }
    memzero(res, sizeof(res));
    memzero(sub, sizeof(sub));
}

void bip85_entropy(const uint8_t master_k[32], const uint8_t master_c[32],
                   const uint32_t *path, int depth, uint8_t out[64], void (*step)(void)) {
    uint8_t I[64];
    uint8_t k[32];
    uint8_t c[32];
    uint8_t data[37];

    (void)memcpy(k, master_k, 32);
    (void)memcpy(c, master_c, 32);
    for (int i = 0; i < depth; i++) {
        data[0] = 0x00;                         // Hardened: 0x00 || k || index
        (void)memcpy(data + 1, k, 32);
        data[33] = (uint8_t)(path[i] >> 24);
        data[34] = (uint8_t)(path[i] >> 16);
        data[35] = (uint8_t)(path[i] >> 8);
        data[36] = (uint8_t)path[i];
        HmacSha512(c, 32, data, 37, I);
        add_256_mod_n(k, I, k);                 // k_i = (I_L + k_parent) mod n
        (void)memcpy(c, I + 32, 32);                  // c_i = I_R
        if (step != NULL) { step(); }
    }
    HmacSha512((const uint8_t *)"bip-entropy-from-k", 18, k, 32, out);

    memzero(I, sizeof(I));
    memzero(k, sizeof(k));
    memzero(c, sizeof(c));
    memzero(data, sizeof(data));
}

static const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char b85_chars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

bool bip85_password(const uint8_t master_k[32], const uint8_t master_c[32], uint8_t format,
                    uint8_t len, uint32_t index, char *out, void (*step)(void)) {
    bool b85 = (format == BIP85_PWD_BASE85);
    if (b85 ? (len < BIP85_PWD85_MIN || len > BIP85_PWD85_MAX)
            : (len < BIP85_PWD64_MIN || len > BIP85_PWD64_MAX)) { return false; }

    const uint32_t path[4] = {
        BIP85_HARDENED | 83696968u, BIP85_HARDENED | (b85 ? 707785u : 707764u),
        BIP85_HARDENED | len, BIP85_HARDENED | index
    };
    uint8_t e[64];
    char group[5];
    uint8_t n = 0;

    bip85_entropy(master_k, master_c, path, 4, e, step);
    if (b85) {
        // Each big endian 32 bit word gives 5 characters, most significant first
        for (int i = 0; i < 64 && n < len; i += 4) {
            uint32_t v = (uint32_t)e[i] << 24 | (uint32_t)e[i + 1] << 16 | (uint32_t)e[i + 2] << 8 | e[i + 3];
            for (int j = 4; j >= 0; j--) {
                group[j] = b85_chars[v % 85];
                v /= 85;
            }
            for (int j = 0; j < 5 && n < len; j++) { out[n++] = group[j]; }
        }
    } else {
        // Standard base64; 86 characters never reach the padding of 64 bytes
        for (int i = 0; i < 64 && n < len; i += 3) {
            uint32_t v = (uint32_t)e[i] << 16 | (uint32_t)((i + 1 < 64) ? e[i + 1] : 0) << 8 |
                         ((i + 2 < 64) ? e[i + 2] : 0);
            for (int j = 0; j < 4 && n < len; j++) { out[n++] = b64_chars[(v >> (18 - 6 * j)) & 63]; }
        }
    }
    out[n] = '\0';
    memzero(e, sizeof(e));
    memzero(group, sizeof(group));
    return true;
}
