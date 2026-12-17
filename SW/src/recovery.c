// SEED RECOVERY: the search of recovery.h, without UI
#include <string.h>
#include "recovery.h"
#include "sha256.h"
#include "psbt_sign.h"
#include "crypto/bip32.h"
#include "crypto/segwit_addr.h"
#include "crypto/memzero.h"

extern const char desc_b58_alphabet[];      // descriptor.c

#define SECP256K1_NAME "secp256k1"         // The curve name bip32.c takes, as main.c

static void sha256_of(const uint8_t *data, uint32_t len, uint8_t out[32]) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
    memzero(&ctx, sizeof(ctx));                 // Its buffer keeps the entropy hashed
}

// A Base58Check address of 25 bytes (version, 20 byte hash, checksum):
// the leading '1's must be its leading zero bytes and the checksum right
static bool b58_address(const char *s, uint8_t out[25]) {
    uint8_t h[32];
    int ones = 0, zeros = 0;
    (void)memset(out, 0, 25);
    while (s[ones] == '1') { ones++; }
    for (; *s; s++) {
        const char *p = strchr(desc_b58_alphabet, *s);
        if (p == NULL) { return false; }
        uint32_t carry = (uint32_t)(p - desc_b58_alphabet);
        for (int i = 24; i >= 0; i--) {
            carry += 58u * out[i];
            out[i] = (uint8_t)carry;
            carry >>= 8;
        }
        if (carry) { return false; }                // Over 25 bytes
    }
    while (zeros < 25 && out[zeros] == 0) { zeros++; }
    sha256_of(out, 21, h);
    sha256_of(h, 32, h);
    return ones == zeros && memcmp(h, &out[21], 4) == 0;
}

char *recovery_parse_address(char *text, rec_target_t *t, int *err) {
    int k = 0;
    for (int i = 0; text[i]; i++) {             // An address: printable characters only
        if (text[i] > 0x20 && text[i] < 0x7F) { text[k++] = text[i]; }
    }
    text[k] = '\0';
    char *addr = text;
    if (k > 8 && strncmp(text, "bitcoin:", 8) == 0) { addr += 8; }
    if (k > 8 && strncmp(text, "BITCOIN:", 8) == 0) { addr += 8; }
    char *q = strchr(addr, '?');
    if (q != NULL) { *q = '\0'; }

    (void)memset(t, 0, sizeof(*t));
    *err = REC_ERR_NOT_ADDRESS;
    int ver = -1;
    size_t len = 0;
    // segwit_addr_decode() writes up to 40 bytes (a witness program of any
    // version) before it checks the length: never straight into t->prog, of
    // 32 (audit Neon AUD-H1, 2026-12-17)
    uint8_t prog[40];
    for (int net = 0; net < 2; net++) {
        if (segwit_addr_decode(&ver, prog, &len, net ? "tb" : "bc", addr)) {
            t->testnet = net;
            t->len = (uint8_t)len;
            if (ver == 0 && len == 20) { t->type = REC_P2WPKH; }
            else if (ver == 1 && len == 32) { t->type = REC_P2TR; }
            else {
                *err = (ver == 0 && len == 32) ? REC_ERR_MULTISIG : REC_ERR_TYPE;
                return NULL;
            }
            (void)memcpy(t->prog, prog, len);
            *err = 0;
            return addr;
        }
    }
    uint8_t raw[25];
    if (strlen(addr) < 26 || strlen(addr) > 35 || !b58_address(addr, raw)) { return NULL; }
    switch (raw[0]) {
        case 0x6F: t->testnet = true;   // Fall through
        case 0x00: t->type = REC_P2PKH; break;
        case 0xC4: t->testnet = true;   // Fall through
        case 0x05: t->type = REC_P2SH_P2WPKH; break;
        default: return NULL;
    }
    t->len = 20;
    (void)memcpy(t->prog, &raw[1], 20);
    *err = 0;
    return addr;
}

void recovery_unpack(const uint8_t *packed, uint8_t n, uint16_t *words) {
    for (uint32_t i = 0; i < n; i++) {
        uint16_t v = 0;
        for (uint32_t b = i * 11; b < i * 11 + 11; b++) { v = (uint16_t)((v << 1) | ((packed[b >> 3] >> (7 - (b & 7))) & 1)); }
        words[i] = v;
    }
}

bool recovery_entropy(const uint16_t *words, uint8_t n, uint8_t ent[32]) {
    uint8_t bits[33], h[32];
    uint32_t bytes = (n == 12) ? 16 : 32;
    (void)memset(bits, 0, sizeof(bits));
    for (uint32_t i = 0; i < n; i++) {
        for (uint32_t b = 0; b < 11; b++) {
            if (words[i] & (1u << (10 - b))) { bits[(i * 11 + b) >> 3] |= (uint8_t)(0x80u >> ((i * 11 + b) & 7)); }
        }
    }
    sha256_of(bits, bytes, h);
    uint8_t cs_bits = (uint8_t)(bytes / 4);     // 4 or 8 checksum bits
    uint8_t mask = (uint8_t)(0xFFu << (8 - cs_bits));
    bool ok = ((bits[bytes] ^ h[0]) & mask) == 0;
    (void)memcpy(ent, bits, bytes);
    memzero(bits, sizeof(bits));
    memzero(h, sizeof(h));
    return ok;
}

// The words of the typed one's first letter: a range, the list is sorted
static void iter_position(rec_iter_t *it, const uint16_t *typed, uint8_t phase, uint8_t a) {
    char c = get_word(typed[a])[0];
    uint16_t lo = typed[a], hi = typed[a];
    while (lo > 0 && get_word(lo - 1)[0] == c) { lo--; }
    while (hi < 2047 && get_word(hi + 1)[0] == c) { hi++; }
    it->phase = phase;
    it->a = a;
    it->lo = lo;
    it->hi = (uint16_t)(hi + 1);
    it->w = 0;
}

// Is w a word of the current phase at position a
static bool iter_word_ok(const rec_iter_t *it, const uint16_t *typed) {
    bool similar = it->w >= it->lo && it->w < it->hi;
    return (it->phase == REC_SIMILAR) ? (similar && it->w != typed[it->a]) : !similar;
}

void recovery_iter_init(rec_iter_t *it, uint8_t n) {
    (void)memset(it, 0, sizeof(*it));
    it->n = n;
    it->total = 1u + (uint32_t)n * (n - 1u) / 2u + (uint32_t)n * 2047u;
}

bool recovery_next(rec_iter_t *it, const uint16_t *typed, uint16_t *cand, uint8_t ent[32]) {
    uint8_t n = it->n;
    while (it->phase != REC_DONE) {
        uint8_t phase = it->phase, a = it->a, b = it->b;
        (void)memcpy(cand, typed, n * sizeof(uint16_t));
        if (phase == REC_TYPED) {
            it->phase = REC_SWAP;
            it->a = 0;
            it->b = 1;
        } else if (phase == REC_SWAP) {
            cand[a] = typed[b];
            cand[b] = typed[a];
            if (++it->b >= n) {
                if (++it->a >= n - 1) { iter_position(it, typed, REC_SIMILAR, 0); }
                else { it->b = (uint8_t)(it->a + 1); }
            }
        } else {
            while (it->w < 2048 && !iter_word_ok(it, typed)) { it->w++; }
            if (it->w >= 2048) {                // Next position, or the next phase
                if (a + 1 < n) { iter_position(it, typed, phase, (uint8_t)(a + 1)); }
                else if (phase == REC_SIMILAR) { iter_position(it, typed, REC_ANY, 0); }
                else { it->phase = REC_DONE; }
                continue;
            }
            cand[a] = it->w++;
        }
        it->done++;
        if (phase == REC_SWAP && typed[a] == typed[b]) { continue; }       // The same words
        if (recovery_entropy(cand, n, ent)) {
            it->kind = phase;
            it->pos1 = a;
            it->pos2 = b;
            return true;
        }
    }
    memzero(cand, n * sizeof(uint16_t));
    memzero(ent, 32);
    return false;
}

int recovery_test(const uint16_t *cand, uint8_t n, const char *passphrase, const rec_target_t *t,
                  uint32_t account, int chain, uint32_t index, kdf_progress_t cb, uint32_t *found_index) {
    static const uint8_t purpose[4] = {44, 49, 84, 86};
    char mnemonic[RECOVERY_MAX_WORDS * 9];
    char salt[8 + 200] = "mnemonic";              // bip84_passphrase holds 199 characters
    uint8_t seed[64], pub[33], cc[32], prog[32];
    HDNode node;
    int result = -1;

    mnemonic[0] = '\0';
    for (uint32_t i = 0; i < n; i++) {
        if (i) { (void)strcat(mnemonic, " "); }
        (void)strcat(mnemonic, get_word(cand[i]));
    }
    (void)strncat(salt, passphrase, sizeof(salt) - 9);
    bool ok = PBKDF2_HMAC_SHA512(mnemonic, salt, 2048, seed, 64, cb) &&
              hdnode_from_seed(seed, 64, SECP256K1_NAME, &node) != 0;
    memzero(seed, sizeof(seed));
    memzero(mnemonic, sizeof(mnemonic));
    memzero(salt, sizeof(salt));
    if (ok) {
        ok = hdnode_private_ckd_prime(&node, purpose[t->type]) && hdnode_private_ckd_prime(&node, t->testnet ? 1U : 0U) &&
             hdnode_private_ckd_prime(&node, account) && hdnode_private_ckd(&node, (chain < 0) ? 0U : (uint32_t)chain) &&
             hdnode_fill_public_key(&node) == 0;
        memzero(node.private_key, sizeof(node.private_key));       // Public derivation from here
        result = 0;
        uint32_t first = (chain < 0) ? 0 : index;
        uint32_t last = (chain < 0) ? RECOVERY_SCAN_COUNT - 1 : index;
        for (uint32_t i = first; ok && i <= last && result == 0; i++) {
            if (!cb(i - first, last - first + 1)) {
                result = -1;
                break;
            }
            ok = psbt_public_ckd(node.chain_code, node.public_key, i, cc, pub);
            if (t->type == REC_P2TR) {
                ok = ok && psbt_taproot_output_key(pub, prog);
            } else {
                recovery_hash160(pub, 33, prog);
                if (t->type == REC_P2SH_P2WPKH) {       // The P2SH of OP_0 <key hash>
                    (void)memmove(&prog[2], prog, 20);
                    prog[0] = 0x00;
                    prog[1] = 0x14;
                    recovery_hash160(prog, 22, prog);
                }
            }
            if (ok && memcmp(prog, t->prog, t->len) == 0) {
                *found_index = i;
                result = 1;
            }
        }
    }
    memzero(&node, sizeof(node));
    memzero(cc, sizeof(cc));
    return ok ? result : (result < 0 ? -1 : 0);
}
