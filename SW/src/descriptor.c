/*******************************************************************************
 * Project:     SeedMate
 * File:        descriptor.c
 *
 * Summary:
 *   Multisig wallet descriptor parser (see descriptor.h).
 *
 * License:     MIT, same as main.c
 ******************************************************************************/

#include "descriptor.h"
#include "sha256.h"
#include <string.h>

#define HARDENED        0x80000000u

// Extended public key versions (SLIP-0132)
#define VER_XPUB        0x0488B21Eu     // xpub
#define VER_ZPUB_MS     0x02AA7ED3u     // Zpub: P2WSH multisig (Coldcard files)
#define VER_YPUB_MS     0x0295B43Fu     // Ypub: P2SH-P2WSH multisig (Coldcard files)
#define VER_TPUB        0x043587CFu     // tpub
#define VER_VPUB_MS     0x02575483u     // Vpub
#define VER_UPUB_MS     0x024289EFu     // Upub

typedef struct {
    const char *p;
    const char *end;
} cursor_t;

static bool accept(cursor_t *c, char ch) {
    if (c->p < c->end && *c->p == ch) {
        c->p++;
        return true;
    }
    return false;
}

static bool accept_str(cursor_t *c, const char *s) {
    size_t n = strlen(s);
    if ((size_t)(c->end - c->p) >= n && memcmp(c->p, s, n) == 0) {
        c->p += n;
        return true;
    }
    return false;
}

static void skip_spaces(cursor_t *c) {
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t')) { c->p++; }
}

// Decimal number below 2^31 (a path element before the hardened flag)
static bool read_uint(cursor_t *c, uint32_t *v) {
    uint32_t n = 0;
    const char *start = c->p;
    while (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
        uint32_t d = (uint32_t)(*c->p - '0');
        if (n > (HARDENED - 1u - d) / 10u) { return false; }   // 2^31 or more, before it wraps (audit IND-H6)
        n = n * 10u + d;
        c->p++;
    }
    *v = n;
    return c->p > start;
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') { return ch - '0'; }
    if (ch >= 'a' && ch <= 'f') { return ch - 'a' + 10; }
    if (ch >= 'A' && ch <= 'F') { return ch - 'A' + 10; }
    return -1;
}

// 8 hex digits: a master fingerprint
static bool read_fingerprint(cursor_t *c, uint8_t fp[4]) {
    if (c->end - c->p < 8) { return false; }
    for (int i = 0; i < 4; i++) {
        int hi = hex_value(c->p[2 * i]);
        int lo = hex_value(c->p[2 * i + 1]);
        if (hi < 0 || lo < 0) { return false; }
        fp[i] = (uint8_t)(hi << 4 | lo);
    }
    c->p += 8;
    return true;
}

// Path elements "/48h/0'/2H..." after a fingerprint or "m"
static bool read_path(cursor_t *c, desc_key_t *k) {
    k->origin_len = 0;
    while (accept(c, '/')) {
        uint32_t v;
        if (!read_uint(c, &v)) { return false; }
        if (accept(c, '\'') || accept(c, 'h') || accept(c, 'H')) { v |= HARDENED; }
        if (k->origin_len < DESC_ORIGIN_MAX) { k->origin[k->origin_len] = v; }
        if (k->origin_len < 255) { k->origin_len++; }
    }
    return true;
}

// --- Base58Check extended public key ------------------------------------------

// Shared with the Base58 encoder of main.c (flash audit A10 of 2026-12-06)
const char desc_b58_alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static bool is_b58(char ch) {
    return ch != '\0' && strchr(desc_b58_alphabet, ch) != NULL;
}

// Decodes a serialized extended key (78 bytes + 4 bytes of checksum)
static bool b58check_decode_xkey(const char *s, uint32_t n, uint8_t out[78]) {
    uint8_t buf[82];
    uint8_t hash[32];
    SHA256_CTX ctx;

    if (n == 0 || n > 120) { return false; }
    (void)memset(buf, 0, sizeof(buf));
    for (uint32_t i = 0; i < n; i++) {
        uint32_t carry = (uint32_t)(strchr(desc_b58_alphabet, s[i]) - desc_b58_alphabet);
        for (int j = (int)sizeof(buf) - 1; j >= 0; j--) {
            carry += (uint32_t)buf[j] * 58u;
            buf[j] = (uint8_t)carry;
            carry >>= 8;
        }
        if (carry != 0) { return false; }       // Longer than an extended key
    }
    sha256_init(&ctx);
    sha256_update(&ctx, buf, 78);
    sha256_final(&ctx, hash);
    sha256_init(&ctx);
    sha256_update(&ctx, hash, 32);
    sha256_final(&ctx, hash);
    if (memcmp(hash, &buf[78], 4) != 0) { return false; }
    (void)memcpy(out, buf, 78);
    return true;
}

// SLIP-132 script kind of the last key read_xpub() took: 1 nested (Ypub,
// Upub), 2 native (Zpub, Vpub), 0 either (xpub, tpub); checked against the
// script type of the wallet (audit IND-M9)
static uint8_t xpub_kind;

static desc_result_t read_xpub(cursor_t *c, desc_key_t *k) {
    uint8_t raw[78];
    const char *start = c->p;
    while (c->p < c->end && is_b58(*c->p)) { c->p++; }
    if (!b58check_decode_xkey(start, (uint32_t)(c->p - start), raw)) { return DESC_ERR_KEY; }

    uint32_t version = (uint32_t)raw[0] << 24 | (uint32_t)raw[1] << 16 | (uint32_t)raw[2] << 8 | raw[3];
    k->testnet = (version == VER_TPUB || version == VER_VPUB_MS || version == VER_UPUB_MS);
    if (!k->testnet && version != VER_XPUB && version != VER_ZPUB_MS && version != VER_YPUB_MS) { return DESC_ERR_KEY; }
    if (raw[45] != 0x02 && raw[45] != 0x03) { return DESC_ERR_KEY; }
    xpub_kind = (version == VER_YPUB_MS || version == VER_UPUB_MS) ? 1 :
                (version == VER_ZPUB_MS || version == VER_VPUB_MS) ? 2 : 0;

    k->depth = raw[4];                      // Kept to write the same key back (desc_format())
    (void)memcpy(k->parent_fp, &raw[5], 4);
    k->child = (uint32_t)raw[9] << 24 | (uint32_t)raw[10] << 16 | (uint32_t)raw[11] << 8 | raw[12];
    k->has_xpub_data = true;
    (void)memcpy(k->chain_code, &raw[13], 32);
    (void)memcpy(k->public_key, &raw[45], 33);
    return DESC_OK;
}

// --- Output descriptor -----------------------------------------------------------

// One step of the BIP380 checksum (a BCH code over GF(32))
static uint64_t desc_polymod(uint64_t c, uint32_t val) {
    uint64_t c0 = c >> 35;
    c = ((c & 0x7FFFFFFFFULL) << 5) ^ val;
    if (c0 & 1) { c ^= 0xF5DEE51989ULL; }
    if (c0 & 2) { c ^= 0xA9FDCA3312ULL; }
    if (c0 & 4) { c ^= 0x1BAB10E32DULL; }
    if (c0 & 8) { c ^= 0x3706B1677AULL; }
    if (c0 & 16) { c ^= 0x644D626FFDULL; }
    return c;
}

// BIP380 descriptor checksum of s[0..n)
bool desc_checksum(const char *s, uint32_t n, char out[8]) {
    static const char input_charset[] =
        "0123456789()[],'/*abcdefgh@:$%{}"
        "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
        "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    static const char checksum_charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    uint64_t c = 1;
    uint32_t cls = 0, cls_count = 0;

    for (uint32_t i = 0; i < n; i++) {
        const char *pos = (s[i] != '\0') ? strchr(input_charset, s[i]) : NULL;
        if (pos == NULL) { return false; }
        uint32_t p = (uint32_t)(pos - input_charset);
        c = desc_polymod(c, p & 31u);
        cls = cls * 3u + (p >> 5);      // Character class, three per extra symbol
        if (++cls_count == 3) {
            c = desc_polymod(c, cls);
            cls = 0;
            cls_count = 0;
        }
    }
    if (cls_count > 0) { c = desc_polymod(c, cls); }
    for (int j = 0; j < 8; j++) { c = desc_polymod(c, 0); }
    c ^= 1;
    for (int j = 0; j < 8; j++) { out[j] = checksum_charset[(c >> (5 * (7 - j))) & 31]; }
    return true;
}

// One key: optional [fingerprint/path] origin, the xpub, then the branches:
// /<0;1>/* (receive and change, BIP389), or /0/* (the receive line of a
// two-line export), *branches 1 or 2. Never /1/*, and never the two forms
// in one descriptor: BIP389 would then derive the change of a /0/* key on
// branch 0, while this firmware derives every key on 0 and 1 (audit Carbon
// SM-KNOWN-01, 2026-12-17)
static desc_result_t parse_desc_key(cursor_t *c, desc_key_t *k, uint8_t *branches) {
    if (accept(c, '[')) {
        if (!read_fingerprint(c, k->fingerprint) || !read_path(c, k) || !accept(c, ']')) { return DESC_ERR_FORMAT; }
    }
    desc_result_t r = read_xpub(c, k);
    if (r != DESC_OK) { return r; }
    if (accept_str(c, "/<0;1>/*")) { *branches = 1u; return DESC_OK; }
    if (accept_str(c, "/0/*")) { *branches = 2u; return DESC_OK; }
    return DESC_ERR_PATH;
}

static desc_result_t parse_descriptor(const char *s, uint32_t len, desc_wallet_t *w) {
    cursor_t c = { s, s + len };
    const char *hash = memchr(s, '#', len);

    if (hash != NULL) {
        char expected[8];
        uint32_t body = (uint32_t)(hash - s);
        if (len - body - 1 != 8 || !desc_checksum(s, body, expected) || memcmp(expected, hash + 1, 8) != 0) {
            return DESC_ERR_CHECKSUM;
        }
        w->has_checksum = true;
        c.end = hash;
    }

    w->nested = accept_str(&c, "sh(");      // sh(wsh(...)): P2SH-P2WSH
    if (!accept_str(&c, "wsh(")) {
        // Another script type ("sh(multi", "wpkh(", "tr("...) or not a descriptor
        const char *p = s;
        while (p < c.end && *p >= 'a' && *p <= 'z') { p++; }
        return (p > s && p < c.end && *p == '(') ? DESC_ERR_SCRIPT : DESC_ERR_FORMAT;
    }
    if (accept_str(&c, "sortedmulti(")) {
        w->sorted = true;
    } else if (!accept_str(&c, "multi(")) {
        return DESC_ERR_SCRIPT;
    }
    uint32_t m;
    uint8_t branches = 0;                   // Of the first key: every other the same
    if (!read_uint(&c, &m)) { return DESC_ERR_FORMAT; }
    while (accept(&c, ',')) {
        if (w->key_count == DESC_MAX_KEYS) { return DESC_ERR_TOO_MANY; }
        uint8_t these = 0;
        desc_result_t r = parse_desc_key(&c, &w->keys[w->key_count], &these);
        if (r != DESC_OK) { return r; }
        if (branches != 0u && these != branches) { return DESC_ERR_PATH; }
        branches = these;
        if (xpub_kind != 0 && xpub_kind != (w->nested ? 1 : 2)) { return DESC_ERR_KEY_TYPE; }
        w->key_count++;
    }
    if (!accept_str(&c, "))") || (w->nested && !accept(&c, ')')) || c.p != c.end) { return DESC_ERR_FORMAT; }
    if (m == 0 || m > w->key_count) { return DESC_ERR_THRESHOLD; }
    w->threshold = (uint8_t)m;
    return DESC_OK;
}

// --- Coldcard multisig setup file -------------------------------------------------

// "Label:" at the start of a line, any case; moves the cursor past it
static bool accept_label(cursor_t *c, const char *label) {
    size_t n = strlen(label);
    if ((size_t)(c->end - c->p) < n) { return false; }
    for (size_t i = 0; i < n; i++) {
        char a = c->p[i], b = label[i];
        if (a >= 'a' && a <= 'z') { a = (char)(a - 32); }
        if (a != b) { return false; }
    }
    c->p += n;
    skip_spaces(c);
    return true;
}

static bool is_line_end(const cursor_t *c) {
    return c->p == c->end;
}

static desc_result_t parse_coldcard(const char *s, uint32_t len, desc_wallet_t *w) {
    desc_key_t origin;              // Derivation of the keys that follow
    uint32_t m = 0, n = 0;
    bool have_policy = false, p2wsh = false;
    uint8_t kinds = 0;              // SLIP-132 kinds of the keys (bit 0 nested, bit 1 native)
    const char *line = s, *text_end = s + len;

    (void)memset(&origin, 0, sizeof(origin));
    w->sorted = true;
    while (line < text_end) {
        const char *eol = line;
        while (eol < text_end && *eol != '\n' && *eol != '\r') { eol++; }
        cursor_t c = { line, eol };
        while (c.end > c.p && (c.end[-1] == ' ' || c.end[-1] == '\t')) { c.end--; }
        skip_spaces(&c);
        line = (eol < text_end) ? eol + 1 : text_end;   // Never past the end (audit IND-M9)

        if (is_line_end(&c) || *c.p == '#') { continue; }
        if (accept_label(&c, "NAME:")) { continue; }
        if (accept_label(&c, "POLICY:")) {
            // "2 of 3" (also "2/3"), once
            if (have_policy || !read_uint(&c, &m)) { return DESC_ERR_FORMAT; }
            skip_spaces(&c);
            if (!accept_label(&c, "OF") && !accept(&c, '/')) { return DESC_ERR_FORMAT; }
            skip_spaces(&c);
            if (!read_uint(&c, &n) || !is_line_end(&c)) { return DESC_ERR_FORMAT; }
            have_policy = true;
        } else if (accept_label(&c, "DERIVATION:")) {
            if (!accept(&c, 'm') && !accept(&c, 'M')) { return DESC_ERR_FORMAT; }
            if (!read_path(&c, &origin) || !is_line_end(&c)) { return DESC_ERR_FORMAT; }
        } else if (accept_label(&c, "FORMAT:")) {
            // P2WSH, or nested: P2SH-P2WSH (P2WSH-P2SH in older Coldcard files), once
            if (p2wsh) { return DESC_ERR_FORMAT; }
            if (accept_label(&c, "P2SH-P2WSH") || accept_label(&c, "P2WSH-P2SH")) {
                w->nested = true;
            } else if (!accept_label(&c, "P2WSH")) {
                return DESC_ERR_SCRIPT;
            }
            if (!is_line_end(&c)) { return DESC_ERR_SCRIPT; }
            p2wsh = true;
        } else {
            // "B0B0B0B0: xpub..."
            if (w->key_count == DESC_MAX_KEYS) { return DESC_ERR_TOO_MANY; }
            desc_key_t *k = &w->keys[w->key_count];
            if (!read_fingerprint(&c, k->fingerprint)) { return DESC_ERR_FORMAT; }
            skip_spaces(&c);
            if (!accept(&c, ':')) { return DESC_ERR_FORMAT; }
            skip_spaces(&c);
            k->origin_len = origin.origin_len;
            (void)memcpy(k->origin, origin.origin, sizeof(k->origin));
            desc_result_t r = read_xpub(&c, k);
            if (r != DESC_OK) { return r; }
            if (!is_line_end(&c)) { return DESC_ERR_FORMAT; }
            if (xpub_kind != 0) { kinds |= (uint8_t)(1u << (xpub_kind - 1)); }
            w->key_count++;
        }
    }
    if (!have_policy || w->key_count == 0) { return DESC_ERR_FORMAT; }
    if (!p2wsh) { return DESC_ERR_SCRIPT; }     // A missing Format means P2SH for Coldcard
    if (kinds & (w->nested ? 2u : 1u)) { return DESC_ERR_KEY_TYPE; }
    if (m == 0 || m > n || n != w->key_count) { return DESC_ERR_THRESHOLD; }
    w->threshold = (uint8_t)m;
    return DESC_OK;
}

// --- UR crypto-output (CBOR) ---------------------------------------------------------

#define TAG_OUTPUT      308         // crypto-output wrapper (optional)
#define TAG_HDKEY       303
#define TAG_KEYPATH     304
#define TAG_COININFO    305
#define TAG_SH          400
#define TAG_WSH         401
#define TAG_MULTI       406
#define TAG_SORTEDMULTI 407
#define TAG_V2          40000       // ur:output v2 registry: 40303, 40304, 40305, 40308

#define CBOR_UINT   0
#define CBOR_BYTES  2
#define CBOR_TEXT   3
#define CBOR_ARRAY  4
#define CBOR_MAP    5
#define CBOR_TAG    6
#define CBOR_SIMPLE 7
#define CBOR_FALSE  20

typedef desc_cbor_t cbor_t;

// One item head: major type and argument (up to 32 bits, no indefinite
// lengths); also read by the UR frame header of main.c (flash audit A10)
bool desc_cbor_head(desc_cbor_t *c, uint8_t *major, uint32_t *arg) {
    if (c->p >= c->end) { return false; }
    uint8_t ib = *c->p++;
    uint8_t ai = ib & 31;
    *major = ib >> 5;
    if (ai < 24) {
        *arg = ai;
        return true;
    }
    uint32_t n = (ai == 24) ? 1 : (ai == 25) ? 2 : (ai == 26) ? 4 : 0;
    if (n == 0 || (uint32_t)(c->end - c->p) < n) { return false; }
    uint32_t v = 0;
    while (n-- > 0) { v = v << 8 | *c->p++; }
    *arg = v;
    return true;
}

static bool cbor_expect(cbor_t *c, uint8_t major, uint32_t *arg) {
    uint8_t m;
    return desc_cbor_head(c, &m, arg) && m == major;
}

// A tag, v1 or v2 number of it
static bool cbor_expect_tag(cbor_t *c, uint32_t tag) {
    uint32_t t;
    return cbor_expect(c, CBOR_TAG, &t) && (t == tag || t == tag + TAG_V2);
}

// Skips one whole item, nested ones included (iterative: no recursion)
static bool cbor_skip(cbor_t *c) {
    uint32_t pending = 1;
    while (pending > 0) {
        uint8_t major;
        uint32_t arg;
        if (!desc_cbor_head(c, &major, &arg)) { return false; }
        pending--;
        if (major == CBOR_BYTES || major == CBOR_TEXT) {
            if ((uint32_t)(c->end - c->p) < arg) { return false; }
            c->p += arg;
        } else if (major == CBOR_ARRAY || major == CBOR_MAP || major == CBOR_TAG) {
            uint32_t rem = (uint32_t)(c->end - c->p);
            // Each item takes a byte at least; a map counts twice, checked before
            // the product wraps (audit IND-H6)
            if (major == CBOR_MAP && arg > rem / 2u) { return false; }
            uint32_t more = (major == CBOR_MAP) ? 2 * arg : (major == CBOR_ARRAY) ? arg : 1;
            if (more > rem || pending > rem - more) { return false; }   // Cannot fit: corrupt
            pending += more;
        }
    }
    return true;
}

// Byte string of exactly 'len' bytes
static bool cbor_bytes(cbor_t *c, uint8_t *out, uint32_t len) {
    uint32_t n;
    if (!cbor_expect(c, CBOR_BYTES, &n) || n != len || (uint32_t)(c->end - c->p) < n) { return false; }
    (void)memcpy(out, c->p, n);
    c->p += n;
    return true;
}

// crypto-keypath of the key origin: components (index, hardened) and source fingerprint
static bool cbor_origin(cbor_t *c, desc_key_t *k) {
    uint32_t n, key, count, v;
    if (!cbor_expect_tag(c, TAG_KEYPATH) || !cbor_expect(c, CBOR_MAP, &n)) { return false; }
    while (n-- > 0) {
        if (!cbor_expect(c, CBOR_UINT, &key)) { return false; }
        if (key == 1) {
            if (!cbor_expect(c, CBOR_ARRAY, &count) || (count & 1)) { return false; }
            k->origin_len = 0;
            for (uint32_t i = 0; i < count / 2; i++) {
                uint8_t major;
                uint32_t hardened;
                if (!cbor_expect(c, CBOR_UINT, &v) || v >= HARDENED) { return false; }
                if (!desc_cbor_head(c, &major, &hardened) || major != CBOR_SIMPLE) { return false; }
                if (hardened != CBOR_FALSE) { v |= HARDENED; }
                if (k->origin_len < DESC_ORIGIN_MAX) { k->origin[k->origin_len] = v; }
                if (k->origin_len < 255) { k->origin_len++; }
            }
        } else if (key == 2) {
            if (!cbor_expect(c, CBOR_UINT, &v)) { return false; }
            k->fingerprint[0] = (uint8_t)(v >> 24);
            k->fingerprint[1] = (uint8_t)(v >> 16);
            k->fingerprint[2] = (uint8_t)(v >> 8);
            k->fingerprint[3] = (uint8_t)v;
        } else if (!cbor_skip(c)) {
            return false;
        }
    }
    return true;
}

// One unhardened child index of a crypto-keypath (BCR-2020-007): the index
// and its is-hardened boolean, which must be false
static bool cbor_child(cbor_t *c, uint32_t *index) {
    uint8_t major;
    uint32_t hardened;
    return cbor_expect(c, CBOR_UINT, index) && *index < HARDENED &&
           desc_cbor_head(c, &major, &hardened) && major == CBOR_SIMPLE && hardened == CBOR_FALSE;
}

// The children of a key (crypto-keypath, CBOR key 7), the branches after the
// xpub, as parse_desc_key() takes them in text (audit 2026-12-20, F-004):
// <0;1>/* (a pair, BCR-2020-007, then a wildcard; *branches 1) or 0/*
// (*branches 2); an empty path says nothing and counts as <0;1>/*. Anything
// else, a hardened step, a range or other indexes, is DESC_ERR_PATH: this
// firmware derives every key on branches 0 and 1. A pair is [index, hardened,
// index, hardened] with no is-hardened of its own; one written after it is
// taken too.
static desc_result_t cbor_children(cbor_t *c, uint8_t *branches) {
    uint32_t n, key, count, a, b, arg;
    uint8_t major;
    uint8_t kinds = 0;                      // 1: pair <0;1>, 2: index 0, then wildcard seen
    bool wildcard = false;

    if (!cbor_expect_tag(c, TAG_KEYPATH) || !cbor_expect(c, CBOR_MAP, &n)) { return DESC_ERR_FORMAT; }
    *branches = 1u;
    while (n-- > 0) {
        if (!cbor_expect(c, CBOR_UINT, &key)) { return DESC_ERR_FORMAT; }
        if (key != 1u) {                    // Source fingerprint, depth
            if (!cbor_skip(c)) { return DESC_ERR_FORMAT; }
            continue;
        }
        if (!cbor_expect(c, CBOR_ARRAY, &count)) { return DESC_ERR_FORMAT; }
        if (count == 0u) { continue; }      // No components: nothing said
        while (count > 0u) {
            cbor_t peek = *c;
            if (!desc_cbor_head(&peek, &major, &arg)) { return DESC_ERR_FORMAT; }
            if (wildcard) { return DESC_ERR_PATH; }         // Nothing after the wildcard
            if (major == CBOR_UINT) {                       // A single index: 0 only, first
                if (kinds != 0u || count < 2u || !cbor_child(c, &a)) { return DESC_ERR_PATH; }
                if (a != 0u) { return DESC_ERR_PATH; }
                kinds = 2u;
                count -= 2u;
            } else if (major == CBOR_ARRAY && arg == 4u) {  // A pair: <0;1> only, first
                *c = peek;
                if (kinds != 0u || !cbor_child(c, &a) || !cbor_child(c, &b)) { return DESC_ERR_PATH; }
                if (a != 0u || b != 1u) { return DESC_ERR_PATH; }
                kinds = 1u;
                count--;
                peek = *c;                                  // An is-hardened after the pair
                if (count > 0u && desc_cbor_head(&peek, &major, &arg) && major == CBOR_SIMPLE) {
                    if (arg != CBOR_FALSE) { return DESC_ERR_PATH; }
                    *c = peek;
                    count--;
                }
            } else if (major == CBOR_ARRAY && arg == 0u) {  // The wildcard, last
                *c = peek;
                if (kinds == 0u || count < 2u || !desc_cbor_head(c, &major, &arg) ||
                    major != CBOR_SIMPLE || arg != CBOR_FALSE) { return DESC_ERR_PATH; }
                wildcard = true;
                count -= 2u;
            } else {                                        // A range, or anything else
                return DESC_ERR_PATH;
            }
        }
        if (!wildcard) { return DESC_ERR_PATH; }
        *branches = kinds;
    }
    return DESC_OK;
}

// crypto-hdkey: an extended public key (key data and chain code); *branches
// as cbor_children() gives them, 1 when the key has no children
static desc_result_t cbor_hdkey(cbor_t *c, desc_key_t *k, uint8_t *branches) {
    uint32_t n, key, v, m;
    bool have_key = false, have_chain = false, have_parent = false;

    *branches = 1u;
    if (!cbor_expect_tag(c, TAG_HDKEY) || !cbor_expect(c, CBOR_MAP, &n)) { return DESC_ERR_KEY; }
    while (n-- > 0) {
        if (!cbor_expect(c, CBOR_UINT, &key)) { return DESC_ERR_FORMAT; }
        switch (key) {
            case 1:                                 // is-master
            case 2: {                               // is-private
                uint8_t major;
                if (!desc_cbor_head(c, &major, &v) || major != CBOR_SIMPLE) { return DESC_ERR_FORMAT; }
                if (v != CBOR_FALSE) { return DESC_ERR_KEY; }
                break;
            }
            case 3:                                 // key-data
                if (!cbor_bytes(c, k->public_key, 33)) { return DESC_ERR_KEY; }
                if (k->public_key[0] != 0x02 && k->public_key[0] != 0x03) { return DESC_ERR_KEY; }
                have_key = true;
                break;
            case 4:                                 // chain-code
                if (!cbor_bytes(c, k->chain_code, 32)) { return DESC_ERR_KEY; }
                have_chain = true;
                break;
            case 5:                                 // use-info: coin type and network
                if (!cbor_expect_tag(c, TAG_COININFO) || !cbor_expect(c, CBOR_MAP, &m)) { return DESC_ERR_FORMAT; }
                while (m-- > 0) {
                    if (!cbor_expect(c, CBOR_UINT, &key)) { return DESC_ERR_FORMAT; }
                    if (key == 1 || key == 2) {     // Coin type BTC only; network 0 mainnet, 1 testnet
                        if (!cbor_expect(c, CBOR_UINT, &v)) { return DESC_ERR_FORMAT; }
                        if (v > ((key == 2) ? 1u : 0u)) { return DESC_ERR_KEY; }
                        if (key == 2) { k->testnet = (v == 1); }
                    } else if (!cbor_skip(c)) {
                        return DESC_ERR_FORMAT;
                    }
                }
                break;
            case 6:                                 // origin
                if (!cbor_origin(c, k)) { return DESC_ERR_FORMAT; }
                break;
            case 8:                                 // parent fingerprint
                if (!cbor_expect(c, CBOR_UINT, &v)) { return DESC_ERR_FORMAT; }
                k->parent_fp[0] = (uint8_t)(v >> 24);
                k->parent_fp[1] = (uint8_t)(v >> 16);
                k->parent_fp[2] = (uint8_t)(v >> 8);
                k->parent_fp[3] = (uint8_t)v;
                have_parent = true;
                break;
            case 7: {                               // children
                desc_result_t r = cbor_children(c, branches);
                if (r != DESC_OK) { return r; }
                break;
            }
            default:                                // name, note...
                if (!cbor_skip(c)) { return DESC_ERR_FORMAT; }
                break;
        }
    }
    // Depth and child number of the xpub come from its origin
    if (have_parent && k->origin_len >= 1 && k->origin_len <= DESC_ORIGIN_MAX) {
        k->depth = k->origin_len;
        k->child = k->origin[k->origin_len - 1];
        k->has_xpub_data = true;
    }
    return (have_key && have_chain) ? DESC_OK : DESC_ERR_KEY;
}

static desc_result_t parse_cbor_output(const uint8_t *data, uint32_t len, desc_wallet_t *w) {
    cbor_t c = { data, data + len };
    uint32_t tag, n, key, count, m = 0;

    if (!cbor_expect(&c, CBOR_TAG, &tag)) { return DESC_ERR_FORMAT; }
    if (tag == TAG_OUTPUT || tag == TAG_OUTPUT + TAG_V2) {
        if (!cbor_expect(&c, CBOR_TAG, &tag)) { return DESC_ERR_FORMAT; }
    }
    if (tag == TAG_SH) {                    // sh(wsh(...)): P2SH-P2WSH
        w->nested = true;
        if (!cbor_expect(&c, CBOR_TAG, &tag)) { return DESC_ERR_FORMAT; }
    }
    if (tag != TAG_WSH) { return DESC_ERR_SCRIPT; }
    if (!cbor_expect(&c, CBOR_TAG, &tag) || (tag != TAG_MULTI && tag != TAG_SORTEDMULTI)) { return DESC_ERR_SCRIPT; }
    w->sorted = (tag == TAG_SORTEDMULTI);

    if (!cbor_expect(&c, CBOR_MAP, &n)) { return DESC_ERR_FORMAT; }
    while (n-- > 0) {
        if (!cbor_expect(&c, CBOR_UINT, &key)) { return DESC_ERR_FORMAT; }
        if (key == 1) {
            if (!cbor_expect(&c, CBOR_UINT, &m)) { return DESC_ERR_FORMAT; }
        } else if (key == 2) {
            if (!cbor_expect(&c, CBOR_ARRAY, &count)) { return DESC_ERR_FORMAT; }
            if (w->key_count != 0) { return DESC_ERR_FORMAT; }     // A second key array: never two
            if (count > DESC_MAX_KEYS) { return DESC_ERR_TOO_MANY; }
            uint8_t branches = 0;           // Of the first key: every other the same, as in text
            for (uint32_t i = 0; i < count; i++) {
                uint8_t these;
                desc_result_t r = cbor_hdkey(&c, &w->keys[w->key_count], &these);
                if (r != DESC_OK) { return r; }
                if (branches != 0u && these != branches) { return DESC_ERR_PATH; }
                branches = these;
                w->key_count++;
            }
        } else if (!cbor_skip(&c)) {
            return DESC_ERR_FORMAT;
        }
    }
    if (c.p != c.end) { return DESC_ERR_FORMAT; }
    if (m == 0 || m > w->key_count) { return DESC_ERR_THRESHOLD; }
    w->threshold = (uint8_t)m;
    w->has_checksum = true;
    return DESC_OK;
}

// --- Public functions ---------------------------------------------------------

// Final checks shared by the formats: the same key twice would weaken the
// policy without showing it, and every key is of the same network (the
// wallet's). Clears the wallet on any error.
static desc_result_t desc_finish(desc_result_t r, desc_wallet_t *out) {
    out->testnet = out->keys[0].testnet;
    for (uint8_t i = 0; r == DESC_OK && i < out->key_count; i++) {
        if (out->keys[i].testnet != out->testnet) { r = DESC_ERR_NETWORK; }
        // Longer than the array: it would be cut here, and the vault would not
        // load it back (audit IND-M9)
        if (out->keys[i].origin_len > DESC_ORIGIN_MAX) { r = DESC_ERR_ORIGIN; }
        for (uint8_t j = i + 1; j < out->key_count; j++) {
            if (memcmp(out->keys[i].public_key, out->keys[j].public_key, 33) == 0) { r = DESC_ERR_DUPLICATE; }
        }
    }
    if (r != DESC_OK) { (void)memset(out, 0, sizeof(*out)); }
    return r;
}

desc_result_t desc_parse_cbor(const uint8_t *data, uint32_t len, desc_wallet_t *out) {
    (void)memset(out, 0, sizeof(*out));
    return desc_finish(parse_cbor_output(data, len, out), out);
}

desc_result_t desc_parse(const char *text, uint32_t len, desc_wallet_t *out) {
    const char *p = text, *end = text + len;
    desc_result_t r = DESC_ERR_FORMAT;

    (void)memset(out, 0, sizeof(*out));
    if (len >= 3 && (uint8_t)p[0] == 0xEF && (uint8_t)p[1] == 0xBB && (uint8_t)p[2] == 0xBF) { p += 3; }

    // The first line that is not empty or a comment decides the format
    while (p < end) {
        const char *eol = p;
        while (eol < end && *eol != '\n' && *eol != '\r') { eol++; }
        const char *a = p, *b = eol;
        while (a < b && (*a == ' ' || *a == '\t')) { a++; }
        while (b > a && (b[-1] == ' ' || b[-1] == '\t')) { b--; }
        if (a < b && *a != '#') {
            cursor_t c = { a, b };
            uint8_t fp[4];
            bool coldcard = accept_label(&c, "NAME:") || accept_label(&c, "POLICY:") ||
                            accept_label(&c, "DERIVATION:") || accept_label(&c, "FORMAT:") ||
                            (read_fingerprint(&c, fp) && (skip_spaces(&c), accept(&c, ':')));
            r = coldcard ? parse_coldcard(p, (uint32_t)(end - p), out)
                         : parse_descriptor(a, (uint32_t)(b - a), out);
            break;
        }
        p = (eol < end) ? eol + 1 : end;
    }

    return desc_finish(r, out);
}

#define DESC_STR2(x) #x
#define DESC_STR(x) DESC_STR2(x)

const char *desc_error_text(desc_result_t r) {
    switch (r) {
        case DESC_OK:            return "OK";
        case DESC_ERR_SCRIPT:    return "ONLY SEGWIT MULTISIG";
        case DESC_ERR_CHECKSUM:  return "BAD CHECKSUM";
        case DESC_ERR_KEY:       return "BAD XPUB";
        case DESC_ERR_NETWORK:   return "MIXED NETWORKS";
        case DESC_ERR_TOO_MANY:  return "MAX " DESC_STR(DESC_MAX_KEYS) " COSIGNERS";
        case DESC_ERR_THRESHOLD: return "BAD M-OF-N";
        case DESC_ERR_PATH:      return "KEY PATHS NOT /<0;1>/*";
        case DESC_ERR_DUPLICATE: return "DUPLICATE KEY";
        case DESC_ERR_KEY_TYPE:  return "XPUB TYPE MISMATCH";
        case DESC_ERR_ORIGIN:    return "KEY PATH TOO LONG";
        default:                 return "UNKNOWN FORMAT";
    }
}

uint32_t desc_witness_script(const uint8_t keys[][33], uint8_t n, uint8_t m, bool sorted, uint8_t *out) {
    uint8_t order[DESC_MAX_KEYS];
    uint32_t len = 0;

    if (n == 0 || n > DESC_MAX_KEYS || m == 0 || m > n) { return 0; }      // Library bound (audit IND-M9)
    for (uint8_t i = 0; i < n; i++) { order[i] = i; }
    if (sorted) {
        // BIP67: compressed keys in lexicographic order (insertion sort, n <= 7)
        for (uint8_t i = 1; i < n; i++) {
            uint8_t v = order[i];
            int j = i - 1;
            while (j >= 0 && memcmp(keys[order[j]], keys[v], 33) > 0) {
                order[j + 1] = order[j];
                j--;
            }
            order[j + 1] = v;
        }
    }
    out[len++] = (uint8_t)(0x50 + m);       // OP_m
    for (uint8_t i = 0; i < n; i++) {
        out[len++] = 33;
        (void)memcpy(&out[len], keys[order[i]], 33);
        len += 33;
    }
    out[len++] = (uint8_t)(0x50 + n);       // OP_n
    out[len++] = 0xAE;                      // OP_CHECKMULTISIG
    return len;
}
// Writers for desc_format(): each returns the end of what it wrote
static char *put_str(char *p, const char *s) {
    while (*s) { *p++ = *s++; }
    return p;
}

static char *put_u32(char *p, uint32_t v) {
    char d[10];
    int k = 0;
    do {
        d[k++] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v != 0);
    while (k > 0) { *p++ = d[--k]; }
    return p;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

// Output descriptor text of w, as wallets write it (keys in the order given,
// "h" for hardened, every key as xpub / tpub ending in /<0;1>/*, the BIP380
// checksum). Needs the xpub data of every key, origins of at most
// DESC_ORIGIN_MAX steps and cap >= DESC_FORMAT_CAP (the longest text of 7 keys):
// 0 otherwise.
uint32_t desc_format(const desc_wallet_t *w, char *out, uint32_t cap, desc_b58check_fn b58check) {
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[78];
    char *p = out;

    if (cap < DESC_FORMAT_CAP || w->key_count == 0 || w->key_count > DESC_MAX_KEYS) { return 0; }
    p = put_str(p, w->nested ? "sh(wsh(" : "wsh(");
    p = put_str(p, w->sorted ? "sortedmulti(" : "multi(");
    p = put_u32(p, w->threshold);
    for (uint8_t i = 0; i < w->key_count; i++) {
        const desc_key_t *k = &w->keys[i];
        if (!k->has_xpub_data || k->origin_len > DESC_ORIGIN_MAX) { return 0; }
        *p++ = ',';
        if (k->origin_len > 0 || (k->fingerprint[0] | k->fingerprint[1] | k->fingerprint[2] | k->fingerprint[3])) {
            *p++ = '[';
            for (int b = 0; b < 4; b++) {
                *p++ = hex[k->fingerprint[b] >> 4];
                *p++ = hex[k->fingerprint[b] & 15];
            }
            for (uint8_t j = 0; j < k->origin_len; j++) {
                *p++ = '/';
                p = put_u32(p, k->origin[j] & ~HARDENED);
                if (k->origin[j] & HARDENED) { *p++ = 'h'; }
            }
            *p++ = ']';
        }
        put_be32(raw, w->testnet ? VER_TPUB : VER_XPUB);
        raw[4] = k->depth;
        (void)memcpy(&raw[5], k->parent_fp, 4);
        put_be32(&raw[9], k->child);
        (void)memcpy(&raw[13], k->chain_code, 32);
        (void)memcpy(&raw[45], k->public_key, 33);
        size_t len = b58check(raw, sizeof(raw), p, 113);        // Its length and the NUL
        if (len < 2) { return 0; }
        p += len - 1;
        p = put_str(p, "/<0;1>/*");
    }
    p = put_str(p, w->nested ? ")))" : "))");
    uint32_t n = (uint32_t)(p - out);
    if (!desc_checksum(out, n, &out[n + 1])) { return 0; }
    out[n] = '#';
    n += 9;
    out[n] = '\0';
    return n;
}

uint32_t desc_pack(const desc_wallet_t *w, uint8_t *out) {
    uint8_t *p = out;
    *p++ = 2;                               // Format 2: with the xpub data of each key
    *p++ = w->threshold;
    *p++ = w->key_count;
    *p++ = (uint8_t)((w->sorted ? 1u : 0u) | (w->has_checksum ? 2u : 0u) | (w->nested ? 4u : 0u) |
                     (w->testnet ? 8u : 0u));
    for (int i = 0; i < w->key_count; i++) {
        const desc_key_t *k = &w->keys[i];
        (void)memcpy(p, k->fingerprint, 4);
        p += 4;
        *p++ = k->origin_len;
        for (int j = 0; j < DESC_ORIGIN_MAX; j++) {
            for (int b = 3; b >= 0; b--) { *p++ = (uint8_t)(k->origin[j] >> (8 * b)); }
        }
        (void)memcpy(p, k->chain_code, 32);
        p += 32;
        (void)memcpy(p, k->public_key, 33);
        p += 33;
        *p++ = k->has_xpub_data ? 1 : 0;
        *p++ = k->depth;
        (void)memcpy(p, k->parent_fp, 4);
        p += 4;
        for (int b = 3; b >= 0; b--) { *p++ = (uint8_t)(k->child >> (8 * b)); }
    }
    return (uint32_t)(p - out);
}

bool desc_unpack(const uint8_t *in, uint32_t len, desc_wallet_t *out) {
    (void)memset(out, 0, sizeof(*out));
    // Format 1 (saved before 2026-11-18) has no xpub data: it loads, but cannot be exported
    if (len < DESC_PACK_HEADER || (in[0] != 1 && in[0] != 2) || in[2] == 0 || in[2] > DESC_MAX_KEYS ||
        in[1] == 0 || in[1] > in[2] || (in[3] & ~15u) != 0 ||
        len != ((in[0] == 1) ? DESC_PACK_HEADER + DESC_PACK_KEY_V1 * in[2] : DESC_PACK_LEN(in[2]))) {
        return false;
    }
    bool fmt2 = in[0] == 2;
    out->threshold = in[1];
    out->key_count = in[2];
    out->sorted = (in[3] & 1u) != 0;
    out->has_checksum = (in[3] & 2u) != 0;
    out->nested = (in[3] & 4u) != 0;
    out->testnet = (in[3] & 8u) != 0;
    const uint8_t *p = in + DESC_PACK_HEADER;
    for (int i = 0; i < out->key_count; i++) {
        desc_key_t *k = &out->keys[i];
        (void)memcpy(k->fingerprint, p, 4);
        p += 4;
        k->origin_len = *p++;
        for (int j = 0; j < DESC_ORIGIN_MAX; j++) {
            k->origin[j] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
            p += 4;
        }
        (void)memcpy(k->chain_code, p, 32);
        p += 32;
        (void)memcpy(k->public_key, p, 33);
        p += 33;
        k->testnet = out->testnet;
        if (fmt2) {
            if (p[0] > 1) {
                (void)memset(out, 0, sizeof(*out));
                return false;
            }
            k->has_xpub_data = p[0] != 0;
            k->depth = p[1];
            (void)memcpy(k->parent_fp, &p[2], 4);
            k->child = (uint32_t)p[6] << 24 | (uint32_t)p[7] << 16 | (uint32_t)p[8] << 8 | p[9];
            p += 10;
        }
        // An origin longer than the array, or a key that is not compressed (audit I1)
        if (k->origin_len > DESC_ORIGIN_MAX || (k->public_key[0] != 0x02 && k->public_key[0] != 0x03)) {
            (void)memset(out, 0, sizeof(*out));
            return false;
        }
        // The same key twice, as desc_finish() refuses when parsing (audit IND-M9)
        for (int j = 0; j < i; j++) {
            if (memcmp(out->keys[j].public_key, k->public_key, 33) == 0) {
                (void)memset(out, 0, sizeof(*out));
                return false;
            }
        }
    }
    return true;
}
