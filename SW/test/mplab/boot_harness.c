// Runs in the MPLAB X simulator beside the bootloader as XC32 built it
// (run_boot.py): calls its own SHA-256 and public key. main() of the
// bootloader is replaced by a jump here, at 0x9D010000 (unused by it).
#include <xc.h>
#include <stdint.h>
#include <stdbool.h>
#include "boot_addresses.h"
#include "boot_cases.h"

typedef struct { uint32_t magic, status[8], ticks[8], asked; } results_t;
#define R (*(volatile results_t *)0x80006000)
#define FN(type, name) ((type)(A_##name | 1u))

void __attribute__((noinline, used)) finished(void) { R.magic = 0x600DF00D; while (1) { } }

static bool same(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) if (a[i] != b[i]) return false;
    return true;
}
__attribute__((noinline, optimize("O2"))) static void unaligned_copy(uint8_t *d, const uint8_t *s) {
    typedef struct { uint8_t b[32]; } __attribute__((packed)) blk;
    *(blk *)d = *(const blk *)s;
}
static void result(uint32_t i, bool ok, uint32_t t) { R.status[i] = ok ? 1 : 2; R.ticks[i] = _CP0_GET_COUNT() - t; }


// The check of boot_lms.c again, compiled here, on the bootloader's own SHA-256
#define SI FN(void (*)(void), boot_sha_init)
#define SU FN(void (*)(const uint8_t *, uint32_t), boot_sha_update)
#define SF FN(void (*)(uint8_t *), boot_sha_final)
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void start(const uint8_t *id, uint32_t q, uint8_t d) { uint8_t hd[22]; for (int i = 0; i < 16; i++) hd[i] = id[i]; put32(hd + 16, q); hd[20] = d; hd[21] = d; SI(); SU(hd, 22); }
static bool lms_here(const uint8_t *pub, const uint8_t *msg, uint8_t *sig) {
    const uint8_t *id = pub + 8; uint32_t q = be32(sig); uint8_t dg[34], node[32], ch[55];
    start(id, q, 0x81); SU(sig + 8, 32); SU(msg, 32); SF(dg);
    uint32_t sum = 0; for (int i = 0; i < 32; i++) sum += 255u - dg[i]; dg[32] = sum >> 8; dg[33] = sum;
    for (int i = 0; i < 16; i++) ch[i] = id[i]; put32(ch + 16, q);
    for (uint32_t i = 0; i < 34; i++) { uint8_t *y = sig + 40 + i * 32; ch[20] = 0; ch[21] = i; for (int k = 0; k < 32; k++) ch[23 + k] = y[k];
        for (uint32_t j = dg[i]; j < 255; j++) { ch[22] = j; SI(); SU(ch, 55); SF(ch + 23); } for (int k = 0; k < 32; k++) y[k] = ch[23 + k]; }
    start(id, q, 0x80); SU(sig + 40, 34 * 32); SF(node);
    uint32_t r = 1024 + q; start(id, r, 0x82); SU(node, 32); SF(node);
    const uint8_t *sib = sig + 40 + 34 * 32 + 4;
    while (r > 1) { uint32_t odd = r & 1; r >>= 1; start(id, r, 0x83); SU(odd ? sib : node, 32); SU(odd ? node : sib, 32); SF(node); sib += 32; }
    return same(node, pub + 24, 32);
}

void __attribute__((used)) harness(void) {
    uint8_t h[32];
    uint8_t *work = (uint8_t *)0x80006100;
    uint32_t t;
    for (int i = 0; i < 18; i++) ((volatile uint32_t *)0x80006000)[i] = 0;
    t = _CP0_GET_COUNT();                               // 0: SHA-256 of "abc"
    SI(); SU((const uint8_t *)"abc", 3); SF(h);
    result(0, same(h, sha256_abc, 32), t);
    t = _CP0_GET_COUNT();                               // 1: 1452 bytes in one call, many blocks
    SI(); SU(signature, sizeof(signature)); SF(h);
    result(1, same(h, sha256_sig, 32), t);
    t = _CP0_GET_COUNT();                               // 2: 86 bytes in three calls, as the check
    SI(); SU(signature, 22); SU(signature + 22, 32); SU(signature + 54, 32); SF(h);
    result(2, same(h, sha256_86, 32), t);
    // 3, 4: the release signature, and one with a bit changed, checked by the
    // algorithm of boot_lms.c on the bootloader's own SHA-256 and public key
    for (int bad = 0; bad < 2; bad++) {
        for (uint32_t i = 0; i < sizeof(signature); i++) ((volatile uint8_t *)work)[i] = signature[i];
        for (int i = 0; i < 32; i++) ((volatile uint8_t *)h)[i] = file_hash[i];
        if (bad) work[800] ^= 1;
        t = _CP0_GET_COUNT();
        result(3 + bad, lms_here((const uint8_t *)A_boot_lms_public_key, h, work) == !bad, t);
    }
    // 5: whether the simulator stores unaligned words right (SWL / SWR), which
    // the compiled boot_lms_verify() uses to copy each chain value
    uint8_t *dst = (uint8_t *)0x80006A00, *src = (uint8_t *)0x80006B00;
    for (int k = 0; k < 64; k++) { ((volatile uint8_t *)src)[k] = k + 1; ((volatile uint8_t *)dst)[k] = 0; }
    unaligned_copy(dst + 23, src + 40);
    uint32_t lost = 0;
    for (int k = 0; k < 32; k++) if (dst[23 + k] != k + 41) lost++;
    R.status[5] = lost == 0 ? 1 : 2;
    R.ticks[5] = lost;
    finished();
}

// The jump that replaces the start of main()
__asm__(".section .patch_main,\"ax\"\n.set micromips\n.set noreorder\n"
        "lui $25, %hi(harness)\naddiu $25, $25, %lo(harness)\njr $25\nnop\n.text\n");
