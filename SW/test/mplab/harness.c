// Runs inside the MPLAB X simulator of the PIC32MM0256GPM036, beside the
// application as XC32 built it (run_binary.py puts both in one image): it
// calls the functions of that binary and compares what they give with the
// vectors of the Python generators. Only the LCD, the delays and the wait for
// a key are patched out; every key press is OK.
//
// main() of the application is replaced by a jump here, so its own start-up
// code has set the stack, gp and the variables. The results stay in the frame
// of harness() (see results_t; the device has no heap since 2026-12-12).
#include <xc.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "addresses.h"      // Written by run_binary.py: A_* from the application's symbols
#include "cases.h"          // Written by run_binary.py: the PSBTs, what they must give, and the rest
#ifdef CT_TEST
#include "bignum.h"         // The types only, from src/crypto
#include "ecdsa.h"
#include "ct_cases.h"       // Written by run_binary.py ct: the secrets and what they must give
#endif

typedef struct {
    uint32_t magic, step, fingerprint, stack_peak;
    uint32_t status[24];    // 1 right, 2 wrong
    uint32_t ticks[24];     // Core timer, 12 MHz
    uint32_t t0;            // Start of the current step
    uint8_t spare[64];      // What stands for main()'s share buffers (RAM_TEST)
#ifdef CT_TEST
    uint32_t ct[CT_OPS][CT_N];  // Core timer ticks of each operation, per secret
    uint32_t ct_ok[CT_OPS];     // Results right, per operation
#endif
} results_t;
// The results live in harness()'s own frame, the top of the stack, which no
// later frame or stack_wipe() (it paints only below its caller) reaches; their
// address is in the word at 0x80007FF0, which the application never uses (its
// bootloader flag is at 0x80007FF8). run_binary.py finds them through it.
#define RESULTS_AT 0x80007FF0u
#define R (**(volatile results_t * volatile *)RESULTS_AT)

#define FN(type, name) ((type)(A_##name | 1u))
typedef bool (*derive_keys_t)(bool);
typedef void (*config_apply_t)(uint32_t, bool, uint8_t, bool);
typedef void (*review_t)(uint8_t *, uint32_t, uint32_t);
typedef void (*hmac512_t)(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
typedef int (*kef_unwrap_t)(const uint8_t *, uint32_t, void *);
typedef int (*kef_open_t)(const uint8_t *, const void *, uint8_t *, uint32_t *);
typedef int (*desc_parse_t)(const char *, uint32_t, void *);
typedef void (*sha_t)(void *);
typedef void (*sha_upd_t)(void *, const uint8_t *, uint32_t);
typedef void (*sha_fin_t)(void *, uint8_t *);
#ifdef CT_TEST
typedef void (*bn_read_t)(const uint8_t *, bignum256 *);
typedef void (*bn_write_t)(const bignum256 *, uint8_t *);
typedef int (*point_mul_t)(const ecdsa_curve *, const bignum256 *, const curve_point *, curve_point *);
typedef void (*bn_inv_t)(bignum256 *, const bignum256 *);
typedef void (*bn_mul_t)(const bignum256 *, bignum256 *, const bignum256 *);
typedef void (*bn_mod_t)(bignum256 *, const bignum256 *);
typedef int (*aes_key_t)(const uint8_t *, void *);
typedef int (*aes_enc_t)(const uint8_t *, uint8_t *, const void *);
typedef void (*gf_mul_t)(void *, const void *);
typedef bool (*consteq_t)(const void *, const void *, uint32_t);
#endif

void __attribute__((noinline, used)) finished(void) {
    R.magic = 0x600DF00D;
    while (1) { }
}

#ifdef RAM_TEST
typedef void (*to_main_t)(void);
void __attribute__((noinline, used)) mark1(void) { R.magic = 1; __asm__ volatile("ssnop"); }
void __attribute__((noinline, used)) mark2(void) { R.magic = 2; __asm__ volatile("ssnop"); }
void __attribute__((noinline, used)) mark3(void) { R.magic = 3; __asm__ volatile("ssnop"); }
#endif

#ifdef RAM_TEST
// Written into the image by run_binary.py: 0 the three marks, 1 and 2 the two
// stops the application calls, 3 and 4 real exceptions of the processor (a load from
// an address with nothing in it; an unaligned load with the stack pointer wrong
// too), which end in a third one. All wipe the RAM and never return
const volatile uint32_t __attribute__((used)) stop_which = 0;
typedef void (*fault_t)(const char *);
#endif

static void start(uint32_t step) { R.step = step; R.t0 = _CP0_GET_COUNT(); }
static void end(uint32_t step, bool ok) {
    R.ticks[step] = _CP0_GET_COUNT() - R.t0;
    R.status[step] = ok ? 1 : 2;
}

static void copy(void *to, const void *from, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) ((volatile uint8_t *)to)[i] = ((const uint8_t *)from)[i];
}

static bool same(const void *a, const void *b, uint32_t n) {
    const uint8_t *p = a, *q = b;
    for (uint32_t i = 0; i < n; i++) if (p[i] != q[i]) return false;
    return true;
}

// Signs a PSBT as the user would: review, every page, confirmation, sign
static bool sign(uint32_t i) {
    // The part buffer of the fountain decoder, as fountain_scratch_buffer()
    // gives it (inlined since the decoder of 2026-12-15)
    uint32_t cap = 35u * 250u;
    uint8_t *buf = (uint8_t *)A_fountain_ram;
    for (uint32_t k = 0; k < cap; k++) ((volatile uint8_t *)buf)[k] = 0;
    copy(buf, cases[i].psbt, cases[i].len);
    FN(config_apply_t, config_apply)(0, cases[i].multi, cases[i].script, cases[i].testnet);
    FN(review_t, psbt_review_and_sign)(buf, cases[i].len, cap);
    return same(buf, cases[i].expect, cases[i].expect_len);
}

void __attribute__((used)) harness(void) {
    volatile results_t results;
    *(volatile uint32_t *)RESULTS_AT = (uint32_t)&results;
    uint8_t out[64];
    uint32_t words[64];
    // The stack guard of the application, as stack_paint()
    for (volatile uint32_t *p = (uint32_t *)A__splim; p < (volatile uint32_t *)__builtin_frame_address(0) - 160; p++) *p = 0x5EED57ACu;
    for (uint32_t i = 0; i < sizeof(results_t) / 4; i++) ((volatile uint32_t *)&results)[i] = 0;

    // No key held: the pins as outputs, high
    ANSELA = ANSELB = ANSELC = 0;
    LATA = LATB = LATC = 0xFFFF;
    TRISA = TRISB = TRISC = 0;

#ifdef RAM_TEST
    // What stays in RAM: the abandon seed, two transactions signed, unloaded;
    // the ozone seed with a passphrase, its keys; unloaded. run_binary.py
    // reads the whole RAM at each mark.
    {
        uint8_t *none[16];
        for (int i = 0; i < 16; i++) none[i] = (uint8_t *)results.spare;          // main()'s share buffers
        *(volatile uint32_t *)A_wipe_shares = (uint32_t)none;
        *(volatile uint32_t *)A_wipe_shares_input = (uint32_t)none;
        *(volatile uint32_t *)A_wipe_sss_result = (uint32_t)results.spare;
        *(volatile uint32_t *)A_wipe_word = *(volatile uint32_t *)A_wipe_result = (uint32_t)results.spare;
        bool ok;
        if (stop_which == 0) {
            ok = FN(derive_keys_t, bip84_derive_keys)(false) && sign(0) && sign(3);
            R.status[0] = ok ? 1 : 2;
            FN(to_main_t, transition_to_main)();
            mark1();
        }
        copy((void *)A_data_array_256b, ozone_entropy, 16);
        copy((void *)A_bip84_passphrase, ozone_passphrase, sizeof(ozone_passphrase));
        ok = FN(derive_keys_t, bip84_derive_keys)(false);
        FN(config_apply_t, config_apply)(0, false, 3, false);
        R.status[1] = ok ? 1 : 2;
        R.fingerprint = *(volatile uint32_t *)A_bip84_master_fingerprint;
        mark2();
        if (stop_which == 1) FN(to_main_t, stack_stop)();
        if (stop_which == 2) FN(fault_t, tc_fault_handler)("");
        if (stop_which == 3) results.spare[0] = *(volatile uint8_t *)0xBD100000u;
        if (stop_which == 4) __asm__ volatile("li $sp, 0x13\n\tlui $2, 0x8000\n\tlw $2, 1($2)" : : : "$2");
        FN(to_main_t, transition_to_main)();
        mark3();
        finished();
    }
#endif
#ifdef CT_TEST
    // Each operation that handles a secret, timed alone with CT_N secrets
    // (run_binary.py ct): the ticks it takes may not depend on the secret
    {
        const ecdsa_curve *curve = (const ecdsa_curve *)A_secp256k1;
        bignum256 k, x;
        curve_point pt;
        uint32_t aes_ctx[64], block[4], h[4];
        uint32_t t;
        for (uint32_t n = 0; n < CT_N; n++) {
            FN(bn_read_t, bn_read_be)(ct_scalar[n], &k);
            t = _CP0_GET_COUNT();
            FN(point_mul_t, point_multiply)(curve, &k, &curve->G, &pt);
            R.ct[0][n] = _CP0_GET_COUNT() - t;
            FN(bn_write_t, bn_write_be)(&pt.x, out);
            R.ct_ok[0] += same(out, ct_point_x[n], 32);

            x = k;
            t = _CP0_GET_COUNT();
            FN(bn_inv_t, bn_inverse)(&x, &curve->order);
            R.ct[1][n] = _CP0_GET_COUNT() - t;
            FN(bn_write_t, bn_write_be)(&x, out);
            R.ct_ok[1] += same(out, ct_inverse[n], 32);

            FN(bn_read_t, bn_read_be)(ct_other, &x);
            t = _CP0_GET_COUNT();
            FN(bn_mul_t, bn_multiply)(&k, &x, &curve->order);
            R.ct[2][n] = _CP0_GET_COUNT() - t;
            FN(bn_mod_t, bn_mod)(&x, &curve->order);
            FN(bn_write_t, bn_write_be)(&x, out);
            R.ct_ok[2] += same(out, ct_product[n], 32);

            t = _CP0_GET_COUNT();
            FN(aes_key_t, aes_encrypt_key256)(ct_key[n], aes_ctx);
            R.ct[3][n] = _CP0_GET_COUNT() - t;
            copy(block, ct_block, 16);
            t = _CP0_GET_COUNT();
            FN(aes_enc_t, aes_encrypt)((const uint8_t *)block, out, aes_ctx);
            R.ct[4][n] = _CP0_GET_COUNT() - t;
            R.ct_ok[3] += 1;
            R.ct_ok[4] += same(out, ct_aes[n], 16);

            copy(block, ct_block, 16);
            copy(h, ct_h[n], 16);
            t = _CP0_GET_COUNT();
            FN(gf_mul_t, gf_mul)(block, h);
            R.ct[5][n] = _CP0_GET_COUNT() - t;
            R.ct_ok[5] += same(block, ct_ghash[n], 16);

            copy(out, ct_key[0], 32);
            if (n + 1 < CT_N) out[2 * n] ^= 0x80;       // A byte that differs, at 0, 2, 4...; the last: equal
            t = _CP0_GET_COUNT();
            bool eq = FN(consteq_t, consteq)(out, ct_key[0], 32);
            R.ct[6][n] = _CP0_GET_COUNT() - t;
            R.ct_ok[6] += eq == (n + 1 == CT_N);

            t = _CP0_GET_COUNT();
            FN(hmac512_t, HmacSha512)(ct_key[n], 32, ct_block, 16, out);
            R.ct[7][n] = _CP0_GET_COUNT() - t;
            R.ct_ok[7] += same(out, ct_hmac[n], 64);
        }
        finished();
    }
#endif
    start(0);                                           // SHA-256
    FN(sha_t, sha256_init)(words);
    FN(sha_upd_t, sha256_update)(words, (const uint8_t *)"abc", 3);
    FN(sha_fin_t, sha256_final)(words, out);
    end(0, same(out, sha256_abc, 32));

    start(1);                                           // HMAC-SHA512, RFC 4231 test case 2
    FN(hmac512_t, HmacSha512)((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out);
    end(1, same(out, hmac512_jefe, 64));

    start(2);                                           // KEF: AES-256-GCM, and a wrong tag refused
    {
        uint32_t n = 0;
        bool ok = FN(kef_unwrap_t, kef_unwrap)(kef_envelope, sizeof(kef_envelope), words) == 0 &&
                  FN(kef_open_t, kef_open)(kef_key, words, out, &n) == 0 && n == 16;
        for (int i = 0; i < 16; i++) ok = ok && out[i] == 0;
        copy(out, kef_key, 32);
        out[0] ^= 1;
        ok = ok && FN(kef_open_t, kef_open)(out, words, out + 32, &n) != 0;
        end(2, ok);
    }

    start(3);                                           // Seed to keys: PBKDF2, BIP32, the vault key
    {
        bool ok = FN(derive_keys_t, bip84_derive_keys)(false);
        R.fingerprint = *(volatile uint32_t *)A_bip84_master_fingerprint;
        end(3, ok && R.fingerprint == 0x73C5DA0A && same((const void *)A_vault_key, vault_key, 32));
    }

    for (uint32_t i = 0; i < CASES; i++) {              // Transactions
        start(4 + i);
        end(4 + i, sign(i));
    }
    {
        volatile uint32_t *p = (uint32_t *)A__splim;
        while (p < (uint32_t *)A__stack && *p == 0x5EED57ACu) p++;
        R.stack_peak = A__stack - (uint32_t)p;
    }
    finished();
}

// What replaces the first instructions of main(), and the boot flash at reset
__asm__(
    ".section .patch_main,\"ax\"\n.set micromips\n.set noreorder\n"
    "lui $25, %hi(harness)\naddiu $25, $25, %lo(harness)\njr $25\nnop\n"
    ".section .boot,\"ax\"\n"
    "lui $25, 0x9d00\nori $25, $25, 0x3801\njr $25\nnop\n.previous\n");
