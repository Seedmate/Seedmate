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

typedef struct {
    uint32_t magic, step, fingerprint, stack_peak;
    uint32_t status[24];    // 1 right, 2 wrong
    uint32_t ticks[24];     // Core timer, 12 MHz
    uint32_t t0;            // Start of the current step
    uint8_t spare[64];      // What stands for main()'s share buffers (RAM_TEST)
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
typedef uint8_t *(*scratch_t)(uint32_t *);
typedef void (*hmac512_t)(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
typedef int (*kef_unwrap_t)(const uint8_t *, uint32_t, void *);
typedef int (*kef_open_t)(const uint8_t *, const void *, uint8_t *, uint32_t *);
typedef int (*desc_parse_t)(const char *, uint32_t, void *);
typedef void (*sha_t)(void *);
typedef void (*sha_upd_t)(void *, const uint8_t *, uint32_t);
typedef void (*sha_fin_t)(void *, uint8_t *);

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
    uint32_t cap;
    uint8_t *buf = FN(scratch_t, fountain_scratch_buffer)(&cap);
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
        bool ok = FN(derive_keys_t, bip84_derive_keys)(false) && sign(0) && sign(3);
        R.status[0] = ok ? 1 : 2;
        FN(to_main_t, transition_to_main)();
        mark1();
        copy((void *)A_data_array_256b, ozone_entropy, 16);
        copy((void *)A_bip84_passphrase, ozone_passphrase, sizeof(ozone_passphrase));
        ok = FN(derive_keys_t, bip84_derive_keys)(false);
        FN(config_apply_t, config_apply)(0, false, 3, false);
        R.status[1] = ok ? 1 : 2;
        R.fingerprint = *(volatile uint32_t *)A_bip84_master_fingerprint;
        mark2();
        FN(to_main_t, transition_to_main)();
        mark3();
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
