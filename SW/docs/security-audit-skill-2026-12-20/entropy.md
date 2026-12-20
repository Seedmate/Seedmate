# Entropy Source Analysis (M/O/A/T): Seedmate Lynx (v2.0rc1)
- Commit: 8d42fe8244549b52b36f417d2826838f134df6bc  Date: 2026-12-19  Origin: https://github.com/Seedmate/Seedmate.git  Module: A

## Entropy source inventory
| ID | Layer | Source / symbol | file:line | Determinism | Draw event | Freq | Persisted | Adversary access | Claimed bits (+where claimed) | Credited bits | Consumers |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S-01 | T | Coin flips (`ROLL_DICE1`, `cSEED_coin`) | SW/src/main.c:14274-14306 | D-NONE | SETUP | per-flip (128 or 256) | no | OBSERVE (physical/camera) | 128 or 256 (`SW/src/screens.c:78` "128 OR 256 COIN FLIPS") | 128 / 256 [basis:assumption] (fair physical coin, 1 bit/flip, `SW/src/main.c:14301,14305`) | mnemonic / seed (`data_array_256b`) |
| S-02 | T | Raw dice rolls (`ROLL_DICE1`, `cSEED_dice` raw) | SW/src/main.c:14277-14304, 4825 | D-NONE | SETUP | per-roll (~77 or ~154) | no | OBSERVE (physical/camera) | 128 or 256 (`SW/src/main.c:4427`) | 128 / 256 [basis:assumption] (fair physical d6, bias-free prefix code 1.667 bits/roll) | mnemonic / seed (`data_array_256b`) |
| S-03 | T | Dice string hash (`DICE_STRING_INPUT`, `cSEED_dice` hash) | SW/src/main.c:14311-14362 | D-NONE | SETUP | >=50 (12w) or >=99 (24w) rolls | no | OBSERVE (physical/camera) | 128 or 256 (`SW/src/app_defs.h:181-182` `c12_rolls=50`, `c24_rolls=99`) | 128 / 255.91 [basis:assumption] (50×log2(6)=129.25; 99×log2(6)=255.91, conditioned via SHA-256) | mnemonic / seed (`data_array_256b`) |
| S-04 | T | Poker cards with replacement (`CARD_INPUT`, `cSEED_cards`) | SW/src/main.c:522-527, 3022-3043, 14418-14475 | D-NONE | SETUP | per-draw (<=128 draws) | no | OBSERVE (physical/camera) | 128 or 256 (`SW/src/main.c:3026`) | 128 / 256 [basis:assumption] (fair 52-card deck with replacement, bias-free 32/16/4 power-of-2 tiers) | mnemonic / seed (`data_array_256b`) |
| S-05 | T | Word pick (`WRITE_WORD`, `cSEED_word`) | SW/src/main.c:13399-13407, 14477-14585 | D-NONE | SETUP | 12 or 24 words | no | OBSERVE (physical/camera) | 128 or 256 (`SW/src/main.c:3064`) | UNKNOWN [basis:UNKNOWN] (depends on physical draw vs human choice; no check or warning) | mnemonic / seed (`data_array_256b`) |
| S-06 | T | Opt-in Stopwatch (`TMR_INPUT`, `cSEED_timer`, OFF by default) | SW/src/main.c:13408-13417, 14217-14248 | D-NONE (human timing) / D-PUBLIC (exposed on TFT) | SETUP | 16 (12w) or 32 (24w) presses | no | OBSERVE (TFT prints every `TMR1` sample in clear hex at `SW/src/main.c:14246`) | 128 or 256 (8 bits/press, `SW/src/main.c:14228`; UI warns `"ENTROPY CANNOT BE VERIFIED"`, `screens.c:79`) | 0–16 against visual observer; UNKNOWN [basis:UNKNOWN] offline (human press jitter quantized by `TMR1` 24 MHz + main-loop poll) | mnemonic / seed (`data_array_256b`) |
| S-07 | T | Imported seeds (keyboard, SeedQR, Compact SeedQR, KEF, raw SD, Shamir merge) | SW/src/main.c:1184-1303, 4232-4257, 12400-12473, 14477-14585 | D-NONE (external) | SETUP | once per load | no | NONE (outside device generation) | 128 or 256 (external creator) | UNKNOWN [basis:UNKNOWN] (imported seed — not a device-generation failure mode per §9) | wallet keys / signing |
| S-08 | T | Keypress timer jitter pool (`update_entropy_coefficients` -> `sss_entropy_pool`) | SW/src/main.c:747-755, 990, 1929, 9281, 9323 | D-NONE (human timing) | PER-SESSION | every keypress | no | OBSERVE (during `TMR_INPUT` Shamir split, `TMR1` shown 30 ms later at `SW/src/main.c:14246`) | unquantified auxiliary jitter (`SW/src/main.c:748`) | UNKNOWN [basis:UNKNOWN] (human keypress timing modulo 2.73 ms `TMR1` wrap) | Shamir coefficients (`expand_sss_coefficients`), Vault ID (`vault_new_id`), KEF IV (`kef_new_iv`) |
| S-09 | M (clock) | `TMR1` (16-bit PBCLK 24 MHz) & `_CP0_GET_COUNT()` (32-bit SYSCLK/2 12 MHz) | SW/src/main.c:4391-4401, 842, 11914, 12285, 12347, 9894 | D-PUBLIC (free-running clock; non-deterministic only via Layer T sample instant) | PER-SESSION / PER-OP | per event | no | OBSERVE (timing/TFT in `TMR_INPUT` & KEF iter count) | auxiliary uniqueness / EFF digit | 0 [basis:standard] (clock registers are not noise sources; entropy derives solely from Layer T press instant) | `S-06`, `S-08`, `expand_sss_coefficients`, `vault_new_id`, `kef_new_iv`, `kef_export_run` iter jitter, `timer_digit`, `snake_run` |
| S-10 | A | RFC 6979 HMAC-SHA256 DRBG (`rfc6979_init`/`rfc6979_next`) | SW/src/psbt_sign.c:236-287 | D-DERIVED | PER-TX | per ECDSA input | no | NONE | 256 (RFC 6979 §3.2) | 256 [basis:standard] (RFC 6979 derived from 256-bit `privkey` + sighash) | ECDSA signing nonce `k` |
| S-11 | A | BIP-340 deterministic nonce (`BIP0340/nonce`, zero `aux_rand`) | SW/src/psbt_sign.c:556-572 | D-DERIVED | PER-TX | per Taproot input | no | NONE | 256 (BIP-340) | 256 [basis:standard] (BIP-340 tagged SHA-256 over `privkey`, `pub_x`, `msg`; unhedged `aux_rand = 0`) | BIP-340 Schnorr signing nonce `k0` |
| S-12 | T | EFF diceword password (`eff_key_press` + optional `timer_digit`) | SW/src/main.c:9893-9900, 10069-10083 | D-NONE | PER-OP | 4 d6/word (1..8 words) | no | OBSERVE (physical/camera) | 10.34 bits/word (4 d6 rolls -> 1296 EFF short wordlist) | 10.34 bits/word [basis:assumption] (fair d6; optional `timer_digit()` adds <=3.32 bits from `TMR1` with ~1.98% fallback `t % 10`) | user passphrase / EFF password tool |
| S-13 | A | BC-UR fountain PRNG (`xoshiro256**`, `SW/src/prng.c`) | SW/src/prng.c:36-74, SW/src/sampler.c:1-64 | D-PUBLIC | PER-TX | per UR part | no | INFLUENCE (seeded from QR `seq_num || checksum`) | 0 (protocol framing only) | 0 [basis:standard] (BCR-2020-005 deterministic fountain code; never reaches crypto) | UR multipart QR fountain decoder |
| S-14 | A | Snake game PRNG (`xorshift32`, `SW/src/snake.c`) | SW/src/snake.c:59-64, 286 | D-PUBLIC | PER-OP | per food item | no | NONE | 0 (game only, comment `SW/src/snake.c:58`) | 0 [basis:standard] (non-cryptographic decoy game) | decoy snake food placement |

## Layer M — Metal
N/A — `PIC32MM0256GPM036` has no hardware TRNG peripheral and the Seedmate Lynx board contains no companion secure element or external noise generator (`SW/src/config/v2/initialization.c`, `SW/BIP39_MCC.X/nbproject/configurations.xml`).

Note on hardware peripherals referenced near entropy code:
- **Timer1 (`TMR1`)** (`SW/src/main.c:4391-4401`) is a 16-bit free-running counter clocked from PBCLK (24 MHz, prescaler 1:1, wrapping every 2.73 ms). It is a deterministic clock, not a silicon noise source; any unpredictability comes solely from the Layer T human keypress instant.
- **ADC1** (`SW/src/main.c:1037-1083`) is used strictly to measure VDD against the internal 1.2 V band-gap reference for low-battery SD write protection; it is never fed into any seed, nonce, or entropy pool (despite an outdated comment `/* ===== Entropy extraction: LSB ADC + timer jitter ===== */` at `SW/src/main.c:4389`).

```c SW/src/main.c:4391-4401
static void tmr1_init(void)
{
    T1CONbits.ON    = 0;        // Turn off Timer1 while configuring
    T1CONbits.TCS   = 0;        // 0 = Internal clock (PBCLK)
    T1CONbits.TGATE = 0;        // Gate disabled
    T1CONbits.TCKPS = 0;        // Prescaler
    T1CONbits.SIDL  = 0;        // Do not stop in Idle
    PMD4bits.T1MD   = 0;
    PR1             = 0xFFFF;
    T1CONbits.ON    = 1;        // Start Timer1
}
```

## Layer O — Operating System
N/A — Bare-metal firmware on `PIC32MM0256GPM036` with no OS, RTOS, or libc RNG shim (`SW/src/config/v2/initialization.c`). Neither `rand()`/`srand()` nor any HAL RNG API is linked into production `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk` (confirmed by SW-05 sweep in `audit-notes/sweeps.md`).

## Layer A — Application

### A.1 Signing nonces (`S-10` RFC 6979 ECDSA, `S-11` BIP-340 Schnorr)
- **ECDSA (`S-10`):** `SW/src/psbt_sign.c:236-287` implements RFC 6979 HMAC-SHA256 deterministic nonce generation (`rfc6979_init` / `rfc6979_next`) keyed by the 32-byte derived private key and 32-byte sighash, with an incrementing 32-bit counter for low-R grinding (`psbt_sign.c:304-322`), strict low-S normalization (`psbt_sign.c:350-354`), and verify-after-sign (`psbt_sign.c:377`). Host cannot supply `k`.
- **BIP-340 Schnorr (`S-11`):** `SW/src/psbt_sign.c:556-572` computes `t = d XOR tagged_hash("BIP0340/aux", zeros32)` and `k0 = tagged_hash("BIP0340/nonce", t || pub_x || msg)`, with verify-after-sign (`psbt_sign.c:611`). Because `zeros32` is hardcoded (no hardware TRNG for `aux_rand`), Schnorr nonces are purely deterministic (`D-DERIVED`, unhedged).
- **Side-channel interaction in `ecdsa.c`:** Both `S-10` and `S-11` call `scalar_multiply(&secp256k1, &k, &R)` (`SW/src/crypto/ecdsa.c:282 -> 210`), where Seedmate modified upstream `trezor-crypto` to remove projective coordinate blinding (`jp->z.val[0] = 1` at `SW/src/crypto/ecdsa.c:114`) and replace constant-time `point_select()` with direct secret-indexed table access (`point_jacobian_add(&pmult[bits >> 1], &jres, curve)` at `SW/src/crypto/ecdsa.c:272`). Tracked as lead `E-05`.

```c SW/src/psbt_sign.c:556-572
    // BIP340 deterministic nonce (aux_rand = 0, no TRNG on device):
    // t = d XOR tagged_hash("BIP0340/aux", 32 zero bytes)
    // k0 = tagged_hash("BIP0340/nonce", t || pub_x || msg) mod n
    memset(buf, 0, 32);
    bip340_tagged_hash("BIP0340/aux", buf, 32, t);
    for (int i = 0; i < 32; i++) { t[i] ^= d_bytes[i]; }

    memcpy(buf, t, 32);
    memcpy(buf + 32, pub_x, 32);
    memcpy(buf + 64, msg32, 32);
    bip340_tagged_hash("BIP0340/nonce", buf, 96, k_bytes);
```

```c SW/src/crypto/ecdsa.c:110-115
void curve_to_jacobian(const curve_point *p, jacobian_curve_point *jp, const bignum256 *prime) {
  jp->x = p->x;
  jp->y = p->y;
  bn_zero(&jp->z);
  jp->z.val[0] = 1;  // Seedmate: z = 1, upstream draws a random z (blinding, audit C1)
}
```

```c SW/src/crypto/ecdsa.c:271-273
    bn_cnegate((sign ^ nsign) & 1, &jres.z, prime);
    point_jacobian_add(&pmult[bits >> 1], &jres, curve);  // Seedmate: direct index, upstream reads all 8 with point_select() (audit C2)
    sign = nsign;
```

### A.2 Auxiliary pool & nonce derivations (`S-08`, `expand_sss_coefficients`, `vault_new_id`, `kef_new_iv`)
- **Shamir coefficients (`SW/src/main.c:840-865`):** `expand_sss_coefficients()` computes `coefficient_buffers[i] = SHA256(sss_entropy_pool[32] || data_array_256b[16|32] || _CP0_GET_COUNT() || (i+1))` for `i = 0..4`, then wipes `ctx` and `sss_entropy_pool` with `memzero()`. Mixing the secret `data_array_256b` guarantees coefficient unpredictability against an adversary who lacks the secret even if `sss_entropy_pool` is known/zeroed.
- **Vault ID & initial counter (`SW/src/main.c:11911-11928`):** `vault_new_id()` computes `SHA256(sss_entropy_pool[32] || TMR1 || _CP0_GET_COUNT() || "VAULT")`, copies 4 bytes to `id` and 63 bits to `*counter`, then wipes `hash`, `ctx`, and `sss_entropy_pool` with `memzero()`. Subsequent Vault AES-256-GCM record nonces are `vault_id[4] || big_endian(counter++)` (`SW/src/vault.c:57-66`).
- **KEF IV (`SW/src/main.c:12283-12295`):** `kef_new_iv()` computes `SHA256(sss_entropy_pool[32] || TMR1 || _CP0_GET_COUNT() || counter++ || "KEF IV")[0..11]` and writes it into the cleartext KEF envelope IV. Unlike `vault_new_id()` and `expand_sss_coefficients()`, `kef_new_iv()` does **not** wipe `digest` or `ctx`, and does **not** ratchet or clear `sss_entropy_pool`. Tracked as lead `E-04`.

```c SW/src/main.c:12283-12295
static void kef_new_iv(uint8_t iv[KEF_IV_LEN]) {
    static uint32_t counter = 0;
    uint32_t mixed[3] = {TMR1, _CP0_GET_COUNT(), counter++};
    uint8_t digest[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, sss_entropy_pool, sizeof(sss_entropy_pool));
    sha256_update(&ctx, (const BYTE *)mixed, sizeof(mixed));
    sha256_update(&ctx, (const BYTE *)"KEF IV", 6);
    sha256_final(&ctx, digest);
    (void)memcpy(iv, digest, KEF_IV_LEN);
}
```

### A.3 Non-cryptographic PRNGs (`S-13` BC-UR fountain, `S-14` Snake game)
- `SW/src/prng.c:36-74` (`xoshiro256**`) is used solely by `SW/src/sampler.c` and `SW/src/fountain.c` to compute deterministic BC-UR fountain-code XOR indices per BCR-2020-005. No seed, key, or nonce path calls `prng_*`.
- `SW/src/snake.c:59-64` (`xorshift32`) is used solely to place food in the decoy Snake game (`snake_run()`, never returns).

## Layer T — Touch

### T.1 Coins (`S-01`, `cSEED_coin`)
- **Read & mapping:** `SW/src/main.c:14274-14306` maps `LEFT_BT` → `"0"` (1 bit) and `RIGHT_BT` → `"1"` (1 bit) directly into `data_array_256b` via `entropy_key()` (`main.c:4771-4786`) → `append_entropy_bits()` (`main.c:3014-3020`). Mapping is 1-to-1 and **bias-free**.
- **Enforced count:** 128 flips (12w) or 256 flips (24w) (`main.c:4427-4428`). **Skip path:** absent (must reach `target_bits`).
- **Conditioning:** **none** (raw coin bits become BIP39 entropy directly; `FM-T2` / `FM-T3` architectural property, lead `E-03`).
- **Health/fairness check:** `check_dice_count_end()` (`main.c:4434`) invokes `entropy_check_ok(NULL, 0)` (`main.c:4904-4919`), which runs an integer 2-bin chi-square test (`limit100 = 1083`, $p \approx 0.001$) and Wald-Wolfowitz runs test. On failure it displays `entropy_warning()` (`main.c:4835-4847`) offering `REDO` or `USE` (warn-and-allow).
- **Independent reproduction:** Documented and directly verifiable (raw 128/256 binary bits + BIP39 checksum word shown on `print_checksum_screen()`, `main.c:3063-3162`, plus `"BINARY WORDLIST"` resource).

### T.2 Raw Dice (`S-02`, `cSEED_dice`, `dice_mode_pointer == 0`)
- **Read & mapping:** `SW/src/main.c:14277-14305, 4825` maps die faces 1..6 via a variable-length prefix code: `4→"0"`, `5→"1"`, `6→"00"`, `1→"01"`, `2→"10"`, `3→"11"`. Each 1-bit outcome has equal probability 1/6 and each 2-bit outcome has equal probability 1/6; bit-0 and bit-1 marginals are exactly 1/2, so the mapping is **mathematically bias-free** (1.667 expected bits/roll). An excess 129th/257th bit on the last roll is discarded (`main.c:3073, 3132-3145`).
- **Enforced count:** Continues until `bit_count_dice >= 128` or `256`. **Skip path:** absent.
- **Conditioning:** **none** (raw mapped bits go directly into `data_array_256b`, lead `E-03`).
- **Health/fairness check:** `entropy_check_ok(NULL, 0)` (`main.c:4886-4903`) reconstructs face counts from `dice_two_bits` + entropy bits and runs 6-face chi-square (`limit100 = 2052`, $p \approx 0.001$, warn-and-allow).
- **Independent reproduction:** Documented via on-screen bit/checksum preview and `DICE TESTER` / `BINARY WORDLIST` resources.

### T.3 Dice String Hash (`S-03`, `cSEED_dice`, `dice_mode_pointer == 1`)
- **Read & mapping:** `SW/src/main.c:14311-14362` records ASCII `'1'..'6'` into `dice_string_buf` (up to 500 rolls, `SW/src/app_defs.h:180`). In `0-5 MODE (KEYSTONE)`, `'6'` is replaced by `'0'` after the fairness check (`main.c:14334-14340`).
- **Enforced count:** `DONE` key (`dice_input_idx == 6`) only proceeds when `len >= target` where `c12_rolls = 50` ($129.25$ bits) and `c24_rolls = 99` ($255.91$ bits, `SW/src/app_defs.h:181-182`). **Skip path:** absent.
- **Conditioning:** **SHA-256** over the exact ASCII roll string (`main.c:14343-14352`), first 16 or 32 bytes copied to `data_array_256b`. **Bias-free** (full roll string hashed).
- **Health/fairness check:** `entropy_check_ok(dice_string_buf, len)` (`main.c:14330, 4890-4903`), 6-face chi-square at $p \approx 0.001$, warn-and-allow.
- **Independent reproduction:** Fully reproducible on any external machine via `sha256(roll_string)` (standard Coldcard 1–6 / Keystone 0–5 conventions).

### T.4 Poker Cards (`S-04`, `cSEED_cards`)
- **Read & mapping:** `card_intro()` (`SW/src/main.c:12478-12490`) instructs replacement and reshuffling after every card. `card_entropy_map[52]` (`main.c:522-527`) splits 52 cards into three power-of-two tiers: cards 0..31 → 5 bits (`00000`..`11111`), cards 32..47 → 4 bits (`0000`..`1111`), cards 48..51 → 2 bits (`00`..`11`). Conditional on each tier, output bits are uniform, making the mapping **bias-free** assuming uniform draws with replacement.
- **Enforced count:** Until `bit_count_dice >= 128` or `256` (capped at `cCARD_MAX_HISTORY = 128` cards, sufficient even for 128 consecutive 2-bit cards). **Skip path:** absent.
- **Conditioning:** **none** (raw mapped bits directly enter `data_array_256b`, lead `E-03`).
- **Health/fairness check:** `entropy_check_ok(NULL, 0)` (`main.c:4920-4940`) checks max single-card count and 4-suit chi-square (`limit100 = 1627`, $p \approx 0.001$, warn-and-allow).
- **Independent reproduction:** Deterministic table mapping (`card_entropy_map`) with on-screen bit/checksum preview.

### T.5 Random Word Pick (`S-05`, `cSEED_word`)
- **Read & mapping:** `SW/src/main.c:13399-13407, 14477-14585` lets the user enter 12 or 24 BIP39 words on the keyboard via `write_11bit_value(data_array_256b, word_number, find_word_index(found))` (`main.c:14503`). After the 12th/24th word (`word_number > entropy_bits / 11`), `main.c:14518` skips restore checksum verification and calls `print_checksum_screen()` (`main.c:14577`, `3063-3162`), which keeps the top 7 bits (12w) or 3 bits (24w) of the user's final word and computes the valid BIP39 checksum word.
- **Enforced count:** 12 or 24 words. **Skip path:** absent, **but** no warning screen cautions against mental word selection (only help line `"DRAW WORDS ONE BY ONE"` at `SW/src/screens.c:78`) and **`entropy_check_ok()` is never called** (`FM-T4` + `FM-T10`, lead `E-02`).
- **Conditioning:** **none**.
- **Independent reproduction:** Direct BIP39 11-bit encoding + SHA-256 checksum word.

```c SW/src/main.c:14503-14519
                                write_11bit_value(data_array_256b, word_number,  find_word_index(found));
                                clear_string(word);
                                found_bool= false;

                                if (word_number > (entropy_bits / 11)) { // All words are already entered
                                    black_screen();
                                    if (main_pointer == cMAIN_create && seed_pointer == cSEED_triple) {
                                        estado = PROCESS_TRIPLE;
                                        break;
                                    }
                                    if (main_pointer == cMAIN_RECOVER) {   // Any checksum: SEED RECOVERY looks for the right words
                                        recovery_run();
                                        stack_wipe();      // Its dead frames held words and candidates
                                        break;
                                    }
                                    if (main_pointer !=cMAIN_create) { // Check checksum
                                        if(!matches_last_word_checksum(data_array_256b,result,size_pointer)){
```

### T.6 Stopwatch (`S-06`, `cSEED_timer`, OFF by default in Settings)
- **Read & mapping:** Disabled by default (`stopwatch_enabled = false`, `SW/src/main.c:153`, gated under `SETTINGS > SEED SETTINGS > STOPWATCH SEED` with yellow warning `"THE ORIGIN OF ITS ENTROPY CANNOT BE VERIFIED"`, `SW/src/screens.c:1888-1889`, menu label `"STOPWATCH TEST ONLY"`, `screens.c:55`). When run (`SW/src/main.c:13408-13417, 14217-14248`), each `OK_BT` press reads 16-bit `time_now = TMR1` (after `poll_main_key()`'s 30 ms debounce), hashes `time_now` into `stopwatch_ctx` initialized with `"SEEDMATE STOPWATCH"`, increments `bit_count_dice += 8`, and **draws `time_now` in plaintext hex on the TFT (`draw_hex16(...)` at `main.c:14246`)**.
- **Enforced count:** 16 presses (12w) or 32 presses (24w), crediting 8 bits per press. **Skip path:** absent.
- **Conditioning:** **SHA-256** over `"SEEDMATE STOPWATCH" || le16(t_0) || ... || le16(t_{N-1})`.
- **Health/fairness check:** `check_dice_count_end()` calls `entropy_check_ok(NULL, 0)` (`main.c:4434`), which has **no branch** for `cSEED_timer` (`main.c:4886-4940`) and silently returns `true` — even if `TMR1` were stopped or returned identical values (`FM-T10`).
- **Critical exposure (`FM-T6`):** Displaying every 16-bit `time_now` on screen exposes `t_0..t_{N-2}` continuously (and `t_{N-1}` briefly before `black_screen()`), letting any visual observer or camera recompute `SHA256("SEEDMATE STOPWATCH" || t_0..t_{N-1})` with at most $2^{16}$ guesses for the last sample (lead `E-01`).
- **Independent reproduction:** Reproducible from the on-screen hex values (`SHA256("SEEDMATE STOPWATCH" || le16(samples))`), though the hardware timer's independence from bias cannot be independently verified.

```c SW/src/main.c:14217-14248
            case TMR_INPUT:
                switch (pulsed_bt) {
                    case OK_BT:
                        time_now = TMR1;
                        if (main_pointer == cMAIN_create) {
                            // STOPWATCH seed (audit L4): the timer runs from the same clock as
                            // the loop that reads it, so a sample is not 16 random bits. Each
                            // one counts as 8 (twice the presses) and the seed is the SHA-256
                            // of all of them, which spreads their randomness over every bit
                            int target = (size_pointer == cSIZE_12) ? 128 : 256;
                            sha256_update(&stopwatch_ctx, (const BYTE *)&time_now, sizeof(time_now));
                            bit_count_dice += 8;
                            last_input_len = 0;
                            if (bit_count_dice >= target) {
                                uint8_t hash[SHA256_BLOCK_SIZE];
                                sha256_final(&stopwatch_ctx, hash);
                                memzero(data_array_256b, sizeof(data_array_256b));
                                (void)memcpy(data_array_256b, hash, (size_t)target / 8u);
                                memzero(hash, sizeof(hash));
                                memzero(&stopwatch_ctx, sizeof(stopwatch_ctx));
                            }
                        } else {
                            last_input_len = 16;
                            for (int i = 15; i >= 0; i--) {
                                int bit_i = (int)((time_now >> i) & 1u);
                                set_bit(data_array_256b, bit_count_dice, bit_i);
                                bit_count_dice+=1;
                            }
                        }
                        draw_hex16(dice_x_pointer, dice_y_pointer, time_now, 1, ST7735_WHITE, ST7735_BLACK, 1);
                        dice_xy_pointer_line_adjust();
                        if (check_dice_count_end()){
```

### T.7 Mix Entropy / Seed XOR (`cSEED_mix` / `cMAIN_XOR`) & Triple Mnemonic (`cSEED_triple`)
- **Mix Entropy (`SW/src/main.c:12979-12984, 13475-13480`):** Combines 2–4 user-supplied seeds via byte-wise XOR. If at least one input is independent and full-entropy, XOR preserves its entropy (provided inputs are independent and distinct).
- **Triple Mnemonic (`SW/src/main.c:4683-4748`):** Takes a 24-word seed, overwrites bits 128..131 with word-12 checksum, and increments bits 132..255 until the second 12-word half also has a valid 4-bit checksum. Inherently constrains 4 bits of the second half (248 independent bits for the 24w seed; 124 independent bits for the second 12w seed).

## Layer resilience matrix
| Layer | Detection mechanism (file:line) | What it cannot catch | Tolerance if this layer yields zero | Independent survivors |
|---|---|---|---|---|
| M | N/A — no hardware TRNG peripheral on `PIC32MM0256GPM036` | Any clock stop/determinism of `TMR1` in `STOPWATCH` (`SW/src/main.c:14220`) has no stuck-timer check | Seed creation (coins/dice/cards) does not depend on Layer M; `STOPWATCH` collapses to constant if `TMR1` stalls | T (for coins/dice/cards/words); none for `STOPWATCH` |
| O | N/A — bare-metal firmware with no OS RNG | N/A | N/A (not on chain) | T |
| A | `SW/test/entropy/test_entropy_check.c` (host test of `entropy_check_ok`); RFC 6979 / BIP-340 verify-after-sign (`SW/src/psbt_sign.c:377,611`) | `entropy_check_ok()` has no branch for `cSEED_word` or `cSEED_timer`, and warns-and-allows (`SW/src/main.c:4843-4846`) | For coins/raw-dice/cards, Layer A does not generate entropy; for signing nonces (`S-10`/`S-11`), Layer A is the sole layer (derived from secret key) | T (seed creation); none (signing nonces, deterministic by design) |
| T | `entropy_check_ok()` (`SW/src/main.c:4879-4942`: chi-square on dice/coins/card suits, runs test on coins, max-card count on cards; $p=0.001$, warn-and-allow) | Biased/human-chosen words in `cSEED_word` (unchecked), deterministic/observed `STOPWATCH` (`cSEED_timer`, unchecked), subtle biases below $p=0.001$, or user choosing `USE` on warning | **None** on single-source create paths (seed becomes constant/low-entropy); tolerated only if user explicitly runs `MIX ENTROPY` (XOR) with an independent second seed | None (single-source); other T inputs under `MIX ENTROPY` |

- **Cross-layer detection:** Layer A (`entropy_check_ok()`) can detect gross statistical skew ($p < 0.001$) in Layer T for coins, dice, and cards, but only warns-and-allows, cannot detect human-chosen low-entropy patterns in `cSEED_word` or visual observation/timer-stall in `cSEED_timer`, and cannot detect any non-randomness after SHA-256 conditioning.
- **Survivability verdict:** survives total failure of `{M, O}` on primary physical create modes (`coins`, `dice`, `cards`); single point of failure: `{T}` for seed generation (by design — air-gapped TRNG-less hardware wallet; user can add multi-source T resilience via `MIX ENTROPY`), and `{A}` (deterministic secret-keyed derivation) for signing nonces.

## Chain: mnemonic / seed generation
*(Primary recommended paths: `THROW COINS`, `ROLL DICE` raw/hash, `POKER CARDS`; plus optional `RANDOM WORD PICK` and opt-in `STOPWATCH TEST ONLY`.)*

| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-01 | Coin flip entry (`cSEED_coin`) | read | T | SW/src/main.c:14301,14305 | `entropy_key("0"/"1", 1)` | 1 bit per flip in `data_array_256b` | D-NONE | n/a (source) | 1 | yes |
| 2 | S-01 | 128 or 256 coin flips | concat | T | SW/src/main.c:4427-4428, 3014-3020 | `append_entropy_bits` until `bit_count_dice >= target_bits` | `data_array_256b[0..15\|31]` | D-NONE | 1 | 128 or 256 | yes |
| 3 | S-01 | Fairness check + checksum word | consume | A | SW/src/main.c:4434, 4904-4919, 3063-3162 | `entropy_check_ok` -> `print_checksum_screen` | BIP39 12w/24w mnemonic | D-NONE | 128 or 256 | 128 or 256 | yes |
| 1b | S-03 | Dice string entry (`cSEED_dice` hash) | read | T | SW/src/main.c:14317-14328 | `add_char_dice(dice_string_buf, ...)` | 1 die face `'1'..'6'` | D-NONE | n/a (source) | 2.585 | yes |
| 2b | S-03 | >=50 (12w) or >=99 (24w) rolls | concat | T | SW/src/main.c:14314, 14330, SW/src/app_defs.h:181-182 | `len >= target` + `entropy_check_ok` | `dice_string_buf[0..len-1]` | D-NONE | 2.585 | 129.25 or 255.91 | yes |
| 3b | S-03 | SHA-256 conditioning | expand | A | SW/src/main.c:14343-14352, SW/src/sha256.c:100-158 | `sha256_update` + `sha256_final` | `data_array_256b[0..15\|31]` | D-NONE | 129.25 or 255.91 | 128 or 256 | yes |
| 1c | S-06 | Opt-in Stopwatch sample (`cSEED_timer`) | read | T | SW/src/main.c:14220, 14227 | `time_now = TMR1` -> `sha256_update(&stopwatch_ctx, ...)` | 16-bit timer sample (**printed in hex on TFT at `main.c:14246`**) | D-NONE (D-PUBLIC to visual observer) | n/a (source) | 16 (claimed 8) | yes |
| 2c | S-06 | 16 (12w) or 32 (24w) presses | concat | T | SW/src/main.c:14226-14236 | `bit_count_dice += 8` until `target` -> `sha256_final` | `data_array_256b[0..15\|31]` | D-NONE (D-PUBLIC to visual observer) | 8 (claimed) | 128 or 256 | yes |

- **Weakest link:** Across all enabled `CREATE` paths, the weakest default-reachable link is `S-05` (`RANDOM WORD PICK`, `SW/src/main.c:13399, 14503-14578`), which accepts human-selected words with zero warning screen and zero statistical test; when enabled in Settings, `S-06` (`STOPWATCH TEST ONLY`, `SW/src/main.c:14217-14248`) is weaker still because `draw_hex16()` at `SW/src/main.c:14246` prints every raw `TMR1` input in clear hex on the TFT and skips all statistical/stuck-timer checks. On the primary physical paths (`S-01` coins, `S-02` raw dice, `S-03` dice string hash, `S-04` cards), the weakest link is physical/human input bias (mitigated by bias-free mappings and $p=0.001$ statistical warnings, though raw modes lack hash conditioning and warnings are dismissible).
- **Verdict:** T-rooted  **Entropy at consumer:** 128 or 256 bits [basis:assumption] on fair coins (`S-01`), raw dice (`S-02`), cards (`S-04`); 128 or 255.91 bits [basis:assumption] on dice string hash (`S-03`); UNKNOWN [basis:UNKNOWN] on `RANDOM WORD PICK` (`S-05`) and `STOPWATCH` (`S-06`, 0–16 bits against visual observer).

## Chain: signing nonce
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-10 | ECDSA RFC 6979 init | read | A | SW/src/psbt_sign.c:236-267, 297 | `rfc6979_init(&rng, privkey, digest)` | HMAC-SHA256 DRBG state `(K, V)` | D-DERIVED | 256 + 256 | 256 | yes |
| 2 | S-10 | ECDSA candidate `k` + low-R grind | expand | A | SW/src/psbt_sign.c:269-287, 304-322 | `rfc6979_next` -> `scalar_multiply` (`SW/src/crypto/ecdsa.c:282`) | nonce `k` in `[1, n-1]` (`R.x` low-R) | D-DERIVED | 256 | 256 | yes |
| 3 | S-10 | ECDSA sign + low-S + verify | consume | A | SW/src/psbt_sign.c:324-377 | `bn_inverse` (Fermat, `USE_INVERSE_FAST=0`) + low-S + `ecdsa_verify_raw` | DER signature `(r, s)` | D-DERIVED | 256 | 512 | yes |
| 1b | S-11 | BIP-340 Schnorr nonce | read | A | SW/src/psbt_sign.c:556-572 | `bip340_tagged_hash("BIP0340/aux", 0)` -> `BIP0340/nonce` | `k0` mod `n` (unhedged, `aux_rand = 0`) | D-DERIVED | 256 + 256 + 256 | 256 | yes |
| 2b | S-11 | Schnorr `R = k*G` + sign + verify | consume | A | SW/src/psbt_sign.c:572-611 | `scalar_multiply` (`SW/src/crypto/ecdsa.c:282`) + `bip340_verify` | 64-byte Schnorr signature `(R.x, s)` | D-DERIVED | 256 | 512 | yes |

- **Scheme:** RFC6979 (ECDSA) and BIP340 without `aux_rand` (Taproot Schnorr)
- **Host can supply k:** no (`SW/src/psbt_sign.c:297, 559-567` derive `k` strictly from device-derived `privkey` and computed sighash; PSBT fields never enter `k`)  **Low-S normalization:** `SW/src/psbt_sign.c:350-354`  **Verdict:** `D-DERIVED` (correct determinism; unhedged against fault attacks, and `scalar_multiply` lacks projective blinding and constant-time table selection at `SW/src/crypto/ecdsa.c:114, 272` — lead `E-05`).

## Chain: Shamir split coefficients
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-08 | Keypress `TMR1` XOR into pool | read | T | SW/src/main.c:747-755 | `update_entropy_coefficients()` | `sss_entropy_pool[32]` | D-NONE | n/a (source) | 256 (buffer) | yes |
| 2 | S-08 + S-09 + secret | Keyed SHA-256 coefficient derivation | combine:HASH | A | SW/src/main.c:840-865 | `expand_sss_coefficients()` | `coefficient_buffers[0..4][32]` | D-DERIVED (plus T jitter) | 256 + 128/256 + 32 + 8 | 256 × 5 | yes |
| 3 | S-08 | Polynomial evaluation | consume | A | SW/src/main.c:4350-4370 | `sss_split_kofm()` | Shamir shares `sh1..sh9` | D-DERIVED | 256 × (k-1) | 128 or 256 per share | yes |

## Chain: Vault ID and KEF IV
| # | Source ID | Hop | Op | Layer | file:line | Symbol / branch | Resolves to | Determinism | width_in | width_out | Opened? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S-08 + S-09 | Vault ID & starting counter | combine:HASH | A | SW/src/main.c:11911-11928 | `vault_new_id()` | `vault_id[4]` + 63-bit `counter` (wipes pool) | D-NONE (T jitter) | 256 + 64 | 95 | yes |
| 2 | S-08 + S-09 | Vault AES-256-GCM record IV | expand | A | SW/src/vault.c:57-66 | `vault_nonce(id, counter++)` | 96-bit unique GCM IV | D-DERIVED (monotonic counter) | 95 | 96 | yes |
| 1b | S-08 + S-09 | KEF AES-256-GCM IV | combine:HASH | A | SW/src/main.c:12283-12295 | `kef_new_iv()` | 96-bit KEF IV (pool NOT wiped/ratcheted) | D-NONE (T jitter + session counter) | 256 + 96 | 96 | yes |

## Mixing & combiners
| Site file:line | Input IDs | Combiner | combined_width_in | width_out | Verdict |
|---|---|---|---|---|---|
| SW/src/main.c:847-852 | S-08 + secret + S-09 | HASH | 256 + 128/256 + 32 | 256 | sound (secret-keyed SHA-256; pool wiped at line 864) |
| SW/src/main.c:11917-11920 | S-08 + S-09 | HASH | 256 + 64 | 95 | sound for non-secret uniqueness (`vault_id` + 63-bit counter; pool wiped at line 11927) |
| SW/src/main.c:12290-12294 | S-08 + S-09 | HASH | 256 + 96 | 96 | minor hygiene gap: `sss_entropy_pool`, `digest`, `ctx` not wiped/ratcheted (`E-04`) |
| SW/src/main.c:14227-14234 | S-06 (16 or 32 samples) | HASH | 256 or 512 (raw) | 128 or 256 | broken confidentiality: raw samples displayed in clear hex on TFT (`E-01`) |
| SW/src/main.c:14345-14352 | S-03 (>=50 or >=99 rolls) | HASH | >=129.25 or >=255.91 | 128 or 256 | sound SHA-256 conditioning of physical dice rolls |
| SW/src/main.c:13475-13480, 14552 | S-07/T inputs (2–4 seeds) | XOR | 128/256 × (2..4) | 128 or 256 | sound if inputs are independent and distinct |

## Mixing site detail

### Site SW/src/main.c:847-852
- inputs: `sss_entropy_pool` (S-08, 256-bit buffer, UNKNOWN min-entropy), `data_array_256b` (secret seed, 128 or 256 bits), `_CP0_GET_COUNT()` (S-09, 32 bits, 0 credited), `index_byte` (8 bits)
- combiner: HASH (SHA-256)
- combined_width_in: 256 + 128/256 + 32 + 8
- width_out: 256 (per coefficient `i = 0..4`)
- ordering_binding: fixed-order concatenation inside `sha256_update`
- ordering_justification: distinct fixed-length prefixes (`32` + `16|32` + `4` + `1`) with per-coefficient index `1..5`
- independence: `data_array_256b` is the secret seed; `sss_entropy_pool` is keypress timing jitter; even if `sss_entropy_pool` and `_CP0_GET_COUNT()` are completely known, the SHA-256 input contains the full secret seed
- degenerate_input_check: none found on `sss_entropy_pool`, but mitigated by mixing `data_array_256b` (secret-keyed)
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

### Site SW/src/main.c:11917-11920
- inputs: `sss_entropy_pool` (S-08, 256-bit buffer), `TMR1` + `_CP0_GET_COUNT()` (S-09, 64 bits), `"VAULT"` (40-bit domain tag)
- combiner: HASH (SHA-256)
- combined_width_in: 256 + 64 + 40
- width_out: 95 (`id[4]` + 63-bit starting counter)
- ordering_binding: fixed-order concatenation with domain tag `"VAULT"`
- ordering_justification: non-secret uniqueness seed for per-card Vault header; pool wiped at `SW/src/main.c:11927`
- independence: single source (Layer T keypress jitter); only collision-resistance across initialized SD cards is required
- degenerate_input_check: none found
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

### Site SW/src/main.c:12290-12294
- inputs: `sss_entropy_pool` (S-08, 256-bit buffer), `{TMR1, _CP0_GET_COUNT(), counter++}` (S-09, 96 bits), `"KEF IV"` (48-bit domain tag)
- combiner: HASH (SHA-256)
- combined_width_in: 256 + 96 + 48
- width_out: 96 (12-byte AES-GCM IV)
- ordering_binding: fixed-order concatenation with domain tag `"KEF IV"`
- ordering_justification: monotonic in-session `counter++` prevents in-session IV reuse; domain tag separates from `"VAULT"` and Shamir
- independence: single source (Layer T keypress jitter); across power cycles, `counter` resets to 0 and `sss_entropy_pool` is populated by keypress timings during seed/key entry (and PBKDF2 iteration count is additionally jittered by `TMR1 % (base/10)` at `SW/src/main.c:12347`)
- degenerate_input_check: none found; furthermore `sss_entropy_pool`, `digest`, and `ctx` are not wiped/ratcheted after deriving the public IV (`E-04`)
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

### Site SW/src/main.c:14227-14234
- inputs: 16 (12w) or 32 (24w) 16-bit `TMR1` samples (S-06), `"SEEDMATE STOPWATCH"` (144-bit domain tag)
- combiner: HASH (SHA-256)
- combined_width_in: 256 or 512 (raw timer bits; claimed 128 or 256)
- width_out: 128 or 256
- ordering_binding: sequential press order inside streaming `SHA256_CTX`
- ordering_justification: SHA-256 spreads press jitter across all output bits
- independence: single source (`TMR1` sampled on `OK_BT`), **and all samples are drawn on screen in hex at `SW/src/main.c:14246`** (`E-01`)
- degenerate_input_check: none found (`entropy_check_ok()` skips `cSEED_timer`)
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

### Site SW/src/main.c:14345-14352
- inputs: ASCII dice string `dice_string_buf[0..len-1]` (S-03, `len >= 50` or `>= 99`)
- combiner: HASH (SHA-256)
- combined_width_in: >=129.25 (12w) or >=255.91 (24w)
- width_out: 128 or 256
- ordering_binding: sequential roll order
- ordering_justification: matches Coldcard/Keystone reproducible dice-hash specification
- independence: single physical source (Layer T physical die)
- degenerate_input_check: `entropy_check_ok(dice_string_buf, len)` at `SW/src/main.c:14330` (6-face chi-square at $p=0.001$, warn-and-allow)
- external_entropy_role: none
- commitment: n/a
- reveal: n/a

### Site SW/src/main.c:13475-13480, 14552
- inputs: 2, 3, or 4 user-supplied 12w/24w seeds
- combiner: XOR
- combined_width_in: 256..1024 (for 24w) or 128..512 (for 12w)
- width_out: 128 or 256
- ordering_binding: n/a-commutative
- ordering_justification: byte-wise XOR is commutative and associative
- independence: user responsibility; if two identical inputs are XORed, output cancels to zero
- degenerate_input_check: none found (XORing identical seeds yields all-zero entropy without warning — verify in Phase 3 if `multi_input_store` checks duplicate inputs)
- external_entropy_role: user-supplied seeds
- commitment: n/a
- reveal: n/a

## Degradation matrix
| Source ID | Failure mode | Detected at file:line? | Output on failure | Resulting chain layer |
|---|---|---|---|---|
| S-01 | returns error | n/a (button input cannot error) | — | — |
| S-01 | returns success with constant/zero output | SW/src/main.c:4904-4919 (warn-and-allow) | warns `COINS DO NOT LOOK FAIR`; if user presses `USE`, all-zero/constant seed is accepted | T (0 bits) |
| S-02 | returns error | n/a (button input cannot error) | — | — |
| S-02 | returns success with constant/zero output | SW/src/main.c:4886-4903 (warn-and-allow) | warns `DICE DO NOT LOOK FAIR`; if user presses `USE`, constant-face seed is accepted | T (0 bits) |
| S-03 | returns error | n/a (button input cannot error) | — | — |
| S-03 | returns success with constant/zero output | SW/src/main.c:14330, 4890-4903 (warn-and-allow) | warns `DICE DO NOT LOOK FAIR`; if user presses `USE`, `SHA256("111...1")` is accepted | A over constant T (0 bits) |
| S-04 | returns error | n/a (button input cannot error) | — | — |
| S-04 | returns success with constant/zero output | SW/src/main.c:4920-4940 (warn-and-allow) | warns `CARDS NOT SHUFFLED WELL`; if user presses `USE`, repeated-card seed is accepted | T (0 bits) |
| S-05 | returns error | n/a (keyboard input cannot error) | — | — |
| S-05 | returns success with constant/zero output | none found (`entropy_check_ok` not called at `SW/src/main.c:14576-14579`) | all-`"abandon"` or human-chosen words silently accepted with computed checksum word | T (0 / low bits) |
| S-06 | returns error | n/a (`TMR1` register read cannot return error) | — | — |
| S-06 | returns success with constant/zero output | none found (`entropy_check_ok` has no branch for `cSEED_timer` at `SW/src/main.c:4886-4940`) | `SHA256("SEEDMATE STOPWATCH" \|\| 0x0000...)` silently accepted as seed | A over constant M (0 bits) |
| S-08 | returns error | n/a (`TMR1` register read cannot return error) | — | — |
| S-08 | returns success with constant/zero output | none found | `sss_entropy_pool` stays 0; Shamir coefficients remain secret-keyed via `data_array_256b`, while Vault ID / KEF IV fall back to `_CP0_GET_COUNT()` + `counter++` | A (Shamir secret-keyed; KEF/Vault counter/clock) |
| S-10 | returns error | SW/src/psbt_sign.c:309-310, 344-345, 377 | retries next `k` on invalid `R`/`s`; aborts signing on verify-after-sign failure | A (fail-closed) |
| S-10 | returns success with constant/zero output | SW/src/psbt_sign.c:309 (`scalar_multiply` rejects `k=0` / `k>=n`) | constant non-zero `k` across two different messages would leak private key (impossible unless HMAC-SHA256 faulted) | A |
| S-11 | returns error | SW/src/psbt_sign.c:571-572, 611 | aborts signing if `k0 == 0` or `bip340_verify` fails | A (fail-closed) |
| S-11 | returns success with constant/zero output | SW/src/psbt_sign.c:571 (rejects `k0 == 0`) | constant non-zero `k0` across two different messages would leak private key (impossible unless SHA-256 faulted) | A |

## Determinism summary
| Consumer | Required | Actual | Verdict |
|---|---|---|---|
| BIP39 mnemonic generation (`S-01..S-04`) | D-NONE | D-NONE | PASS (fair physical sources; raw modes unconditioned) |
| BIP39 mnemonic generation (`S-05` Word Pick) | D-NONE | D-NONE (unchecked human input) | REVIEW (`E-02`: no warning/check against mental word choice) |
| BIP39 mnemonic generation (`S-06` Stopwatch, opt-in) | D-NONE | D-NONE (human timing) / D-PUBLIC to visual observer | FAIL (`E-01`: raw `TMR1` samples printed in hex on TFT) |
| ECDSA signing nonce (`S-10`) | D-DERIVED | D-DERIVED (RFC 6979) | PASS (unblinded `scalar_multiply` tracked in `E-05`) |
| BIP-340 Schnorr signing nonce (`S-11`) | D-DERIVED (hedged preferred) | D-DERIVED (`aux_rand = 0`) | PASS with caveat (no fault hedging; unblinded `scalar_multiply` in `E-05`) |
| Shamir split polynomial coefficients | D-NONE or secret-keyed D-DERIVED | Secret-keyed D-DERIVED + T jitter | PASS (secret `data_array_256b` mixed in `expand_sss_coefficients`) |
| KEF AES-256-GCM IV | unique per `(key, id, iter)` | D-NONE (T jitter) + in-session counter | REVIEW (`E-04`: `sss_entropy_pool` not wiped/ratcheted) |
| Vault AES-256-GCM IV | unique per key | D-DERIVED (random 32-bit `vault_id` + monotonic 63-bit `counter`) | PASS |
| BC-UR fountain sampler (`S-13`) | D-PUBLIC (per BCR-2020-005) | D-PUBLIC | PASS (non-cryptographic) |

## Project's own RNG self-tests
| Test / harness | file:line | Source-level or output-level? | What it actually proves |
|---|---|---|---|
| `test_entropy_check.c` | SW/test/entropy/test_entropy_check.c:1-205 | source-level (fairness detector unit test) | Verifies `entropy_check_ok()` false-positive rate (~0.1%) on simulated fair coins/dice/cards and detection of rigged inputs (alternating coins, long runs, biased dice/cards). Does NOT cover `cSEED_word` or `cSEED_timer`. |
| On-device `entropy_check_ok()` | SW/src/main.c:4879-4942 | source-level (Layer T input counts) | Checks user-entered coin/dice/card distributions at $p = 0.001$ (warn-and-allow) before seed finalization. Never runs on `cSEED_word` or `cSEED_timer`. |
| Verify-after-sign (`ecdsa_verify_raw`, `bip340_verify`) | SW/src/psbt_sign.c:377, 611 | output-level (signature validity) | Catches single-fault corrupted signatures before output; cannot detect side-channel leakage or nonce predictability. |

- **RNG library + pinned version on the entropy path:** None (no hardware RNG library; SHA-256 is Brad Conte `SW/src/sha256.c`, SHA-512 is WaterJuice `SW/src/sha512.c`, ECDSA/BIP32/AES-GCM vendored from `trezor-crypto` in `SW/src/crypto/` without pinned upstream commit hash, see `SW/src/crypto/README.md`).

## Failure modes observed
| FM ID | Layer | Location file:line | Catalogue definition (verbatim) | Status | Principle | Severity floor | Defense dated (commit+date) | Lead |
|---|---|---|---|---|---|---|---|---|
| FM-T6 | T | SW/src/main.c:14246 | roll/entropy state displayed, logged, or recoverable after generation | confirmed | P-07 | Medium (capped/calibrated by opt-in `STOPWATCH TEST ONLY` gating in Phase 3) | opt-in default OFF + SHA-256 mixing present at `8d42fe82` (2026-12-19) | E-01 |
| FM-T10 | T | SW/src/main.c:4886-4940, 14576-14579 | a health or fairness test exists but is never called on the generation path | confirmed | P-03 | Low (depends on `cSEED_word` / `cSEED_timer` impact in Phase 3) | none | E-01, E-02 |
| FM-T4 | T | SW/src/main.c:13399-13407, 14503-14580 | human-chosen words or passphrase credited as full entropy | confirmed | P-04 | Low/Info (intended for physical word draw, `"DRAW WORDS ONE BY ONE"`, no warning screen) | help line at `SW/src/screens.c:78` | E-02 |
| FM-T2 | T | SW/src/main.c:3014-3020, 4771-4777 | no conditioning — roll digits mapped directly to seed bytes or word indices instead of hashing the sequence | confirmed (by design for raw modes; Dice String Hash uses SHA-256) | P-05 | Info (bias-free power-of-2/prefix maps + `entropy_check_ok` mitigate) | bias-free mapping & `entropy_check_ok` present at `8d42fe82` | E-03 |
| FM-A11 | A | SW/src/main.c:12283-12295 | raw entropy or DRBG state persisted to flash, logs, screen or QR (see also P-07) | lead (pool not wiped/ratcheted after public KEF IV draw) | P-07 | Low/Info | `vault_new_id` and `expand_sss_coefficients` wipe pool; `kef_new_iv` omitted | E-04 |
| FM-A8 | A | SW/src/psbt_sign.c:556-572, SW/src/crypto/ecdsa.c:114, 272 | nonce sins — weak-PRNG `k`, `k` reuse, host-supplied `k` (`ex-java-16`), missing RFC 6979 (`ex-c-16`), unbound BIP 340 nonce, MuSig2 reuse | lead (unhedged BIP-340 `aux_rand = 0` + unblinded `scalar_multiply` `z=1` and direct table lookup) | P-06 / P-16 | Low (physical side-channel / fault attack; deterministic `k` itself is sound per §12) | `USE_INVERSE_FAST=0` at `SW/src/crypto/options.h:51` | E-05 |
| FM-T6 | T | SW/src/main.c:14239-14247 | roll/entropy state displayed, logged, or recoverable after generation | lead (Shamir `TMR_INPUT` draws `TMR1` on screen; trace whether secret-keyed `expand_sss_coefficients` neutralizes) | P-07 | Info if neutralized | `expand_sss_coefficients` mixes `data_array_256b` (`SW/src/main.c:848`) | E-06 |

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| E-01 | In `STOPWATCH TEST ONLY` (`cSEED_timer`), confirm exact screen persistence of `t_0..t_{N-1}` via `draw_hex16()` (`SW/src/main.c:14246`), check `TMR1` quantization against loop/debounce timing, and confirm `entropy_check_ok()` skips `cSEED_timer`. | SW/src/main.c:14217-14262, 4426-4449, 4879-4942, SW/src/screens.c:55, 79, 810-835, 1888-1890 | Any camera/onlooker observing the TFT during Stopwatch creation recovers `t_0..t_{N-2}` verbatim and brute-forces the entire seed in at most $2^{16}$ hashes (~1 ms). |
| E-02 | In `RANDOM WORD PICK` (`cSEED_word`), confirm absence of any warning screen or `entropy_check_ok()` check, and verify whether `multi_input_store` in `MIX ENTROPY` / Seed XOR prevents XORing identical seeds to all-zero entropy. | SW/src/main.c:13399-13407, 14477-14585, 4600-4679 | Users picking words mentally receive no warning or check; XORing identical inputs silently collapses entropy to zero. |
| E-03 | Evaluate raw unconditioned modes (`S-01` coins, `S-02` raw dice, `S-04` cards) vs `S-03` dice string hash (99 rolls = 255.91 bits) and dismissible `entropy_warning()` (`USE` button). Determine whether any defect exists beyond architectural observation. | SW/src/main.c:4828-4951, 522-527, 14274-14362 | Ensures fair, accurate reporting of Layer T design tradeoffs without false positives. |
| E-04 | Trace `kef_new_iv()` (`SW/src/main.c:12283-12295`) and `sss_entropy_pool` lifecycle across KEF export, Vault init, and Shamir split: does failing to wipe/ratchet `sss_entropy_pool`, `digest`, `ctx` leak pool state or allow IV/pool correlation? | SW/src/main.c:747-755, 840-865, 11911-11928, 12283-12295 | Inconsistency with `vault_new_id()` and `expand_sss_coefficients()`, plus stack residue of `digest`/`ctx`. |
| E-05 | Trace physical side-channel / fault exposure of deterministic ECDSA + unhedged BIP-340 Schnorr (`SW/src/psbt_sign.c:289-388, 540-622`) running over modified `SW/src/crypto/ecdsa.c:114, 272` (`z = 1` unblinded Jacobian, direct `&pmult[bits >> 1]` index) on `PIC32MM0256GPM036`. | SW/src/crypto/ecdsa.c:110-284, SW/src/psbt_sign.c:289-388, 540-622, SW/src/crypto/README.md | Assess physical SPA/EMA/DPA leakage of signing nonces `k` and private keys `d` with proper hardware-accurate 3-line side-channel proof. |
| E-06 | Trace Shamir `TMR_INPUT` (`SW/src/main.c:13999-14030, 14217-14259`): confirm whether `draw_hex16(time_now)` leaks anything useful when `expand_sss_coefficients()` mixes `data_array_256b` + `_CP0_GET_COUNT()`, and check if `data_array_256b` written in `TMR_INPUT` is ever used without being overwritten. | SW/src/main.c:840-865, 13999-14030, 14217-14259 | Verify whether `E-06` is fully mitigated (denial/Info) or leaves an exposure window. |

## Unresolved hops / missing artifacts
- None in firmware source. Closed-source silicon behavior (`PIC32MM0256GPM036` clock jitter / power-EM profile) is outside static source scope.

## Verdict block
```json
{"target":"Seedmate/Seedmate","commit":"8d42fe8244549b52b36f417d2826838f134df6bc","commit_date":"2026-12-19",
 "seed_chain":{"rooted_layer":"T","bits":128,
               "narrowest_hop":"SW/src/main.c:14246","narrowest_hop_bits":16,
               "weakest_hop":"SW/src/main.c:14246"},
 "nonce_scheme":"rfc6979",
 "layers_present":["A","T"],
 "survives_total_failure_of":["M","O"],
 "single_points_of_failure":["T"],
 "deterministic_inputs":[{"id":"S-09","label":"D-PUBLIC","source":"TMR1 / _CP0_GET_COUNT"},
                         {"id":"S-13","label":"D-PUBLIC","source":"xoshiro256** (BC-UR fountain)"},
                         {"id":"S-14","label":"D-PUBLIC","source":"xorshift32 (decoy snake)"}],
 "failure_modes":["FM-T6","FM-T10","FM-T4","FM-T2","FM-A11","FM-A8"],
 "self_tests":"source-level",
 "unresolved":[]}
```

## Comparison row
```json
{"model":"Seedmate Lynx v2.0rc1 (PIC32MM0256GPM036)","commit":"8d42fe8244549b52b36f417d2826838f134df6bc",
 "default_seed_sources":["T"],
 "best_achievable_sources":["T"],
 "combiner":"HASH",
 "narrowest_hop_bits":128,
 "survives_total_failure_of":["M","O"],
 "claimed_bits":256,"credited_bits":"256 [basis:assumption]",
 "user_reproducible":true,
 "source_visibility":"open"}
```
