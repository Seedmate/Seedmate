# Stack Profile: Seedmate Lynx (v2.0rc1)
- Repo / commit: `https://github.com/Seedmate/Seedmate.git` @ `8d42fe8244549b52b36f417d2826838f134df6bc` (working tree has local unstaged HW/docs/test artifacts; tracked `SW/src/` and `bootloader/src/` are clean against HEAD)
- Date: 2026-12-20
- Profile note: Not listed in `reference/DEVICE_PROFILES.md`; profiled directly from the checked-out tree.

## Platform
- MCU/SoC: Microchip `PIC32MM0256GPM036` (MIPS microAptiv UC, 256 KB Program Flash, 32 KB RAM, no hardware TRNG peripheral, no radio, no USB peripheral used)
- SE: None (stateless design; no seeds/keys persisted to flash)
- OS/RTOS: Bare-metal C (MPLAB Harmony / MCC generated peripheral layer for CLK, EVIC, GPIO, SPI1, SPI3, UART2)
- Languages: C (application firmware + 12 KB bootloader); HTML/JS offline signing tool (`SW/signatures/lms_sign.html`) and offline UR/BBQr animator (`SW/tools/ur_psbt_animator.html`)
- Comms: [ ] USB  [ ] BLE  [ ] NFC  [x] QR (GM861 serial scanner on UART2; TFT display QR output via SPI1)  [x] microSD (SPI3, raw sectors + FatFs R0.16 in app / Petit FatFs in bootloader)  [ ] other

## Build system(s)
- Main application: MPLAB X v6.35 + XC32 v6.00 (`PIC32MM-GPM-0XX_DFP 1.6.166`), project `SW/BIP39_MCC.X/` (configuration `v2`, generated makefile `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk`).
  - Production compile flags: `-mprocessor=32MM0256GPM036 -flto -ffunction-sections -fdata-sections -Os -fno-common -Dv2 -DNDEBUG -Werror -Wall -mmemcpy -G 1024` (plus size tuning flags on app files).
  - Link flags: `-flto -Wl,--gc-sections,--defsym=_min_heap_size=0`, linker script `SW/src/config/v2/p32MM0256GPM036.ld`.
- Bootloader: MPLAB X + XC32 v6.00, project `bootloader/` (configuration `default`, `bootloader/nbproject/Makefile-default.mk`).
  - Production compile flags: `-mprocessor=32MM0256GPM036 -ffunction-sections -fdata-sections -O2 -fno-common -Werror -Wall` (no `-flto`, no `-DNDEBUG`), linker script `bootloader/src/config/default/p32MM0256GPM036.ld`.
  - Produces unified HEX via `hexmate` combining bootloader + app (`bootloader.production.unified.hex`).
- Note: `SW/BIP39_v6.X/` is an untracked local build experiment directory, not the release build project named in `SW/docs/reproducible-build.md`.

## Crypto libraries (and whether vendored/modified)
- **trezor-crypto** (`SW/src/crypto/`): Vendored & heavily trimmed/modified (see `SW/src/crypto/README.md`).
  - `bignum.c/h`, `consteq.c/h`, `ripemd160.c/h`, `segwit_addr.c/h`, `memzero.h`: upstream.
  - `ecdsa.c`: trimmed to public-key arithmetic only; **modified** (`curve_to_jacobian()` uses `z = 1` instead of random z; `point_multiply()` uses direct table indexing instead of `point_select()`).
  - `bip32.c`: trimmed & adapted to use firmware's `HmacSha512()`.
  - `aes/` (Brian Gladman AES-256-GCM): modified (256-bit schedule only, unified GHASH, tag length 1..16, wipe on tag fail, 32-bit length fix).
  - `options.h`: `USE_INVERSE_FAST 0` (Fermat constant-time inverse), `USE_RFC6979 1`.
  - `fault_handler_noop.c`: NOT linked in production `Makefile-v2.mk`; `tc_fault_handler()` is defined in `SW/src/main.c`.
- **First-party crypto & signing**:
  - `SW/src/sha256.c`, `SW/src/sha512.c`, `SW/src/kdf.c` (HMAC-SHA256/512, PBKDF2-HMAC-SHA256/512)
  - `SW/src/psbt_sign.c` (ECDSA RFC6979 + BIP340 Schnorr signing, Sighash BIP-143/BIP-341/Legacy)
  - `SW/src/kef.c` (Krux Encrypted Format, AES-GCM/CTR), `SW/src/vault.c` (AES-256-GCM encrypted SD vault)
  - `SW/src/SSS/shamir.c` + `SW/src/SSS/memzero.c` (vendored Shamir Secret Sharing / `memzero`)
  - `SW/src/bip85.c` (BIP85), `SW/src/nostr.c` (NIP-06), `SW/src/recovery.c` (seed recovery)
  - `bootloader/src/boot_lms.c` + `bootloader/src/boot_sha.c` (RFC 8554 LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W8 firmware verification)
- **Non-crypto vendored libraries**:
  - `SW/src/fatfs/` (FatFs R0.16), `bootloader/src/pff.c` (Petit FatFs)
  - `SW/src/tinf/tinflate.c` (tinf 1.2.1 inflate — check inclusion in `bbqr.c`)
  - `SW/src/QRCode-master/` (QR encoder), `SW/src/prng.c` + `SW/src/sampler.c` (BC-UR Xoshiro256 fountain code sampler)

## Critical module locations
- RNG/entropy: No MCU TRNG peripheral. Touch/user entropy collection & statistical checks in `SW/src/main.c` (coins, dice raw/hash, cards, words, optional stopwatch, seed XOR); BC-UR fountain PRNG in `SW/src/prng.c` & `SW/src/sampler.c`; Shamir/KEF/Vault nonce/IV generation in `SW/src/SSS/shamir.c`, `SW/src/kef.c`, `SW/src/vault.c`, `SW/src/main.c`.
- Seed/mnemonic: `SW/src/main.c`, `SW/src/wordpack.h`, `SW/src/words_opt.h`, `SW/src/kdf.c`, `SW/src/recovery.c`, `SW/src/bip85.c`, `SW/src/SSS/shamir.c`.
- Derivation: `SW/src/crypto/bip32.c`, `SW/src/descriptor.c`, `SW/src/bip85.c`, `SW/src/nostr.c`.
- Signing: `SW/src/psbt.c`, `SW/src/psbt_sign.c`, `SW/src/descriptor.c`, `SW/src/crypto/ecdsa.c`, `SW/src/crypto/secp256k1.c`, `SW/src/crypto/bignum.c`.
- Display/confirm: `SW/src/screens.c`, `SW/src/TFT.c`, `SW/src/main.c`, `bootloader/src/boot_ui.c`.
- PIN/auth / settings / decoy: Stateless (no PIN); decoy game in `SW/src/snake.c`; flash settings in `SW/src/settings.c` / `settings.h`; vault/KEF passphrases in `SW/src/vault.c`, `SW/src/kef.c`, `SW/src/main.c`.
- Bootloader/update: `bootloader/src/main.c`, `bootloader/src/boot_lms.c`, `bootloader/src/boot_sha.c`, `bootloader/src/hex_flash.c`, `bootloader/src/boot_ui.c`, `bootloader/src/pff.c`, `bootloader/src/diskio.c`, `SW/signatures/lms_sign.html`.
- Comms parsers: `SW/src/fountain.c`, `SW/src/bytewords.c`, `SW/src/bbqr.c`, `SW/src/tinf/tinflate.c`, `SW/src/ur_encode.c`, `SW/src/psbt.c`, `SW/src/descriptor.c`, `SW/src/sd_files.c`, `SW/src/fatfs/ff.c`, `SW/src/main.c` (UART2 GM861 QR scanner & raw SD sectors).
- SE channel: N/A (no secure element).

## Config & build files governing security symbols (MANDATORY)
- Board/port config headers & pragma configs:
  - `SW/src/app_defs.h:19`: `#define GM861_SETUP_TEST 0`
  - `SW/src/settings.h:49`: `#define SETTINGS_ECC_TEST 0`
  - `bootloader/src/main.c:146`: `#define BOOT_ECC_TEST 0`
  - `SW/src/crypto/options.h:51`: `#define USE_INVERSE_FAST 0`; line 61: `#define USE_RFC6979 1`; line 66: `#define USE_BIP32_CACHE 1`; line 78: `#define USE_BIP39_CACHE 1`
  - `bootloader/src/config/default/initialization.c:64,92`: `#pragma config JTAGEN = OFF`, `#pragma config CP = OFF` (code readout protection intentionally disabled for flash verification; app linker discards `.config_*` so bootloader config bits govern device).
  - `SW/src/config/v2/initialization.c:64,79,92`: `#pragma config JTAGEN = OFF`, `FWDTEN = OFF`, `CP = OFF` (discarded by app linker script `SW/src/config/v2/p32MM0256GPM036.ld:70-75`).
- Build rules affecting security objects:
  - `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk`: production compiles with `-flto -Os -Dv2 -DNDEBUG -Werror -Wall`. **Lead:** `-DNDEBUG` strips standard `assert()` calls (note `SW/src/crypto/README.md:24` mentions three upstream `assert()`s in `ecdsa.c`!). `-flto` enables cross-TU dead-store elimination (check `memzero` and `memset`).
  - `bootloader/nbproject/Makefile-default.mk`: compiles with `-O2 -Werror -Wall`, NO `-DNDEBUG`, NO `-flto`; `boot_lms.c` is `#include`d directly inside `bootloader/src/main.c:24`.
- Generated config tracked next to defaults: MPLAB X `nbproject/Makefile-*.mk` generated from `nbproject/configurations.xml` (both present; verify flags match `configurations.xml` during Phase 3).
- Radio assertion: PIC32MM0256GPM036 has no on-chip radio peripheral and no companion radio driver exists in `SW/src/config/v2/peripheral/` (only CLK, EVIC, GPIO, SPI1, SPI3, UART2).

## Entropy chain resolution (MANDATORY — fill during Phase 2 step 1, per Module A §A.4)
- **Hardware TRNG status:** PIC32MM0256GPM036 has **no on-chip TRNG peripheral** and no companion SE/TRNG chip (`SW/src/config/v2/initialization.c`, `SW/BIP39_MCC.X/nbproject/configurations.xml`). All cryptographic seed creation is rooted in **Layer T (Touch / human-mediated physical entropy)**; on-device timers (`TMR1` @ 24 MHz PBCLK, `_CP0_GET_COUNT()` @ 12 MHz) serve as auxiliary/nonce mixing inputs or the opt-in `STOPWATCH TEST ONLY` seed mode.
- **Chain (a) — Mnemonic / Seed generation:**
  - *Coins (`cSEED_coin`)*: `CREATE_SEED` (`SW/src/main.c:12994`) → `SEL_SIZE` (`main.c:13393`) → `ROLL_DICE1` (`main.c:14274-14306`) → `entropy_key("0"/"1", 1)` (`main.c:4771`) → `append_entropy_bits()` → `data_array_256b[0..15/31]` → `check_dice_count_end()` (`main.c:4426`) → `entropy_check_ok(NULL, 0)` (`main.c:4904-4919`, chi-square + Wald-Wolfowitz runs, warn-and-allow) → `print_checksum_screen()` (`main.c:3063-3162`). **Deepest layer: T** (100% user coin flips).
  - *Raw Dice (`cSEED_dice`, `dice_mode_pointer == 0`)*: `ROLL_DICE1` (`main.c:14277-14305`, `dice_back_key` `main.c:4825`) → unbiased prefix mapping (`4→"0"`, `5→"1"`, `6→"00"`, `1→"01"`, `2→"10"`, `3→"11"`) → `entropy_key()` → `data_array_256b` → `entropy_check_ok(NULL, 0)` (`main.c:4886-4903`, 6-face chi-square, warn-and-allow) → `print_checksum_screen()`. **Deepest layer: T**.
  - *Dice String Hash (`cSEED_dice`, `dice_mode_pointer == 1`)*: `DICE_STRING_INPUT` (`main.c:14311-14362`) → `dice_string_buf` (`>= 50` rolls for 12w, `>= 99` for 24w; `SW/src/app_defs.h:181-182`) → `entropy_check_ok(dice_string_buf, len)` (`main.c:14330, 4890-4903`) → optional `'6'→'0'` substitution (`main.c:14334`) → `sha256_update/final` (`SW/src/sha256.c:100-158`) → `data_array_256b[0..31]`. **Deepest layer: T** (conditioned at Layer A via SHA-256).
  - *Poker Cards (`cSEED_cards`)*: `card_intro()` (`main.c:12478-12490`, instructs replacement+reshuffle) → `CARD_INPUT` → 32/16/4 power-of-two tier bit extraction (5/4/2 bits/card) → `data_array_256b` → `entropy_check_ok(NULL, 0)` (`main.c:4920-4940`, max-card count + suit chi-square, warn-and-allow). **Deepest layer: T**.
  - *Random Word Pick (`cSEED_word`)*: `SEL_SIZE` (`main.c:13399`) → `WRITE_WORD` (`main.c:14477-14585`) → `write_11bit_value(data_array_256b, word_number, find_word_index(found))` (`main.c:14503`) → skips `entropy_check_ok()` → `print_checksum_screen()` (`main.c:3063-3162`, recomputes checksum word). **Deepest layer: T** (unverified human word selection; no warning screen or statistical check).
  - *Stopwatch (`cSEED_timer`, OFF by default in Settings)*: `SEL_SETTINGS` (`main.c:15135, 15525`, `screens.c:1888`) → `SEL_SIZE` (`main.c:13408-13417`) → `TMR_INPUT` (`main.c:14217-14248`): 16 (12w) or 32 (24w) presses of `OK_BT` sample 16-bit `TMR1` (`tmr1_init`, `main.c:4391-4401`, PBCLK 24 MHz, prescaler 1:1) → `sha256_update(&stopwatch_ctx, &time_now, 2)` with domain `"SEEDMATE STOPWATCH"` → **each `time_now` drawn on screen in clear hex via `draw_hex16()` (`main.c:14246`)** → `sha256_final` → `data_array_256b`; `entropy_check_ok()` performs no check for `cSEED_timer`. **Deepest layer: T (human press jitter) quantized by M/O (`TMR1` @ 24 MHz + main loop poll)**.
  - *Mix Entropy / Seed XOR (`cSEED_mix` / `cMAIN_XOR`)*: XORs 2–4 user-supplied seeds (Layer T / imported) byte-wise into `data_array_256b` (`main.c:12979, 13475`).
  - *Triple Mnemonic (`cSEED_triple`)*: User supplies 24w seed (`main.c:12985`) → `triple_search()` (`main.c:4683-4748`) fixes word 12 checksum and increments bits `132..255` until second 12w checksum matches (SHA-256).
- **Chain (b) — Signing nonce:**
  - *ECDSA (Legacy, P2SH-P2WPKH, P2WPKH, P2WSH, P2SH-P2WSH)*: `psbt_sign_ecdsa()` (`SW/src/psbt_sign.c:289-388`) → `rfc6979_init/next()` (`psbt_sign.c:236-287`, HMAC-SHA256 per RFC 6979 over `privkey || digest`, plus extra counter for low-R grinding `psbt_sign.c:304-322`) → `scalar_multiply(&secp256k1, &k, &R)` (`SW/src/crypto/ecdsa.c:282 → 210`). Purely deterministic (**Layer A**, `D-DERIVED`); host cannot inject `k`.
  - *BIP-340 Schnorr (P2TR)*: `psbt_sign_schnorr()` (`SW/src/psbt_sign.c:540-622`) → BIP-340 tagged hash `BIP0340/nonce` with **zero `aux_rand`** (no random bytes mixed, `psbt_sign.c:556-567`: `t = d XOR tagged_hash("BIP0340/aux", zeros32)`, `k0 = tagged_hash("BIP0340/nonce", t || pub_x || msg)`) → `scalar_multiply(&secp256k1, &k0, &R)` (`ecdsa.c:282`). Purely deterministic (**Layer A**, `D-DERIVED`); host cannot inject `k`.
- **Auxiliary nonces/IVs/coefficients:**
  - *Shamir Split coefficients*: `update_entropy_coefficients()` (`main.c:747-755`, XORs `TMR1` on every keypress into 32-byte `sss_entropy_pool`) → `expand_sss_coefficients()` (`main.c:840-865`, `SHA256(sss_entropy_pool || data_array_256b || _CP0_GET_COUNT() || idx)`, wipes `ctx` and `sss_entropy_pool`). **Layers T + A (secret-keyed)**.
  - *Vault ID & counter*: `vault_new_id()` (`main.c:11911-11928`, `SHA256(sss_entropy_pool || TMR1 || _CP0_GET_COUNT() || "VAULT")`, wipes `hash`, `ctx`, `sss_entropy_pool`); per-record AES-GCM IV is deterministic `vault_id[4] || counter[8]` (`SW/src/vault.c:57-66`).
  - *KEF IV*: `kef_new_iv()` (`main.c:12283-12295`, `SHA256(sss_entropy_pool || TMR1 || _CP0_GET_COUNT() || counter++ || "KEF IV")[0..11]`, does NOT wipe `digest`/`ctx`/`sss_entropy_pool`).
  - *EFF optional digits*: `timer_digit()` (`main.c:9893-9900`, first nibble `< 10` of `TMR1`, fallback `TMR1 % 10`).
  - *BC-UR fountain sampler*: `SW/src/prng.c` + `SW/src/sampler.c` (Xoshiro256**, seeded deterministically from UR `seq_num || checksum` per BCR-2020-005 — non-cryptographic protocol transport, `D-PUBLIC` by spec).

## Critical 10 answers (Phase 2 fast pass — reproduced verbatim in final report)
| # | Question | Answer (with `file:line` evidence) |
|---|---|---|
| 1 | **Entropy source** | No MCU TRNG (`PIC32MM0256GPM036`). Seed creation is **Layer T** (human physical entropy): coins (`SW/src/main.c:14274-14306`), raw dice (`main.c:4771-4826`), dice string SHA-256 (`main.c:14311-14362`), poker cards with replacement (`main.c:12478-12490`), word pick (`main.c:14477-14585`), and opt-in `STOPWATCH TEST ONLY` (`main.c:14217-14248`, `TMR1` @ 24 MHz sampled on `OK_BT` and printed in hex on screen). No TRNG driver fallback exists; `SW/src/prng.c` is BC-UR fountain protocol sampling only. Full chain & M/O/A/T classification in `audit-notes/entropy.md`. |
| 2 | **Dead guards** | Checked all 18 security/config guards in `sweeps.md` (SW-01 Step 3). All app/bootloader guards (`GM861_SETUP_TEST=0` `SW/src/app_defs.h:19`, `SETTINGS_ECC_TEST=0` `SW/src/settings.h:49`, `BOOT_ECC_TEST=0` `bootloader/src/main.c:146`, `SSS_DEBUG=0` `SW/src/main.c:175`, `USE_INVERSE_FAST=0` `SW/src/crypto/options.h:51`, `USE_RFC6979=1` `options.h:61`) use value `#if` checks and evaluate as intended; `Makefile-v2.mk` matches `configurations.xml` (`-Os`, `v2;NDEBUG`). Every `assert()` stripped by `-DNDEBUG` (`tinflate.c`, `ecdsa.c`, `bignum.c`, `ripemd160.c`) was verified safe against callers; `SW/src/crypto/fault_handler_noop.c` is not linked in `Makefile-v2.mk` (`tc_fault_handler()` is defined at `SW/src/main.c:4487-4494`). |
| 3 | **Signing nonce** | **ECDSA**: RFC 6979 deterministic HMAC-SHA256 (`SW/src/psbt_sign.c:236-287`, `psbt_sign_ecdsa()` `psbt_sign.c:289-388`) with low-R grinding (`psbt_sign.c:304-322`), strict low-S normalization (`psbt_sign.c:350-354`), and verify-after-sign (`psbt_sign.c:377`). **Schnorr (BIP-340)**: deterministic tagged hash `BIP0340/nonce` with zero `aux_rand` (`psbt_sign.c:556-572`) and verify-after-sign (`psbt_sign.c:611`). Host cannot supply `k` or `aux_rand`. Determinism label: **`D-DERIVED`** (correct; note unblinded `scalar_multiply` in `SW/src/crypto/ecdsa.c:114,272` interacts with deterministic `k` under physical SPA/EMA). |
| 4 | **Seed/mnemonic** | 128-bit (12w) or 256-bit (24w) BIP39 entropy (`cSIZE_12`/`cSIZE_24`, `SW/src/app_defs.h:76-79`). Sources: coins, dice (raw/hash), cards, word pick, opt-in stopwatch, Seed XOR, Triple Mnemonic, BIP85 child (`SW/src/bip85.c`), or restore via keyboard/QR/SD/KEF/Shamir. Checksum validated on restore via `matches_last_word_checksum()` for keyboard (`main.c:14519`), standard numeric SeedQR (`main.c:1251`), and text QR (`main.c:1291`), wiping `data_array_256b` on failure (`main.c:1301`). Compact SeedQR has no BIP39 checksum (by spec), mitigated by `compact_seedqr_len()` + `compact_is_text()` (`main.c:1164-1193`) and GM861 `RAW OUTPUT` verification (`main.c:7868-7883, 15685`). Raw SD slot uses 8-bit sum+1 (`main.c:4220-4230`); KEF uses AES-256-GCM 4-byte tag / CTR 4-byte SHA-256 (`SW/src/kef.c:233-267`). |
| 5 | **PIN/auth** | **N/A (stateless design, no device PIN).** No seeds or keys are stored in MCU flash (`SW/src/settings.c` stores only a settings bitmask). Optional decoy mode (`SW/src/snake.c`, enabled in Settings, bypassed by holding `OK+RIGHT` at power-on `SW/src/main.c:12551`) runs strictly before any seed exists. Session idle auto-unload (`idle_expired()`, `SW/src/main.c:1006-1022`, configurable Never/5/10/20/30 min, factory default 10 min via `IDLE_DEFAULT_OPTION = 2u` at `SW/src/main.c:8942`) wipes RAM via `longjmp` + `transition_to_main()`. KEF & Vault backups use user-supplied passphrases stretched via PBKDF2-HMAC-SHA256 (`SW/src/kdf.c:121-155`), verified with constant-time `consteq()` (`SW/src/crypto/consteq.c:29-46`, `aesgcm.c:524`, `kef.c:256`). |
| 6 | **Bootloader/update** | **Signature NOT verified on every boot; NO anti-rollback counter.** On update (`bootloader/src/main.c:421-518`), `boot_lms_verify()` (`bootloader/src/boot_lms.c:60-120`) verifies RFC 8554 `LMS_SHA256_M32_H10` / `LMOTS_SHA256_N32_W8` signature over `SHA256(UPDATE.HEX)` using a two-pass anti-TOCTOU hash check (`bootloader/src/main.c:456-508`), then records `SHA256(app_flash)` in `BOOT_STATE` flash page (`0x1D002800`). On normal boot, `app_check()` (`bootloader/src/main.c:242-257`) re-hashes app flash against `BOOT_STATE` (no LMS re-check). Mismatched or unofficial firmware shows red/yellow warning (`warn_unofficial()`, `bootloader/src/main.c:262-286`) but **allows booting on `OK`**. Zero version/rollback enforcement: any previously LMS-signed `UPDATE.HEX` + `UPDATE.SIG` verifies as green `"OFFICIAL FIRMWARE"`. Flash write-protected via `NVMBWP`/`NVMPWP` with lock-bit read-back before `JumpToApp()` (`bootloader/src/main.c:112-124`). `JTAGEN=OFF`, `CP=OFF` (documented for open verification, `bootloader/src/config/default/initialization.c:64,92`). |
| 7 | **WYSIWYS** | `psbt_parse()` (`SW/src/psbt.c:366-465`) → `psbt_plan_signing()` (`SW/src/main.c:7022-7245`) → `psbt_viewer()` (`main.c:6302-6351`) → `psbt_confirm_signing()` (`main.c:7247-7403`) → `psbt_sign()` (`SW/src/psbt_sign.c:624-683`). Displayed on mandatory signing path: full destination addresses in 4-char groups (`main.c:6271-6273, 7278-7295`), per-output integer BTC/sat amounts (`psbt.c:929-954`), fee + fee-rate (`main.c:7304-7348`), OP_RETURN / `BURNS BTC` warning (`main.c:7212-7216, 7353`), high fee/unverified input/high change warnings (`main.c:7351-7361`). **Gaps found:** `nLockTime` and per-input `nSequence` (BIP-68 relative timelocks) are NOT on the mandatory confirm path and BIP-68 is collapsed into `"RBF"` (`psbt.c:837-846`, `main.c:6143-6150, 6174-6225`); change ownership (`psbt_check_owner()`, `main.c:5596-5634`) rebuilds scriptPubKey from device keys for single-sig and active multisig (`main.c:5470-5494, 5588-5592`), but short-circuits on the first matching fingerprint entry, omits `kp.key` match verification on active multisig outputs (`main.c:5621-5625`), and stretches change gap-limit `max_index` across receive inputs and unverified SegWit inputs (`main.c:7058, 7100-7103, 7201-7206`). |
| 8 | **Input parsers** | **QR (UART2 GM861):** `scan_rx_callback()` (`main.c:8052-8075`, 512B ring with `scan_rx_overflow` flag on ring-full/FERR/PERR/OERR) → `qr_read_raw()` (`main.c:8688-8725`, enforces `n < cap - 1`, rejects `too_long || scan_rx_overflow`) & `scan_ur_message()` (`main.c:8147-8350`, bounds `burst_idx < sizeof(burst_buffer) - 1`, drops 2 codes on overflow). `fountain.c` + `bytewords.c` check lengths & CRC-32; `bbqr.c` + `tinf/tinflate.c` enforce `dest_end - dest` and `source_end - source` bounds (verified safe under `-DNDEBUG`). `psbt.c` uses bounds-checked `rd_u8/u32/u64/varint/bytes` (`psbt.c:59-118`) with `PSBT_MAX_MAP_ENTRIES=64` and `PSBT_MAX_INPUTS=64`. `descriptor.c` bounds keys (`DESC_MAX_KEYS=15`), depth (`DESC_MAX_PATH=10`), and CBOR recursion (`CBOR_MAX_DEPTH=8`, `descriptor.c:361`). **microSD (SPI3):** App FatFs (`sd_files.c`) caps file reads to buffer size; raw slots validate magic/length (`sd_sector_is_kef`, `main.c:4153-4157`, `len <= SD_KEF_TEXT_MAX`); Vault validates AES-GCM tag & slot index (`SW/src/vault.c`). Bootloader Petit FatFs (`bootloader/src/pff.c:851-891`) validates sector size (512B), `NumFATs <= 2`, `fsize < 2^30`, power-of-2 cluster size, volume bounds, and FAT32 `dirbase`; `hex_flash.c` bounds all HEX data records to `[0x1D003000, 0x1D03F800)` (`hex_flash.c:115-118`, `hex_flash.h:22-23`). |
| 9 | **Zeroization** | `secrets_wipe()` (`SW/src/main.c:4543-4561`) + `session_wipe()` (`main.c:12116-12144`) + `wallet_keys_wipe()` (`main.c:4522-4541`) + `stack_wipe()` (`main.c:12188-12197`) wipe all seed/share/key/passphrase/fountain/UART-ring globals and dead stack frames on `transition_to_main()`, `CONFIRM_UNLOAD`, `idle_recover()`, and `WARNING_UPDATE_FW` (`main.c:15576-15577`). `memzero()` (`SW/src/SSS/memzero.c:49-75`) compiles the `volatile unsigned char *volatile` loop on bare-metal XC32/MIPS, resisting `-flto -Os` elimination. All `gcm_end(&ctx)` callers (`SW/src/kef.c:193,242`, `SW/src/vault.c:110,128`) explicitly follow with `memzero(&ctx, sizeof(ctx))`, and `shamir.c:47,60,273,275` `memset` calls are pre-use initializations. Minor localized gaps (`F-012`): `kef_new_iv()` (`main.c:12283-12295`) omits wiping `digest`/`ctx`/`sss_entropy_pool`; `triple_search()` (`main.c:4683-4748`) and SHA-256/512 transform schedules (`sha256.c:46`, `sha512.c:94`) rely on `stack_wipe()` on unload; `aesgcm.c:463` uses plain `memset()`. |
| 10 | **Trust boundary** | Air-gapped: no SE, no USB/BLE/NFC/WiFi. Untrusted boundary is QR input (via GM861 UART2) and microSD card (via SPI3). **What crosses out in cleartext:** xpubs/zpubs/descriptors, receive/change addresses, signed PSBTs, and (if explicitly enabled in Settings) SeedQR / Compact SeedQR / XOR-obfuscated SD slots (`sd_seed_encode`, `main.c:4205`); encrypted backups (KEF QR/SD, Vault SD) cross as ciphertext with cleartext metadata (KEF: master fingerprint of seed-without-passphrase + iterations + IV; Vault: `vault_id` + counter + nonce). **Host trusted for vs. verified for:** Host/coordinator supplies PSBT, descriptors, and `UPDATE.HEX`/`UPDATE.SIG`. Device verifies: signature digests, `non_witness_utxo` txid hashes (by default), single-sig/active-multisig change scripts, multisig descriptor ownership (`ms_account_node` match), and LMS firmware signatures on update. Host is still implicitly trusted for: `nLockTime`/`nSequence` semantics (not surfaced on mandatory confirm path), duplicate outpoints across inputs (`TX-27`), surplus derivation entries (`TX-22`), SegWit v0 amounts when `prevtx_optional` is enabled (`TX-05`/`TX-33`), and firmware version freshness (no anti-rollback). |

## Module(s) loaded
- [x] A (MCU Firmware — bare-metal C on PIC32MM)  [ ] B  [ ] C  [ ] D  [ ] E

## Principle applicability
| Principle | Status | Reason |
|---|---|---|
| P-01 | applicable | C preprocessor guards in `SW/src/`, `crypto/`, `bootloader/`, build flags (`-DNDEBUG`, `-Dv2`) |
| P-02 | applicable | Vendored `trezor-crypto`, `SSS`, `fatfs`, `tinf`, `QRCode`, `pff`, Harmony weak handlers |
| P-03 | applicable | Entropy error/health checks, fail-open control flow, `assert()` under `-DNDEBUG` |
| P-04 | applicable | BIP39 mnemonic creation/restore, PBKDF2 KDF (`kdf.c`), KEF/Vault/Shamir key/IV derivation |
| P-05 | applicable | Entropy mixing (XOR/hash/stopwatch/PRNG), BC-UR `prng.c`, Shamir/KEF/Vault nonces |
| P-06 | applicable | Constant-time crypto (`bignum.c`, `ecdsa.c`, `consteq.c`, `aesgcm.c`, `boot_lms.c`) |
| P-07 | applicable | Stateless RAM-only secret lifecycle, `memzero()` vs `memset()` under `-flto -Os`, display/framebuffer residue |
| P-08 | applicable | Bare-metal 32 KB RAM layout, linker scripts, buffer bounds, stack/DMA/struct over-reads |
| P-09 | applicable | No USB, but UART2 (QR scanner) and SPI1/SPI3 (TFT/SD) peripheral data leakage & diagnostics |
| P-10 | applicable | Bootloader verification/flash-lock checks, `tc_fault_handler()`, critical decision gates |
| P-11 | applicable | C memory safety, string functions, signed overflow, MMIO `volatile`, pointer lifetimes |
| P-12 | N/A | No Python/MicroPython runs on the device (`SW/test/` Python scripts are host tests only) |
| P-13 | N/A | Bare-metal MCU; no Linux OS, processes, or IPC |
| P-14 | N/A | No MicroPython runtime on device |
| P-15 | applicable | Vendored libraries, XC32 toolchain, offline release signing (`SW/signatures/lms_sign.html`, `SIGNATURES.md`), reproducible build |
| P-16 | applicable | Custom ECDSA RFC6979 + BIP340 Schnorr (`psbt_sign.c`), trimmed `ecdsa.c`, AES-256-GCM (`aesgcm.c`), LMS (`boot_lms.c`), Shamir (`shamir.c`) |
| P-17 | applicable | BIP39/BIP32/BIP44/49/84/86/BIP85/NIP-06, SeedQR/Compact SeedQR, seed recovery, Shamir |
| P-18 | applicable | Full Bitcoin PSBT signing (single-sig + multisig, Legacy/Nested/Native SegWit/Taproot), WYSIWYS screens, security claims |
| P-19 | applicable | No PIN, but decoy game (`snake.c`), session idle auto-unload, workflow state transitions, per-operation confirmation |
| P-20 | applicable | 12 KB bootloader, LMS signature check, app flash hash check on boot, update HEX parser, anti-rollback check |
| P-21 | applicable | `JTAGEN = OFF`, `CP = OFF` (documented design choice), debug/test macros (`GM861_SETUP_TEST`, `BOOT_ECC_TEST`, `SETTINGS_ECC_TEST`) |
| P-22 | N/A | No secure element hardware in design |
| P-23 | applicable | Air-gap parsers: UART2 GM861 QR scanner, UR fountain/CBOR/Bytewords, BBQr/tinf inflate, PSBT, descriptor, FatFs/Petit FatFs SD |
| P-24 | N/A | No Android components |
| P-25 | N/A | No Electron / companion app (offline HTML tools `lms_sign.html` and `ur_psbt_animator.html` reviewed under P-15/P-23) |
| P-26 | applicable | Persisted state on device flash (`settings.c`, bootloader `BOOT_STATE`), backups/exports on SD card (KEF, Vault, raw SD seed slots, descriptors) |

## Scope boundaries (closed components, blobs)
- **GM861 QR scanner module firmware** (closed third-party barcode scanner connected over UART2; treated as untrusted input per design; firmware re-locks setting codes before scan).
- **Microchip XC32 v6.00 compiler runtime & C standard library** (`libc`/`libgcc` linked into ELF; not source-auditable in this repo).
- **PIC32MM0256GPM036 silicon & Flash ECC/NVMPWP/NVMBWP hardware behavior** (verified against Microchip documentation references in code comments; physical hardware testing out of scope for static audit).
- **Built ELF/HEX binaries**: static source audit only (no target code executed; no `nm` on freshly built ELF unless existing `.map` is inspected).
