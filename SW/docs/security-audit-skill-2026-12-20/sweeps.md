# Sweep Log: Seedmate Lynx (v2.0rc1)

- Commit: `8d42fe8244549b52b36f417d2826838f134df6bc`
- Scope swept: `SW/src/` (including vendored `crypto/`, `fatfs/`, `tinf/`, `SSS/`, `QRCode-master/`, `config/v2/`), `bootloader/src/` (including `config/default/`, `pff.c`), `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk`, `bootloader/nbproject/Makefile-default.mk`, `SW/signatures/`.
- Exclusions recorded: `SW/test/`, `bootloader/test/`, `SW/docs/`, `SW/BIP39_v6.X/` (untracked local experiment), `HW/`, `assets/`, `ffunicode.c` (Unicode codepage tables in SW-10 only).

## SW-01 (Macro guards on security features — P-01)

### Step 1 — Valued security/config macro inventory
- `SW/src/app_defs.h:19`: `#define GM861_SETUP_TEST 0`
- `SW/src/main.c:175`: `#define SSS_DEBUG 0`
- `SW/src/settings.h:49`: `#define SETTINGS_ECC_TEST 0` (guarded by `#ifndef SETTINGS_ECC_TEST` at line 48)
- `bootloader/src/main.c:146`: `#define BOOT_ECC_TEST 0` (guarded by `#ifndef BOOT_ECC_TEST` at line 145)
- `SW/src/crypto/options.h:51`: `#define USE_INVERSE_FAST 0` (guarded by `#ifndef` at line 50)
- `SW/src/crypto/options.h:61`: `#define USE_RFC6979 1` (guarded by `#ifndef` at line 60)
- `SW/src/crypto/options.h:66`: `#define USE_BIP32_CACHE 1` (guarded by `#ifndef` at line 65)
- `SW/src/crypto/options.h:78`: `#define USE_BIP39_CACHE 1` (guarded by `#ifndef` at line 77)
- `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk:505+`: `-Dv2 -DNDEBUG` (production build)

### Step 2 — Existence guards & `#error` directives
- `SW/src/crypto/options.h:50,60,65,77`: `#ifndef USE_INVERSE_FAST` / `USE_RFC6979` / `USE_BIP32_CACHE` / `USE_BIP39_CACHE` (default-setting wrappers, not error guards)
- `SW/src/settings.h:48`: `#ifndef SETTINGS_ECC_TEST` (default-setting wrapper)
- `bootloader/src/main.c:145`: `#ifndef BOOT_ECC_TEST` (default-setting wrapper)
- `SW/src/fountain.c:14`: `#error "row_mask holds one bit per part"`
- `SW/src/tinf/tinflate.c:32`: `#error "tinf requires unsigned int to be at least 32-bit"`
- `SW/src/crypto/aes/aesopt.h:161,263`, `gf128mul.c:43`, `gf128mul.h:131`, `gf_mul_lo.h:168`: platform/mode `#error` checks
- `SW/src/fatfs/ff.c`, `ff.h`, `bootloader/src/pff.c`, `pff.h`: FatFs configuration `#error` checks
- `SW/src/main.c:758,857`: `#if SSS_DEBUG` (value check)
- `SW/src/main.c:7793,7862,7885,15557`, `SW/src/screens.c:1973`: `#if GM861_SETUP_TEST` / `#if !GM861_SETUP_TEST` (value check)
- `SW/src/settings.c:110`: `#if SETTINGS_ECC_TEST` (value check)
- `bootloader/src/main.c:148,418`: `#if BOOT_ECC_TEST` (value check)

### Step 3 — Dead-guard verdicts
- `SW/src/crypto/options.h:50` (`#ifndef USE_INVERSE_FAST`): **fires** (not defined on compiler CLI; sets `0`). Downstream usages tested with `#if USE_INVERSE_FAST` (value test — check in `bignum.c`).
- `SW/src/crypto/options.h:60` (`#ifndef USE_RFC6979`): **fires** (not defined on compiler CLI; sets `1`).
- `SW/src/settings.h:48` (`#ifndef SETTINGS_ECC_TEST`): **fires** (not defined on compiler CLI; sets `0`). Guarded with `#if SETTINGS_ECC_TEST` at `SW/src/settings.c:110` (value test).
- `bootloader/src/main.c:145` (`#ifndef BOOT_ECC_TEST`): **fires** (not defined on compiler CLI; sets `0`). Guarded with `#if BOOT_ECC_TEST` at lines 148, 418 (value test).
- `SW/src/app_defs.h:19` (`GM861_SETUP_TEST = 0`): tested only with `#if GM861_SETUP_TEST` / `#if !GM861_SETUP_TEST` (value tests — no `#ifdef`/`#ifndef` dead guard).
- `SW/src/main.c:175` (`SSS_DEBUG = 0`): tested only with `#if SSS_DEBUG` (value test — no dead guard).
- Lead `SW-01#1`: Verify all `#if`/`#ifdef` on `USE_INVERSE_FAST`, `USE_RFC6979`, `USE_BIP32_CACHE`, `USE_BIP39_CACHE`, `NDEBUG`, and `GM861_SETUP_TEST` in `SW/src/crypto/` and `SW/BIP39_MCC.X/nbproject/configurations.xml` (confirm `Makefile-v2.mk` matches `configurations.xml`).

### Step 4 — Security symbol resolution
- No hardware TRNG symbol exists (`rng_get`, `trng_*`: 0 hits across entire tree).
- `tc_fault_handler`: `SW/src/crypto/fault_handler_noop.c` is NOT in `SOURCEFILES` of `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk:54`; `SW/src/main.c:4487` defines `tc_fault_handler()`.
- `_general_exception_handler`: weak in `SW/src/config/v2/exceptions.c:116` and `bootloader/src/config/default/exceptions.c:116`; overridden in `bootloader/src/main.c:166` (check if overridden in `SW/src/settings.c` or `SW/src/main.c`).

## SW-02 (Weak symbols & software fallbacks — P-02)
Raw hits: 11 (trimmed 0)
- `SW/src/config/v2/exceptions.c:116,142`: weak `_general_exception_handler`, `_bootstrap_exception_handler`
- `bootloader/src/config/default/exceptions.c:116,142`: weak `_general_exception_handler`, `_bootstrap_exception_handler`
- `SW/src/main.c:2633,3232,8201`: comments naming "fallback" (lazy evaluation, cursor, scanner trigger mode)
- Lead `SW-02#1`: Verify whether app overrides weak `_general_exception_handler` (especially for Flash ECC error on settings page mentioned in `settings.h:29-32`).

## SW-03 (Fail-safe defaults & fail-open control flow — P-03)
Raw hits: 39 `assert()`/`_Static_assert()`, 2 `warn_unused_result`, 2 `@TODO`, 1 placeholder comment.
- Lead `SW-03#1`: `-DNDEBUG` in `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk:505+` strips standard `assert()` in `SW/src/crypto/ecdsa.c:134,181,233`, `SW/src/crypto/bignum.c` (14 active `assert()` calls), `SW/src/crypto/ripemd160.c:194,292,295`, and `SW/src/tinf/tinflate.c:116,126,180,193,200,247,257`! Check whether any of these guard attacker-reachable input (especially `tinflate.c` on untrusted BBQr QR input and `bignum.c`/`ecdsa.c` on untrusted PSBT/descriptor pubkeys).
- Lead `SW-03#2`: Check `SW/src/app_defs.h:126` (`cBIP84_VAULT // Placeholder`) and check all error paths in entropy, signing, KEF, Vault, Shamir, bootloader for fail-open control flow (shapes 2–6).
- Lead `SW-03#3`: Check return values of security-critical calls (`ecdsa_*`, `hdnode_*`, `gcm_*`, `boot_lms_verify`, `nvm_*`, `settings_save`, `sd_write_block`, `psbt_*`) for ignored returns.

## SW-04 (Weak RNG & KDF — P-04) & SW-05 (PRNG state & entropy mixing — P-05)
Raw hits: 56 timer/PRNG/KDF/UDID hits across `SW/src/main.c`, `prng.c`, `sampler.c`, `kdf.c`, `snake.c`, `screens.c`, `vault.h`.
- Lead `SW-04#1`: `SW/src/main.c:11706`: LCG `*state = *state * 1103515245u + 12345u + (uint32_t)TMR1;` — identify exact consumer!
- Lead `SW-04#2`: `SW/src/main.c:11763` (`uint32_t rnd = _CP0_GET_COUNT();`), `11914` (`uint32_t t[2] = {TMR1, _CP0_GET_COUNT()};`), `12037` (`sd_seed_encode(..., (uint8_t)TMR1)`), `12285` (`uint32_t mixed[3] = {TMR1, _CP0_GET_COUNT(), counter++};`), `12347` (`uint32_t iterations = base + TMR1 % (base / 10u);`), `14220` (`time_now = TMR1;`) — trace every single consumer (KEF IV? Vault IV/counter? Shamir coefficients? Stopwatch seed creation? Word pick?)!
- Lead `SW-04#3`: Audit `SW/src/kdf.c` (PBKDF2-HMAC-SHA256 / SHA512, salt, iteration counts for BIP39, KEF, Vault).
- Lead `SW-05#1`: Audit `SW/src/prng.c` + `SW/src/sampler.c` (confirm used ONLY for deterministic BC-UR fountain coding, never for secrets).
- Lead `SW-05#2`: Audit `SW/src/snake.c:286` (`rng_state = _CP0_GET_COUNT()`) — confirm game-only.

## SW-06 (Timing-unsafe comparisons — P-06)
Raw hits: ~75 total (trimmed FatFs/Petit FatFs filename compares); 22 in crypto/kef/vault/psbt/descriptor/bootloader.
- Positive observations to verify: `SW/src/crypto/aes/aesgcm.c:524` uses `consteq()`; `SW/src/kef.c:256` uses `consteq()`.
- Lead `SW-06#1`: Check `SW/src/crypto/ecdsa.c` intentional removal of `point_select()` and randomized Jacobian `z` (noted in `crypto/README.md:24`).
- Lead `SW-06#2`: Check `bootloader/src/boot_lms.c:119` (`memcmp`), `bootloader/src/main.c:248,506` (`memcmp`), `SW/src/vault.c:209,251` (`memcmp`), `SW/src/kef.c` (any other tag/MAC compares?), `SW/src/main.c` secret compares.

## SW-07 (Zeroization gaps — P-07)
Raw hits: `memset`: ~115 (trimmed FatFs/QRCode/tinf); `memzero`: 80+ across `SW/src/`.
- Lead `SW-07#1`: Build uses `-flto -Os` (`Makefile-v2.mk:505+`). Check `SW/src/SSS/memzero.c:49-75` under XC32 (`volatile unsigned char *volatile pnt_` — verify whether XC32 defines `_WIN32`/`HAVE_MEMSET_S`/`HAVE_EXPLICIT_BZERO`/`__NEWLIB__`!).
- Lead `SW-07#2`: Plain `memset()` used on potentially secret buffers: `SW/src/SSS/shamir.c:47,60,273,275`, `SW/src/main.c:728,9813,12380,12408,12411,12417,12461,12471,15220`, `SW/src/sha256.c:132`, `SW/src/crypto/aes/gf128mul.c`. Under `-flto -Os`, check if any are local buffers before return (dead-store elimination risk!).
- Lead `SW-07#3`: Walk all exit/cancel/error/idle-timeout paths for seed, passphrase, BIP32 HDNode, Shamir shares, KEF plaintext, Vault plaintext, Nostr nsec, BIP85 child seed, Recovery candidate, and TFT display/SD sector buffer.

## SW-08 (Bounds & over-read — P-08)
Raw hits: 221 `memcpy` calls across `SW/src/` and `bootloader/src/`.
- Lead `SW-08#1`: Audit bounds on all `memcpy` calls touching external input (UART2 QR scanner, `fountain.c`, `bytewords.c`, `bbqr.c`, `tinflate.c`, `psbt.c`, `descriptor.c`, `kef.c`, `vault.c`, `sd_files.c`, `bootloader/src/main.c`, `hex_flash.c`).
- Lead `SW-08#2`: Check RAM layout (`kseg0_data_mem LENGTH = 0x7FF0`, 32 KB total) and shared `UPDATE_FLAG_ADDR` at `0x80007FF8`, plus stack depth/overflow risk on bare-metal MIPS without MPU/stack guard.

## SW-09 (USB / peripheral interface info exposure — P-09)
Raw hits: 0 USB hits; 16 UART2 TX hits (`SW/src/main.c:5236,7777` + `plib_uart2.c`).
- Lead `SW-09#1`: Verify what bytes are ever transmitted over UART2 (`U2TXREG`) and SPI3 (SD card writes) — confirm no uninitialized struct padding or residual secret RAM leaves over UART2 or SD.

## SW-10 (Fault injection & glitch resistance — P-10)
Raw hits: 7 (excluding `ffunicode.c` lookup tables).
- `SW/src/crypto/consteq.c:42` calls `tc_fault_handler()`.
- `bootloader/src/main.c:47` uses `BOOT_OFFICIAL = 0x5AA5C33Cu`, `BOOT_STATE_MAGIC = 0x54534D53u`.
- Lead `SW-10#1`: Review `tc_fault_handler()` at `SW/src/main.c:4487` and bootloader verification/lock checks (`bootloader/src/main.c:112-124,242-257,413-422,464-522`) for single-boolean/glitchable checks.

## SW-11 (C compiler hazards & memory safety — P-11)
Raw hits: ~90 `strcpy`/`strcat` hits in `SW/src/main.c` and `screens.c`; 0 `malloc`/`calloc`/`realloc`/`free`/`gets`/`scanf`/`sprintf` hits in firmware!
- Lead `SW-11#1`: Check `SW/src/main.c:2251` (`strcat(bip39_salt, passphrase)`), `main.c:2468-2479`, `main.c:2604-2618`, `main.c:3508`, and other `strcpy`/`strcat` on user/external strings for buffer overflow.
- Lead `SW-11#2`: Check signed integer overflows / length arithmetic in `psbt.c`, `descriptor.c`, `fountain.c`, `bbqr.c`, `tinflate.c`, `kef.c`, `vault.c`, `bootloader/src/main.c`, `hex_flash.c`.

## SW-12, SW-13, SW-14 — Skipped (N/A)
- SW-12 (Python): N/A — no Python/MicroPython runs on device.
- SW-13 (Linux/IPC): N/A — bare-metal MCU, no OS/IPC.
- SW-14 (MicroPython↔C): N/A — no MicroPython runtime.

## SW-15 (Supply chain & release verification — P-15)
Raw hits: 0 `curl`/`wget`/`git clone`/`pip`/`npm` in build Makefiles; 0 private keys in repo; `mcc-manifest*.yml` references `https://registry.npmjs.org/` (MCC metadata only, not fetched at build).
- Lead `SW-15#1`: Audit `SW/signatures/lms_sign.html` and `SW/signatures/SIGNATURES.md` (offline release signing process, key derivation, LMS index reuse protection, hash verification, `old_keys/` handling).
- Lead `SW-15#2`: Audit vendored library modifications vs upstream (`SW/src/crypto/`, `tinf/`, `SSS/`, `fatfs/`, `pff.c`).

## SW-16 (Cryptographic primitive misuse — P-16)
Raw hits: 60+ across `psbt_sign.c`, `crypto/aes/aesgcm.c`, `crypto/ecdsa.c`, `kef.c`, `vault.c`, `boot_lms.c`, `SSS/shamir.c`.
- Lead `SW-16#1`: Full audit of `SW/src/psbt_sign.c` (RFC 6979 nonce generation, low-S enforcement, BIP340 Schnorr tagged hashes / odd-Y negation / nonce / aux_rand, verify-after-sign?, key/point validation).
- Lead `SW-16#2`: Full audit of `SW/src/kef.c` (AES-CTR vs AES-GCM, IV reuse/derivation, MAC/tag length, KDF).
- Lead `SW-16#3`: Full audit of `SW/src/vault.c` (AES-256-GCM nonce/counter uniqueness, key derivation, AAD, tag verification, sector replay/swap).
- Lead `SW-16#4`: Full audit of `SW/src/SSS/shamir.c` (GF(256) polynomial generation, random coefficients, share validation/checksum, secret length).
- Lead `SW-16#5`: Full audit of `bootloader/src/boot_lms.c` (RFC 8554 compliance, domain separation, index bounds, key/sig validation).

## SW-17 (HD wallet & seed standards — P-17)
Raw hits: 50+ across `main.c`, `kdf.c`, `bip32.c`, `bip85.c`, `nostr.c`, `recovery.c`, `descriptor.c`, `psbt.c`.
- Lead `SW-17#1`: Audit BIP39 mnemonic creation, restore checksum validation, Compact SeedQR (no checksum — repeated read / confirmation?), final-word calculation, Triple Mnemonic, Seed XOR, Seed Recovery (`recovery.c`).
- Lead `SW-17#2`: Audit `SW/src/crypto/bip32.c`, `SW/src/bip85.c`, `SW/src/nostr.c` (path validation, hardened vs non-hardened, key range `0 < k < n`, fingerprint computation).

## SW-18 (Transaction signing & display integrity — P-18)
Raw hits: 0 `float`/`double` in amount/fee formatting (`double` only in `fatfs/ff.c` unused `ftoa` and `sampler.c` BC-UR alias table); 50+ security claim strings (`VERIFIED`, `OFFICIAL FIRMWARE`, `SIGNATURE VERIFIED`, `BACK TO YOU, VERIFIED`, `MINE (VERIFIED)`, etc.).
- Lead `SW-18#1`: Complete Phase 2c (`tx-semantics.md`) covering TX-01…TX-36 across `psbt.c`, `psbt_sign.c`, `descriptor.c`, `main.c`, `screens.c`.
- Lead `SW-18#2`: Audit every on-screen security claim (`OFFICIAL FIRMWARE`, `SIGNATURE VERIFIED`, `APP OK`, `BACK TO YOU, VERIFIED`, `MINE (VERIFIED)`, `ENCRYPTED`, `ENTROPY CHECK`, etc.) to confirm the claimed check actually completed before display.

## SW-19 (PIN, auth, decoy, session & workflows — P-19)
Raw hits: 60+ across `snake.c`, `main.c`, `settings.c`, `screens.c`.
- Lead `SW-19#1`: Audit decoy game (`SW/src/snake.c`) entry/exit/secrets isolation (note: stateless device with no PIN, decoy is power-on snake game before any seed exists — verify exact behavior).
- Lead `SW-19#2`: Audit idle auto-unload (`idle_option`), workflow state machines, and unload/return-to-main-menu wipe coverage (confirm no screen holds off idle lock while a seed is loaded, and cancel clears staged state).

## SW-20 (Bootloader & update — P-20)
Raw hits: 45+ across `bootloader/src/main.c`, `hex_flash.c`, `boot_lms.c`, `boot_ui.c`, `SW/src/main.c`.
- Lead `SW-20#1`: Anti-rollback: 0 hits for `rollback`/`anti-rollback`/version counter in `bootloader/src/`. Verify whether old signed official `UPDATE.HEX` can be downgraded/reinstalled without warning or block!
- Lead `SW-20#2`: Verify-on-boot behavior (`bootloader/src/main.c:242-257,413-422`): `app_check()` hashes flash against `BOOT_STATE[10..17]`, NOT re-verifying LMS signature; and on mismatch (`APP CHANGED IN FLASH`) or unofficial firmware, OK still boots; plus check what happens if `BOOT_STATE` page is blank/corrupted or ECC-erased by `_general_exception_handler`.
- Lead `SW-20#3`: Audit `process_hex_file()`, `ConvertAsciiToHex()`, `hex_flash.c`, and `pff.c` (Intel HEX parsing, record types 0x00/0x01/0x02/0x04, address wraparound, TOCTOU between pass 1 & pass 2, `UPDATE_FLAG_ADDR` at `0x80007FF8`).

## SW-21 (Debug interface & readout protection — P-21)
Raw hits: 42 across `initialization.c`, `app_defs.h`, `main.c`, `screens.c`, `settings.c`, `bootloader/src/main.c`.
- `JTAGEN = OFF`, `ICS = PGx1` (ICSP programming pads), `CP = OFF` (code readout protection intentionally off for user flash verification; documented in `README.md` & `reproducible-build.md`).
- `GM861_SETUP_TEST = 0`, `SSS_DEBUG = 0`, `SETTINGS_ECC_TEST = 0`, `BOOT_ECC_TEST = 0`.
- Lead `SW-21#1`: Check `SW/src/config/v2/stdio/xc32_monitor.c` and `bootloader/src/config/default/stdio/xc32_monitor.c` (is any debug console code linked/reachable?). Check `NVMPWP`/`NVMBWP` flash write-lock settings in `bootloader/src/main.c:112-124` and `SW/src/screens.c:1964-1965` (does `BOOT_LOCK_PWP`/`BOOT_LOCK_BWP` actually cover all bootloader/app/boot-flash pages on PIC32MM0256GPM036?).

## SW-22 — Skipped (N/A)
- SW-22 (Secure element channel): N/A — no secure element hardware.

## SW-23 (Wireless & air-gap parsers — P-23)
Raw hits: 0 BLE/NFC/WiFi hits; 12 parser files (`fountain.c`, `bytewords.c`, `bbqr.c`, `tinflate.c`, `ur_encode.c`, `psbt.c`, `descriptor.c`, `sd_files.c`, `fatfs/ff.c`, `bootloader/src/pff.c`, `main.c` GM861 UART2, `kef.c`/`vault.c`).
- Lead `SW-23#1`: Audit `SW/src/fountain.c`, `SW/src/bytewords.c`, `SW/src/bbqr.c`, `SW/src/tinf/tinflate.c` (fragment counts, matrix bounds, CBOR decoding, inflate decompression bomb/bounds, `assert()` stripped by `-DNDEBUG`).
- Lead `SW-23#2`: Audit GM861 UART2 QR scanner driver & command-lock sequence in `SW/src/main.c:7760-8550` (untrusted byte stream, framing, setting-code lock).
- Lead `SW-23#3`: Audit `SW/src/sd_files.c` and `SW/src/fatfs/ff.c` (size caps, path/filename handling, directory traversal or buffer bounds).

## SW-24, SW-25 — Skipped (N/A)
- SW-24 (Android): N/A — no Android components.
- SW-25 (Electron / companion app): N/A — no companion app (`SW/signatures/lms_sign.html` and `SW/tools/ur_psbt_animator.html` are standalone offline HTML tools audited under P-15/P-23).

## SW-26 (Persisted state & backups/exports — P-26)
Persisted state inventory (per REGEX_SWEEPS.md P-26 device rule):
1. App preferences in flash page `0x1D03F800` (`SW/src/settings.c`): `seedqr_enabled`, `sdwrite_enabled`, `decoy_enabled`, `stopwatch_enabled`, `prevtx_optional`, `idle_option`, `kef_steps`.
2. Bootloader state in flash page `0x1D002800` (`bootloader/src/main.c`): `UPDATE.HEX` SHA-256, `BOOT_OFFICIAL`, `BOOT_STATE_MAGIC`, app flash SHA-256.
3. Removable SD card backups/exports:
   - Unencrypted/obfuscated raw SD seed slots (`SW/src/main.c`, sectors 0..199 + marker sector 2047)
   - Encrypted KEF backups on QR/SD (`SW/src/kef.c`)
   - Encrypted Vault on SD (`SW/src/vault.c`, starting sector 501)
   - Multisig descriptors & PSBTs on FAT SD (`SW/src/sd_files.c`, `descriptor.c`)
- Lead `SW-26#1`: Audit `SW/src/settings.c` (record validation, tamper resistance when `CP=OFF`, ECC exception handling, security-downgrade settings like `prevtx_optional`!).
- Lead `SW-26#2`: Audit `SW/src/vault.c`, `SW/src/kef.c`, and raw SD seed slot format in `SW/src/main.c` (encryption key derivation, IV uniqueness, authentication before use, metadata/length trust).

## Leads tally
| Family | Raw hits | Trimmed | To investigate |
|---|---|---|---|
| SW-01 | 19 macros / 44 guards | 24 FatFs/AES boilerplate | 1 (`SW-01#1`) |
| SW-02 | 11 | 3 comments | 1 (`SW-02#1`) |
| SW-03 | 44 | 13 AES/QR comments | 3 (`SW-03#1..3`) |
| SW-04 / SW-05 | 56 | 25 UI/debounce timers | 5 (`SW-04#1..3`, `SW-05#1..2`) |
| SW-06 | ~75 | ~53 FatFs/pff | 2 (`SW-06#1..2`) |
| SW-07 | ~195 | ~110 FatFs/QR/tinf | 3 (`SW-07#1..3`) |
| SW-08 | 221 | — (focused on external input) | 2 (`SW-08#1..2`) |
| SW-09 | 16 | 14 plib boilerplate | 1 (`SW-09#1`) |
| SW-10 | 7 | 0 (ffunicode excluded) | 1 (`SW-10#1`) |
| SW-11 | ~90 | — (focused on user/ext input) | 2 (`SW-11#1..2`) |
| SW-12/13/14 | N/A | N/A | 0 |
| SW-15 | 6 metadata URLs | 6 | 2 (`SW-15#1..2`) |
| SW-16 | 60+ | — | 5 (`SW-16#1..5`) |
| SW-17 | 50+ | — | 2 (`SW-17#1..2`) |
| SW-18 | 50+ claims | — | 2 (`SW-18#1..2`) |
| SW-19 | 60+ | — | 2 (`SW-19#1..2`) |
| SW-20 | 45+ | — | 3 (`SW-20#1..3`) |
| SW-21 | 42 | 10 comments | 1 (`SW-21#1`) |
| SW-22 | N/A | N/A | 0 |
| SW-23 | 12 files | — | 3 (`SW-23#1..3`) |
| SW-24/25 | N/A | N/A | 0 |
| SW-26 | 4 persisted stores | — | 2 (`SW-26#1..2`) |

---

## Entropy-layer leads (from entropy.md)
- `E-01` (`FM-T6`, `FM-T10`, P-07/P-03): `SW/src/main.c:14217-14248` — `STOPWATCH TEST ONLY` (`cSEED_timer`, OFF by default) draws every raw 16-bit `TMR1` sample in clear hex on the TFT (`draw_hex16` at `main.c:14246`) while hashing only those samples into the seed, and skips `entropy_check_ok()` (`main.c:4886-4940`).
- `E-02` (`FM-T4`, `FM-T10`, P-04/P-03): `SW/src/main.c:13399-13407, 14477-14585` — `RANDOM WORD PICK` (`cSEED_word`) accepts user-entered words with no warning screen and no statistical check; also verify whether `MIX ENTROPY` / Seed XOR checks for identical inputs cancelling to zero.
- `E-03` (`FM-T2`, P-05): `SW/src/main.c:3014-3020, 4771-4777, 4828-4951` — unconditioned raw T-layer modes (`coins`, `raw dice`, `cards`), 99-roll `255.91`-bit dice hash, and dismissible `entropy_warning()` (`USE` button).
- `E-04` (`FM-A11`, P-07/P-05): `SW/src/main.c:12283-12295` — `kef_new_iv()` hashes `sss_entropy_pool` into the cleartext KEF IV without wiping `digest`, `ctx`, or `sss_entropy_pool` (unlike `vault_new_id()` and `expand_sss_coefficients()`).
- `E-05` (`FM-A8`, P-06/P-16): `SW/src/psbt_sign.c:556-572` + `SW/src/crypto/ecdsa.c:114, 272` — unhedged BIP-340 Schnorr (`aux_rand = 0`) + removed Jacobian coordinate blinding (`z = 1`) and secret-indexed `&pmult[bits >> 1]` in `point_multiply()`.
- `E-06` (`FM-T6`, P-07): `SW/src/main.c:13999-14030, 14217-14259` — Shamir Split `TMR_INPUT` prints `TMR1` on screen (`main.c:14246`); confirm neutralization by secret-keyed `expand_sss_coefficients()`.

---

## Transaction-semantics leads (from tx-semantics.md)
- `TXL-01` (`TX-17`, P-17): `SW/src/main.c:7058, 7100-7103, 7201-7206` — `max_index` mixes receive (`chain 0`) and change (`chain 1`) branches, allowing a high receive index to silently stretch the change lookahead (`+100`) past BIP-44 gap limit 20.
- `TXL-02` (`TX-19`, P-18): `SW/src/psbt.c:837-846, SW/src/main.c:6143-6150, 6174-6225, 6302-6351, 7247-7403` — `nLockTime` and BIP-68 relative `nSequence` timelocks are absent from the mandatory review/confirmation path; `psbt_signals_rbf()` collapses BIP-68 into `"RBF"`; optional `DETAILS` page shows raw `locktime` without finality gate or timestamp decode.
- `TXL-03` (`TX-20`, P-18): `SW/src/psbt.c:895-898, SW/src/main.c:6227-6299, 7276-7295` — P2WSH/P2SH outputs carrying BIP-65 `OP_CLTV` or BIP-112 `OP_CSV` scripts in `witness_script`/`redeem_script` are rendered only as opaque addresses without decoding the timelock.
- `TXL-04` (`TX-22`, P-23): `SW/src/main.c:5596-5634, SW/src/psbt.c:570-580` — `psbt_check_owner()` short-circuits on the first entry matching `psbt_fp_is_mine()`, leaving surplus, decoy, and mixed ECDSA+Taproot derivation maps unreconciled.
- `TXL-05` (`TX-23`, P-18): `SW/src/main.c:5619-5627` — multisig outputs bypass `psbt_multisig_key_matches()`, never verifying `kp.key` against our derived key (so forged keys under our fingerprint avoid `CHANGE KEY MISMATCH` refusal).
- `TXL-06` (`TX-24`, P-23): `SW/src/psbt.c:582-587, SW/src/main.c:6155, 6959` — `PSBT_GLOBAL_XPUB` fingerprints are never cross-checked against input/output `bip32_derivation` entries.
- `TXL-07` (`TX-27`, P-23): `SW/src/psbt.c:848-863, SW/src/main.c:7060-7152` — duplicate `(prev_txid, prev_vout)` across inputs is not rejected; input value is double-counted into `sum_in` and `fee`.
- `TXL-08` (`TX-29`, P-18): `SW/src/psbt.c:883-888, SW/src/main.c:7201-7236` — sub-dust non-OP_RETURN outputs are not flagged (negative fee and high fee are properly checked).
- `TXL-09` (`TX-33`, P-17): `SW/src/main.c:7058, 7100-7103, 7201-7206, 7231` — under opt-in `prevtx_optional == true`, `max_index` incorporates witness-only SegWit v0 inputs, allowing a fabricated `witness_utxo` to silently stretch the change lookahead to arbitrarily high indices.
- `TXL-10` (`TX-34`, P-18): `SW/src/main.c:7044-7234` — early input-loop refusals (`SIGHASH NOT ALL`, `INPUT HAS 64 FIELDS`, `LEGACY NEEDS PREV TX`, `SWITCH TO ACCOUNT ...`) return before output checks, masking `CHANGE KEY MISMATCH`.
- `TXL-11` (`TX-35`, P-18): `SW/src/descriptor.c:245, 518-520, 545, SW/src/main.c:6680-6845` — UR `crypto-output` CBOR `cbor_hdkey()` silently skips key 7 (`children` derivation path), bypassing `DESC_ERR_PATH` (unlike text descriptors); check `desc_review()` handling of `multi()` vs `sortedmulti()`.


---

## Phase 3 lead dispositions (100% lead closure)

Every lead from Phases 1, 2b, and 2c is resolved below (either linked to a confirmed finding in `audit-notes/findings.md` or explicitly denied with `file:line` evidence):

### Sweep leads (`SW-01`..`SW-26`)
- `lead SW-01#1 denied`: `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk` matches `SW/BIP39_MCC.X/nbproject/configurations.xml` (`-Os`, `v2;NDEBUG`); all security/test macros (`USE_INVERSE_FAST=0`, `USE_RFC6979=1`, `USE_BIP32_CACHE=1`, `USE_BIP39_CACHE=1`, `GM861_SETUP_TEST=0`, `SSS_DEBUG=0`, `SETTINGS_ECC_TEST=0`, `BOOT_ECC_TEST=0`) are tested via value `#if` directives — zero dead `#ifdef`/`#ifndef` guards.
- `lead SW-02#1 denied`: weak `_general_exception_handler` is overridden in the app at `SW/src/settings.c:178` (for Flash ECC error recovery on the settings page) and in the bootloader at `bootloader/src/main.c:166`.
- `lead SW-03#1 denied`: every `assert()` stripped by `-DNDEBUG` in `SW/src/tinf/tinflate.c`, `SW/src/crypto/bignum.c`, `SW/src/crypto/ecdsa.c`, and `SW/src/crypto/ripemd160.c` was manually verified against callers: `tinflate.c` guards are redundant with explicit loop/remaining-bytes bounds; `ecdsa.c:134,181,233` check fixed `secp256k1` `a=0` and odd `a` enforced at `ecdsa.c:217-232`; `bignum.c` and `ripemd160.c` assertions check internal invariants only.
- `lead SW-03#2 resolved`: `cBIP84_VAULT` (`SW/src/app_defs.h:126`) is fully implemented (`SW/src/vault.c`, stale comment only); fail-open paths in bootloader, `STOPWATCH`, and `RANDOM WORD PICK`/Seed XOR are reported in `F-001`, `F-005`, and `F-011`.
- `lead SW-03#3 denied`: return values of all security-critical calls (`psbt_ecdsa_sign`, `psbt_taproot_sign`, `hdnode_from_seed`, `gcm_*`, `boot_lms_verify`, `nvm_*`, `settings_save`, `sd_write_block`, `psbt_get_input`, `psbt_get_output`) are checked and fail closed.
- `lead SW-04#1 denied`: LCG `verify_rand()` at `SW/src/main.c:11706` shuffles decoy choices solely in the `transcript_verify()` quiz (`SW/src/main.c:11704-11731`) and never generates cryptographic secrets.
- `lead SW-04#2 resolved`: `SW/src/main.c:11763` (quiz shuffle seed), `11914` (`vault_new_id` public vault ID with pool wipe at `11925-11927`), `12037` (documented OFF-by-default SD XOR obfuscation), and `12347` (public KEF iteration jitter) denied; `12285` (`kef_new_iv`) reported in `F-012`; `14220` (`STOPWATCH TEST ONLY`) reported in `F-005`.
- `lead SW-04#3 denied`: `SW/src/kdf.c` implements standard BIP-39 PBKDF2-HMAC-SHA512 (2048 iterations), KEF PBKDF2-HMAC-SHA256 (`10,000–200,000` iterations, `SW/src/kef.c:130-149`), and BIP-85 HEX Vault key derivation (`SW/src/main.c:2339-2365`) with proper zeroization.
- `lead SW-05#1 denied`: `SW/src/prng.c` and `SW/src/sampler.c` implement deterministic BC-UR fountain coding (BCR-2020-005) only; never reach any cryptographic consumer.
- `lead SW-05#2 denied`: `SW/src/snake.c:286` (`_CP0_GET_COUNT()`) places food in the pre-seed decoy game only; never reaches any cryptographic consumer.
- `lead SW-06#1 confirmed`: reported in `F-006` (`SW/src/crypto/ecdsa.c:110-115, 252-274`).
- `lead SW-06#2 denied`: `bootloader/src/boot_lms.c:119`, `bootloader/src/main.c:248,506`, `SW/src/vault.c:209,251`, and `SW/src/main.c:12047,12074,12375` compare public hashes, cleartext `vault_id`, or self-written readback bytes (Secret operand: `none`); all authentication tags (`SW/src/crypto/aes/aesgcm.c:524`, `SW/src/kef.c:256`) use constant-time `consteq()`.
- `lead SW-07#1 denied`: `SW/src/SSS/memzero.c:49-75` uses `volatile unsigned char *volatile pnt_` on bare-metal XC32/MIPS (preventing `-flto -Os` dead-store elimination).
- `lead SW-07#2 denied`: `SW/src/SSS/shamir.c:47,60,273,275`, `SW/src/sha256.c:132`, and `SW/src/main.c:728,9813,12380,12408,12411,12417,12461,12471,15220` are pre-use zero initializations or global-buffer resets (not stack dead stores before return); `SW/src/crypto/aes/aesgcm.c:463` (`gcm_end`) is mitigated by `memzero(&ctx, sizeof(ctx))` in every caller (`SW/src/vault.c:110,128`, `SW/src/kef.c:193,242`) and logged as defense-in-depth in `F-012`.
- `lead SW-07#3 confirmed (Info)`: localized stack/pool zeroization gaps (`kef_new_iv`, `triple_search`, SHA schedules, `gcm_end`) reported in `F-012`; session unload/idle wipe (`transition_to_main()` -> `stack_wipe()` + `secrets_wipe()` at `SW/src/main.c:4543-4580`) covers all loaded secrets.
- `lead SW-08#1 denied`: bounds checked across `fountain.c`, `bytewords.c`, `bbqr.c`, `tinflate.c`, `psbt.c`, `descriptor.c`, `kef.c`, `vault.c`, `sd_files.c`, `bootloader/src/main.c`, and `hex_flash.c` (semantic parser defects reported in `F-004`, `F-007`, `F-008`).
- `lead SW-08#2 denied`: linker scripts (`p32MM0256GPM036.ld`) isolate `UPDATE_FLAG_ADDR` (`0x80007FF8`) outside `kseg0_data_mem`, heavy functions use `__attribute__((noinline))`, and stack peak is monitored via `stack_paint()` / `stack_peak_bytes()` (`SW/src/screens.c:1950-1959`).
- `lead SW-09#1 denied`: UART2 TX (`SW/src/main.c:5232-5238, 7770-7880`) emits only static GM861 scanner commands; SD writes zero the 512-byte sector buffer (`vault.c:222`, `main.c:12065`, `sd_files.c`).
- `lead SW-10#1 denied`: `tc_fault_handler()` (`SW/src/main.c:4487-4494`) halts safely on `consteq()` loop fault; bootloader checks `NVMPWP`/`NVMBWP` readback (`bootloader/src/main.c:119-124`) and uses non-trivial magic `0x5AA5C33C`; `psbt_sign.c:262, 611, 647` verifies every signature before release.
- `lead SW-11#1 denied`: verified `bip84_passphrase[200]` (`main.c:182`) fits `bip39_salt[250]` (`main.c:2247,2251`, max 208 <= 250); `BIP84_ACCOUNT_MAX = 255` (`main.c:433`) bounds `account_key_text` (`137 <= 140`, `main.c:2463-2481`) and `save_account_file` `stem[32]` (`31 <= 32`, `main.c:2602-2622`); `find_unique_bip39_match` (`main.c:3508`) copies max 8-char BIP-39 words into `match[16]`.
- `lead SW-11#2 denied`: integer/length arithmetic audited across all parsers (`psbt.c` `PSBT_MAX_MONEY` checks, `descriptor.c`, `fountain.c`, `bbqr.c`, `tinflate.c`, `kef.c`, `vault.c`, `hex_flash.c`); no exploitable overflow found.
- `lead SW-15#1 denied`: `SW/signatures/lms_sign.html` and `SIGNATURES.md` run offline via WebCrypto SHA-256 with no keys committed; missing version/anti-rollback binding is tracked in `F-001`.
- `lead SW-15#2 denied`: vendored `SW/src/crypto/` deviations are documented in `SW/src/crypto/README.md` (`NO_TABLES` AES, `USE_INVERSE_FAST=0`, `USE_RFC6979=1`); removed blinding/`point_select` tracked in `F-006`.
- `lead SW-16#1 denied`: `SW/src/psbt_sign.c` implements RFC 6979 ECDSA with canonical low-S (`psbt_sign.c:250-252`), BIP-340 Schnorr with tagged hashes and even-Y normalization (`psbt_sign.c:558-648`), and verify-after-sign (`psbt_sign.c:262,611,647`); unhedged `zero_aux` tracked in `F-006`.
- `lead SW-16#2 denied`: `SW/src/kef.c` seals solely with KEF v20 (AES-256-GCM, 16-byte tag); legacy KEF v15 (AES-CTR + 4-byte SHA-256) is decrypt-only with constant-time `consteq` (`kef.c:256`).
- `lead SW-16#3 denied`: `SW/src/vault.c` uses AES-256-GCM with HMAC-SHA256 deterministic per-sector/counter nonces (`vault.c:76-95`), 8-byte AAD (`vault.c:106,124`), dual-copy CRC headers (`vault.c:237-244`), and `memzero(&ctx)` (`vault.c:110,128`).
- `lead SW-16#4 denied`: `SW/src/SSS/shamir.c` validates distinct share indices over GF(256); split polynomial coefficients are derived via secret-keyed `expand_sss_coefficients()` (`SW/src/main.c:840-865`).
- `lead SW-16#5 denied`: `bootloader/src/boot_lms.c` implements RFC 8554 `LMS_SHA256_M32_H10` / `LMOTS_SHA256_N32_W4` with proper domain separation, `I` check, `q < 1024`, and exact `1548`-byte length check (missing anti-rollback tracked in `F-001`).
- `lead SW-17#1 denied`: BIP-39 restore enforces checksum (`SW/src/main.c:14519`), Triple Mnemonic and `recovery.c` enforce checksums; `STOPWATCH` and `RANDOM WORD PICK`/Seed XOR gaps reported in `F-005` and `F-011`.
- `lead SW-17#2 denied`: `SW/src/crypto/bip32.c`, `SW/src/bip85.c`, and `SW/src/nostr.c` enforce `0 < k < n`, hardened paths where required, and zeroize intermediate keys.
- `lead SW-18#1 resolved`: completed in `audit-notes/tx-semantics.md`; confirmed leads mapped to `F-002`, `F-003`, `F-004`, `F-007`, `F-008`, `F-009`, `F-010`, `F-013`.
- `lead SW-18#2 resolved`: security claims verified against backing checks; gaps on `"OFFICIAL FIRMWARE"` (rollback), `"CHANGE VERIFIED"` (gap-limit), and `"RBF"` (BIP-68) reported in `F-001`, `F-003`, `F-002`.
- `lead SW-19#1 denied`: decoy game (`SW/src/snake.c`) runs strictly at power-on before any seed is entered or loaded on this stateless device.
- `lead SW-19#2 denied`: `idle_option` defaults to 10 minutes (`SW/src/main.c:8942`); `idle_expired()` longjmps cleanly to `transition_to_main()` -> `stack_wipe()` + `secrets_wipe()` (`main.c:1021`), and QR scanning honors `!idle_expired()` (`main.c:8218`).
- `lead SW-20#1 confirmed`: missing firmware anti-rollback reported in `F-001`.
- `lead SW-20#2 resolved`: intentional unofficial-app boot policy documented; unsigned `BOOT_STATE` under `CP=OFF` and missing anti-rollback documented in `F-001`.
- `lead SW-20#3 denied`: `bootloader/src/main.c` enforces strict hex parsing (`ConvertAsciiToHex`, line 535), Intel HEX checksums, app-area bounds (`hex_flash.c`), two-pass SHA-256 TOCTOU check (`written_hash` vs `file_hash`, `main.c:504-508`), and reset-vector-last commit (`main.c:509`).
- `lead SW-21#1 denied`: `xc32_monitor.c` is a `-1` stub; `NVMPWP`/`NVMBWP` lock all bootloader, app, and boot-flash pages (excluding settings page) with lock bits cleared and verified on readback (`bootloader/src/main.c:112-124`, `SW/src/screens.c:1964-1967`). `CP=OFF` is documented by design for flash verification.
- `lead SW-23#1 denied`: `fountain.c`, `bytewords.c`, `bbqr.c`, and `tinflate.c` bound fragment counts, matrix dimensions, and inflated output length within static buffers.
- `lead SW-23#2 denied`: GM861 UART2 driver (`SW/src/main.c:7760-8550`) enforces burst buffer bounds and locks scanner setting-code parsing off.
- `lead SW-23#3 denied`: `SW/src/sd_files.c` bounds reads to caller buffers and uses FatFs safely.
- `lead SW-26#1 denied`: `SW/src/settings.c` uses dual-tag/versioned flash records with ECC recovery; `prevtx_optional` interaction with change lookahead tracked in `F-003` and `TX-Q1`.
- `lead SW-26#2 denied`: `vault.c` and `kef.c` authenticate before use; raw SD seed slot write (`sdwrite_enabled`) is OFF by default behind an explicit Settings warning.

### Entropy leads (`E-01`..`E-06`)
- `lead E-01 confirmed`: reported in `F-005`.
- `lead E-02 confirmed`: reported in `F-011`.
- `lead E-03 denied`: unconditioned raw physical modes (`coins`, `raw dice`, `cards`), 99-roll `255.91`-bit dice hash, and dismissible `entropy_warning()` (`USE`) are deliberate stateless design trade-offs with statistical bias checks active (`SW/src/main.c:4886-4941`); documented in `audit-notes/entropy.md`.
- `lead E-04 confirmed (Info)`: reported in `F-012`.
- `lead E-05 confirmed (Low)`: reported in `F-006`.
- `lead E-06 denied`: Shamir Split `TMR_INPUT` prints `TMR1` hex (`SW/src/main.c:14246`), but `expand_sss_coefficients()` (`SW/src/main.c:840-865`) hashes `sss_entropy_pool || data_array_256b (the secret) || _CP0_GET_COUNT() || idx`, preventing coefficient recovery without knowing the secret, and `data_array_256b` is overwritten when loading the secret (`SW/src/main.c:14250-14256`).

### Transaction-semantics leads (`TXL-01`..`TXL-11`)
- `lead TXL-01 confirmed`: merged with `TXL-09` into `F-003` (same root cause: `max_index` in `psbt_plan_signing()`).
- `lead TXL-02 confirmed`: reported in `F-002`.
- `lead TXL-03 confirmed`: reported in `F-009`.
- `lead TXL-04 confirmed`: merged with `TXL-05` into `F-007` (same root cause: `psbt_check_owner()`).
- `lead TXL-05 confirmed`: merged with `TXL-04` into `F-007`.
- `lead TXL-06 confirmed (Info)`: consolidated with `TXL-08` into `F-013`.
- `lead TXL-07 confirmed`: reported in `F-008`.
- `lead TXL-08 confirmed (Info)`: consolidated with `TXL-06` into `F-013`.
- `lead TXL-09 confirmed`: merged with `TXL-01` into `F-003`.
- `lead TXL-10 confirmed`: reported in `F-010`.
- `lead TXL-11 confirmed`: reported in `F-004`.
