# Security Audit Report: Seedmate Lynx (v2.0rc1)
- **Target:** Seedmate Lynx (`https://github.com/Seedmate/Seedmate.git`)
- **Commit:** `8d42fe8244549b52b36f417d2826838f134df6bc` (commit date `2026-12-19`)  **Date:** `2026-12-20`
- **Scope:** Application firmware (`SW/src/`, including vendored `crypto/`, `fatfs/`, `tinf/`, `SSS/`, `QRCode-master/`, `config/v2/`), 12 KB bootloader (`bootloader/src/`), production build configurations (`SW/BIP39_MCC.X/nbproject/Makefile-v2.mk`, `configurations.xml`, `bootloader/nbproject/Makefile-default.mk`), and offline LMS signing tool (`SW/signatures/lms_sign.html`, `SIGNATURES.md`) — bound by: closed GM861 QR scanner module firmware, Microchip XC32 v6.00 `libc`/`libgcc` runtime, PIC32MM0256GPM036 silicon/Flash-ECC hardware behavior, and uncompiled binary artifacts (static source review only; no target code executed).
- **Method:** agent-assisted static analysis using the `crypto-wallet-security-audit` skill (Phases 0, 1, 2, 2b, 2c, 3, and 4). **All findings require human verification before disclosure or action.**

---

## Executive Summary

Seedmate Lynx (`v2.0rc1`) is an air-gapped, stateless, bare-metal C Bitcoin hardware signer running on a Microchip `PIC32MM0256GPM036` MCU (no USB stack, no wireless radios, no hardware TRNG, no secure element, and no seed persistence in MCU flash).

This independent static audit reviewed the full cryptographic, entropy, transaction-signing, parser, zeroization, and bootloader codepaths. Overall, the firmware exhibits strong architectural discipline and mature PSBT/key-handling defenses (e.g., strict `SIGHASH_ALL`/`SIGHASH_DEFAULT`-only signing, default `non_witness_utxo` hash-binding, single-sig and registered-multisig change scriptPubKey recomputation, verify-after-sign for ECDSA and BIP-340 Schnorr, two-pass anti-TOCTOU bootloader flashing, and comprehensive session/stack zeroization).

The audit identified **13 confirmed findings** (**0 Critical, 0 High, 5 Medium, 6 Low, 2 Info**):
- **5 Medium findings** covering: missing firmware anti-rollback protection in the LMS bootloader (`F-001`), omission of `nLockTime` and BIP-68 relative `nSequence` timelocks from the mandatory signing confirmation flow (`F-002`), cross-branch and witness-only stretching of the change lookahead `max_index` (`F-003`), silent skipping of the CBOR `children` derivation path (`key 7`) in `ur:crypto-output` multisig descriptor import (`F-004`), and plaintext on-screen display of every raw `TMR1` sample plus missing health checks in the opt-in `STOPWATCH TEST ONLY` seed mode (`F-005`).
- **6 Low findings** covering: unblinded `point_multiply()` with secret-indexed lookup on deterministic ECDSA / unhedged BIP-340 Schnorr (`F-006`, lab physical side-channel), first-match short-circuiting and skipped multisig-output `kp.key` verification in `psbt_check_owner()` (`F-007`), missing duplicate-outpoint rejection in PSBT totals (`F-008`), undecoded `OP_CLTV`/`OP_CSV` output scripts (`F-009`), first-error-wins refusal ordering masking `CHANGE KEY MISMATCH` (`F-010`), and missing human-entropy warning / identical-input XOR guard in `RANDOM WORD PICK` and `MIX ENTROPY` (`F-011`).
- **2 Info hardening observations** covering minor localized zeroization/pool-ratchet hygiene gaps (`F-012`) and unverified `PSBT_GLOBAL_XPUB` / sub-dust output warnings (`F-013`), plus **4 contested design choice observations** (`TX-Q1`, `TX-Q2`, `TX-Q3`, `TX-Q5`).

---

## Summary
| ID | Severity | Confidence | Principle | Title |
|----|----------|------------|-----------|-------|
| F-001 | Medium | Confirmed | P-20 | Bootloader lacks firmware anti-rollback protection and version binding |
| F-002 | Medium | Confirmed | P-18 (`TX-19`) | Transaction timelocks (`nLockTime` and BIP-68 `nSequence`) omitted from mandatory signing confirmation and BIP-68 collapsed into RBF |
| F-003 | Medium | Confirmed | P-17 (`TX-17`, `TX-33`) | Change lookahead `max_index` mixes receive/change branches and incorporates witness-only inputs under `SIGN WITHOUT PREV TX` |
| F-004 | Medium | Confirmed | P-18 / P-23 (`TX-35`) | UR `crypto-output` CBOR multisig descriptor parser silently skips `children` derivation path (`DESC_ERR_PATH` bypass) |
| F-005 | Medium | Confirmed | P-07 / P-03 / P-04 (`FM-T6`, `FM-T10`) | Opt-in `STOPWATCH TEST ONLY` displays every raw `TMR1` entropy sample in plaintext hex on screen and skips entropy checks |
| F-006 | Low | Confirmed | P-06 / P-16 (`FM-A8`) | Unblinded `point_multiply()` with secret-indexed table lookup on deterministic ECDSA and unhedged BIP-340 Schnorr signing |
| F-007 | Low | Confirmed | P-18 / P-23 (`TX-22`, `TX-23`) | PSBT ownership classifier short-circuits on first matching-fingerprint entry and skips `kp.key` verification on multisig outputs |
| F-008 | Low | Confirmed | P-23 / P-18 (`TX-27`) | Duplicate input outpoints not rejected — consensus-invalid PSBT double-counts input value and fee |
| F-009 | Low | Confirmed | P-18 (`TX-20`) | Script-level timelocks (`OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`) not decoded on P2WSH/P2SH outputs |
| F-010 | Low | Confirmed | P-18 (`TX-34`) | First-error-wins refusal ordering in `psbt_plan_signing()` allows mild input refusals to mask `CHANGE KEY MISMATCH` |
| F-011 | Low | Confirmed | P-04 / P-03 (`FM-T4`, `FM-T10`) | `RANDOM WORD PICK` and `MIX ENTROPY` (Seed XOR) omit human-entropy warning and identical-input XOR cancellation guard |
| F-012 | Info | Confirmed | P-07 / P-05 (`FM-A11`) | Minor zeroization and entropy-pool hygiene gaps (`kef_new_iv`, `triple_search`, SHA local schedules, `gcm_end`) |
| F-013 | Info | Confirmed | P-23 / P-18 (`TX-24`, `TX-29`) | Non-security-blocking PSBT hardening gaps: unverified `PSBT_GLOBAL_XPUB` cross-check and absent sub-dust output warning |

---

## Critical 10 (mandatory — reproduced verbatim from `audit-notes/stack-profile.md`)
| # | Question | Answer + file:line evidence |
|---|----------|------------------------------|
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

---

## Entropy source analysis (M/O/A/T)
| Layer | Sources (symbol + file:line) | Determinism | Draw event | Adversary access | Detection mechanism | Tolerance if this layer yields zero | Verdict |
|-------|------------------------------|-------------|------------|------------------|---------------------|-------------------------------------|---------|
| M — Metal (hardware) | None (no TRNG on `PIC32MM0256GPM036`; `TMR1` `SW/src/main.c:4391-4401` and `_CP0_GET_COUNT()` are deterministic clocks only) | D-PUBLIC (clocks only) | PER-SESSION / PER-OP | OBSERVE (TFT in `TMR_INPUT`) | None (`entropy_check_ok()` skips `cSEED_timer`) | Coins/dice/cards do not depend on Layer M; `STOPWATCH` collapses if `TMR1` stalls | N/A (absent by design) |
| O — Operating system / runtime / port | None (bare-metal firmware; no OS or libc RNG linked) | N/A | N/A | NONE | N/A | N/A (not on chain) | N/A (bare-metal) |
| A — Application | `rfc6979_init/next` (`SW/src/psbt_sign.c:236-287`), `BIP0340/nonce` (`SW/src/psbt_sign.c:556-572`), `expand_sss_coefficients` (`SW/src/main.c:840-865`), `vault_new_id` (`SW/src/main.c:11911-11928`), `kef_new_iv` (`SW/src/main.c:12283-12295`); non-crypto `prng.c` (`xoshiro256**`), `snake.c` (`xorshift32`) | D-DERIVED (signing/Shamir); D-PUBLIC (UR fountain/snake) | PER-TX / PER-OP | NONE (signing); INFLUENCE (BC-UR protocol only) | Verify-after-sign (`SW/src/psbt_sign.c:377, 611`); `test_entropy_check.c` | Deterministic signing nonces are keyed on secret key (expected); `kef_new_iv` lacks pool wipe (`F-012`); `ecdsa.c` lacks blinding/select (`F-006`) | Sound for RFC 6979 / BIP-340 determinism; minor hygiene & lab side-channel findings (`F-006`, `F-012`) |
| T — Touch (human / sensor) | Coins (`SW/src/main.c:14274-14306`), Raw Dice (`main.c:4771-4826`), Dice String Hash (`main.c:14311-14362`), Poker Cards (`main.c:12478-12490`), Word Pick (`main.c:14477-14585`), opt-in Stopwatch (`main.c:14217-14248`), Keypress `sss_entropy_pool` (`main.c:747-755`) | D-NONE (physical); D-PUBLIC to visual observer on Stopwatch (`SW/src/main.c:14246`) | SETUP / PER-SESSION | OBSERVE (physical/camera; TFT hex leak on `STOPWATCH`) | `entropy_check_ok()` (`SW/src/main.c:4879-4942`, chi-square/runs/max-card at $p=0.001$, warn-and-allow) — absent on `cSEED_word` and `cSEED_timer` | Single-source create paths have **zero tolerance** if Layer T fails (multi-source resilience requires explicit `MIX ENTROPY` XOR) | Primary physical modes (`coins`, `dice`, `cards`) sound with bias-free maps; `STOPWATCH` fails confidentiality + check (`F-005`); `RANDOM WORD PICK` & Seed XOR lack guardrails (`F-011`) |

**Survivability:** survives total failure of `{M, O}` on primary physical create modes (`coins`, `dice`, `cards`); single point(s) of failure: `{T}` for seed generation (by design on a TRNG-less air-gapped device; users can combine independent T inputs via `MIX ENTROPY`) and `{A}` (deterministic secret-keyed derivation) for signing nonces; cross-layer detection: Layer A (`entropy_check_ok()`, `SW/src/main.c:4879-4942`) detects gross Layer T skew ($p < 0.001$) on coins, dice, and cards (warn-and-allow), but performs no check on `cSEED_word` or `cSEED_timer` and cannot detect defects after SHA-256 conditioning.

**Mnemonic/seed chain:**
- Primary recommended paths: `ROLL_DICE1` / `DICE_STRING_INPUT` / `CARD_INPUT` (`SW/src/main.c:14274-14475`) → bias-free bit/prefix mapping or SHA-256 (`SW/src/main.c:522-527, 4825, 14343-14352`) → `entropy_check_ok()` (`SW/src/main.c:4879-4942`) → `data_array_256b` → `print_checksum_screen()` (`SW/src/main.c:3063-3162`).
- Weakest link: opt-in `STOPWATCH TEST ONLY` (`SW/src/main.c:14217-14248`) when enabled (`draw_hex16` at `SW/src/main.c:14246` leaks all raw inputs visually and skips `entropy_check_ok()`); among default-enabled paths, `RANDOM WORD PICK` (`SW/src/main.c:13399, 14503-14580`).
- **Narrowest hop:** `SW/src/main.c:14246` (<=16 bits against a visual observer on opt-in `STOPWATCH`); `128` bits (12w) / `255.91`–`256` bits (24w) `[basis:assumption]` on primary physical modes.
- **Rooted layer:** `T`; **entropy at consumer:** `128` / `256` bits `[basis:assumption]` (coins, raw dice, cards), `128` / `255.91` bits `[basis:assumption]` (dice string hash), `UNKNOWN [basis:UNKNOWN]` (`RANDOM WORD PICK`), `0–16` bits against visual observer (`STOPWATCH`).

**Signing-nonce chain:**
- ECDSA: `psbt_sign_ecdsa()` (`SW/src/psbt_sign.c:289-388`) → `rfc6979_init/next()` (`psbt_sign.c:236-287`, HMAC-SHA256) → `scalar_multiply()` (`SW/src/crypto/ecdsa.c:282 → 210`).
- Taproot Schnorr: `psbt_taproot_sign()` (`SW/src/psbt_sign.c:616-648`) → `bip340_sign_even(..., zero_aux, ...)` (`psbt_sign.c:560-594`, `BIP0340/nonce`) → `scalar_multiply()` (`SW/src/crypto/ecdsa.c:282`).
- **Scheme:** `RFC6979` (ECDSA) and `BIP340` deterministic without `aux_rand` (Taproot); **host can supply k:** no (`SW/src/psbt_sign.c:297, 569-575`); **low-S:** `SW/src/psbt_sign.c:350-354`.

**Mixing:**
- `SW/src/main.c:847-852` (`expand_sss_coefficients`): `HASH` (SHA-256), `256 + 128/256 + 32 + 8 → 256` bits per coefficient; secret-keyed on `data_array_256b`, wipes `sss_entropy_pool` at `main.c:864`; external-entropy role: `none`.
- `SW/src/main.c:11917-11920` (`vault_new_id`): `HASH` (SHA-256), `256 + 64 + 40 → 95` bits (`vault_id[4]` + 63-bit counter), wipes `sss_entropy_pool` at `main.c:11927`; external-entropy role: `none`.
- `SW/src/main.c:12290-12294` (`kef_new_iv`): `HASH` (SHA-256), `256 + 96 + 48 → 96` bits; lacks wipe/ratchet (`F-012`); external-entropy role: `none`.
- `SW/src/main.c:14345-14352` (Dice String Hash): `HASH` (SHA-256), `>=129.25 / >=255.91 → 128 / 256` bits; external-entropy role: `none` (user physical die).
- `SW/src/main.c:14227-14234` (opt-in Stopwatch): `HASH` (SHA-256), `256 / 512 raw timer bits → 128 / 256` bits; inputs exposed on TFT (`F-005`); external-entropy role: `none`.
- `SW/src/main.c:4633-4654` (`MIX ENTROPY` / Seed XOR): `XOR`, `128/256 × (2..4) → 128 / 256` bits; lacks identical-input cancellation check (`F-011`); external-entropy role: `user-verification` / user-supplied seeds (commitment/reveal: `none found`).

**Deterministic sources:**
- `S-10` (RFC 6979 ECDSA) & `S-11` (BIP-340 Schnorr) — `D-DERIVED`: cryptographically sound determinism (standard-compliant; lab side-channel interaction with unblinded `ecdsa.c` tracked in `F-006`).
- `S-09` (`TMR1` / `_CP0_GET_COUNT`) — `D-PUBLIC`: free-running MCU clocks contributing 0 intrinsic entropy (unpredictability derives solely from Layer T human timing).
- `S-13` (`SW/src/prng.c`, `xoshiro256**`) — `D-PUBLIC`: acceptable — non-cryptographic BC-UR fountain coding per BCR-2020-005.
- `S-14` (`SW/src/snake.c`, `xorshift32`) — `D-PUBLIC`: acceptable — pre-seed decoy Snake game only.

**Self-test posture:** `source-level` — on-device `entropy_check_ok()` (`SW/src/main.c:4879-4942`) checks physical coin/dice/card distributions at $p = 0.001$ (covered by host unit tests in `SW/test/entropy/test_entropy_check.c`), but does not cover `cSEED_word` or `cSEED_timer`; signing paths additionally perform output-level verify-after-sign (`SW/src/psbt_sign.c:377, 611, 647`).

**Umbrella cross-check (U-B):** Not run (Phase 3b optional umbrella pass omitted); entropy chain was verified end-to-end directly from source across `SW/src/main.c`, `SW/src/psbt_sign.c`, `SW/src/crypto/ecdsa.c`, `SW/src/vault.c`, `SW/src/kef.c`, `SW/src/prng.c`, and `SW/src/snake.c`.

Full detail, per-source evidence quotes, resilience matrix and degradation matrix: [entropy.md](file:///c:/Seedmate/Seedmate/audit-notes/entropy.md).

---

## Transaction semantics

| TX id | Verdict | Decision site (file:line) | Reference provenance | Promotion | Domain | Evidence / Finding |
|---|---|---|---|---|---|---|
| TX-01 | CLEAN | `SW/src/main.c:5613-5625` | `V-DERIVED` | `derivation-recompute` | total | `SW/src/main.c:5406-5431, 5458-5494, 5588-5592` |
| TX-02 | CLEAN | `SW/src/psbt.c:865-876`, `SW/src/main.c:7201-7218` | `V-DERIVED` | none (local sum) | total | `SW/src/psbt.c:865-888`, `SW/src/main.c:7201-7217, 7353` |
| TX-03 | CLEAN | `SW/src/main.c:7070-7077, 7231-7234` | `V-PSBT` | `hash-binding` | total (default `prevtx_optional=false`) | `SW/src/psbt_sign.c:209-225`, `SW/src/main.c:154, 7070-7077, 7231-7234` (opt-in `TX-Q5`) |
| TX-04 | CLEAN | `SW/src/main.c:5613-5630, 7060-7220` | `V-DEVICE` | `registered-policy-match` | total | `SW/src/main.c:5613-5630, 7070-7077, 7201-7213, 7341` |
| TX-05 | CLEAN | `SW/src/main.c:6795-6805, 6830-6836` | `V-DERIVED` | `derivation-recompute` | total | `SW/src/main.c:6795-6804, 6831-6836, 5528-5532, 5588-5592` |
| TX-06 | CLEAN | `SW/src/main.c:5406-5431` | `V-DEVICE` | none (schema invariant) | total | `SW/src/main.c:5406-5431, 5458-5461, 5496-5499` |
| TX-07 | CLEAN | `SW/src/main.c:7136-7139`, `SW/src/psbt_sign.c:73, 156, 431` | `V-DEVICE` | none (constant whitelist) | total | `SW/src/main.c:7136-7139`, `SW/src/psbt_sign.c:73, 156, 431` |
| TX-08 | CLEAN | `SW/src/main.c:7136-7139`, `SW/src/psbt_sign.c:73, 156, 431` | `V-DEVICE` | none (constant whitelist) | total | `SW/src/main.c:7136-7139`, `SW/src/psbt_sign.c:73, 156, 431` (`TX-Q2`) |
| TX-09 | CLEAN | `SW/src/main.c:5470-5494` | `V-DERIVED` | `derivation-recompute` | total | `SW/src/main.c:5468-5494` |
| TX-10 | CLEAN | `SW/src/main.c:6271-6273, 6329, 7276-7295` | `V-DERIVED` | `user-confirmation` | total | `SW/src/main.c:6271-6273, 6329, 7276-7295` |
| TX-11 | CLEAN | `SW/src/psbt.c:915-923`, `SW/src/crypto/segwit_addr.c:177-189` | `V-DEVICE` | none (spec conformance) | total | `SW/src/psbt.c:921-922`, `SW/src/crypto/segwit_addr.c:180-188` |
| TX-12 | N/A | `SW/src/psbt.c:392` | N/A | N/A | N/A | Absent: PSBT v0 only (`PSBT_ERR_UNSUPPORTED` on v2; `tokens[TX_MODIFIABLE, inputs_modifiable] — 0 hits`) |
| TX-13 | CLEAN | `SW/src/descriptor.c:262, 567, 578-591, 648-680` | `V-DEVICE` / `V-USER` | `user-confirmation` | total | `SW/src/descriptor.c:262, 567, 578-591`, `SW/src/main.c:6804` |
| TX-14 | CLEAN | `SW/src/main.c:7035-7043, 5412, 5426` | `V-DEVICE` | `registered-policy-match` | total | `SW/src/main.c:6947-6963, 7035-7043, 5412, 5426` |
| TX-15 | CLEAN | `SW/src/psbt.c:883-888`, `SW/src/main.c:7324-7339` | `V-DERIVED` | `hash-binding` (default) | total | `SW/src/psbt.c:883-888`, `SW/src/main.c:7235-7236, 7324-7339` |
| TX-16 | CLEAN | `SW/src/psbt.c:441-476, 543-564`, `SW/src/main.c:5610-5633` | `V-DEVICE` / `V-DERIVED` | `derivation-recompute` | total | `SW/src/psbt.c:441-476`, `SW/src/main.c:5610-5633` |
| TX-17 | DEFECT | `SW/src/main.c:7058, 7100-7103, 7201-7206` | `V-PSBT` | `hash-binding` (not per-branch) | partial | **`F-003`** (`TXL-01`, `TX-Q1`) |
| TX-18 | CLEAN | `SW/src/main.c:5406-5461, 5496-5499` | `V-DEVICE` | `registered-policy-match` | total | `SW/src/main.c:5406-5461, 5496-5499` |
| TX-19 | DEFECT | `SW/src/psbt.c:837-846`, `SW/src/main.c:6143-6150, 6174-6225, 6302-6351, 7247-7403` | `V-PSBT` | none | partial | **`F-002`** (`TXL-02`) |
| TX-20 | DEFECT | `SW/src/psbt.c:890-923`, `SW/src/main.c:6227-6299, 7276-7295` | `V-PSBT` | none | partial | **`F-009`** (`TXL-03`) |
| TX-21 | CLEAN | `SW/src/main.c:5470-5494, 5588-5592, 5613-5630` | `V-DERIVED` | `derivation-recompute` + `registered-policy-match` | total | `SW/src/main.c:5470-5494, 5588-5592, 5613-5627, 7197-7213` |
| TX-22 | DEFECT | `SW/src/main.c:5596-5634`, `SW/src/psbt.c:570-580` | `V-PSBT` | none | partial | **`F-007`** (`TXL-04`) |
| TX-23 | DEFECT | `SW/src/main.c:5619-5630` | `V-DEVICE` / `V-PSBT` | `registered-policy-match` on script; none on `kp.key` | partial | **`F-007`** (`TXL-05`) |
| TX-24 | DEFECT | `SW/src/psbt.c:582-587`, `SW/src/main.c:6155, 6959` | `V-PSBT` | none | partial | **`F-013`** (`TXL-06`) |
| TX-25 | CLEAN | `SW/src/psbt.c:852-857, 883-888`, `SW/src/main.c:7044-7052` | `V-DEVICE` | `hash-binding` (default) | total | `SW/src/psbt.c:852-857, 883-888`, `SW/src/main.c:7044-7052` |
| TX-26 | CLEAN | `SW/src/psbt.c:499-511`, `SW/src/psbt_sign.c:209-225`, `SW/src/main.c:7048-7050, 7070-7073, 7140-7144` | `V-DERIVED` | `hash-binding` | total | `SW/src/psbt.c:499-511`, `SW/src/psbt_sign.c:209-225`, `SW/src/main.c:7070-7073, 7085-7089, 7140-7144` |
| TX-27 | DEFECT | `SW/src/psbt.c:366-465, 848-888`, `SW/src/main.c:7060-7152` | `V-DEVICE` | none | partial | **`F-008`** (`TXL-07`) |
| TX-28 | CLEAN | `SW/src/psbt.c:890-901`, `SW/src/main.c:5473-5475, 7212-7218, 7354` | `V-DEVICE` | none (type whitelist) | total | `SW/src/psbt.c:890-901`, `SW/src/main.c:5473-5475, 7212, 7218, 7354` |
| TX-29 | DEFECT | `SW/src/psbt.c:883-888`, `SW/src/main.c:7201-7236` | `V-DERIVED` | none (local sum) | partial | **`F-013`** (`TXL-08`) |
| TX-30 | CLEAN | `SW/src/psbt.c:392, 406-411, 441-476, 543-564` | `V-DEVICE` | none (v0-only parser) | total | `SW/src/psbt.c:392, 406-411, 441-476, 543-564` |
| TX-31 | CLEAN | `SW/src/main.c:5470-5519, 5613-5630, 7079-7095` | `V-DERIVED` | `derivation-recompute` | total | `SW/src/main.c:5470-5519, 5613-5630, 7082-7095` |
| TX-32 | CLEAN | `SW/src/main.c:5408, 5422, 5631, 7105-7113` | `V-DEVICE` | none (fixed depth) | total | `SW/src/main.c:5408, 5422, 5631, 7105-7113, 7178` |
| TX-33 | DEFECT | `SW/src/main.c:7058, 7100-7103, 7201-7206, 7231` | `V-PSBT` (under `prevtx_optional`) | none (when `prevtx_optional=true`) | partial | **`F-003`** (`TXL-09`) |
| TX-34 | DEFECT | `SW/src/main.c:7044-7234` | `V-DEVICE` | none | partial | **`F-010`** (`TXL-10`) |
| TX-35 | DEFECT | `SW/src/descriptor.c:243-260, 518-520, 545-546`, `SW/src/main.c:5623, 7092` | `V-PSBT` / `V-HOST` (CBOR key 7) | none (CBOR key 7; input-first binding IS enforced) | partial | **`F-004`** (`TXL-11`) |
| TX-36 | CLEAN | `SW/src/main.c:5596-5678`, `SW/src/psbt.c:890-901` | `V-DEVICE` | none | total | `SW/src/main.c:5506-5509, 5670-5677`, `SW/src/psbt.c:890-901` |

**Unbound decisions:**
- `SW/src/main.c:5625-5626` — unloaded multisig output returns `PSBT_OWNER_MULTISIG_CHANGE` without checking `kp.key` against device-derived key (`F-007`; output still counted in `plan->send` with `"CHANGE NOT VERIFIED"` warning).
- `SW/src/main.c:7058, 7100-7103` — `max_index` accepts any receive/change index and (under `prevtx_optional`) witness-only inputs to raise the change gap-limit ceiling (`F-003`).
- `SW/src/psbt.c:837-846` — `psbt_signals_rbf()` collapses BIP-68 relative timelocks into `"RBF"`, while `nLockTime`/`nSequence` are absent from mandatory confirm (`F-002`).
- `SW/src/descriptor.c:518-520` — `cbor_hdkey()` discards CBOR key 7 (`children`) unconditionally instead of enforcing `/<0;1>/*` (`F-004`).

**Coverage gaps:**
- `nLockTime` and BIP-68 relative `nSequence` deferrals are never displayed on `SUMMARY` or `SIGN TRANSACTION?` (`F-002`); `OP_CLTV`/`OP_CSV` opcodes in PSBT-supplied output scripts are not decoded (`F-009`); duplicate input outpoints double-count input value into `fee` (`F-008`, consensus-invalid on broadcast); sub-dust non-`OP_RETURN` outputs receive no dust warning (`F-013`).

**Not applicable:**
- `TX-12` (PSBT v2 `TX_MODIFIABLE`) — absent: `SW/src/psbt.c:392` rejects any PSBT version `!= 0` with `PSBT_ERR_UNSUPPORTED` (`tokens[TX_MODIFIABLE, inputs_modifiable] — 0 hits`).

**Contested design choices (`OBSERVATION`, ceiling Info — not reported as defects):**
- **`TX-Q1` (`SW/src/main.c:7203, 7206, 7352`):** `HIGH CHANGE INDEX` is a dismissible yellow warning rather than a hard refusal (Coldcard-style warn-and-allow vs hard-reject). Separate from the branch-mixing and witness-only stretching defects in `F-003`.
- **`TX-Q2` (`SW/src/main.c:7136-7139`, `SW/src/psbt_sign.c:73, 156, 431`):** Strict `SIGHASH_ALL` / Taproot `SIGHASH_DEFAULT`-only signing; refuses `NONE`, `SINGLE`, and `ANYONECANPAY` unconditionally (safety over collaborative PayJoin flexibility).
- **`TX-Q3` (`SW/src/main.c:5625-5626, 6830-6845, 7207-7209`):** Multisig descriptors are loaded per session (or from the encrypted SD Vault); without a loaded descriptor, multisig change is counted as `send` with yellow `"CHANGE NOT VERIFIED"` warning rather than hard refusal.
- **`TX-Q5` (`SW/src/main.c:154, 7231-7234, 7350`, `SW/src/screens.c:1879-1881`):** Full `non_witness_utxo` is required by default (`prevtx_optional = false`), with an opt-in Settings toggle (`SIGN WITHOUT PREV TX`) displaying `"AMOUNTS NOT VERIFIED"` on confirmation for QR-bandwidth convenience.

Full per-entry detail, decision inventory, and verbatim quotes: [tx-semantics.md](file:///c:/Seedmate/Seedmate/audit-notes/tx-semantics.md).

---

## Findings

*(All 13 confirmed findings in severity order; full working ledger in [findings.md](file:///c:/Seedmate/Seedmate/audit-notes/findings.md).)*

### [F-001] Bootloader lacks firmware anti-rollback protection and version binding
- **Severity:** Medium | **Attacker:** `input` | **Impact:** `forgery` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-20 Bootloader & Firmware Update Integrity
- **Component:** bootloader / firmware update verification
- **Location:** `bootloader/src/main.c:455-524`, `bootloader/src/boot_lms.c:96-123`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`) and all earlier releases.

**Evidence:**
```c
// bootloader/src/main.c:463-478
    ui_text(82, "VERIFYING SIGNATURE", UI_CYAN);
    const char *problem = signature_problem(file_hash);

    if (problem == NULL) {
        ui_text(11, "OFFICIAL FIRMWARE", UI_GREEN);
        ui_text(20, "SIGNATURE VERIFIED", UI_GREEN);
        ui_text(82, "ERASE APP AND WRITE?", UI_WHITE);
    } else {
        ui_text(11, "UNOFFICIAL FIRMWARE", UI_RED);
        ui_text(20, problem, UI_RED);
        ui_text(82, "INSTALL IT ANYWAY?", UI_RED);
    }
    ui_text(30, "SHA-256 OF UPDATE.HEX", UI_WHITE);
    ui_hash(40, file_hash, UI_CYAN);
```

**Trace / Root cause:** `signature_problem()` (`bootloader/src/main.c:279-287`) verifies only that `UPDATE.SIG` is a valid RFC 8554 LMS signature over `SHA-256(UPDATE.HEX)` under `boot_lms_public_key`. Neither `UPDATE.HEX`, `UPDATE.SIG`, nor `BOOT_STATE` (`0x1D002800`) carries or enforces a monotonic firmware version / minimum security version (nor enforces monotonic LMS leaf index `q`). Any previously LMS-signed official firmware image verifies with green `"OFFICIAL FIRMWARE"` / `"SIGNATURE VERIFIED"`, flashes, updates `BOOT_STATE`, and boots cleanly with `"APP OK"` (`bootloader/src/main.c:248-251`). (Separately, `BOOT_STATE` is an unsigned flash page under intentional `CP = OFF`, allowing a physical ICSP programmer to rewrite both app and `BOOT_STATE`.)

**Exploit scenario:** A compromised host PC preparing the user's update microSD card substitutes an older officially signed `UPDATE.HEX` + `UPDATE.SIG` containing a previously patched vulnerability. Unless the user independently checks all 64 hex characters of the SHA-256 against a trusted release announcement, the device approves it in green and downgrades silently.

**Layer below:** `bootloader/src/boot_lms.c:96-123` (`boot_lms_verify`) validates only `SHA-256(UPDATE.HEX)` against the LMS Merkle root with `q < 1024`; `SW/signatures/lms_sign.html` signs raw `UPDATE.HEX` bytes with no version metadata. Confirmation UI displays `"OFFICIAL FIRMWARE"`, `"SIGNATURE VERIFIED"`, and the 64-char SHA-256 without a firmware version.

**Follow-through:** `callers: bootloader/src/main.c:464 (signature_problem) -> bootloader/src/main.c:285 (boot_lms_verify) ; consumer: bootloader/src/main.c:468-520 (UI approval and state_write) ; release build: bootloader/nbproject/Makefile-default.mk (no anti-rollback or version macro)`.

**Consequence trace:** Approving the green confirmation (`bootloader/src/main.c:480`) erases the newer app (`main.c:494-498`), flashes the older official image, commits the reset vector (`main.c:509`), writes `BOOT_OFFICIAL` + the older flash hash (`main.c:520`), and passes every subsequent boot check (`main.c:248-251`). Calibrated to **Medium** because updates require manual user initiation and SD insertion, and `v2.0rc1` has minimal legacy LMS-signed release exposure today.

**Remediation:** Embed a signed fixed-offset firmware header containing `fw_version` and monotonic `security_version`, display `fw_version` on the update screen, persist `min_security_version` (and/or highest verified LMS leaf index `q`) in `BOOT_STATE`, and refuse (or warn in red as `"ROLLBACK / OLDER FIRMWARE"`) whenever an incoming update has a lower version or `q`.

---

### [F-002] Transaction timelocks (`nLockTime` and BIP-68 `nSequence`) omitted from mandatory signing confirmation and BIP-68 collapsed into RBF
- **Severity:** Medium | **Attacker:** `remote` | **Impact:** `misdirect` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-18 Transaction Signing & Display Integrity (`TX-19`)
- **Component:** PSBT viewer & confirmation UI (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:837-846`, `SW/src/main.c:6143-6150`, `SW/src/main.c:6174-6225`, `SW/src/main.c:6302-6351`, `SW/src/main.c:7247-7403`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/psbt.c:837-846
bool psbt_signals_rbf(const psbt_t *psbt) {
    reader_t r;
    rd_init(&r, psbt->buf, psbt->tx_inputs_ofs, psbt->len);
    for (uint32_t i = 0; i < psbt->input_count && !r.err; i++) {
        rd_skip(&r, 36);
        rd_skip(&r, rd_varint(&r));
        if (rd_le32(&r) < PSBT_SEQUENCE_RBF_LIMIT && !r.err) { return true; }
    }
    return false;
}

// SW/src/main.c:6143-6150 (optional DETAILS page only)
    if (psbt->locktime == 0) {
        (void)strcpy(line, "LOCK: NONE");
    } else {
        (void)fmt(line, "%s%u", (psbt->locktime < PSBT_LOCKTIME_THRESHOLD) ? "LOCK: BLK " : "LOCK: T ", (uint32_t)psbt->locktime);
    }
    if (psbt_signals_rbf(psbt)) { (void)strcat(line, " RBF"); }
    text_at(5, 65, line, ST7735_WHITE);
```

**Trace / Root cause:** `psbt_viewer()` (`SW/src/main.c:6302-6351`) advances directly from `SUMMARY` (`page 0`) to `psbt_confirm_signing()` (`main.c:7247-7403`), neither of which displays `nLockTime` or input `nSequence`. On the optional `DETAILS` page (`main.c:6143-6150`), `psbt->locktime` is printed as a raw integer without checking the `nSequence != 0xFFFFFFFF` finality gate or decoding Unix timestamps (`>= 500,000,000`), and `psbt_signals_rbf()` (`psbt.c:843`) labels any `sequence < 0xFFFFFFFE` as `"RBF"`, masking BIP-68 relative timelocks (`tx_version >= 2`, bit 31 clear, low 16 bits non-zero). `psbt_view_input()` (`main.c:6174-6225`) never shows `in.sequence`.

**Exploit scenario:** A malicious coordinator attaches a far-future `nLockTime` or maximum BIP-68 relative `nSequence` (up to 65,535 blocks / ~1.2 years or ~388 days) to a payment PSBT. The user approves the mandatory screens seeing no timelock warning, producing a valid transaction that cannot confirm until the locktime matures.

**Layer below:** `SW/src/psbt_sign.c:72-97` (BIP-143) and `SW/src/psbt_sign.c:297-315` (BIP-341) sign the raw `tx.locktime` and per-input `nSequence` verbatim; `psbt_confirm_signing()` has no timelock indicator.

**Follow-through:** `callers: SW/src/main.c:6335 (psbt_viewer -> psbt_confirm_signing), SW/src/main.c:6149 (psbt_view_details -> psbt_signals_rbf) ; consumer: SW/src/psbt_sign.c:72-97, 297-315 (sighash)`.

**Consequence trace:** Consensus enforces the committed `nLockTime` and BIP-68 `nSequence`, deferring transaction confirmation until maturity (inputs remain double-spendable by the user once discovered -> `misdirect`, **Medium**).

**Remediation:** Detect active `nLockTime` (`locktime > 0` with at least one input `nSequence != 0xFFFFFFFF`, formatting Unix timestamps `>= 500,000,000` as dates) and BIP-68 relative locktimes (`tx_version >= 2 && (seq & 0x80000000u) == 0 && (seq & 0xFFFFu) != 0`) inside `psbt_plan_signing()`, surface them on `psbt_confirm_signing()` / `WARNINGS`, and display per-input `nSequence` on `psbt_view_input()`.

---

### [F-003] Change lookahead `max_index` mixes receive/change branches and incorporates witness-only inputs under `SIGN WITHOUT PREV TX`
- **Severity:** Medium | **Attacker:** `remote` | **Impact:** `misdirect` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-17 HD Wallet & Seed Standards (`TX-17`, `TX-33`)
- **Component:** PSBT change gap-limit validation (`SW/src/main.c`)
- **Location:** `SW/src/main.c:6901`, `SW/src/main.c:7058`, `SW/src/main.c:7100-7103`, `SW/src/main.c:7201-7206`, `SW/src/main.c:7231`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:6901, 7058, 7099-7103, 7201-7206
#define PSBT_CHANGE_LOOKAHEAD 100       // Ours above the highest index of the inputs + this is flagged
...
    uint32_t max_index = 0;                     // Highest address index among our inputs
...
        bool mine = owner == PSBT_OWNER_VERIFIED || owner == PSBT_OWNER_VERIFIED_MULTI;
        if (mine) {
            uint32_t index = psbt_path_element(&kp, multi_path ? 5 : 4);
            if (index > max_index) { max_index = index; }
        }
...
        if (owner == PSBT_OWNER_VERIFIED) {
            plan->change += out.amount;
            if (psbt_path_element(&kp, 4) > max_index + PSBT_CHANGE_LOOKAHEAD) { plan->high_change_index = true; }
        } else if (owner == PSBT_OWNER_VERIFIED_MULTI) {
            plan->change += out.amount;             // Every cosigner key checked
            if (psbt_path_element(&kp, 5) > max_index + PSBT_CHANGE_LOOKAHEAD) { plan->high_change_index = true; }
        }
```

**Trace / Root cause:** `psbt_plan_signing()` pools all owned inputs (`chain 0` receive and `chain 1` change) into one branch-agnostic `max_index` with a wide `+100` lookahead (`5×` BIP-44 gap limit 20), and updates `max_index` even on SegWit v0 witness-only inputs (`in.amount_from_witness == true`) when `prevtx_optional == true` (`main.c:7231`).

**Exploit scenario:** On a receive-heavy wallet (e.g., receive index 150, change index 5), or after a malicious coordinator (holding the account xpub) funds a single 546-sat dust UTXO at receive index `.../0/50000` and includes it as an input, the coordinator directs change to `.../1/250` (or `.../1/50100`). Seedmate displays green `"CHANGE VERIFIED"` (`main.c:7380`) with no `"HIGH CHANGE INDEX"` warning and omits the change path from confirmation. Standard recovery wallets scanning with BIP-44 gap limit 20 on `chain 1` fail to discover the change funds.

**Layer below:** `psbt_confirm_signing()` (`SW/src/main.c:7352, 7379-7380`) warns `"HIGH CHANGE INDEX"` only when `plan->high_change_index` is set; otherwise it hides the change address and derivation path.

**Follow-through:** `callers: SW/src/main.c:6335 (psbt_viewer -> psbt_plan_signing) ; consumer: SW/src/main.c:7352, 7379 (psbt_confirm_signing)`.

**Consequence trace:** A change output to `.../1/250` or `.../1/50100` spent from genuine UTXOs (including a coordinator-funded dust UTXO at `0/50000`) is fully valid under Bitcoin consensus (`SIGHASH_ALL` commits to the valid scriptPubKey) and confirms on-chain. (Note: under `prevtx_optional == true`, a *non-existent* outpoint via fabricated `witness_utxo` suppresses the UI warning during review but would not confirm on-chain because `SIGHASH_ALL` commits to `hashPrevouts`.)

**Remediation:** Track `max_receive_index` (`chain == 0`) and `max_change_index` (`chain == 1`) separately, check change outputs strictly against `max_change_index + 20` (plus an absolute cap such as `1000`), exclude unverified witness-only SegWit v0 inputs and dust inputs from raising `max_change_index`, and show the change path `.../1/N` on confirmation when `N > 20`.

---

### [F-004] UR `crypto-output` CBOR multisig descriptor parser silently skips `children` derivation path (`DESC_ERR_PATH` bypass)
- **Severity:** Medium | **Attacker:** `input` | **Impact:** `misdirect` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-18 Transaction Signing & Display Integrity / P-23 Air-Gap Parsers (`TX-35`)
- **Component:** Multisig descriptor CBOR parser (`SW/src/descriptor.c`)
- **Location:** `SW/src/descriptor.c:518-520`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`). (Text descriptor `DESC_ERR_PATH` was added in commit `b39f3686`, `2026-12-17`, but `cbor_hdkey()` was not updated.)

**Evidence:**
```c
// SW/src/descriptor.c:510-521 (cbor_hdkey)
            case 8:                                 // parent fingerprint
                ...
                have_parent = true;
                break;
            default:                                // children, name...
                if (!cbor_skip(c)) { return DESC_ERR_FORMAT; }
                break;
```

**Trace / Root cause:** Unlike text descriptors (`SW/src/descriptor.c:205-220`, which reject non-`/<0;1>/*` suffixes with `DESC_ERR_PATH`), `cbor_hdkey()` discards BCR-2020-007 CBOR map key `7` (`children`) via `default: cbor_skip(c)` and unconditionally assumes `/<0;1>/*` derivation.

**Exploit scenario:** A `ur:crypto-output` descriptor whose cosigner HDKeys specify non-standard `children` (such as `/<0;2>/*` or receive-only `/0/*`) is silently accepted by Seedmate as `/<0;1>/*`. Because `RECEIVE 0` (`/0/0`) matches both sides, the user approves registration and later sends verified change to `/1/*`, diverging from the imported descriptor's change branch.

**Layer below:** `desc_review()` (`SW/src/main.c:6624-6666`) displays threshold, `SORTEDMULTI`/`MULTI`, cosigner fingerprints, and `RECEIVE 0` (`ms_wallet_address(w, 0, 0, ...)`, `main.c:6634`).

**Follow-through:** `callers: SW/src/descriptor.c:559 (parse_cbor_output) <- SW/src/descriptor.c:622 (desc_parse_cbor) <- SW/src/main.c:6770 (import_descriptor_from_qr) ; consumer: SW/src/main.c:6634, 6672 (desc_review, descriptor_check_and_load -> ms_wallet_script assumes /<0;1>/*)`.

**Why it still lands:** `desc_review()` verifies only `RECEIVE 0` (`chain = 0, index = 0`), never `chain = 1`; any `children` path sharing receive `0/*` with a non-`1` change branch produces an identical `RECEIVE 0` address and passes user inspection.

**Consequence trace:** Once loaded into `ms_wallet`, `ms_wallet_script()` (`SW/src/main.c:5590`) signs consensus-valid transactions sending change to `/1/*` (`PSBT_OWNER_VERIFIED_MULTI`) rather than the CBOR descriptor's `children` path.

**Remediation:** Explicitly handle `case 7:` (`children`) in `cbor_hdkey()` (`SW/src/descriptor.c:518`), parsing `TAG_KEYPATH` (`304`) and returning `DESC_ERR_PATH` for anything other than empty or standard unhardened wildcard paths matching Seedmate's `/<0;1>/*` model.

---

### [F-005] Opt-in `STOPWATCH TEST ONLY` displays every raw `TMR1` entropy sample in plaintext hex on screen and skips entropy checks
- **Severity:** Medium | **Attacker:** `physical` | **Impact:** `key-exposure` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-07 Zeroization & Secret Exposure / P-03 Fail-Safe Defaults / P-04 Entropy (`FM-T6`, `FM-T10`)
- **Component:** Seed creation (`STOPWATCH` mode, `SW/src/main.c`)
- **Location:** `SW/src/main.c:14217-14248`, `SW/src/main.c:4886-4942`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:14220-14248
                        time_now = TMR1;
                        if (main_pointer == cMAIN_create) {
                            int target = (size_pointer == cSIZE_12) ? 128 : 256;
                            sha256_update(&stopwatch_ctx, (const BYTE *)&time_now, sizeof(time_now));
                            bit_count_dice += 8;
                            ...
                        }
                        draw_hex16(dice_x_pointer, dice_y_pointer, time_now, 1, ST7735_WHITE, ST7735_BLACK, 1);
                        dice_xy_pointer_line_adjust();
                        if (check_dice_count_end()){
```

**Trace / Root cause:** When `STOPWATCH TEST ONLY` (`cSEED_timer`, OFF by default in Settings) is run, every 16-bit `TMR1` sample hashed into `SHA-256("SEEDMATE STOPWATCH" || t_0..t_{N-1})` is drawn in clear hexadecimal on the TFT (`draw_hex16` at `main.c:14246`), and `entropy_check_ok()` (`main.c:4886-4942`) has no `cSEED_timer` branch, returning `true` even if `TMR1` were stuck or constant.

**Exploit scenario:** A visual observer or overhead camera capturing the screen during `STOPWATCH` seed creation obtains `t_0..t_{N-2}` verbatim (reducing full 128/256-bit seed recovery to at most `2^16` offline SHA-256 hashes, even if the user shields the mnemonic screen afterward). Separately, a stuck/degenerate timer produces a predictable seed with no warning.

**Layer below:** `stopwatch_enabled` defaults to `false` (`SW/src/settings.h:22`), and `SW/src/screens.c:55, 79, 1888-1889` labels it `"STOPWATCH TEST ONLY"` with `"FOR TESTING ONLY. DO NOT USE FOR REAL FUNDS."`.

**Follow-through:** `callers: SW/src/main.c:14248 (check_dice_count_end -> SW/src/main.c:4434 entropy_check_ok) ; consumer: SW/src/main.c:14234 (data_array_256b -> BIP39 mnemonic)`.

**Consequence trace:** `sha256_final(&stopwatch_ctx, hash)` copies directly into `data_array_256b` (`main.c:14232-14234`), yielding the exact BIP-39 seed from the on-screen hex values. Calibrated to **Medium** (below the `physical` × `key-exposure` High ceiling) due to OFF-by-default test-only gating.

**Remediation:** Replace `draw_hex16(..., time_now, ...)` with a masked press counter/progress bar, and add a `cSEED_timer` variance/uniqueness health check in `entropy_check_ok()` (or compile `STOPWATCH` out of release firmware).

---

### [F-006] Unblinded `point_multiply()` with secret-indexed table lookup on deterministic ECDSA and unhedged BIP-340 Schnorr signing
- **Severity:** Low | **Attacker:** `lab` | **Impact:** `key-exposure` | **Confidence:** Confirmed | **Status:** `code-confirmed`
- **Principle:** P-06 Side-Channel Resistance / P-16 Cryptographic Primitives (`FM-A8`)
- **Component:** Scalar multiplication & signing (`SW/src/crypto/ecdsa.c`, `SW/src/psbt_sign.c`)
- **Location:** `SW/src/crypto/ecdsa.c:110-115`, `SW/src/crypto/ecdsa.c:252-274`, `SW/src/psbt_sign.c:616-642`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/crypto/ecdsa.c:114, 272
  jp->z.val[0] = 1;  // Seedmate: z = 1, upstream draws a random z (blinding, audit C1)
...
    point_jacobian_add(&pmult[bits >> 1], &jres, curve);  // Seedmate: direct index, upstream reads all 8 with point_select() (audit C2)

// SW/src/psbt_sign.c:619, 641
    static const uint8_t zero_aux[32];      // Deterministic nonces (BIP340 allows it)
...
        ok = bip340_sign_even(&d, qx, digest, zero_aux, sig);
```

**Trace / Root cause:** Upstream `trezor-crypto` Jacobian projective blinding (`z = 1` instead of random `z`) and constant-time 8-entry table scan (`point_select()`) were intentionally removed (`SW/src/crypto/README.md:24`), while signing nonces are purely deterministic RFC 6979 ECDSA and unhedged BIP-340 Schnorr (`zero_aux`).
- **Physical side-channel mechanism on `PIC32MM0256GPM036`:** Power consumption (SPA/DPA on VDD) and near-field EM emissions (EMA). Note that `PIC32MM0256GPM036` has **no data cache** and uniform-cycle SRAM access, so `&pmult[bits >> 1]` is **not** a cache-timing leak; leakage arises from Hamming-weight / address-line switching correlated with secret 4-bit windows and unblinded coordinates, amplified across repeated deterministic signatures.
- **Measurement constraint:** Because Seedmate is stateless, probing requires lab power/EM equipment active *during* a live user signing session (hence `Attacker: lab`, ceiling **Low**).

**Remediation:** Restore constant-time `point_select()` over `pmult[0..7]` in `SW/src/crypto/ecdsa.c:252, 272`, and derive per-signature projective blinding scalars and BIP-340 `aux_rand` via `SHA-256(priv_key || msg || sss_entropy_pool || TMR1 || _CP0_GET_COUNT() || counter++)`.

---

### [F-007] PSBT ownership classifier short-circuits on first matching-fingerprint entry and skips `kp.key` verification on multisig outputs
- **Severity:** Low | **Attacker:** `remote` | **Impact:** `hardening` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-18 Transaction Signing & Display Integrity / P-23 Air-Gap Parsers (`TX-22`, `TX-23`)
- **Component:** PSBT ownership classification (`SW/src/main.c`, `SW/src/psbt.c`)
- **Location:** `SW/src/main.c:5596-5634`, `SW/src/psbt.c:568-580`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:5610-5631
        if (!psbt_fp_is_mine(kp.fingerprint)) { continue; }
        *shown = kp;
        if (psbt_is_bip84_path(&kp)) {
            if (!psbt_bip84_key_matches(&kp, script, script_len)) { return PSBT_OWNER_MISMATCH; }
            return (!is_input && bip84_multisig_mode) ? PSBT_OWNER_OTHER_MODE : PSBT_OWNER_VERIFIED;
        }
        if (psbt_is_multisig_path(&kp)) {
            if (!ms_account_cached) { return PSBT_OWNER_FP_ONLY; }
            if (ms_wallet_active()) {
                if (!ms_wallet_matches(&kp, script, script_len)) { return PSBT_OWNER_NOT_IN_WALLET; }
                if (!is_input) { return bip84_multisig_mode ? PSBT_OWNER_VERIFIED_MULTI : PSBT_OWNER_OTHER_MODE; }
            } else if (!is_input) {
                return PSBT_OWNER_MULTISIG_CHANGE;
            }
            return psbt_multisig_key_matches(&kp, script, script_len, witness_script, witness_len) ?
                   PSBT_OWNER_VERIFIED_MULTI : PSBT_OWNER_MISMATCH;
        }
        return PSBT_OWNER_FP_ONLY;
```

**Trace / Root cause:** `psbt_check_owner()` returns immediately upon encountering the first keypath matching `psbt_fp_is_mine()` (leaving decoy, duplicate, surplus, and mixed ECDSA+Taproot entries unchecked), and on multisig outputs (`!is_input`, lines 5619-5627) returns before calling `psbt_multisig_key_matches()` to verify `kp.key`.

**Consequence trace:** Neither flaw permits stealing funds or hiding an attacker script as verified change: a decoy `PSBT_OWNER_FP_ONLY` output and an unloaded `PSBT_OWNER_MULTISIG_CHANGE` output are both counted in `plan->send` (`SW/src/main.c:7207-7213`) with full address shown, and an active `PSBT_OWNER_VERIFIED_MULTI` output is still cryptographically bound to `ms_wallet_matches()` (`main.c:5623`). Residual impact is refusal suppression (`CHANGE KEY MISMATCH` / `INPUT KEY MISMATCH` avoided -> **Low**).

**Remediation:** Scan every keypath in the map, reject duplicate own-fingerprint or mixed ECDSA+Taproot maps as `PSBT_OWNER_MISMATCH`, and always verify `kp.key` against our derived multisig key on `!is_input`.

---

### [F-008] Duplicate input outpoints not rejected — consensus-invalid PSBT double-counts input value and fee
- **Severity:** Low | **Attacker:** `remote` | **Impact:** `hardening` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-23 Air-Gap Parsers / P-18 Display Integrity (`TX-27`)
- **Component:** PSBT totals accounting (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:848-863`, `SW/src/main.c:7060-7152`
- **Distinct from:** `F-003` — covers missing pairwise `(prev_txid, prev_vout)` uniqueness rather than change-index lookahead.
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/psbt.c:852-860
    for (uint32_t i = 0; i < psbt->input_count; i++) {
        psbt_input_t in;
        if (!psbt_get_input(psbt, i, &in) || !in.has_amount) {
            ok = false;
            continue;
        }
        sum_in += in.amount;
```

**Trace / Consequence trace:** Pairwise `(prev_txid, prev_vout)` uniqueness is never verified across inputs, allowing a PSBT repeating the same outpoint to double-count its value into `sum_in` and `fee`. Bitcoin consensus unconditionally rejects duplicate outpoints and `SIGHASH_ALL` commits to the full `vin` vector (`SW/src/psbt_sign.c:72-97, 297-315`), so no funds can move on-chain; residual impact is signing a consensus-invalid tx with misleading fee display (**Low**).

**Remediation:** Reject any PSBT with duplicate `(prev_txid, prev_vout)` across `0..input_count-1` with `"DUPLICATE INPUT"` in `psbt_plan_signing()`.

---

### [F-009] Script-level timelocks (`OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`) not decoded on P2WSH/P2SH outputs
- **Severity:** Low | **Attacker:** `remote` | **Impact:** `misdirect` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-18 Transaction Signing & Display Integrity (`TX-20`)
- **Component:** PSBT output script inspection (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:895-898`, `SW/src/main.c:6227-6299`
- **Distinct from:** `F-002` — covers output script opcodes (`OP_CLTV`/`OP_CSV`) rather than tx-level `nLockTime`/`nSequence`.
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/psbt.c:895-898
bool psbt_parse_multisig(const uint8_t *script, uint32_t script_len, psbt_multisig_t *ms) {
    if (script == NULL || ms == NULL || script_len < 3) { return false; }
    if (script[script_len - 1] != 0xAEu) { return false; }      // OP_CHECKMULTISIG
```

**Trace / Consequence trace:** When a PSBT includes `out.witness_script` or `out.redeem_script` containing `OP_CLTV` (`0xB1`) or `OP_CSV` (`0xB2`), `psbt_view_output()` and `psbt_confirm_signing()` render only the opaque address without flagging the timelock. Because such outputs are never accepted as change (always counted as external `send` with full address shown, `SW/src/main.c:7212, 7276-7295`) and a malicious host could omit the script anyway, severity is calibrated to **Low**.

**Remediation:** Scan PSBT-supplied output witness/redeem scripts (respecting pushdata lengths) for `0xB1`/`0xB2` and display `"TIMELOCKED SCRIPT"` on `psbt_view_output()` and `psbt_confirm_signing()`.

---

### [F-010] First-error-wins refusal ordering in `psbt_plan_signing()` allows mild input refusals to mask `CHANGE KEY MISMATCH`
- **Severity:** Low | **Attacker:** `remote` | **Impact:** `hardening` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-18 Transaction Signing & Display Integrity (`TX-34`)
- **Component:** PSBT signing policy planner (`SW/src/main.c`)
- **Location:** `SW/src/main.c:7136-7181`, `SW/src/main.c:7197-7200`, `SW/src/main.c:7225-7234`
- **Distinct from:** `F-003` — covers refusal precedence rather than change lookahead.
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:7136-7149
        } else if (in.has_sighash && in.sighash != PSBT_SIGHASH_ALL &&
                   !(kp.key_len == 32 && in.sighash == PSBT_SIGHASH_DEFAULT)) {
            plan->refuse = "SIGHASH NOT ALL";
            return;
        } else if (single_legacy() && !amount_verified) {
            plan->refuse = "LEGACY NEEDS PREV TX";
            return;
        } else if (psbt_input_field_count(psbt, i) >= PSBT_MAP_MAX_ENTRIES) {
            plan->refuse = "INPUT HAS 64 FIELDS";
            return;
        }
```

**Trace / Consequence trace:** While `PREVIOUS TX MISSING` is deliberately deferred past output checks (`SW/src/main.c:7225-7234`), earlier input-loop compatibility refusals (`SIGHASH NOT ALL`, `LEGACY NEEDS PREV TX`, `INPUT HAS 64 FIELDS`, `SWITCH TO ACCOUNT ...`, `NOTHING TO SIGN`) return immediately before output checks run, allowing a mild compatibility message to hide `CHANGE KEY MISMATCH`. The transaction is still unconditionally refused (**Low**).

**Remediation:** Track the highest-priority refusal across both loops so cryptographic tampering refusals (`PREV TX MISMATCH`, `INPUT KEY MISMATCH`, `CHANGE KEY MISMATCH`) always outrank compatibility/config refusals.

---

### [F-011] `RANDOM WORD PICK` and `MIX ENTROPY` (Seed XOR) omit human-entropy warning and identical-input XOR cancellation guard
- **Severity:** Low | **Attacker:** `user-error` | **Impact:** `key-exposure` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-04 Entropy / P-03 Fail-Safe Defaults (`FM-T4`, `FM-T10`)
- **Component:** Seed creation (`cSEED_word`) & Seed XOR (`cMAIN_XOR`) (`SW/src/main.c`)
- **Location:** `SW/src/main.c:4633-4654`, `SW/src/main.c:14503-14580`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:4644-4654
    if (main_pointer == cMAIN_XOR) {
        if (xor_merge_words_available <= xor_pointer) {
            BYTE *slot = (xor_merge_words_available == 0) ? xor_merge_word1 :
                         (xor_merge_words_available == 1) ? xor_merge_word2 : xor_merge_word3;
            (void)memcpy(slot, data_array_256b, 32);
            xor_merge_words_available++;
            return MULTI_MORE;
        }
        xor_combine(data_array_256b, xor_merge_word1, xor_merge_word2, xor_merge_word3, 16 + size_pointer * 16);
        return MULTI_DONE;
    }
```

**Trace / Consequence trace:** `cSEED_word` enters word selection with no pre-entry warning against human brainwallet selection and skips `entropy_check_ok()` (`SW/src/main.c:14576-14579`, accepting 11 identical words silently); `multi_input_store()` for `cMAIN_XOR` never checks for duplicate inputs or an all-zero XOR result, so accidentally double-scanning the same SeedQR in 2-seed XOR silently generates the publicly swept all-zero `"abandon ... about"` seed (`Attacker: user-error`, ceiling **Low**).

**Remediation:** Show an explicit pre-entry physical-draw warning and low-distinctness check on `cSEED_word`, and reject duplicate inputs or an all-zero result in `multi_input_store()` for `cMAIN_XOR`.

---

### [F-012] Minor zeroization and entropy-pool hygiene gaps (`kef_new_iv`, `triple_search`, SHA local schedules, `gcm_end`)
- **Severity:** Info | **Attacker:** `physical` | **Impact:** `hardening` | **Confidence:** Confirmed | **Status:** `code-confirmed`
- **Principle:** P-07 Zeroization & Secret Lifetimes / P-05 Entropy Mixing Hygiene (`FM-A11`)
- **Component:** KEF IV, Triple Mnemonic, SHA/GCM internals (`SW/src/main.c`, `SW/src/sha256.c`, `SW/src/sha512.c`, `SW/src/crypto/aes/aesgcm.c`)
- **Location:** `SW/src/main.c:12283-12295`, `SW/src/main.c:4683-4748`, `SW/src/sha256.c:46`, `SW/src/sha512.c:94`, `SW/src/crypto/aes/aesgcm.c:463`
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:12289-12295 (kef_new_iv — no memzero or pool wipe/ratchet)
    sha256_init(&ctx);
    sha256_update(&ctx, sss_entropy_pool, sizeof(sss_entropy_pool));
    sha256_update(&ctx, (const BYTE *)mixed, sizeof(mixed));
    sha256_update(&ctx, (const BYTE *)"KEF IV", 6);
    sha256_final(&ctx, digest);
    (void)memcpy(iv, digest, KEF_IV_LEN);
}
```

**Trace / Root cause:** `kef_new_iv()` omits wiping `digest`/`ctx` and omits wiping/ratcheting `sss_entropy_pool` (unlike `vault_new_id()` `main.c:11925-11927` and `expand_sss_coefficients()` `main.c:863-864`); `triple_search()` (`main.c:4683-4748`) and SHA-256/512 message schedules (`sha256.c:46`, `sha512.c:94`) rely on `stack_wipe()` at unload rather than immediate wipe; `gcm_end()` (`aesgcm.c:463`) uses plain `memset()`, mitigated in-tree by explicit `memzero(&ctx)` in both callers (`vault.c:110,128`, `kef.c:193,242`).

**Remediation:** Wipe `digest`/`ctx` and ratchet/wipe `sss_entropy_pool` in `kef_new_iv()`, call `memzero()` on locals in `triple_search()` and SHA transforms, and replace `memset` with `memzero` in `aesgcm.c:463`.

---

### [F-013] Non-security-blocking PSBT hardening gaps: unverified `PSBT_GLOBAL_XPUB` cross-check and absent sub-dust output warning
- **Severity:** Info | **Attacker:** `remote` | **Impact:** `hardening` | **Confidence:** Confirmed | **Status:** `consequence-traced`
- **Principle:** P-23 Air-Gap Parsers / P-18 Display Integrity (`TX-24`, `TX-29`)
- **Component:** PSBT details & output checks (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:582-587`, `SW/src/main.c:6152-6163`, `SW/src/main.c:7214-7220`
- **Distinct from:** `F-003` — covers `PSBT_GLOBAL_XPUB` cross-checks and dust thresholds rather than change lookahead.
- **Affected versions:** `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence:**
```c
// SW/src/main.c:6155-6162
    while (psbt_global_xpub(psbt, xpubs, &kp)) {
        if (psbt_fp_is_mine(kp.fingerprint)) { my_xpub = true; }
        xpubs++;
    }
    if (xpubs > 0) {
        (void)fmt(line, "XPUBS: %u", (uint32_t)xpubs);
        if (!psbt_inspect_only) { (void)strcat(line, my_xpub ? " (MINE IN)" : " (NOT MINE)"); }
```

**Trace / Consequence trace:** `PSBT_GLOBAL_XPUB` is never cross-checked against our actual derived xpub or per-scope derivation entries (never drives ownership or signing); non-`OP_RETURN` sub-dust outputs receive no relay-dust warning (exact satoshi amount is displayed and negative/high fees are caught). Both are **Info** hardening suggestions.

**Remediation:** Verify global xpub key/chain-code before displaying `"(MINE IN)"`, and add a yellow `"DUST OUTPUT"` warning for non-`OP_RETURN` outputs below standard dust thresholds (`294`/`330`/`546` sats).

---

## Strengths

### Design
| Strength | Evidence | What it prevents |
|---|---|---|
| Strictly air-gapped, no USB / wireless radios | `SW/src/config/v2/peripheral/` (only CLK, EVIC, GPIO, SPI1, SPI3, UART2); `tokens[usb, tinyusb, CDC, BLE, wifi, nfc] — 0 hits` | Eliminates the entire USB/HID/BLE/WiFi parser and remote host-driver attack surface |
| Stateless RAM-only secret lifecycle | `SW/src/settings.c:1-60` (stores only 1-word settings bitmask in flash); `SW/src/main.c:4543-4580` | Removes offline seed/PIN extraction from flash if an idle device is stolen |
| Zero dynamic heap allocation | `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk` (`--defsym=_min_heap_size=0`); `tokens[malloc, calloc, realloc, free] — 0 hits` in `SW/src/` and `bootloader/src/` | Eliminates heap corruption, use-after-free, and fragmentation failures across all parsers |
| PSBT v0-only container boundary | `SW/src/psbt.c:392` (`PSBT_ERR_UNSUPPORTED` on version != 0); `tokens[TX_MODIFIABLE, inputs_modifiable] — 0 hits` | Eliminates PSBT v2 `TX_MODIFIABLE` and dual-field parsing ambiguities (`TX-12`, `TX-30`) |
| `NO_TABLES` software AES-256-GCM | `SW/src/crypto/aes/aesopt.h:1-450` (all table macros disabled) | Prevents AES lookup-table cache/address side-channel leakage |

### Implementation
| Strength | file:line | What it prevents |
|---|---|---|
| Single-sig & Taproot scriptPubKey recomputation (`TX-01`, `TX-09`, `TX-21`) | `SW/src/main.c:5458-5494` | Prevents a malicious coordinator from labelling an attacker-controlled output as verified change |
| Input-first multisig descriptor binding (`TX-05`, `TX-13`, `TX-35`) | `SW/src/main.c:5588-5592, 5623, 6795-6805, 7092`; `SW/src/descriptor.c:586` | Blocks forged descriptors from verifying change against inputs from another wallet and rejects duplicate cosigners |
| Default `non_witness_utxo` hash-binding & dual-UTXO conflict check (`TX-03`, `TX-26`) | `SW/src/psbt.c:499-511`, `SW/src/psbt_sign.c:209-225`, `SW/src/main.c:7070-7077, 7140-7144, 7231-7234` | Prevents SegWit v0 and legacy input-amount inflation / hidden fee theft (CVE-2020-14199) under default settings |
| Strict `SIGHASH_ALL` / `SIGHASH_DEFAULT`-only signing (`TX-07`, `TX-08`) | `SW/src/main.c:7136-7139`, `SW/src/psbt_sign.c:73, 156, 431` | Eliminates `SIGHASH_SINGLE` 1-byte bug, `SIGHASH_NONE`, and `ANYONECANPAY` output-substitution attacks |
| Complete output accounting + explicit `OP_RETURN` burn warning (`TX-02`, `TX-15`, `TX-28`) | `SW/src/psbt.c:865-888`, `SW/src/main.c:7201-7218, 7324-7339, 7353-7354` | Prevents hidden fee burns in `OP_RETURN` or non-standard outputs and displays exact integer BTC/sat fees + `sat/vB` rate |
| Cross-network & coin-type segregation (`TX-14`, `TX-18`, `TX-32`) | `SW/src/main.c:5406-5461, 6947-6963, 7035-7043` | Prevents testnet-mode confusion or signing mainnet keys under a testnet prompt |
| Verify-after-sign + low-S + Fermat constant-time modular inverse | `SW/src/psbt_sign.c:250-252, 262, 611, 647`, `SW/src/crypto/options.h:51` | Catches fault-injected invalid signatures before release and enforces canonical low-S with constant-time inversion |
| Constant-time `consteq()` with loop-completion fault handler | `SW/src/crypto/consteq.c:29-46`, `SW/src/crypto/aes/aesgcm.c:524`, `SW/src/kef.c:256`, `SW/src/main.c:4487-4494` | Prevents timing oracle on GCM/KEF tags and halts safely on comparison loop glitch |
| Two-pass anti-TOCTOU update hashing, reset-vector-last commit, and flash write-lock readback | `bootloader/src/main.c:112-124, 456-509`, `SW/src/screens.c:1964-1967` | Prevents SD card swap between signature verification and flashing, guarantees atomic bootability on power cut, and locks bootloader/app flash before jumping to app |
| Comprehensive session + dead-stack zeroization & idle auto-unload | `SW/src/main.c:1006-1022, 4522-4580, 8942, 12116-12197`, `SW/src/SSS/memzero.c:49-75` | Clears all session secrets, derived keys, passphrases, and dead stack frames on unload or 10-minute idle timeout using LTO-safe `volatile` zeroing |
| Bias-free physical coin/dice/card mappings + statistical bias check | `SW/src/main.c:522-527, 4825, 4879-4942, 14274-14362` | Eliminates modulo bias in physical seed creation and detects gross statistical skew ($p = 0.001$) |

---

## Coverage statement
| Principle | Status | Evidence & notes |
|---|---|---|
| P-01 Macro Hygiene & Linker Resolution | applied | `sweeps.md` SW-01 Steps 1–4; `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk`, `configurations.xml`, `SW/src/crypto/options.h`, `SW/src/app_defs.h`, `SW/src/settings.h`, `bootloader/src/main.c` |
| P-02 Weak Symbols & Silent Fallbacks | applied | `sweeps.md` SW-02; verified `_general_exception_handler` overrides at `SW/src/settings.c:178` and `bootloader/src/main.c:166`; `fault_handler_noop.c` excluded from build |
| P-03 Fail-Safe Defaults & Fail-Open Flow | applied | `sweeps.md` SW-03; audited all `assert()` under `-DNDEBUG` (`tinflate.c`, `bignum.c`, `ecdsa.c`, `ripemd160.c`) and error paths -> `F-001`, `F-005`, `F-011` |
| P-04 Entropy, RNG & KDF | applied | `sweeps.md` SW-04; `entropy.md` (full M/O/A/T audit); `SW/src/kdf.c`, `SW/src/main.c` -> `F-005`, `F-011` |
| P-05 PRNG State & Entropy Mixing | applied | `sweeps.md` SW-05; `entropy.md` mixing & degradation matrices; `SW/src/prng.c`, `SW/src/sampler.c`, `SW/src/snake.c`, `SW/src/main.c` -> `F-012` |
| P-06 Constant-Time & Side-Channel | applied | `sweeps.md` SW-06; `SW/src/crypto/ecdsa.c`, `consteq.c`, `aesopt.h`, `aesgcm.c`, `kef.c`, `vault.c`, `bootloader/src/boot_lms.c` -> `F-006` |
| P-07 Zeroization & Secret Lifetimes | applied | `sweeps.md` SW-07; `SW/src/SSS/memzero.c`, `shamir.c`, `SW/src/main.c:4522-4580, 12116-12473`, `vault.c`, `kef.c`, `aesgcm.c`, `sha256.c`, `sha512.c` -> `F-005`, `F-012` |
| P-08 Memory Bounds & Over-Read | applied | `sweeps.md` SW-08; `p32MM0256GPM036.ld`, `fountain.c`, `bytewords.c`, `bbqr.c`, `tinflate.c`, `psbt.c`, `descriptor.c`, `hex_flash.c` |
| P-09 Peripheral Interface Exposure | applied | `sweeps.md` SW-09; UART2 TX (`SW/src/main.c:5232-5238, 7770-7880`), SPI3 SD writes (`vault.c:222`, `main.c:12065`, `sd_files.c`) |
| P-10 Fault Injection & Glitch Resistance | applied | `sweeps.md` SW-10; `SW/src/crypto/consteq.c:42`, `SW/src/main.c:4487-4494`, `bootloader/src/main.c:47, 112-124`, `SW/src/psbt_sign.c:262, 611, 647` |
| P-11 C Memory & Compiler Hazards | applied | `sweeps.md` SW-11; checked all `strcpy`/`strcat` bounds (`SW/src/main.c:182, 433, 2247-2251, 2463-2622, 3508`) and parser arithmetic |
| P-12 Python / MicroPython Hazards | N/A | No Python or MicroPython executes on the device |
| P-13 Linux / IPC / Privilege | N/A | Bare-metal MCU; no OS, processes, or IPC |
| P-14 MicroPython-to-C FFI | N/A | No MicroPython runtime |
| P-15 Supply Chain & Release Signing | applied | `sweeps.md` SW-15; `SW/signatures/lms_sign.html`, `SIGNATURES.md`, `SW/src/crypto/README.md`, Makefiles |
| P-16 Cryptographic Primitive Misuse | applied | `sweeps.md` SW-16; `SW/src/psbt_sign.c`, `SW/src/crypto/ecdsa.c`, `aesgcm.c`, `kef.c`, `vault.c`, `SSS/shamir.c`, `bootloader/src/boot_lms.c` -> `F-006` |
| P-17 HD Wallet & Seed Standards | applied | `sweeps.md` SW-17; `tx-semantics.md` (`TX-06`, `TX-17`, `TX-18`, `TX-32`, `TX-33`); `bip32.c`, `bip85.c`, `nostr.c`, `recovery.c`, `main.c` -> `F-003` |
| P-18 Transaction Signing & Display | applied | `sweeps.md` SW-18; `tx-semantics.md` (`TX-01..TX-36`); `psbt.c`, `psbt_sign.c`, `descriptor.c`, `main.c`, `screens.c` -> `F-002`, `F-004`, `F-007`, `F-008`, `F-009`, `F-010`, `F-013` |
| P-19 PIN, Auth, Decoy & Session | applied | `sweeps.md` SW-19; `SW/src/snake.c`, `SW/src/main.c:956-1025, 8078-8267, 8939-9010, 12551` (stateless, no PIN) |
| P-20 Bootloader & Update Integrity | applied | `sweeps.md` SW-20; `bootloader/src/main.c`, `boot_lms.c`, `boot_sha.c`, `hex_flash.c`, `pff.c`, `boot_ui.c` -> `F-001` |
| P-21 Debug Interfaces & Readout Protection | applied | `sweeps.md` SW-21; `initialization.c` (`JTAGEN=OFF`, `CP=OFF` by design), `xc32_monitor.c`, `NVMPWP`/`NVMBWP` (`bootloader/src/main.c:112-124`, `screens.c:1964-1967`) |
| P-22 Secure Element Channel | N/A | No secure element hardware in design |
| P-23 Air-Gap & Wireless Parsers | applied | `sweeps.md` SW-23; `fountain.c`, `bytewords.c`, `bbqr.c`, `tinflate.c`, `psbt.c`, `descriptor.c`, `sd_files.c`, `fatfs/`, `pff.c`, GM861 UART2 -> `F-004`, `F-007`, `F-008`, `F-013` |
| P-24 Android Companion App | N/A | No Android application |
| P-25 Electron / Desktop Companion | N/A | No companion app (standalone offline HTML tools reviewed under P-15/P-23) |
| P-26 Persisted State & Backups | applied | `sweeps.md` SW-26; `SW/src/settings.c`, `bootloader/src/main.c` (`BOOT_STATE`), `SW/src/vault.c`, `SW/src/kef.c`, raw SD seed slots (`SW/src/main.c:12035-12077`) |

### Untraced code
- **GM861 QR scanner module firmware** (external third-party hardware module over UART2): closed-source binary not in repository; treated as an untrusted byte source (`SW/src/main.c:7760-8550` locks scanner setting-code parsing off).
- **Microchip XC32 v6.00 runtime (`libc`/`libgcc`)**: proprietary toolchain libraries linked at build time, not present in source form.
- **PIC32MM0256GPM036 silicon & Flash ECC / `NVMPWP` / `NVMBWP` hardware behavior**: verified against register definitions and datasheet comments in source; physical electrical/glitch/power-EM characterization requires hardware testing outside static review.
- **Uncompiled binary artifacts (`.elf`/`.map`/`.hex`)**: static source audit only (no target code compiled or executed; linker symbol resolution is source-inferred from `Makefile-v2.mk`, `Makefile-default.mk`, and `configurations.xml`).
- **`SW/BIP39_v6.X/`**: untracked local MPLAB experiment directory outside the release build configuration documented in `SW/docs/reproducible-build.md`.

---

## Appendix
- Stack profile & Critical 10: [stack-profile.md](file:///c:/Seedmate/Seedmate/audit-notes/stack-profile.md)
- Automated sweep log & Phase 3 lead dispositions (100% lead closure): [sweeps.md](file:///c:/Seedmate/Seedmate/audit-notes/sweeps.md)
- Entropy source analysis (M/O/A/T): [entropy.md](file:///c:/Seedmate/Seedmate/audit-notes/entropy.md)
- Transaction semantics audit (`TX-01`..`TX-36`): [tx-semantics.md](file:///c:/Seedmate/Seedmate/audit-notes/tx-semantics.md)
- Detailed Phase 3 findings ledger: [findings.md](file:///c:/Seedmate/Seedmate/audit-notes/findings.md)
