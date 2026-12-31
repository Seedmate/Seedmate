# Seedmate firmware - Software reuse file

| | |
|---|---|
| Item | Seedmate Lynx firmware and bootloader |
| Issue | 1.2 (approved) |
| Date | 2026-12-31 |
| Status | Approved; checked again at every release |

## 1. Purpose

The analysis of the code the firmware takes from others (ECSS-Q-ST-80C Rev.2
clause 6.2.7, ECSS-E-ST-40C Rev.1 5.4.3.7): for each reused component, why
it is used, which version, what was changed, how it is verified, its
licence, what is known against it, and how its advisories are followed. The
licences and copyright notices themselves are in `THIRD_PARTY_NOTICES.md`
(repository root); the change of each trezor-crypto file is in
`SW/src/crypto/README.md`.

A component is reused when its code was written outside the project and is
built into the application or the bootloader. Code written for the project
from a public specification (UR, BBQr, PSBT, BIP32 / 39 / 85, the vault,
KEF, LMS) is not reused code: it is verified as the project's own code (SPAP
section 6).

## 2. Why reuse (6.2.7.2a)

The project reuses code for the parts where an implementation written again
would be riskier than one that has been used and reviewed widely: big number
and elliptic curve arithmetic, AES-GCM, hash functions, Shamir over GF(256),
the FAT file system and the deflate decoder. Each reused component:

- is mature and public, so its defects have been looked for by others;
- has published test vectors or an independent implementation to check it
  against;
- is small enough to be read in full, and was trimmed to what the firmware
  calls (`--gc-sections` drops the rest from the binary);
- is vendored (copied into the repository at a known version), so a change
  upstream never enters the build without a review.

The cost is that the project has to follow the component's advisories and
carry its fixes itself (section 4).

## 3. Components

The criticality class is that of the security analysis, section 8: S1
decides what is signed or installed, S2 handles secrets, S3 parses outside
data, S4 the rest.

### 3.1 trezor-crypto

| | |
|---|---|
| Files | `SW/src/crypto/`: `bignum`, `bip32`, `ecdsa` (public key arithmetic only), `secp256k1`, `ripemd160`, `segwit_addr`, `consteq`, `options.h`, `memzero.h` |
| Used for | 256 bit arithmetic, secp256k1, BIP32 derivation, RIPEMD-160, bech32 / bech32m |
| Class | S1 and S2 |
| Upstream and version | https://github.com/trezor/trezor-firmware, `crypto/`, branch main; compared function by function on 2026-11-16 (the newest change to `crypto/` on that day: commit 7829d7c) |
| Changes | Listed file by file in `SW/src/crypto/README.md`, each marked "Seedmate" in the code: trimmed to secp256k1; `bn_inverse()` in its constant time form (`USE_INVERSE_FAST` 0, IND-H9); two protections against power analysis removed (random z, `point_select()`; accepted, SSA R-09); `bip32.c` uses the project's HMAC-SHA512; upstream's `assert()` kept |
| Verification | BIP32 and BIP84 / 86 / 49 / 44 / 48 vectors and an independent Python derivation (derive, recovery, psbt benches; `dryrun/verify.py`); signatures byte-identical to independent signers (`test_sign.c`); bech32 against the published addresses; constant time of the curve multiplication and inverse measured on the binary (HOST-15); mutation tests of the code around it (HOST-17) |
| Licence | MIT; `ripemd160.c` public domain (Dwayne C. Litzenberger, adapted by Pieter Wuille); `segwit_addr.c` MIT (Pieter Wuille) |
| Known issues | None open. The audits' findings in it were fixed or decided (IND-H9: side channels, decided; C3: asserts put back) |

### 3.2 AES and GCM (Brian Gladman)

| | |
|---|---|
| Files | `SW/src/crypto/aes/` |
| Used for | AES-256-GCM of the vault records and of the KEF envelopes |
| Class | S2 |
| Upstream and version | https://github.com/BrianGladman/aes, as vendored by trezor-crypto (same comparison as 3.1) |
| Changes | Five, marked "Seedmate" (`SW/src/crypto/README.md`): `#undef v2`, the 256 bit key schedule only, one GHASH function; tag length 1 to 16 bytes and the buffer wiped when the tag does not match (IND-H10); the high bits of the GHASH length block in their right bytes (IND-M10, an upstream defect from 512 MiB, which the firmware never reaches); `gcm_end()` wipes the context with `memzero()` (AI audit 2026-12-20, F-012) |
| Verification | Byte-exact against Python's `cryptography` AESGCM (`test_vault.c`, `gen_vault.py`) and against the KEF vectors of Krux (`test_kef.c`) |
| Licence | Brian Gladman's BSD-style licence |
| Known issues | The GHASH multiplication takes a time that depends on its key (measured, HOST-15); accepted with IND-H9 (security analysis R-09): the vault key is used only while the user works with the vault |

### 3.3 Shamir secret sharing and memzero

| | |
|---|---|
| Files | `SW/src/SSS/shamir.c/.h`, `memzero.c/.h` |
| Used for | Shamir split and merge over GF(256); wiping secrets |
| Class | S2 |
| Upstream and version | trezor-crypto `crypto/shamir.c` and `memzero.c` (based on https://github.com/dsprenkels/sss); compared with trezor-firmware main on 2026-12-16 |
| Changes | The GF(256) helpers are no longer `static` (the split in `main.c` uses them); `shamir_interpolate()` takes `uint8_t **`; fixed arrays of `SHAMIR_MAX_SHARE_COUNT` instead of arrays sized at run time, with the count checked first (IND-M10, MISRA rule 18.8). `memzero.c` is identical |
| Verification | The backup bench (the backup page reproduces the split), `check_shamir.py` (Lagrange interpolation in Python on the shares the device saved), OPSEC-01, SPEC-02 |
| Licence | MIT |
| Known issues | None |

### 3.4 QRCode

| | |
|---|---|
| Files | `SW/src/QRCode-master/` |
| Used for | Drawing every QR code (SeedQR, addresses, keys, animated PSBTs) |
| Class | S4 (shows data; a wrong code is refused by the phone or wallet that reads it) |
| Upstream and version | https://github.com/ricmoo/QRCode, master at commit eafbde4 (2020-05-19, the last one) |
| Changes | `<stdbool.h>`; `#pragma mark` removed; capacity and version checks in `qrcode_initBytes()` (IND-H5, a stack overflow upstream with data larger than the version); tables for versions 1 to 11 only. Marked "Seedmate" |
| Verification | `qr_decode.py` reads the codes of the simulator's screenshots with a decoder written from the standard and compares their content (address, SeedQR, keys, passwords, KEF, descriptors); the capacity bench (`test/qr/`); COMP device tests read them with other wallets |
| Licence | MIT |
| Known issues | The upstream overflow of IND-H5, fixed here; upstream is no longer maintained |

### 3.5 SHA-256 (crypto-algorithms)

| | |
|---|---|
| Files | `SW/src/sha256.c/.h` |
| Used for | Checksums, fingerprints, txids, signature hashes, HMAC-SHA256 |
| Class | S1 and S2 |
| Upstream and version | https://github.com/B-Con/crypto-algorithms, master at commit 02b66ec (2012, the last change to `sha256.c`); compared on 2026-12-16 |
| Changes | The word type renamed `WORDSHA256` (the project has its own `WORD`); each message byte cast to 32 bits before it is shifted by 24, which upstream does on an `int` (undefined behaviour for a byte of 0x80 or more on a 32 bit `int`). The algorithm is unchanged |
| Verification | Every hash compared with Python's hashlib through the values that depend on it: BIP39 checksums of the official vectors, txids and the BIP143 vector (`test_sign.c`), PBKDF2-HMAC-SHA256 of the Krux vectors (`test_kef.c`), the vault's HMAC against `gen_vault.py`, the tagged hashes of the BIP340 / 341 vectors |
| Licence | Public domain |
| Known issues | None |

### 3.6 SHA-512 (WjCryptLib)

| | |
|---|---|
| Files | `SW/src/sha512.c/.h` |
| Used for | HMAC-SHA512 and PBKDF2: the BIP39 seed, BIP32, BIP85 |
| Class | S2 |
| Upstream and version | https://github.com/WaterJuice/WjCryptLib, `lib/WjCryptLib_Sha512.c`; compared with master (commit ea5d188) on 2026-12-16 |
| Changes | The block function is written as a loop over a schedule of 16 words kept in a ring, instead of upstream's 80 words and unrolled round macro (less stack: 128 B of schedule instead of 640 B, and no 8 word copy); the header renamed `sha512.h`. The other functions are upstream's |
| Verification | RFC 4231 HMAC-SHA512 cases and the PBKDF2 of the BIP39 vectors with the passphrase TREZOR (`test_kdf.c`), and every derivation of 3.1, which depends on it |
| Licence | Public domain (Unlicense) |
| Known issues | None |

### 3.7 FatFs

| | |
|---|---|
| Files | `SW/src/fatfs/ff.c`, `ff.h`, `diskio.h`; `ffconf.h` is the project's configuration; `ffunicode.c` kept as distributed but not built (the project's `ff_ascii.c` instead) |
| Used for | Reading PSBTs and descriptors from a file card and writing signed PSBTs; checking a card just formatted |
| Class | S3 |
| Upstream and version | ChaN, https://elm-chan.org/fsw/ff/, R0.16 (July 2025); byte-identical to the official `ff16.zip` |
| Changes | None in the module |
| Verification | `test/sdfiles/` on RAM cards formatted FAT12 / 16 / 32 (names, saves, full card, failed and wrong writes, a looping directory within the budget); a card formatted by FORMAT FILES CARD (`sd_files_format()`, own code: `f_mkfs()` is not built) mounted, its free space counted and a file written on it (`test_format.c`); SD fault bench (HOST-09); fuzz of the slot and file readers (HOST-10); simulator scripts with FAT cards; SD device tests |
| Licence | ChaN's BSD-style 1-clause licence |
| Known issues | A card that answers garbage could make FatFs read a large directory for a long time; the firmware bounds every call with a sector budget (SR-SD-007) |

### 3.8 Petit FatFs

| | |
|---|---|
| Files | `bootloader/src/pff.c`, `pff.h`, `pffconf.h`, `diskio.h` |
| Used for | Reading `UPDATE.HEX` and `UPDATE.SIG` in the bootloader |
| Class | S1 (reads the update file) and S3 |
| Upstream and version | ChaN, http://elm-chan.org/fsw/ff/00index_p.html, R0.03a |
| Changes | `pffconf.h`: FAT16 and FAT32, only `pf_open()` and `pf_read()` (no directory, seek or write functions). `pf_mount()` refuses what upstream would take on trust: a cluster size that is not a power of two (audit P1), sectors other than 512 bytes, 0 or more than 2 FATs, a FAT size that could wrap, a system area larger than the volume, any error code of `disk_initialize()`; `disk_readp()` refuses a read past the sector (IND-M7). The bootloader's linker script places `pf_read()` and `pf_mount()` in free boot flash. Marked "Seedmate" |
| Verification | `test_pff.c` (the bootloader's own `pff.c` mounts FAT16 and FAT32 images made by FatFs, reads the file back exactly and refuses every out of range boot sector field); the bootflow bench; BOOT device tests |
| Licence | ChaN's BSD-style 1-clause licence |
| Known issues | None open |

### 3.9 tinf

| | |
|---|---|
| Files | `SW/src/tinf/` |
| Used for | Inflating BBQr codes with the Z encoding |
| Class | S3 |
| Upstream and version | https://github.com/jibsen/tinf, tag v1.2.1 (commit c9561a6, 2019); byte-identical (SHA-256 compared on 2026-11-19) |
| Changes | None; `bbqr.c` compiles it and limits its output to the bytes before the compressed data |
| Verification | `test/bbqr/`: the frames of an independent encoder, 20,000 random deflate inputs that must never write past the buffer, the animator's frames; fuzz (HOST-10) |
| Licence | zlib |
| Known issues | None |

### 3.10 Microchip generated code (MCC / Harmony)

| | |
|---|---|
| Files | `SW/src/config/v2/`, `bootloader/src/config/default/`: start-up, clock, interrupt controller, GPIO, SPI and UART drivers, the linker scripts |
| Used for | Bringing the MCU up and driving its peripherals |
| Class | S4 (the UART driver of the scanner is S3) |
| Upstream and version | Microchip MCC 5.7.0 (core 5.9.0) and Harmony CSP v3.26.0, which generated it with device pack PIC32MM-GPM-0XX 1.4.156 (`mcc-manifest-generated-success.yml`); the build uses device pack 1.6.166 (`configurations.xml`) |
| Changes | Marked "Seedmate": no UART2 transmit vector and its handler not kept (`interrupts.c`, `plib_uart2.c`); the UART2 error interrupt above the receive one, a byte with an error left to the error handler and its flag always cleared (`plib_evic.c`, `plib_uart2.c`, audit Carbon SM-NEW-01, 2026-12-17); the linker script gives the RAM as 0x7FF0 bytes (the last 16 B hold the bootloader flag) and reserves the settings page; the general exception handler is the project's (`settings.c`). The generated code would bring the originals back, so they are re-applied by hand after any regeneration |
| Verification | It runs in every device test and in the MCU simulator runs of the binary (`run_binary.py`); the UART interrupt path in the scanner benches of the simulator, which models the registers |
| Licence | Microchip's licence: use with Microchip products only |
| Known issues | None |

### 3.11 Data

| Data | Source | Verification |
|---|---|---|
| BIP39 English word list (`words_opt.h`, packed) | bitcoin/bips `bip-0039/english.txt` | `test/words/` rebuilds the official file from the firmware's list and checks its SHA-256 |
| EFF Short Wordlist 1 (`EFF_short.c`) | eff.org | `test/eff/` rebuilds the official file and checks its SHA-256 |
| Bytewords (`bytewords.c`) | Blockchain Commons BCR-2020-012 | UR benches against the frames of Sparrow and the vectors of bc-ur |

### 3.12 Tools

The compiler is reused software too: XC32 v6.00 (Microchip, GCC based) with
its C library (`memcpy()`, `memset()`, `strlen()`, the 64 bit divisions of
libgcc). Its version is fixed for a release; the build is reproducible
(`SW/docs/reproducible-build.md`); the binary it makes is run on the MCU
simulator by `run_binary.py` (transactions signed and compared, secrets
searched in RAM, constant time measured), which checks what the compiler
did, not only the source. A change of compiler version is to run every
bench and the full device validation again (an addition to the SPAP still
open, tailoring matrix O-W).

## 4. Advisories and updates (Q-80 5.2.4a, E-40 5.9.4.3a)

At every release, and when an advisory is published, the project owner
checks, for each component of section 3, whether its upstream changed since
the version recorded here:

- trezor-firmware: its security advisories and the commits to `crypto/`;
- ChaN's FatFs and Petit FatFs pages, including their pages of patches;
- the repositories of QRCode, crypto-algorithms, WjCryptLib, tinf and
  Gladman's AES, and the GitHub advisories database for them;
- Microchip's release notes of MCC, Harmony CSP, the device pack and XC32.

A fix that applies is carried into the vendored copy with its own bench
case, this file and `THIRD_PARTY_NOTICES.md` are updated, and the event is
recorded in `field-security-reports.md` (source A). A change that does not
apply is recorded there too, with the reason.

## 5. Acceptance, licence and support (6.2.7.6a)

- Every component is accepted for its class by the verification of section
  3 together with the project's own benches; none is used outside what it
  was verified for.
- Every licence allows the use and the distribution of the firmware in
  source and binary form, with the notices of `THIRD_PARTY_NOTICES.md`.
  Microchip's licence limits its generated code to Microchip devices, which
  is the case.
- No upstream gives support. The project maintains its own copies, which is
  why they are vendored and why section 4 exists.

## 6. Results of this analysis (2026-12-16)

The comparison of section 3 found these differences between the code and
its documentation, all corrected the same day in `THIRD_PARTY_NOTICES.md`
and `SW/src/crypto/README.md`:

- `sha256.c`: the notices listed no change; it has the two of 3.5.
- `sha512.c`: the notices listed no change; its block function is written
  differently (3.6).
- `SSS/shamir.c`: the notices did not list the fixed arrays of IND-M10.
- Petit FatFs: the notices gave an old configuration (FAT16 only, with the
  directory functions) and only the change of audit P1; the configuration
  and the checks are those of 3.8.
- `crypto/README.md` gave mbed TLS as the origin of `ripemd160.c`; its
  header names Dwayne C. Litzenberger, adapted by Pieter Wuille.

No defect was found in the reused code beyond those already fixed by the
audits (IND-H5, IND-H10, IND-M7, IND-M10, P1).

## 7. Updates (6.2.7.9a)

This file is checked at every release with section 4, and updated when a
component is added, removed, changed or moved to another upstream version.

## 8. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.1 (approval table) | 2026-12-18 |
| Project owner | Approved, issue 1.2 (the new names of the device tests) | 2026-12-31 |

## 9. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.1 | 2026-12-16 | First issue: the components of SPAP 6.6, the compiler, the data; comparison with upstream; advisories procedure. |
| 1.0 | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. It is checked again at every release (SPAP 6.6). |
| 1.1 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: approval table added (DOC-17). |
| 1.2 | 2026-12-31 | The device tests named by their names of 2026-12-31 (the tests of the application joined into fewer and longer ones, with one check for each result; the table of old names is in `SW/docs/validation/firmware_validation.html`); no component changed. Approved by the project owner on 2026-12-31. |
