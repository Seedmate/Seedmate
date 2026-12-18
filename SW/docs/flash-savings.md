# Seedmate firmware - where the flash goes and how to save it (2026-11-10)

Working document. Measured on the build of 2026-11-08 (226,942 B of 243,712,
93.1%, 16.4 KB free). Nothing was changed in the firmware: every figure
marked "measured" comes from a real build in a scratch folder, the others are
estimates from the disassembly and need a build to confirm.

Tools, in `test/size/`:
- `mapsize.py <map> [n]`: flash per object file, and the n largest sections.
- `flagtest.py cmds.txt <variants>`: builds the firmware with other compiler
  options in the temp folder and prints flash and RAM. Its "base" variant gives
  226,942 B, the same as the project build.

## 1. Where the flash goes

| Part | Bytes | Share |
|---|---|---|
| Code (`.text`) | 195,556 | 86% |
| Constants (`.rodata`) | 29,970 | 13% |
| Data init table, vectors, reset | 2,576 | 1% |

Constants: the text strings 14,140 B (971 different texts, already merged by
the linker; the map lists them under `bip32.o` because that is the first
object that has one), BIP39 list 5,718, EFF list 2,984, SHA-512 constants 640,
QR tables 560, Bytewords 512, GCM table 512, font 475.

Per object file (code + constants):

| Object | Bytes | | Object | Bytes |
|---|---|---|---|---|
| `main.o` | 108,881 | | `psbt_sign.o` | 3,457 |
| `screens.o` | 15,035 | | `aesgcm.o` + `gf128mul.o` + AES | 6,492 |
| Text strings (all files) | 14,140 | | `vault.o` | 2,928 |
| `ff.o` + `ffunicode.o` | 10,359 | | `bignum.o` | 2,788 |
| `descriptor.o` | 6,416 | | `sha512.o` | 2,596 |
| `psbt.o` | 5,934 | | `kef.o` | 2,440 |
| `qrcode.o` | 5,152 | | `shamir.o` | 2,432 |
| `ecdsa.o` | 4,428 | | `snake.o` | 2,318 |
| `EFF_short.o` | 3,470 | | Soft float (`libm`, for `sampler.c`) | 3,112 |

Largest functions: `main()` 21,552, `psbt_review_and_sign()` 7,020 (plan,
confirmation and signing inlined), `full_text_editor()` 5,196,
`psbt_viewer()` 3,880, `qrcode_initBytes()` 3,108, `scan_ur_message()` 3,052,
`vault_run()` 2,516, `derive_menu_run()` 2,036, `psbt_ecdsa_sign()` 1,956,
`print_reader_screen()` 1,888, `check_scanned_address()` 1,776.

By feature, approximate (static functions inlined into `main()` are not
counted, so the real figures are higher): PSBT review and signing 26 KB,
vault with AES-GCM 17.8 KB, FAT files 11.4 KB, descriptors 7.8 KB, text editor
7.4 KB, UR scan with its float code 6.4 KB, QR encoder and viewer 6.2 KB, EFF
5.6 KB, KEF 5.0 KB, cards 3.2 KB, Shamir 2.9 KB, QR READER 2.8 KB, snake
1.8 KB, transcript check 1.7 KB, obfuscation 0.9 KB, triple 0.7 KB, Nostr
0.5 KB.

## 2. Compiler options (measured, no code change)

The project builds with `-O1`. All of these work with the free license.

| Options added to `-O1` | Flash | Saved |
|---|---|---|
| (none) | 226,942 | - |
| `-mmemcpy` | 217,817 | 9,125 |
| `-G 1024` | 224,514 | 2,428 |
| `-fcrossjumping` | 225,114 | 1,828 |
| `-fno-tree-ch` | 224,626 | 2,316 |
| `-fcode-hoisting -ftree-tail-merge` | 226,082 | 860 |
| `-fno-inline` | 226,126 | 816 |
| `-foptimize-sibling-calls` | 226,586 | 356 |
| **A:** `-mmemcpy -G 1024` | 215,429 | **11,513** |
| **B:** A + `-fcrossjumping -foptimize-sibling-calls -fcode-hoisting -ftree-tail-merge -fno-tree-ch` | 210,173 | **16,769** |
| **C:** B + `-fno-move-loop-invariants -fno-tree-loop-im -fno-inline` | 207,965 | **18,977** |
| C on the interface files, A on the crypto files | 209,925 | 17,017 |

What they do:
- `-mmemcpy`: copies of structures and of fixed size blocks call `memcpy()`
  instead of being written out as loads and stores (`HDNode` copies, 32 and 33
  byte keys). No change of behaviour. The linked `memcpy()` copies byte by
  byte, and PBKDF2 copies two hash contexts per iteration: time KEF and
  LOADING WALLET.
- `-G 1024`: globals up to 1 KB are reached with one instruction from the
  `gp` register instead of two. RAM +36 B. The data init table also shrinks
  (1,344 to 864 B).
- `-fcrossjumping`, `-ftree-tail-merge`, `-fcode-hoisting`,
  `-foptimize-sibling-calls`: `-O2` passes that merge repeated code.
- `-fno-tree-ch`, `-fno-tree-loop-im`, `-fno-move-loop-invariants`,
  `-fno-inline`: stop the compiler from duplicating or moving loop code. They
  can slow tight loops, so the last row keeps them off the crypto files
  (hashes, bignum, ECDSA, AES, PBKDF2, Shamir, fountain, TFT, SPI).

Tried and discarded: `-Os` (the free license builds 240,201 B, worse),
`-O2` (does not fit), `-flto` (needs the license, no effect),
`-mno-check-zero-division` (120 B), `-fipa-icf`, `-fmerge-all-constants`,
`-fno-jump-tables`, `-fno-ivopts`, `-fno-if-conversion` (nothing or worse).

Measured again on 2026-11-12 with cryptography and long running files left
out (hashes, PBKDF2, KEF, curve, BIP32, signing, AES/GCM, vault, BIP85,
Shamir, UR decoder, QR encoder, FAT, display, SPI, UART, interrupts): B gives
3,644 B, B with `-fno-move-loop-invariants -fno-tree-loop-im` 5,432 B (applied),
and `-fno-inline` on top makes it worse (4,904 B). They are per-file options
in `configurations.xml`.

Proposal, in two steps so each can be tested alone on the board:
1. Set A (11.5 KB). The whole device test pass afterwards: timing of the LCD,
   the scanner and the SD does not depend on these, but the binary changes
   everywhere.
2. Set B or C (5 to 7 KB more), for the interface files only if the key
   derivation gets slower (measure "1/2 SEED (PBKDF2)" and the KEF time
   before and after).

The options go in the project (`configurations.xml`, additional options of
xc32-gcc, with MPLAB closed, then the makefiles regenerated) so the build
stays reproducible. `-fno-inline` and `noinline` attributes already in the
code do not conflict. Stack use can change: do the stack measurement of
`pending.md` after this.

## 3. Code changes

Estimates on today's build; after section 2 each one is worth somewhat less,
because the options already remove part of the same repetition.

| # | Change | Saves (est.) | Effort | Risk |
|---|---|---|---|---|
| 1 | Text formatter for the `strcpy` / `fast_itoa` / `strcat` chains | 2.5 KB | Medium | Low |
| 2 | `drawtext` with 4 arguments for the 500 calls on black, size 1 | 2.0 KB | Low | Low |
| 3 | Several lines in one call, or screens as tables | 1.5 - 3 KB | Medium | Low |
| 4 | `main()` menus: one handler for the states that only move a cursor | 2 - 4 KB | High | High |
| 5 | Unused SPI drivers and interrupt handlers of the generated code | 1.3 KB | Low | Medium |
| 6 | One scanner read function instead of three | 0.5 KB | Low | Low |
| 7 | Key helpers (`BTx == 0` waits, OK / BACK loops, the six debounce blocks) | 0.5 - 0.8 KB | Low | Low |
| 8 | `const char *` in the drawing functions (no copies to a buffer) | 0.4 KB | Low | Low |
| 9 | Debug screen "CRC FAIL (PAUSED)" in `scan_ur_message()` | 0.35 KB | Low | Low |
| 10 | Smaller crypto helpers (see below) | 2.5 KB | Medium | Medium |
| 11 | Single vector interrupts | 0.8 KB | Medium | Medium |
| 12 | Packed text strings | 3 KB | High | Medium |
| 13 | Integer code instead of floating point in `sampler.c` | 3 KB | High | High |

1. **Text formatter.** 106 calls to `fast_itoa()`, 112 to `strcat()` and 48
   to `strcpy()` build texts such as "SIGN 2 OF 3 INPUTS" piece by piece, 10
   to 14 B per call. One function `fmt(buf, size, "SIGN %u OF %u INPUTS", a,
   b)` (numbers and strings only, about 200 B) replaces four to six calls with
   one. Taking the buffer size, it also ends the short buffer bugs of the
   audit (M4) for good.
2. **`drawtext` with 4 arguments.** 593 calls; a constant one costs 24 B.
   500 of them pass black background and size 1, which are two stores to the
   stack each (4 B). A wrapper removes them.
3. **Lines in one call.** 264 calls have literal position and text; 121 of
   them come in 43 runs with the same column and color (warnings, help
   texts). `draw_lines(x, y, pitch, color, "LINE 1\nLINE 2\n...")` draws a
   run with one call (about 24 B saved per extra line). Going further, a
   static screen as a table of `{x, y, color, text}` (8 B per line instead of
   24).
4. **`main()`.** 21.5 KB. Many states repeat the same UP / DOWN / BACK code
   around `print_generic_menu()` (53 calls). A table of menus (title, entries,
   count, cursor, parent state) with one handler would remove most of it. It
   touches every flow: only with the device test pass ready.
5. **Generated code.** `SPI1_Initialize()` and `SPI3_Initialize()` run and
   then `main()` sets both SPI modules by hand; their drivers (796 B) stay
   linked only for that and for two interrupt handlers that never fire. The
   UART2 transmit handler is not used either. Each handler saves the whole
   context (about 180 B). Best removed in MCC, not by hand.
6. **Scanner reads.** `qr_read_raw()`, `qr_read_text()` and the code inside
   `QR_SCANNING` do the same job three times. Using `qr_read_raw()` for all
   also removes the 2 KB `rx_buf` from the stack of `main()` (audit M1).
9. Also audit M5.
10. **Crypto helpers**, none speed critical:
    - `gf256_mul()` in `shamir.c` is written out bit by bit (1,068 B): a loop
      does it in about 250 B.
    - `ripemd160_compress()` (1,188 B, macros for the 160 steps): a loop over
      tables takes about 600 B. Only used for fingerprints and addresses.
    - GCM: one authentication path for header and data (0.7 KB, already in
      `pending.md`); `gf_tab` (512 B) can be computed.
    These are vendored files: each change needs its test vectors run again.
11. The vector table is 102 entries of 8 B for one interrupt in use.
12. 89% of the text is upper case letters and spaces: 6 bits per character
    would save a quarter of 13 KB, but every text user needs a decoder. Not
    before the rest.
13. `sampler.c` pulls 3.1 KB of 64 bit floating point, and UR needs the
    results bit exact. Listed as not advised in `pending.md`; still so.

## 4. Features that could be left out

Product decisions, with what each returns (approximate, see section 1):
long file names 5 KB (`FF_USE_LFN`, with `ffunicode.c`), snake 2.3 KB
(`DECOY_SNAKE 0`), cards 3.2 KB, EFF password 5.6 KB, KEF 5 to 6 KB, UR
crypto-account QR about 0.6 KB, Nostr 0.5 KB, triple and obfuscation 1.6 KB.

## 5. Suggested order

| Step | Saves | Free after it |
|---|---|---|
| Today | - | 16.4 KB |
| Options A (`-mmemcpy -G 1024`), applied on 2026-11-10 | 11,513 B measured | 27.6 KB |
| Options B + loop flags on the interface files only, applied on 2026-11-12 | 5,432 B measured | 30.8 KB |
| Changes 2, 5, 6, 8, 9 (small and safe) | about 3 to 4 KB | 36 to 39 KB |
| Changes 1, 3, 7 | about 3 to 5 KB | 39 to 44 KB |
| Change 4 and the rest | when needed | |

Nested segwit, taproot and legacy together are estimated at 10 to 13 KB in
`pending.md`: the first two rows alone make room for them.

## Batch of 2026-11-15 (measured)

From 216,880 B to 212,089 B, -4,791 B, every host test passing:

| Change | Saved |
|---|---|
| `text_at(x, y, text, color)` for the 520 calls of `drawtext(..., ST7735_BLACK, 1)` | 2,784 B |
| `strcat_num()` for the 79 lines that appended a number (`fast_itoa()` + `strcat()`) | 812 B |
| One GHASH update for GCM header and data (`gcm_ghash_update()`, `crypto/aes/aesgcm.c`) | 720 B |
| `qr_read_raw()` as the only scanner read (seed QR with `keep_tail`, SCAN ADDRESS) | 475 B |
| Debug screen `test_sampler_to_screen()` removed | 0 B (it was never linked) |

Next, in MCC: SPI1 and SPI3 without interrupt mode. The map shows about
1.7 KB per module kept only by the interrupt mode (`SPIx_WriteRead`, the RX
and TX handlers and the vector dispatch), never called by the firmware, which
drives both modules by their registers.

Done on 2026-11-15: "Enable Interrupts" off in SPI1 and SPI3 (MCC), the
interrupt manager entries off with them. Saved 904 B of flash (not the
3.4 KB estimated: with `--gc-sections` the linker had already dropped part
of it) and 80 B of RAM (the two `SPI_OBJECT`s and alignment), so the stack is
back to 8,344 B. Only `SPIx_Initialize()` is linked, with the same register
values as before. MCC also reordered the include folders (crypto before SSS):
harmless, the only duplicates are `memzero.h` (identical) and `shamir.h`,
which `main.c` includes as `SSS/shamir.h`.


## Audit of 2026-12-06 (235,425 B of 243,712 B, 8.1 KB free)

Measured from `BIP39_MCC.X/dist/v2/production/BIP39_MCC.X.production.map` and
`BIP39_MCC.X.production.elf` after adding Nested SegWit, Taproot, Legacy,
Testnet, BBQr, `sd_files`, the 7-cosigner vault descriptors, and the audit
fixes. No source files were modified.

### 1. Current flash picture

- **Application (`kseg0_program_mem`, `0x9D004000..0x9D03F7FF`, 243,712 B / 238 KB usable):**
  **235,425 B used (96.6%), 8,287 B (8.1 KB) free** (`memoryfile.xml` reports
  236,585 B of 246,928 B when the 4 KB exception/reset regions at
  `0x9D003000..0x9D003FFF` are included; shrinking `.vector_0..101` in
  `0x9D003200` does *not* free space in `kseg0_program_mem`).
- **Bootloader (`bootloader.production.map`):**
  `kseg0_program_mem` (`0x9D000000..0x9D0027EF`) is at **10,208 B of 10,224 B
  (99.8%, only 16 B free)**, while `kseg1_boot_mem` (`0xBFC00000..0xBFC016FF`)
  uses only **384 B of 5,888 B (6.5%, 5,504 B free)**. (Corrected in the results of
  this audit below: those 5.5 KB are counted twice, that boot flash is
  nearly full.)

| Part (`kseg0_program_mem`) | 2026-11-08 | 2026-12-06 | Delta |
|---|---:|---:|---:|
| Code (`.text`, 981 functions) | 195,556 B | 199,688 B | +4,132 B |
| Constants (`.rodata`) | 29,970 B | 34,705 B | +4,735 B |
| `.dinit` + `.vector_default` + `.MIPS.abiflags` | 1,416 B | 1,032 B | -384 B |
| **Total `kseg0_program_mem`** | **226,942 B** | **235,425 B** | **+8,483 B** |

Current object breakdown (`>= 1 KB` in `kseg0_program_mem`):

| Object | `.text` | `.rodata` | Total | | Object | `.text` | `.rodata` | Total |
|---|---:|---:|---:|---|---|---:|---:|---:|
| `main.o` | 106,008 | 6,671 | 112,679 | | `TFT.o` | 1,776 | 475 | 2,251 |
| Merged string pool (`str1.4`) | 0 | 18,140 | 18,140 | | `kef.o` | 2,160 | 44 | 2,204 |
| `screens.o` | 14,656 | 876 | 15,532 | | `shamir.o` | 2,192 | 0 | 2,192 |
| `ff.o` + `ffunicode.o` | 9,032 | 1,083 | 10,115 | | `snake.o` | 2,148 | 34 | 2,182 |
| `descriptor.o` | 6,872 | 205 | 7,077 | | `bignum.o` | 1,916 | 0 | 1,916 |
| `psbt.o` | 6,208 | 194 | 6,402 | | `ripemd160.o` | 1,536 | 340 | 1,876 |
| `aes*.o` + `gf128mul.o` | 4,880 | 808 | 5,688 | | `sd_files.o` | 1,556 | 8 | 1,564 |
| `qrcode.o` | 4,840 | 560 | 5,400 | | `segwit_addr.o` | 1,372 | 128 | 1,500 |
| `psbt_sign.o` | 4,772 | 33 | 4,805 | | `fountain.o` | 1,448 | 0 | 1,448 |
| `EFF_short.o` | 436 | 3,018 | 3,454 | | `plib_uart2.o` + `interrupts.o` | 1,364 | 0 | 1,364 |
| Soft float (`libm` + `libgcc`) | 3,384 | 0 | 3,384 | | `sha256.o` | 920 | 256 | 1,176 |
| `ecdsa.o` | 3,256 | 0 | 3,256 | | `sampler.o` | 1,040 | 24 | 1,064 |
| `bbqr.o` | 2,740 | 199 | 2,939 | | `kdf.o` | 1,036 | 0 | 1,036 |
| `vault.o` | 2,688 | 24 | 2,712 | | `bip85.o` | 824 | 183 | 1,007 |
| `sha512.o` | 1,956 | 640 | 2,596 | | `bip32.o` (code only) | 684 | 0 | 684 |
| `ur_encode.o` | 2,252 | 2 | 2,254 | | | | | |

Largest single functions in ELF: `main()` 21,868 B (3,329 lines, 312 `case`
labels), `full_text_editor()` 4,952 B, `psbt_review_and_sign()` 4,354 B,
`qrcode_initBytes()` 3,356 B, `psbt_viewer()` 3,202 B, `scan_ur_message()`
2,850 B, `vault_run()` 2,124 B, `psbt_plan_signing()` 1,774 B, `snake_run()`
1,634 B, `print_reader_screen()` 1,526 B, `derive_menu_run()` 1,484 B,
`search_scanned_address()` 1,476 B, `desc_parse()` 1,444 B, `psbt_ecdsa_sign()`
1,382 B, `psbt_view_flow()` 1,330 B, `TransformFunction()` 1,320 B,
`print_setting_confirm()` 1,214 B, `desc_parse_cbor()` 1,200 B,
`ripemd160_compress()` 1,188 B, `config_draw()` 1,132 B, `descriptor_check()`
1,126 B, `aes_encrypt()` 1,090 B, `gf256_mul()` 1,076 B.

---

### 2. Ranked optimization candidates (no feature removal)

| # | Candidate | Est. flash saved | Effort | Risk |
|---|---|---:|---|---|
| A1 | FatFs ASCII-only LFN hooks instead of CP437 Unicode tables (`ffunicode.c`) | ~1,350 B | Low | Low |
| A2 | Drop dead `UART2_TX` ISR (384 B) or replace `plib_uart2` with a direct RX ISR | 384 - 1,000 B (+44 B RAM) | Low | Low |
| A3 | Table-driven `print_setting_confirm()` in `screens.c` (currently 1,216 B) | ~650 B | Low | Low |
| A4 | Table-driven ST7735 init + unify `TFT.c` window/rect/font primitives | ~750 B (+380 B in boot) | Low | Low |
| A5 | Cap `qrcode.c` tables to v1..11 and remove duplicate `text_qr_bits()` / `draw_url_qr()` | ~750 B (+stack) | Low | Low |
| A6 | Add per-file size flags (`Set C`) to newer non-hot files (`bbqr.c`, `sd_files.c`, `vault.c`) | ~500 - 900 B | Low | Low |
| A7 | Bitwise SP 800-38D `gf_mul()` in AES-GCM instead of unrolled `gf128mul.c` + `gf_tab` | ~1,100 B | Low | Low-Med |
| A8 | Looped `gf256_mul()` in `shamir.c` + single-loop `ripemd160_compress()` with packed tables | ~1,750 B | Medium | Low-Med |
| A9 | Wrap affine `point_add()` / `point_double()` (704 B) around Jacobian ops in `ecdsa.c` | ~600 B | Low | Medium |
| A10 | Deduplicate Base58, HMAC-SHA256, `cbor_head`, hex formatters, and `pow10_table` | ~850 - 1,100 B | Medium | Low |
| A11 | `draw_lines()` for the 54 multi-line `text_at()` runs + bounded `fmt_buf()` formatter | ~3,000 - 4,200 B | Medium | Low |
| A12 | Pack `.rodata.str1.4` strings (1,806 B alignment padding) and trim space-padded duplicates | ~1,200 - 1,800 B | Medium | Low |
| A13 | Replace 30 inline button-debounce loops with `wait_ok_back()` + table-drive `main()` menus | ~2,500 - 4,000 B | High | Med-High |

#### Cumulative savings grouped by risk tier (`1 KB = 1,024 B`, current free: `8,287 B` / `8.1 KB`)

1. **Lowest risk (`Low`: A1, A2, A3, A4, A5, A6, A10, A11, A12) — `~9,100 - 12,100 B` net (`8.9 - 11.8 KB`):**
   - Do not touch cryptographic primitives or the `main()` state machine; limited to dead tables/ISRs, compiler flags, mechanical deduplication, and UI drawing/formatting helpers.
   - Raw sum is `9,434 - 12,500 B`; subtracting `~350 - 400 B` of overlap between `A11` (`draw_lines()` joining multi-line literals with `\n`) and `A12` (`.rodata.str1.4` 4-byte alignment padding) leaves **`~9,100 - 12,100 B`** (plus `~380 B` separately in the bootloader from `A4` and `44 B` of RAM from `A2`).
   - *Quick local subset (`A1`–`A6`, low effort, no wide UI call-site sweep):* **`4,384 - 5,400 B` (`4.3 - 5.3 KB`)**.

2. **Some risk (`Low-Med` / `Medium`: A7, A8, A9) — `~3,450 B` (`3.4 KB`):**
   - Modify cryptographic primitives (`gf_mul` in AES-GCM, `gf256_mul` in Shamir, `ripemd160_compress`, and affine `point_add` / `point_double` in ECDSA). Covered by host test suites (`test_vault`, `test_kef`, `test_opsec`, `test_sign`, `test_derive`), but require strict test-vector, constant-time, and on-device signing-latency (`SIG-16`) verification.

3. **High risk (`Med-High`: A13) — `2,500 - 4,000 B` (`2.4 - 3.9 KB`):**
   - Modifies button polling and menu state transitions inside the 312-`case` `main()` switch (`~600 - 900 B` of moderate risk for `wait_ok_back()`, plus `~1,900 - 3,100 B` of higher risk for table-driving pure menu states, which requires full on-device navigation re-validation).

| Cumulative tier | Net flash saved | Resulting free `kseg0` (today `8.1 KB`) | Resulting `kseg0` usage (today `96.6%`) |
|---|---:|---:|---:|
| **Lowest risk only** (`Low`) | `~9,100 - 12,100 B` (`8.9 - 11.8 KB`) | **~17.0 - 19.9 KB** | **91.6% - 92.9%** |
| **Lowest + Some risk** (`Low` .. `Medium`) | `~12,550 - 15,550 B` (`12.3 - 15.2 KB`) | **~20.4 - 23.3 KB** | **90.2% - 91.5%** |
| **All candidates** (`A1`–`A13`) | `~15,050 - 19,550 B` (`14.7 - 19.1 KB`) | **~22.8 - 27.2 KB** | **88.6% - 90.4%** |

---

### 3. Technical details and exact locations

#### A1. FatFs ASCII-only LFN conversion (`~1,350 B`)
- **Where:** `src/fatfs/ffconf.h` (`FF_CODE_PAGE = 437`) and `src/fatfs/ffunicode.c`
  (`1,282 B`: `cvt1` 498 B, `uc437` 256 B, `cvt2` 188 B, code 340 B), plus
  `ExCvt` (`128 B` in `ff.o`) = **1,410 B**.
- **Why:** `FF_CODE_PAGE = 437` links full CP437 OEM-to-UTF-16 tables and
  Unicode case-folding blocks for Greek, Cyrillic, Armenian, Coptic, and IPA.
  Seedmate's 5x7 font only covers ASCII `0x20..0x7E`, and every filename written
  or accepted by the firmware is printable ASCII.
- **How:** Keep `FF_USE_LFN = 1` and `FF_MAX_LFN = 64` (so 64-character VFAT
  long filenames in `SD-09` continue to work identically), and replace the body
  of `ffunicode.c` (`ff_oem2uni`, `ff_uni2oem`, `ff_wtoupper`) with ~20 lines
  mapping ASCII `0x01..0x7F` 1-to-1 (`'a'..'z'` folded to `'A'..'Z'`) and
  returning `0` above `0x7F`. Re-run `test/sdfiles`.

#### A2. Dead `UART2_TX` ISR and oversized `plib_uart2` wrapper (`384 B` to `~1,000 B` + `44 B` RAM)
- **Where:** `src/config/v2/interrupts.c` (`564 B`) and
  `src/config/v2/peripheral/uart/plib_uart2.c` (`824 B`).
- **Why:**
  1. `UART2_Write()` is never called anywhere in the firmware (`main.c:5169` and
     `7717` transmit scanner commands by polling `U2STAbits.UTXBF` / `U2TXREG`
     directly), so `U2TXIE` is never enabled. However, `__attribute__((used))`
     on `UART2_TX_Handler` (`180 B` context-save wrapper in `interrupts.o`) and
     `UART2_TX_InterruptHandler` (`204 B` in `plib_uart2.o`) prevents
     `--gc-sections` from removing **384 B** of completely unreachable code.
  2. Even on RX, `main.c:8004-8029` uses `plib_uart2` only to receive 1 byte via
     `UART2_Read(&scan_rx_byte, 1)`, fire a callback that drains `U2RXREG` into
     `scan_rx_store()`, and call `UART2_Read(&scan_rx_byte, 1)` again. That
     pulls in `UART2_RX_Handler` (180 B), `UART2_ERR_Handler` (180 B),
     `UART2_RX_InterruptHandler` (200 B, including unused 9-bit PDSEL checks),
     `UART2_ERR_InterruptHandler` (72 B), `UART2_ErrorClear` (92 B),
     `UART2_Read` (80 B), `UART2_ReadAbort` (44 B), and the 44-byte `uart2Obj`
     struct in RAM.
- **How:** Unchecking UART2 TX interrupt in MCC (or dropping `used` on the TX
  handler) saves **384 B** immediately; replacing the PLIB ring/callback layer
  with a single `_UART2_RX_VECTOR` ISR that checks `U2STA` errors and pushes
  `U2RXREG` bytes straight into `scan_rx_store()` saves **~1,000 B of flash and
  44 B of RAM**.

#### A3. Table-driven `print_setting_confirm()` (`~650 B`)
- **Where:** `src/screens.c:1795-1851` (`1,216 B` — largest function in `screens.o`).
- **Why:** A 7-way `if / else if` chain assigns `name`, `l1`, `l2`, `l3`, and
  `body` with separate `new_on ? ... : ...` branches for each setting.
- **How:** Store a `static const struct { const char *name, *l1, *l2, *l3; uint8_t yellow; }`
  table for the boolean settings (`[setting][new_on]`), leaving only the two
  numeric-formatting cases (`AUTO UNLOAD` and `KEF ITERATIONS`) to build
  `idle_name`. Drops ~650 B of branch and load instructions.

#### A4. ST7735 command-table init and `TFT.c` cleanup (`~750 B` in app, `~380 B` in bootloader)
- **Where:** `src/TFT.c` (`2,251 B`) and `bootloader/src/boot_ui.c` (`3,989 B`).
- **Why:**
  1. `Rcmd1` (308 B), `Rcmd3` (244 B), `Rcmd2red` (76 B), `LCDinit1` (108 B),
     and `LCDinit2` (36 B) take **772 B** in `TFT.o` because ~75 constant
     register/gamma bytes are emitted as ~80 back-to-back `command()` and
     `send_data()` calls (6-8 B of code per byte). A compact `(cmd, count |
     DELAY_FLAG, args...)` byte table plus a 20-line interpreter loop takes
     ~180 B (**~590 B saved**). Applying the same table to `Rcmd1` (304 B) and
     `Rcmd3` (240 B) in `bootloader/src/boot_ui.c` frees **~380 B** in the
     bootloader's `kseg0_program_mem` (currently 16 B from full; alternatively,
     moving `boot_sha.o`'s `K[64]` or `pff.o` functions to `kseg1_boot_mem`
     where 5.5 KB sit unused also relieves the bootloader's `kseg0` ceiling).
  2. `colstart`, `rowstart`, `_tft_type`, and `wrap` (`TFT.c:30-31`) are
     non-`const` globals that are never modified anywhere: removing them makes
     `setAddrWindow()` (112 B) identical to `area()` (84 B), removes the line
     wrap check in `drawtext()`, and lets `fillRect()` (48 B) call `rectan()`
     directly instead of issuing `w` separate `drawFastVLine()` window commands
     (also speeding up QR rendering).
  3. `Font[255]` and `Font2[220]` (`TFT.c:33-131`) are split at `'S'` from an
     old 8-bit PIC 255-byte array limit; merging them into one `const uint8_t
     Font[475]` removes the `c < 'S'` branch in `drawChar()`.

#### A5. Cap `qrcode.c` to version 11 and drop duplicate QR helpers (`~750 B`)
- **Where:** `src/QRCode-master/src/qrcode.c` (`5,400 B`) and `src/screens.c:947-1093, 1345-1386`.
- **Why:**
  1. Every QR code generated on Seedmate is version `1..11`: `SeedQR` uses v1..3,
     `draw_url_qr()` uses v1..3, `show_account_qr()` uses v8..9, UR fountain
     frames use `UR_QR_VERSION`, and `draw_text_qr_view()` stops at v11 (61x61
     modules). Yet `qrcode.c` keeps full v1..40 tables:
     `NUM_ERROR_CORRECTION_CODEWORDS[4][40]` (320 B -> 88 B for v1..11),
     `NUM_ERROR_CORRECTION_BLOCKS[4][40]` (160 B -> 44 B), and
     `NUM_RAW_DATA_MODULES[40]` (80 B -> 22 B), saving **406 B of `.rodata`**
     plus `version > 26` branches.
  2. `screens.c` still keeps `qr_data_bytes[2][11]` (44 B) and `text_qr_bits()`
     (~180 B) from before `audit IND-H5` added `dataBits()` and capacity
     rejection directly inside `qrcode_initBytes()` (`qrcode.c:773-799`).
     Calling `qrcode_initText()` directly in the `v = 1..11` loop of
     `draw_text_qr_view()` makes both redundant (**~220 B saved**).
  3. `draw_url_qr()` (`screens.c:947`, 372 B) duplicates the centered module
     rendering already in `draw_qr_view(&qr, -1)` (**~150 B saved**).

#### A6. Per-file compiler flags on modules added after 2026-11-12 (`~500 - 900 B`)
- **Where:** `BIP39_MCC.X/nbproject/configurations.xml` (`overriding="true"` items).
- **Why:** Only the 15 files present on 2026-11-12 carry the extra size flags
  (`-fcrossjumping -foptimize-sibling-calls -fcode-hoisting -ftree-tail-merge
  -fno-tree-ch -fno-move-loop-invariants -fno-tree-loop-im`). Newer non-hot
  files — `bbqr.c` (`2,740 B` `.text`, absent from `HOT_FILES` in `flagtest.py`),
  `sd_files.c` (`1,556 B` `.text`, bound by SPI card latency), and `vault.c`
  (`2,688 B` `.text`, header/bitmap/packing logic while AES-GCM stays in
  `aesgcm.c`) — still compile with plain `-O1 -mmemcpy -G 1024`. Also adding
  `-fno-inline-functions-called-once` selectively on `main.c` or `screens.c` is
  worth re-testing with `flagtest.py` if stack peak allows.

#### A7. Compact bitwise `gf_mul()` in AES-GCM (`~1,100 B`)
- **Where:** `src/crypto/aes/gf128mul.c` (`752 B` `.text`, `#define UNROLL_LOOPS`
  at line 26) and `src/crypto/aes/gf_mul_lo.h` (`gf_tab`, `512 B` `.rodata`).
- **Why:** AES-GCM is used only on 512-byte Vault sectors (33 GHASH multiplies
  per sector) and 16/32-byte KEF payloads, never on bulk streams. Replacing
  `gf128mul.c` + `gf_tab` with the standard 128-iteration bitwise SP 800-38D
  multiplier (~150 B `.text`, 0 B `.rodata`, identical to `_gf_mul()` in
  `test/vault/gen_vault.py`) saves **~1,100 B** while taking `< 0.5 ms` per
  Vault sector at 24 MHz. Must re-run `test_vault` and `test_kef`.

#### A8. Looped `gf256_mul()` and `ripemd160_compress()` (`~1,750 B`)
- **Where:** `src/SSS/shamir.c:90` (`gf256_mul`, `1,076 B`) and
  `src/crypto/ripemd160.c:186` (`ripemd160_compress`, `1,188 B` `.text` + `320 B`
  `RL/SL/RR/SR` `.rodata`).
- **Why:** Both were noted in Section 3 #10 and remain unrolled in the current
  build:
  - `gf256_mul()` writes out all 8 Russian-peasant bitslice steps inline (1,076 B);
    a constant-time 8-iteration loop is ~250 B (**~820 B saved**, now guarded by
    `test/opsec/test_opsec.c` as well as `COMP-04`).
  - `ripemd160_compress()` writes out 10 separate `for (w = 0; w < 16)` loops
    (5 left + 5 right) and stores `RL`, `SL`, `RR`, `SR` in four 80-byte arrays
    whose values all fit in 4 bits (`0..15` and `5..15`). One `for (round = 0;
    round < 5; round++)` loop with a small `f(round, b, c, d)` helper and two
    nibble-packed 80-byte tables saves **~800 B `.text` + 160 B `.rodata` =
    ~960 B**.

#### A9. Implement affine `point_add()` / `point_double()` via Jacobian coordinates (`~600 B`)
- **Where:** `src/crypto/ecdsa.c:52-118` (`point_double` 340 B + `point_add`
  364 B = **704 B**).
- **Why:** `ecdsa.o` links both Jacobian group operations (`point_jacobian_add`
  648 B + `point_jacobian_double` 396 B) and affine operations (`point_add` +
  `point_double`, called only for precomputing `pmult[0..7]` in `point_multiply`
  and 4 single additions in `psbt_sign.c`). Because `point_jacobian_add(cp1, dp)`
  already adds an affine point to a Jacobian point and handles doubling,
  expressing `point_double` and `point_add` as 3-line wrappers over
  `curve_to_jacobian` -> `point_jacobian_*` -> `jacobian_to_curve` eliminates
  two full modular-inversion routines (**~600 B saved**; verify with `test_sign`,
  `test_psbt`, `test_derive`, and `SIG-16` timing).

#### A10. Deduplicate Base58, HMAC-SHA256, CBOR head, hex helpers, and `pow10_table` (`~850 - 1,100 B`)
- **Base58 (`~180 B`):** `main.c:2012` (`b58digits_ordered`, 59 B; `b58enc`,
  436 B; `base58_encode_check`) and `descriptor.c:100` (`b58_alphabet`, 59 B;
  `b58check_decode_xkey` in `read_xpub`, 596 B) keep two copies of the 58-char
  alphabet and two double-SHA256 checksum sequences.
- **HMAC-SHA256 (`~250 - 300 B`):** Implemented inline three times — in
  `psbt_sign.c` (`hmac_sha256`, 180 B), `vault.c:79` (`record_nonce`), and
  `kef.c:114` (`kef_derive_key` / v15 CTR auth). Exposing a small `hmac_sha256`
  (or `hmac_sha256_init` / `final` pair) in `sha256.c` shares the `ipad`/`opad`
  XOR and outer hash logic across all three callers.
- **CBOR header reader (`~110 B`):** `cbor_head()` is implemented twice with
  nearly identical logic in `ur_encode.c` (124 B) and `descriptor.c` (108 B).
- **Hex encoders (`~250 B`):** `"0123456789ABCDEF"` / `"0123456789abcdef"`
  tables and `u16_to_hex4(v >> 16, ...) + u16_to_hex4(v, ...)` pairs appear at
  a dozen sites across `main.c`, `screens.c`, `psbt.c`, and `descriptor.c`; a
  shared `u32_to_hex8(uint32_t v, char *out, uint8_t lower)` + `bytes_to_hex()`
  replaces them all.
- **`pow10_table[20]` in `psbt.c:920` (`~140 B`):** `160 B` of `uint64_t`
  constants used only by `psbt_format_btc()`. Generating the current power of
  10 on the fly (multiplying a `uint64_t` accumulator by 10 up to `10^19`, or
  splitting `sats` at `10^8` into whole BTC + 8-digit sats) avoids both
  `__udivdi3` and the 160-byte table.

#### A11. Multi-line `draw_lines()` and bounded `fmt_buf()` (`~3.0 - 4.2 KB`)
- **Where:** `src/main.c` and `src/screens.c`.
- **Why:** Since 2026-11-15 (`text_at` and `strcat_num`), UI growth added many
  new warning and confirmation screens:
  - There are now **561 `text_at()` calls**, including **54 consecutive literal
    runs** totaling **104 extra calls** at fixed `x` and constant `y` step
    (e.g. `print_prevtx_warning`, `print_sd_init_warning`, `print_sd_wipe_warning`,
    `print_unload_confirm`, `card_intro`, `kef` notices). A tiny
    `draw_lines(x, y, dy, color, "LINE 1\nLINE 2\n...")` helper (~90 B) saves
    ~20-24 B per extra line (**~2.0 - 2.3 KB**) and merges their strings (see A12).
  - There are still **170 `strcpy()`**, **159 `strcat()`**, **104 `strcat_num()`**,
    **34 `u16_to_str()`**, and **30 `fast_itoa()`** calls in `main.c` + `screens.c`.
    A ~200 B `fmt_buf(buf, cap, "CHARS, ONLY %u LEFT", n)` supporting `%s` and
    `%u` collapses 3-6 calls per screen line into 1 (**~1.2 - 1.9 KB**).

#### A12. `.rodata.str1.4` 4-byte alignment padding and space-padded duplicates (`~1,200 - 1,800 B`)
- **Where:** Merged string section `.rodata.get_curve_by_name.str1.4` (`18,140 B`
  for 1,130 strings).
- **Why:** Inspecting the ELF string pool shows that actual characters plus NUL
  terminators occupy **16,334 B**, while **1,806 B (10.0% of the pool)** are
  zero alignment padding bytes (`233` strings have 1 pad byte, `320` have 2,
  `311` have 3) because XC32 emits string literals in `.rodata.str1.4` (4-byte
  aligned) rather than `.rodata.str1.1`. That 4-byte alignment also prevents
  the linker from tail-merging 94 shorter strings that are exact suffixes of
  longer strings when their start offsets are not congruent mod 4.
- **How:**
  1. Joining multi-line screens into single `\n`-separated literals (`draw_lines`
     in A11) and storing menu/help string tables in single NUL-separated `const
     char blob[]` arrays (`__attribute__((aligned(1)))`) eliminates 3 of every 4
     padding boundaries automatically.
  2. In addition, 18 string pairs in the pool exist twice only because one copy
     appends spaces to erase previous characters (e.g. `"SCANNING..."` and
     `"SCANNING...    "`, `"READ ONLY"` and `"READ ONLY    "`, `"ID REPEATED"`
     and `"ID REPEATED   "`, `"READ ERROR"` and `"READ ERROR   "`, `"MULTI SIG"`
     and `"MULTI SIG "`, `"TESTNET"` and `"TESTNET "`, `" SAVE "` and `"SAVE"`).
     Clearing the field width with `rectan()` or a tiny `text_at_pad(x, y, s,
     width, color)` helper removes those duplicate strings (**~300 - 450 B**).

#### A13. Inline key-debounce loops and `main()` menu table (`~2.5 - 4.0 KB`)
- **Where:** `src/main.c` (`main()` is `21,868 B`, 3,329 lines, 312 `case` labels).
- **Why:**
  1. Alongside `wait_any_key()` (41 calls) and `psbt_wait_key()` (15 calls),
     `main.c` still has **30 manual `delay_ms(30)`** debounce sequences and **44
     `while (BTx == 0)`** loops written inline (for example
     `editor_review_passphrase()` at `main.c:1592-1611` spends ~140 B polling
     `BT_OK` and `BT1` by hand instead of `for (;;) { int k = wait_any_key();
     if (k == OK_BT) return true; if (k == BACK_BT) return false; }`). Replacing
     inline OK/BACK polling blocks with a shared `wait_ok_back()` helper saves
     **~600 - 900 B** with low risk.
  2. `main()` has **49 `print_generic_menu()`** and **13 `print_titled_menu()`**
     calls surrounded by repeated `UP_BT` / `DOWN_BT` / `BACK_BT` cursor states.
     Unifying pure menu states into one table-driven handler saves **~2 - 3 KB**,
     best done only if needed and followed by a full pass of
     `firmware_validation.html`.

### 4. Done on 2026-12-06 (measured)

Chosen by the user from the list above, on a build of 236,061 B (the audit
fixes after the list was written had added 636 B):

| Candidate | What was done | Saved |
|---|---|---:|
| A1 | `ff_ascii.c` (ASCII-only `ff_uni2oem()`, `ff_oem2uni()`, `ff_wtoupper()`) built instead of `fatfs/ffunicode.c`, which stays in the folder as distributed; `test/sdfiles` builds with it | 1,238 B |
| A2 | No UART2 TX vector in `interrupts.c`, no `used` on `UART2_TX_InterruptHandler()` (the rest of `plib_uart2` kept: its error path is the one of audit IND-H18) | 384 B |
| A3 | `print_setting_confirm()`: the on / off settings in one table | 436 B |
| A4 | TFT set-up as two command tables run by `lcd_run()` (same commands, bytes and waits) | 428 B |
| A5 | `qrcode.c` tables to versions 1..11 (`QR_MAX_VERSION`; the full tables only with `QRCODE_ALL_VERSIONS`, for the animator bench), and `text_qr_bits()` / `qr_data_bytes` removed: `draw_text_qr_view()` asks the library, which refuses what does not fit | 698 B |
| A12 | `slot_row_text()` for the 21 results beside an SD slot row, clearing the row, so the padded strings ("READ ONLY    ", "WRITE ERROR  "...) lost their spaces; "SCANNING..." and the EFF separator names likewise | 188 B |
| | **Total** | **3,372 B** |

Result: 232,689 B (95.5 %), 11.0 KB free; RAM unchanged. In the bootloader
the TFT tables shrank `boot_ui_code_mem`, and `pf_mount()` moved there: its
main area went from 10,208 B (16 B free) to 9,864 B (360 B free). Note: the
5.5 KB "free" in `kseg1_boot_mem` of section 1 are counted twice: that boot
flash is the `boot_ui_*` and gap areas reached through the cached alias
0x9FC0..., which are nearly full.

Left for later (the user's choice): A6 (size flags on `vault.c`, `sd_files.c`;
`bbqr.c` holds the inflate and needs a timing), A10, A11 (by batches), and
not planned unless flash runs out: A7, A8, A9 (cryptographic primitives,
constant time to keep) and A13 (the state machine of `main()`).

### 5. A6 and A10, done on 2026-12-06 (measured)

| Candidate | What was done | Saved |
|---|---|---:|
| A6 | The size flags on `fatfs/ff.c`, `sd_files.c` and `vault.c` (bound by the SD card, not by their loops). Measured per file and left out on purpose, although smaller: `kef.c` (-260 B, the KEF PBKDF2 loop), `TFT.c` (-190 B, drawing), `bbqr.c` (-166 B, the inflate), `sampler.c` (-126 B), `kdf.c` (-94 B, the BIP39 PBKDF2), `fountain.c` (-74 B) | 672 B |
| A10 | `pow10_table` (160 B) replaced by powers of ten built by multiplication in `psbt_format_btc()` | 108 B |
| A10 | One HMAC-SHA256 (`hmac_sha256_keys()` / `hmac_sha256_finish()` in `kdf.c`) for RFC6979, the vault nonce and the KEF PBKDF2 (`sha256.c` stays as distributed) | 160 B |
| A10 | The Base58 alphabet and the CBOR item reader of `descriptor.c` exported (`desc_b58_alphabet`, `desc_cbor_head()`) and used by `main.c` (its UR frame header reader and Base58 encoder). The "two `cbor_head()`" of the list were a writer in `ur_encode.c` and a reader: the duplicate was `read_cbor_uint()` in `main.c` | 135 B |
| A10 | `hex_upper` / `hex_lower` shared in `main.c` and `screens.c`, `u32_to_hex8()` for the six fingerprints written as two halves (`psbt.c` and `descriptor.c` keep their own: they are built alone in the host benches) | 89 B |
| | **Total** | **1,164 B** |

Result: 231,525 B (95.0 %), 12.0 KB free; RAM unchanged; every host bench
passes (the kdf and KEF benches now also build `sha256.c` / `kdf.c`). Left:
A11 by batches when needed; A7-A9 and A13 only if flash runs out.

### 6. A11 and the low risk part of A13, done on 2026-12-06 (measured)

| Candidate | What was done | Saved |
|---|---|---:|
| A11 | `text_lines(x, y, dy, "A\nB", color)` in `screens.c`: the 56 runs of `text_at()` with the same x, color and a constant step (134 lines) became one call and one string each (converted by a script: same indentation, literals of at most 27 characters, trailing comments kept above) | 1,156 B |
| A13 (low risk) | `keys_down()` (the six keys as bits) for every wait (`wait_any_key()`, `psbt_wait_key()`, `idle_expired()`, `wait_keys_released()`), `poll_main_key()` with one loop for the six keys of the main loop, `key_tap()` / `key_release()` for OK and the arrows of the text editor, `wait_back_released()` for the 17 waits for BACK to be let go, and the passphrase review through `wait_any_key()` (which also runs `app_tasks()` there now, so AUTO UNLOAD counts on that screen) | 626 B |
| A11 | `fmt(buf, "...%u...%s", ...)` in `screens.c` (`%s`, `%u` only, on `u16_to_str()`): the 73 `strcpy()` + `strcat()` / `strcat_num()` / `u16_to_str()` chains on one buffer (241 calls) became one call each (by a script: consecutive statements on the same buffer, no argument reading the buffer; every function called inside returns a constant string, none a shared static buffer such as `get_word()`'s) | 1,744 B |
| | **Total** | **3,526 B** |

Result: 227,999 B (93.6 %), 15.4 KB free; RAM unchanged; the stack only
gains `text_lines()`' 28 byte line and `fmt()`'s arguments. The entropy and
hostile PSBT benches extract `fmt()` and `u16_to_str()` from `screens.c`
with the code of `main.c` they copy. Post-review fixes on the same day
(`key_release()` in `editor_review_passphrase()`, `char text[28]` in
`print_eff_roll()` for 10-12 EFF words, bounce retry in `psbt_wait_key()`,
and non-ASCII SD file names shown with `'?'` in `ff_ascii.c` / `sd_files.c`
with an `"UNSUPPORTED FILE NAME"` explanation screen in `sd_pick_file()`)
added 364 B: **228,363 B (93.7 %), 15.0 KB free**, RAM unchanged. Left:
A7-A9 and the table-driven menu states of A13, only if flash runs out.

## XC32 v6.00 with -Os and LTO, adopted on 2026-12-09 (measured)

XC32 v6.00 removed the license limits of the optimization options, so `-Os`
and link time optimization are now free. Measured on build bfa88e67 (flash
used of the 238 KB left for the application):

| Build | Flash used | Difference |
|---|---|---|
| v5.10, `-O1` and the per-file options | 235,997 B (96.8%) | - |
| v6.00, the same options | 238,349 B | +2,352 B |
| v6.00, `-Os` | 222,236 B (91.2%) | -13,761 B |
| v6.00, `-Os` + LTO | 214,074 B (87.8%) | -21,923 B (RAM +4 B) |

The user chose `-Os` + LTO. What it changes:
- Speed: the KEF derivation at 100,000 iterations takes 49 s instead of
  44 s (measured on the device), so `kef_time_text()` and `REC_PBKDF2_MS`
  were raised in the same proportion.
- Stack: inlining across files makes bigger frames (`scan_ur_message()` takes
  3.5 KB). The call graph of the LTO build (`dryrun/stack_paths.py` on the
  `.ltrans.ci` files of a link with `-fcallgraph-info=su -save-temps=obj`)
  gives 7,176 B of 8,248 at worst; measured with STACK PEAK on the device:
  6,304 B after a multisig PSBT reviewed and signed with MSDESC.TXT loaded,
  6,476 B after a vault descriptor read by QR (76% and 79%).
- `memzero()` survives LTO: it writes through a volatile pointer and stays
  a function of its own.
- The per-file options of the interface files are kept: they were measured
  with this build, and `plib_evic.c` adds `-Wno-array-bounds` (the same false
  positive as in the bootloader at `-O2`).
- The build stays reproducible (the same `.hex` from two folders, one with a
  space in its path); `docs/reproducible-build.md` names the new compiler.
- The bootloader moved to v6.00 the same day (decided by the user: no unit
  shipped yet), keeping `-O2`: 10,008 B of its 10,224 B main code area
  (9,864 B with v5.10), the boot flash areas unchanged. `-Os` would give
  8,112 B but slow the boot check of the app; `-Os` + LTO does not link,
  since its linker script places code in the boot flash by object file name
  (`*boot_sha.o`, `*boot_ui.o`, `*spi_boot.o`, `*pff.o`), which LTO removes.
