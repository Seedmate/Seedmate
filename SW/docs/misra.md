# MISRA C:2012 - compliance record of the project's own code

SR-QUA-003 (issue of 2026-12-15) asks the project's own code to follow the
rules of MISRA C:2012 as this record states it: the mandatory rules with no
violation, every required rule followed or covered by a deviation of its own
(section "Deviation records"), every advisory rule applied or disapplied by
name (section "Advisory rules disapplied"), and, in the files that read
outside data or handle secrets, every finding of the rules that can hide a
defect reviewed with its reason (section "Rules with a real risk in the
critical files", HOST-16). The form follows the MISRA Compliance document of
2020 (guideline enforcement plan, re-categorization of advisory rules,
deviation records); one record covers every instance of its rule. First run
on 2026-12-12, clean-up and record on 2026-12-15.

## How (guideline enforcement plan)

`test/misra/run_misra.py`: cppcheck 2.21 with its `misra.py` addon, on every
`.c` of `src/` that the project wrote (and the headers they include from
`src/`), not the third party code listed in `THIRD_PARTY_NOTICES.md`
(`sha256.c`, `sha512.c`, `crypto/`, `SSS/`, `QRCode-master/`, `fatfs/`,
`tinf/`, the generated `config/`): that code is adopted as published, and
kept byte-identical to its source where `CLAUDE.md` says so. The rule texts
are licensed and not included: the findings name the rule number. All of
them are in `test/misra/out/findings.txt` (file:line rule), made again by
the script. cppcheck does not have the XC32 headers, which gives some false
findings ("Tool artifacts" below); it is not a certified checker. The
directives are outside the tool: Dir 4.12 (no dynamic memory) is checked by
`test/mem/check_memory.py` on every reproducible build. Rule 18.8 is also checked with `gcc -Wvla`, since cppcheck misses arrays sized by a function call or a `const` variable: it found 15 on 2026-12-15, fixed the same day, and finds none since.

**5,562 findings** on 2026-12-25, in the same rules as the table below
(5,428 on 2026-12-23, 5,381 on 2026-12-22, 5,221 on 2026-12-15 after the clean-up,
7,016 on 2026-12-12).

## Clean-up of 2026-12-15 (no change of the binary)

The findings that could be removed without changing what the compiler makes
were removed, and the proof is the binary: the application hex
(`074846f7...7b5346`) and the bootloader hex, which compiles `TFT.c` and
`SPI.c` of the application, are byte-identical before and after (both are
reproducible builds, `docs/reproducible-build.md`).

- Rule 15.6: braces around every body of `if`, `else`, `for`, `while` and
  `do` (1,218 findings, 1,284 bodies in 24 files).
- Rule 17.7: `(void)` before the calls whose result means nothing when it is
  not read (`memcpy`, `memset`, `memmove`, `strcpy`, `strcat`, `strncpy`,
  `strncat`, `fmt`, `u16_to_str`, `u16_to_str_pad`, `SPI`, `spi_recv`; 515
  calls). Calls whose result can be an error are left to DR-07.
- Rules 7.2 and 7.3: `U` on the unsigned constants (`0x80000000U`, the NVM
  and system unlock keys, `MAGIC_WORD_UPDATE`) and `ULL` for `ull`.
- Rule 8.2: `(void)` in the 29 definitions and declarations with `()`.
- Rule 3.1: two blocks of code left in comments in `main.c` removed (an old
  RIPEMD160 test and an old passphrase screen).

## Summary

| Category | Rules with findings | Disposition |
|---|---|---|
| Mandatory | 17.3 (314) | No violation: tool artifacts only (below). |
| Required | 34 rules | Deviation records DR-01 to DR-17 (DR-17: rules 7.2 and 7.3, tool artifacts only). Every other required rule has no finding (15.6, 8.2 and 18.8 since their fixes). |
| Advisory | 16 rules | Disapplied by name (below). |

## Tool artifacts (no violation)

| Rule | Findings | Why none is real |
|---|---|---|
| 17.3 (mandatory) | 314 | Functions of the XC32 headers (`xc.h`, the plib) that cppcheck does not have, so they look undeclared. The build uses `-Wall -Werror`, where an implicit declaration is an error. |
| 7.3 | 24 | cppcheck reads the last letter of names such as `full` and `bl` as a lower case `l` suffix; no constant has one. |
| 7.2 | 3 | `MAGIC_WORD_UPDATE` has its `U`; the other two are inside `hdnode_private_ckd_prime()`, a macro of the vendored `crypto/bip32.h`. |

## Advisory rules disapplied

Advisory rules may be disapplied with no deviation record. These are not
followed by the project's style, and none of their findings was found to
hide a defect; in the critical files those of 13.3, 13.4, 11.4 and 11.5 were
reviewed one by one anyway (HOST-16).

| Rule | Findings | What the code does |
|---|---|---|
| 12.1 | 1076 | Relies on C precedence without extra parentheses. |
| 15.5 | 805 | Returns early (`if (len < 2) { return false; }`). |
| 12.3 | 167 | Comma in declarations and `for` headers. |
| 13.3 | 134 | `++` / `--` inside an expression (`out[len++] = x`). |
| 18.4 | 98 | Pointer arithmetic with `+` and `-`. |
| 17.8 | 75 | Parameters used as counters or cursors. |
| 8.9 | 37 | Objects at file scope used by one function (kept out of the stack, rule 3 of the project). |
| 8.11 | 32 | `extern` arrays declared without their size. |
| 15.1 | 18 | `goto` to a common exit or a skip. |
| 15.4 | 17 | More than one `break` in a loop. |
| 13.4 | 9 | The result of an assignment used (`while ((got = read()) > 0)`). |
| 11.4 | 8 | Integer and pointer conversions for registers and flash addresses. |
| 20.1 | 7 | `#include` after code (the sources compiled inside another, `boot_lms.c`, `TFT.c` in the bootloader, `wordpack.h`). |
| 11.5 | 2 | `void *` to an object pointer (`memchr()` result). |
| 20.10 | 2 | The `#` operator of the preprocessor. |
| 19.2 | 2 | The `union` of the fountain block (`fountain_ram`: the decoder's rows or one byte buffer lent whole, never both at once). |

## Deviation records

Each record covers every instance of its rule or rules in the project's own
code. The compensation common to all: `-Wall -Werror` on both builds, the
host benches and simulator scripts (96.8 % of the lines and 86.5 % of the
decision outcomes, taken or justified, `test/coverage/`), the hostile PSBT
suite and the fuzz benches (HOST-10) with undefined behaviour as traps, the
stack guard, and the review one by one of the critical files (HOST-16).

| Id | Rule(s) | Findings | Where and why | Specific compensation |
|---|---|---|---|---|
| DR-01 | 10.1, 10.2, 10.3, 10.4, 10.6, 10.7, 10.8 | 1735 | Byte and bit code (hashes, encodings, the display) mixes `uint8_t` / `uint16_t` with `int` constants and relies on C's integer promotion, which the essential type model does not allow; rewriting it would cast almost every line. | In the critical files every finding reviewed (subtractions of lengths guarded by the check before them); the undefined behaviour build of the simulator (`dryrun/build_ub.sh`) traps signed overflow and bad shifts. |
| DR-02 | 11.3, 11.6, 11.8 | 141 | 11.3: the shared buffers lent as a struct (`fountain_scratch_buffer()` as `ms_branch_t`, the vault list), aligned by their declaration, and the stack measured as words; 11.6: the settings page read at its flash address; 11.8: `const` text passed to the display functions (`drawtext()`, `text_at()`), which never write it. | Those buffers start at the fountain block, aligned by its `uint64_t` member; a write to a literal would raise a bus error and stop the device (literals are in flash). |
| DR-03 | 7.4 | 81 | String literals given to `char *` parameters of the display functions, as DR-02 (11.8). | As DR-02. |
| DR-04 | 15.7 | 126 | `else if` chains without a final `else` where no other case needs an action (key handlers, menus). | Decision coverage of those chains (`test/coverage/`). |
| DR-05 | 8.4 | 104 | Functions and objects with external linkage defined in `main.c` and declared in `app_state.h` or the header of the file that uses them, not always visible at the definition. | The users include the header that declares them, so a mismatch is a compile error with `-Werror`; link time optimization also warns when two files declare one symbol with different types. |
| DR-06 | 14.4 | 75 | Controlling expressions that are a mask or a pointer (`if (flags & BIT)`, `while (*p)`). | None needed beyond the common one. |
| DR-07 | 17.7 | 65 | Results not read: `hdnode_private_ckd()` and `hdnode_fill_public_key()` (19, fail only for a key outside the curve order, probability about 2^-127); `scalar_multiply()` (7, its failures excluded by the check before each, HOST-16); `sd_init()` (5, the read that follows checks the card); `f_close()`, `f_closedir()`, `f_mount(NULL)` (7, read only files and unmount); `psbt_wait_key()` (5, any key continues); `gcm_end()` (4, encryption); `UART2_Read()` / `UART2_ReadAbort()` (4, start and stop of a read); `sss_split_kofm()` (3, fixed valid parameters); `qrcode_initText()` (2, in `draw_url_qr()` and `draw_xpub_qr()`: the library refuses a text that does not fit, audit IND-H5, and `draw_url_qr()` chooses the version by the length; `draw_xpub_qr()` is called by nothing and the linker drops it); `psbt_shown_keypath()` (2, only the key path it writes is used: whether the input or output has one was decided when the owner cache was filled); and single calls of `PBKDF2_HMAC_SHA512()`, `pbkdf2_progress_bar()`, `base58_encode_check()`, `wordlist_next()`, `add_char()`, `add_char_dice()`, `map_next()`. | The derivations are checked against independent Python for the device paths (`test/derive`, `test/recovery`, `dryrun/verify.py`). |
| DR-08 | 14.2 | 13 | `for` loops with two counters (Base58), an empty condition ended by `break`, or a counter changed in the body (`fmt()`, `sd_files.c` name cleaning). | Each of the 13 read on 2026-12-15; all end. |
| DR-09 | 21.14, 21.15, 21.16 | 20 | `memcmp()` of byte strings of known length (magics "psbt\xff", "SEEDMATE", "BOOT ", the KEF magic, checksums), not of C strings; `memcpy()` of bytes into a `uint32_t` (settings record). | Every length is within the buffer (checked before each call). |
| DR-10 | 16.3, 16.4 | 4 | Two marked fall-throughs in `recovery.c` (the testnet version byte sets the flag, then the type), one `case` after a block that ends in `break` (`main.c`, a false finding), and the seven segment switch of `TFT.c` without `default` (digits 0..9 only). | None needed. |
| DR-11 | 9.2, 9.3 | 6 | Arrays and structs initialised in part on purpose (a script prefix, the rest zero; a table of texts). | None needed. |
| DR-12 | 12.2 | 5 | Shifts by constants within the width of the type (`1u << 24`, the settings fields). | The undefined behaviour build traps bad shifts. |
| DR-13 | 13.1, 13.5 | 6 | A side effect in an initializer list (`counter++` once, in the mix of `kef_new_iv()`) and in the right operand of `&&` (`++seen` counted only after a valid directory entry, a read that only runs when the length is not zero). | Each of the 6 read on 2026-12-15. |
| DR-14 | 2.2, 3.1, 8.10 | 4 | `+ 0` kept to show the byte layout (`prng.c`); `/*` inside comments that quote descriptor syntax (`/<0;1>/*`); an `inline` function without `static`. | None needed. |
| DR-15 | 17.1 | 5 | `fmt()` in `screens.c` uses `<stdarg.h>` for `%s` and `%u` only (flash audit A11: it replaced 56 `strcpy()` / `strcat()` runs, 2.9 KB). | Every format string is a literal of the firmware; `../ui/text_fit.py` checks every `fmt()` drawn at a literal place. |
| DR-16 | 21.4 | 1 | `setjmp()` / `longjmp()`: how AUTO UNLOAD leaves any flow. | `idle_recover()` wipes everything after the jump; `idle.txt`, `idle_recovery.txt` and `idle_sweep.py` (about 1,500 screens, HOST-07). |
| DR-17 | 7.2, 7.3 | 27 | Tool artifacts only (above); recorded so that the rule is covered if a real one appears. | `run_misra.py` lists every finding. |
| DR-18 | 18.8 | 0 | Closed on 2026-12-15, the day it was opened: the 15 arrays sized at run time that `gcc -Wvla` found and cppcheck does not (five QR buffers of `screens.c` sized by `qrcode_getBufferSize()`, a function; the ten Shamir share buffers of `main()` sized by `const size_t LEN`) got fixed sizes: `QR_GRID_BYTES(version)` of the largest version each function draws (3 for `draw_url_qr()` and `draw_seed_qr_view()`, 8 for `draw_xpub_qr()`, 9 for `draw_qr_frame()`, which refuses a higher one, 11 for `draw_text_qr_view()`) and `enum { LEN = 32 }`. Flash -216 B; the deepest stack path of the call graph is 7,320 B of 8,792 (the QR screens under 3.5 KB), now that every frame has a known size. | `run_misra.py` reports any new one. |

## By rule

| Rule | Category | 2026-12-12 | 2026-12-15 | Disposition |
|---|---|---|---|---|
| 10.4 | Required | 1507 | 1496 | DR-01 |
| 12.1 | Advisory | 1081 | 1076 | Disapplied |
| 15.5 | Advisory | 801 | 805 | Disapplied |
| 17.3 | Mandatory | 312 | 314 | Tool artifacts |
| 12.3 | Advisory | 167 | 167 | Disapplied |
| 11.8 | Required | 138 | 137 | DR-02 |
| 13.3 | Advisory | 135 | 134 | Disapplied |
| 15.7 | Required | 126 | 126 | DR-04 |
| 8.4 | Required | 103 | 104 | DR-05 |
| 18.4 | Advisory | 99 | 98 | Disapplied |
| 7.4 | Required | 81 | 81 | DR-03 |
| 10.1 | Required | 75 | 75 | DR-01 |
| 14.4 | Required | 75 | 75 | DR-06 |
| 17.8 | Advisory | 75 | 75 | Disapplied |
| 10.8 | Required | 73 | 73 | DR-01 |
| 17.7 | Required | 583 | 65 | Fixed in part; DR-07 |
| 10.3 | Required | 60 | 60 | DR-01 |
| 8.9 | Advisory | 37 | 37 | Disapplied |
| 8.11 | Advisory | 32 | 32 | Disapplied |
| 7.3 | Required | 30 | 24 | Fixed; the rest tool artifacts, DR-17 |
| 15.1 | Advisory | 18 | 18 | Disapplied |
| 15.4 | Advisory | 17 | 17 | Disapplied |
| 10.6 | Required | 16 | 16 | DR-01 |
| 14.2 | Required | 13 | 13 | DR-08 |
| 21.16 | Required | 10 | 10 | DR-09 |
| 10.7 | Required | 9 | 9 | DR-01 |
| 13.4 | Advisory | 9 | 9 | Disapplied |
| 11.4 | Advisory | 7 | 8 | Disapplied |
| 21.14 | Required | 8 | 8 | DR-09 |
| 20.1 | Advisory | 7 | 7 | Disapplied |
| 10.2 | Required | 6 | 6 | DR-01 |
| 12.2 | Required | 5 | 5 | DR-12 |
| 13.5 | Required | 5 | 5 | DR-13 |
| 17.1 | Required | 5 | 5 | DR-15 |
| 9.3 | Required | 5 | 5 | DR-11 |
| 11.3 | Required | 3 | 3 | DR-02 |
| 16.3 | Required | 3 | 3 | DR-10 |
| 7.2 | Required | 17 | 3 | Fixed; the rest tool artifacts, DR-17 |
| 3.1 | Required | 4 | 2 | Fixed in part; DR-14 |
| 11.5 | Advisory | 2 | 2 | Disapplied |
| 19.2 | Advisory | 0 | 2 | Disapplied (the union is new, 2026-12-15) |
| 20.10 | Advisory | 2 | 2 | Disapplied |
| 21.15 | Required | 2 | 2 | DR-09 |
| 2.2 | Required | 1 | 1 | DR-14 |
| 8.10 | Required | 1 | 1 | DR-14 |
| 9.2 | Required | 1 | 1 | DR-11 |
| 11.6 | Required | 1 | 1 | DR-02 |
| 13.1 | Required | 1 | 1 | DR-13 |
| 16.4 | Required | 1 | 1 | DR-10 |
| 21.4 | Required | 1 | 1 | DR-16 |
| 15.6 | Required | 1218 | 0 | Fixed |
| 8.2 | Required | 27 | 0 | Fixed |
| 18.8 | Required | 1 | 0 | Fixed: `b58enc()` on 2026-12-12 (a fixed 183 byte array with a check), and the 15 that only `gcc -Wvla` finds on 2026-12-15 (DR-18, closed) |


## Rules with a real risk in the critical files (2026-12-15)

At the user's request, the approach of 2026-12-12: the rules whose findings
can hide a defect, reviewed one by one in the files that handle outside data
and secrets: `psbt.c`, `psbt_sign.c`, `descriptor.c`, `vault.c`, `kef.c` and
`fountain.c` (new code). The rules: 10.x (essential types, signed and
unsigned mixed, narrowing), 11.x (pointer conversions), 13.x (side effects),
16.x (switch), 17.7 (return value not used), and 9.3, 12.2, 14.2, 21.14,
21.15, 21.16, 2.2, 8.10. 456 findings (lines of code with a finding of one rule) (7,017 in all, the rest left to the
deviation records). Since the clean-up of 2026-12-15, 388: the 68 of rule 17.7
that were `memcpy()` and the like now have their `(void)`. Each is in `test/misra/reviewed.txt` with its reason,
matched by the code of its line, and `run_misra.py` fails on one that has no
reason there (HOST-16), so a change of these files gets its findings
reviewed (410 on 2026-12-25, each with its reason: `sd_clone.c`, which copies
seeds and vault records, is one of these files since that day).

**No defect found.** What they are (the 456 lines of the first review; 388
since the clean-up, all of the 68 removed from rule 17.7):

| Rule | Lines | Why none is a defect |
|---|---|---|
| 10.4 | 276 | An unsigned value with a non-negative literal (`len == 0`, `s[0] == 0x02`), or small bounded types (<= 255) promoted to int; every subtraction of a length is guarded by the check before it (`len < 2`, `prev_tx_len < 10`, `payload_len <= IV + TAG`). |
| 17.7 | 78 (10 since the clean-up) | `memcpy()`, `memset()`, `memmove()`, `gcm_end()`, hash functions: nothing that can fail. Seven `scalar_multiply()` in `psbt_sign.c`, whose only failures (k = 0, k >= n, which leave the result unwritten) are excluded by the check just before each (RFC 6979 nonce, BIP340 nonce, taproot tweak, BIP32 child, verifications). One `map_next()` that reads again entries the loop above already read. |
| 13.3 | 49 | `++` in an index or a pointer copy (`out[len++] = x`), nothing else in the expression. |
| 10.8 | 17 | A pointer difference cast to unsigned, the end pointer always at or after the start. |
| 10.1 | 15 | Shifts and masks of unsigned values by amounts bounded by their loop. |
| 10.3, 10.6, 10.7 | 9 | Small values (lengths <= 70, indexes <= 7) in a wider type; a pointer advanced by a length checked against what is left (`b58check()` result `< 2` refused). |
| 21.14, 21.16 | 5 | `memcmp()` of n bytes known to exist (PSBT magic, descriptor words, checksums), not of strings. |
| 9.3 | 3 | Arrays initialised in part on purpose, the rest zero. |
| 13.4, 13.5 | 2 | `psbt.c` 259: `start` is assigned only when that operand is evaluated, and used only on that path. |
| 11.5, 12.2 | 2 | `memchr()` back to `const char *`; `1u << 24`. |

## Other static analysis: gcc -fanalyzer (2026-12-15)

Not part of MISRA: a path sensitive analysis of the project's own files (those of
`run_misra.py`, `settings.c` left out since it needs `xc.h`; it has its own bench) with
gcc 16.2 `-fanalyzer -O1` and the simulator's `definitions.h`, about four minutes.
Six warnings, none a defect. The command, from `SW/src`, with the gcc of
the host benches:

```bash
for f in $(ls *.c | grep -v -x -e sha256.c -e sha512.c -e settings.c); do
  gcc -c -o /dev/null -fanalyzer -O1 -std=gnu99 -Dv2 -DNDEBUG \
      -I../test/sim -I. -Icrypto -ISSS -Iconfig/v2 "$f"
done
```

The warnings:

| Where | Warning | Why it is not a defect |
|---|---|---|
| `SPI.c` `SPI()` | Infinite loop on `SPI1STATbits.SPIRBF` | A hardware flag the analyzer sees as a plain variable; the wait has no timeout by decision (audit IND-M6) |
| `screens.c` `draw_title()` from `sel_sd_block_screen_generic()` | Use of an uninitialized value | `title[24]` is initialized whole (the rest of an initialized array is zero); the analyzer does not follow `strcat()` |
| `screens.c` `print_card_encoding_screen()` (4) | Stack buffer over-read of `num[4]` | `card_decks_needed` comes from a `uint8_t`, so at most 3 digits and the NUL |

## Approval

Approved by the project owner on 2026-12-15: the advisory rules disapplied
above and the deviation records DR-01 to DR-17. DR-18 was closed the same day
by the fix of the arrays, at the owner's request. A new deviation, or a
change of one, is approved the same way and recorded here.
