# Simulator dry run before the formal validation

Date: 2026-12-08. Firmware of the working tree, device binary SHA-256
`99bac36b04c63b0c92d08c60b5ab23612582de28e14601f5c6dd86b3d9bd11ae` (v2.0rc1). The fixes that
followed it the same day are in the build `e762b21f...4a6b`; each was seen again on the simulator.

This is not a validation record. It is a hunt for failures on the firmware
simulator (`test/sim/`) before the device campaign starts: the device tests of
`firmware_validation.html` were reproduced as far as the simulator allows,
and the firmware was attacked with random keys and junk QR codes. The
simulator runs the firmware sources on the PC compiler, with a modelled
display, keys, SD card, scanner and battery: what passes here still has to
pass on the device. Nothing was written to `validation_results.json`.

## How it was done

- **Screens read as text.** `test/sim/screen_text.py` reads the text of a
  screenshot (every size 1 character, with its position and colour), so
  hundreds of screens were checked without looking at each image. Size 2
  numbers and QR codes were looked at as images, or decoded with
  `qr_decode.py`.
- **Undefined behaviour build.** `dryrun/build_ub.sh` makes `sim_ub.exe`: the
  firmware compiled with GCC's checks for array bounds, shifts, signed
  overflow, null pointers and unreachable code as traps, and the stack
  protector. Every run of this campaign used it; a run that ends normally
  met no trap. It does not see a write through a pointer past a buffer.
- **Monkey.** `test/sim/monkey.py SEED COUNT` writes a script of random keys
  (some held, and from seed 100 one key held down under the others). Six
  starting points: no card; a seed card and a SeedQR in front of the
  scanner; a file card and an animated PSBT; a wallet loaded with a KEF seed
  card; a multisig wallet with a file card and a BBQr series; a wallet with a
  card of 105 files. 3,000 keys a run.
- **Scanner fuzz.** `dryrun/scan_fuzz.py`: 35 junk codes (900 to 4,000
  characters, UR headers with absurd counters, damaged BBQr headers, a
  deflate bomb, long descriptors and addresses) on the seven screens that
  read a QR code.
- **Independent values.** `dryrun/verify.py` derives, with the Python
  implementation of `test/recovery`, the addresses and extended keys the
  catalogue expects, to find wrong expected values before a tester does.
- The scripts of the reproduced tests are in `test/sim/dryrun/` (run with
  `dryrun/run.sh NAME` from `test/sim`, after `build_sim.bat` and
  `dryrun/build_ub.sh`; their card images and screenshots go to `out/dry/`).

## Findings

| # | Kind | What | Where |
|---|---|---|---|
| F8 | **Firmware bug, fixed** | A vault NOTE whose text is a seed shows its QR with no red seed warning. The title is put before the text in the buffer and only then `text_looks_like_seed()` is called, so the title counts as a word and the test fails. The warning only works for PASSPHRASE entries, which have no title in the QR. VLT-03 would fail on the device. Fixed: the text is tested before the title is put in front of it (simulator `vault_seed_note.txt`). | `main.c`, the OK key of `vault_view()`; `dryrun/v2.txt` |
| F10 | Catalogue, fixed | `MSTHRBIG.TXT` (threshold 4294967298) is refused with "UNKNOWN FORMAT"; MS-07 expects "BAD M-OF-N". Since audit IND-H6, `read_uint()` refuses a number of 2^31 or more, and the parser returns the format error. The owner chose the catalogue: MS-07 rev 8 expects UNKNOWN FORMAT. | `descriptor.c`; `dryrun/desc/` |
| F1 | Catalogue error, fixed | LOAD-01 gave the fingerprint of "abandon" x23 + "art" as DB57A2EB. It is 5436D724 (firmware and Python agree). LOAD-01 is now rev 3. | catalogue |
| F3 | Catalogue wording, fixed | LOAD-05 expected "WRONG KEY OR DAMAGED QR"; the screen says "WRONG KEY OR DAMAGED DATA" (the same screen serves SD slots). LOAD-05 is now rev 4, `CLAUDE.md` corrected. SR-BAK-009 in the SRS still has the old words. | catalogue |
| F2 | Simulator script error, fixed | `card_full.txt` had one OK too many: its three reference screenshots (720 to 722) were frames of the signed QR, not the "THE CARD IS FULL" screens. Script corrected, references replaced; they need to be looked at again. | `test/sim/card_full.txt` |
| F4 | Fixed | An SD slot does not store the Shamir share ID. MERGE > FROM SD asks "SELECT SLOT ID:n" and proposes the next number; a slot loaded under the wrong ID (or the same slot twice under two IDs) gives a wrong seed with no warning, since any result is a valid mnemonic. Now a share keeps its ID in the slot (one byte that was zero, so older slots and older firmware are not affected) and MERGE takes it; device test OPS-09. | Shamir merge |
| F6 | Text, fixed | With SEEDQR off, the blocked screen says "TURN IT ON IN SETTINGS > SEEDQR"; the setting is now in SETTINGS > SEED SETTINGS. | `print_blocked()` |
| F5 | Cosmetic, fixed | After "ID REPEATED" in MERGE > FROM SD, changing the ID leaves the red text next to the slot until the list is drawn again. | Shamir merge |
| F7 | Cosmetic, fixed | WIPE ALL CARD stopped: the progress line says "1 / 8 MB" and the line under it "WIPE STOPPED AT 2 MB" (2.35 MB were written; the progress line is refreshed every 1,000 sectors). | WIPE ALL CARD |
| F9 | Cosmetic, fixed | BIP85 PASSWORD, BASE64 of 86 characters, says "ABOUT 516 BITS"; BIP85 gives 64 bytes, 512 bits at most. | `bip85_password_run()` |
| F11 | Cosmetic, fixed | The titles "THROW COINS up to 128 bits" and "ROLL DICE up to 128 bits" were in mixed case, unlike every other title (UI-08, rule 7); they are centered. The counters under them ("000/128 bits", "Dice rolls: 000/050") still are. | entropy screens |

Observations that are not failures: the wallet menu keeps its cursor from one
seed to the next (it is never reset); a seed QR with two spaces between words
loads; damaged frames of an animated UR are ignored without a message (a
damaged single part UR says "UR CODE NOT READABLE"); a code of exactly 850
characters is refused in a UR scan, 849 is taken.

## What found nothing

- **Monkey: 102 runs of up to 3,000 keys, about 280,000 keys** (seeds 1 to
  12, and 100 to 104 with a key held under the others, each from the six
  starting points). No crash, no trap, no screen that stopped waiting for a
  key, no "FAULT DETECTED" or "STACK OVERFLOW". Fifteen runs ended early in a
  device reset, each one UPDATE FIRMWARE chosen and confirmed by the keys
  (bootloader flag 55AA1234, checked run by run).
- **Scanner fuzz: 245 reads.** Every code was refused with a reason or shown
  as text; nothing crashed or hung. The reasons seen: LOWER THE QR DENSITY,
  NOT A UR:CRYPTO-PSBT QR, UR CODE NOT READABLE, BBQR FILE TOO BIG, BBQR CODE
  NOT READABLE, BBQR DATA DAMAGED, BBQR IS NOT TEXT, UNKNOWN FORMAT, BAD
  XPUB, QR TOO LONG, NOT A BITCOIN ADDRESS, TOO LONG MAX 199, NO SEED OR BAD
  CHECKSUM.
- **The 81 scripts of `build_sim.bat` on the undefined behaviour build:** no
  trap. (Screens with random values differ between the two builds: they read
  the six keys in a different order inside one expression, which moves the
  timer by microseconds. Checked, harmless.)
- **Expected values of the catalogue:** every address and extended key of the
  single sig tests (WAL-02, 03, 04, 05, 09, 10, 11, NET-02, 03, 04, TOOL-08,
  09, SIG-17) and the child seed of DER-01 with its fingerprint, zpub and
  address are right. Only the fingerprint of F1 was wrong.

## Device tests reproduced

R: reproduced whole, as the test expects. P: part of it (the note says
which). F: a finding above. N: cannot be done on the simulator. -: not tried
in this run.

| Test | | Note |
|---|---|---|
| BOOT-01 | P | start screen only |
| BOOT-02 | R | decoy on, and skipped with OK + RIGHT |
| BOOT-03..07, 09..23 | N | the bootloader is not simulated |
| BOOT-08 | P | FW and BOOT lines of SETTINGS |
| SET-01 | P | blank defaults; older records need the device (`settings.c` is not in the simulator) |
| SET-02 | R | BACK at the confirmation keeps the value; kept over a power-on |
| SET-03 | R | every warning |
| SET-04 | R | idle on the words, word entry, coins, SEED SETTINGS, vault list, passphrase pick list, PSBT review, file list, QR READER |
| SET-05 | P | range, labels, kept over a power-on |
| SET-06 | P | the screen; the stack figures are the PC's |
| SET-07 | R | wrap around, BACK, top list after an idle unload inside the submenu |
| PWR-01, 02, 03 | R | 3.30 V shown, LOW BATT at 3.00 V, writes refused at 2.90 V (also SAVE TO SD CARD) |
| PWR-04 | - | |
| PWR-05 | N | |
| NEW-01, 02, 03, 05, 11 | R | coins and dice: DEL, BACK, BACK as face 1, held BACK deletes and then leaves |
| NEW-04, 06, 07, 08, 09, 10 | P | one case of each |
| NEW-12 | N | other tool |
| LOAD-01 | F | F1; 12 words typed, 24 by SeedQR |
| LOAD-02, 03, 04 | R | |
| LOAD-05 | R | upper and mixed case, Compact, KEF v20, KEF v15 with "test key" typed, BACK while waiting; refusals for 11 words, a wrong word, index 2048, 47 digits |
| LOAD-06 | P | a seed in sector 0; a real card of the first model needs the device |
| BAK-01 | P | blocked when off; the four codes read back |
| BAK-02 | R | slot 1 READ ONLY, card changed before the write: "CARD NOT INIT", nothing written |
| BAK-03 | P | 100,000 and 150,000 iterations; not 300,000, not the overwrite of a KEF slot |
| BAK-04 | N | Krux |
| BAK-05 | R | |
| OPS-01 | R | K and N bounds; 6 of 9 split from a QR, nine shares to slots, joined by Python and on the device with shares 1, 3, 5, 6, 8, 9 |
| OPS-02 | P | ID REPEATED from SD; size check seen in XOR |
| OPS-03, 04, 05, 06 | P | 12 words |
| OPS-07, 08 | N | |
| B85-01 | P | 12 words, index 0 |
| TOOL-01, 03, 04 | P | |
| TOOL-02 | R | seed warning for words (any case) and 48 digits |
| TOOL-05 | R | six links read back |
| TOOL-06 | - | |
| TOOL-07 | P | QR insert into title (refused, 19 left) and text |
| TOOL-08 | R | |
| TOOL-09, 10 | - | covered by the host bench |
| TOOL-11 | P | idle on its screens |
| SD-01 | P | INITIALIZE; without a card "INITIALIZE FAILED / WRITE ERROR AT SECTOR 0" |
| SD-02 | R | wipe whole and stopped (F7) |
| SD-03 | R | slot 1 refused, slots 193 to 200 on the last page, sector 200 not listed |
| SD-04 | R | seed card, blank card, no card at the confirmation |
| SD-05, 06, 07 | R | 105 files, pages, card taken out |
| SD-08 | P | |
| SD-09 | P | full card, name taken (the old file kept); not FAT12 nor 64 character names |
| WAL-01, 02, 03, 04, 05, 06, 12 | R | addresses of the four script types compared with Python |
| WAL-07, 08, 11, 13 | P | |
| WAL-09 | R | account 1 |
| WAL-10 | P | keyboard, QR; 199 characters is the limit and the fingerprint with 199 is Python's |
| WAL-14 | - | a key during a derivation cannot be timed by a script |
| MS-01, 03, 04, 06 | P | |
| MS-02, 05, 08, 09, 11 | R | |
| MS-07 | F | F10; every other refusal and both switches as expected |
| MS-10, 12 | - | |
| SIG-01, 02, 03, 04, 06, 07, 10, 16 | R | signed files compared with the Python signer |
| SIG-05, 08, 09, 17, 18 | P | |
| SIG-11, 15 | N | other wallets and pages |
| SIG-12, 13, 14 | - | covered by the hostile PSBT bench |
| NET-01, 02, 05 | P | |
| NET-06 | R | |
| NET-03, 07 | N | |
| NET-04, 08 | - | |
| QR-01, 02, 04, 05, 09, 10 | P | the simulated sensor loses and changes nothing |
| QR-03 | R | |
| QR-06 | - | |
| QR-07, 08 | N | the real sensor |
| VLT-01, 02, 04, 05 | R | TITLE NEEDED, CARD CHANGED, SD READ ERROR, entries of another passphrase |
| VLT-03 | **F** | **F8: fails** |
| DER-01 | P | values checked in Python |
| DER-02 | R | every reference string, both bounds, remembered |
| DER-03 | P | account 0 |
| UI-01, 02, 04, 05, 06, 08 | P | as seen on the screens read; F11 |
| UI-03, 07 | N | LED and real time |
| SEC-01, 03 | P | |
| SEC-02, 04 | N | the stack of the device |
| COMP-01..06 | N | |
| HOST-06 | R | the battery passes; not a formal run |
| HOST-01..05 | - | not part of this run |

## Second pass: the tests not tried the first time

Same day, on the build `e762b21f...4a6b`. The simulator got one more command
for it, `later MS COMMAND` (or `later Nt COMMAND`, after N progress steps): a
set-up command that runs in the middle of what the firmware is doing, so a
key can be pressed during a derivation and the cells can fail during a write.
Scripts in `test/sim/dryrun/` (`cancel_*.txt`, `pwr_*.txt`, `ms10*.txt`,
`ms12_*.txt`, `net4.txt`, `net8.txt`, `tool6*.txt`, `o24.txt`, `c24.txt`).

| # | Kind | What |
|---|---|---|
| G1 | **For the owner to decide** | BACK during the PBKDF2 of a new passphrase does nothing: `precompute_bip84_account()` derives with `cancellable` false. WAL-10 asks to "press BACK once during PBKDF2 to verify cancellation". BACK on the first opening of the wallet does cancel (back to the words, and the wallet opens again afterwards). Either the test or the firmware changes. |
| G2 | **For the owner to decide** | The cancellation that WAL-14, MS-07 (step 2) and SIG-17 describe ("SWITCH CANCELLED", CONFIG going back to the old pair) cannot happen: the BIP32 root is kept while the wallet is loaded, so a change of mode, script, network or account runs no PBKDF2, and only the PBKDF2 reads BACK. With BACK held through the whole derivation of TAPROOT to MULTI SIG and of LEGACY to MULTI SIG the switch simply completes, into a valid pair. Those steps cannot be done as written; the code behind them may be unreachable. Seen on the simulator and in `derive_root_with_progress()`; to confirm on the device. |
| G4 | Catalogue wording, fixed | TOOL-06 said BACK leaves the editor when pressed again on an empty field. BACK is only DEL in the editor; CANCEL leaves it. TOOL-06 rev 2. |
| G5 | Catalogue error, fixed | OPS-05 expected "DECKS NEEDED: 1" and "2" also for the abandon seeds. Those repeat the same three cards and need 12 and 24 decks. The test now uses the 24 word seed of B85-01 for the two deck case and names the abandon results. OPS-05 rev 3. |

Reproduced as the tests expect: WAL-01 (BACK during the first PBKDF2),
PWR-04 (cells failing at 1 MB of a wipe: "BATTERY TOO LOW AT 1 MB"; during
INITIALIZE CARD: "INITIALIZE FAILED / BATTERY TOO LOW AT SECTOR 282", the old
marker and vault left whole), MS-10 (receive 2 and change 1 found, native,
nested and testnet, a single sig address refused), MS-12 (a 4 of 7
sortedmulti and a 2 of 3 unsorted multi(), both receive addresses equal to
an independent Python derivation, `dryrun/ms12_gen.py`; the 4 of 7 saved to
the vault in two sectors, loaded back with the same address, deleted with
both sectors freed), NET-04 (every script type on testnet, mainnet addresses
refused), NET-08, TOOL-06 (ten characters deleted in 1.6 s: one, then one
every 120 ms after 500 ms), OPS-04 for 24 words (NOT of the abandon seed is
"zoo" x23 "vote"). Not done: QR-06 (two BBQr series in one scan), and the
decode half of OPS-05 for 24 words.

After this pass the owner chose to change the tests and the requirements for
G1 and G2 (WAL-10 rev 3, WAL-14 rev 2, MS-07 rev 9, SR-WAL-001, SR-WAL-008,
new SR-WAL-011): the PBKDF2 of a new passphrase and the derivations of a
config switch are not cancellable. A descriptor switch with BACK held through
its derivation was run too: the review opens (`dryrun/ms7_switch.txt`).

## Third pass: the changes of the day, attacked

On the share ID kept in the SD slots and the seed warning of the vault, both
added after the first pass.

| # | Kind | What |
|---|---|---|
| H1 | **Regression of the share ID change, fixed** | After ERASE SECTOR, moving the cursor redrew the list and cut "ERASE SUCCESS" to "E SUCCESS": the new code cleared four characters beside every empty slot. That clearing is gone (a result text already clears the row); `print_slot_share_id()` now clears its own row before it draws "ID n", so a share just written shows "WRITE SUCCESS" and, once the list is drawn again, "ID n" alone. SD-03 rev 4. It was in commit `e0faca7`. |
| H2 | Gap in the vault warning, fixed | A NOTE with the title "abandon" and the other eleven words as its text gave a QR of twelve valid words with no warning, since only the text was tested. The whole of what the QR holds is tested too. VLT-03 rev 2. |

Crossed cases of the share ID, all as they should be (`dryrun/x_*.txt`): a
slot whose ID byte is damaged shows no ID and takes the one chosen by hand; a
share of older firmware loaded as ID 1 and then the same share with its ID is
"ID REPEATED"; an encrypted share opened with the wrong key says NOT
DECRYPTED, BACK returns to the list and the merge goes on; a share slot
overwritten with a plain seed loses its ID (byte 0 on the card); an erased
slot loses its label.

The scanner fuzz was run again on this build (245 reads, nothing new), and
the monkey from three more starting points (MERGE > FROM SD on the card with
IDs and on the old style card, and a split in progress).

**H3, a stack overrun, found by the monkey in this pass and fixed.** Two runs
(seeds 25 and 201 from the split starting point) stopped on a trap of the
undefined behaviour build: `draw_shared_entropy_building()`, called when the
coin or dice screen opens, printed a word value of -1 as the unsigned number
4294967295, ten digits and a terminator into `dec_str[6]`. The debugger shows
why: the size menu draws the screen before it clears the bit counter, the
counter still held 253 or more from an earlier 24 word flow (it is shared by
coins, dice, cards, the stopwatch and the dice string, and nothing clears it
on the way to the main menu), the seed size was 12 words, and
`read_11bit_value()` answers -1 for a word past the seed. On the device that
is five bytes written past a buffer on the stack. It was there before today's
changes. Whether the stale words are drawn depends on what the screen drew
last (its static state), so three short manual paths tried did not show it;
the recorded script `dryrun/h3_monkey_25_9.txt` stops on it before the fix
and runs to its end after (checked on 2026-12-13: the menus changed since, so
today it no longer reaches that point). Fix: the counter is cleared before the screen is
drawn, and a word past the seed size is skipped. Device test NEW-13.

Monkey of this pass: 34 runs (seeds 20 to 25 from the three new starting
points, 200 and 201 with a held key from eight). Two stopped on H3, eleven
ended in UPDATE FIRMWARE, the rest ran their 3,000 keys.

## Fourth pass: host benches, catalogue texts and values

Every host bench was run on the build `441f8739...ab6cee`: opsec, psbt
(hostile PSBTs and the switch simulation), backup, recovery, words, entropy,
bbqr, bootfiles, kdf, ur_anim, derive, eff, kef, sdfiles, settings, vault,
lms (`test_lms.js`, and `verify_lms.py` on the RFC vector and on both
signatures published in `signatures/`), the QA check of the specifications,
and the bootloader benches (`test_boot_lms`, `test_pff`, `test_hex_flash` on
this app hex, `test_boot_sha` equal to `sha256sum`). All pass.

`dryrun/catalogue_texts.py` looks for every upper case text the catalogue
quotes among the string literals of the app and the bootloader (a part split
at " / " or "...", numbers left out). One was not there: BOOT-16 expected no
"SETTING FAILED", a text the firmware never shows; the failure screen says
"SETTING NOT SAVED / FLASH WRITE FAILED" and the success "SETTING SAVED".
BOOT-16 rev 3. The other hits were texts built from pieces or split over two
lines, and the texts of the signing page, which are there.

`dryrun/verify_ms.py` derives, with public BIP32 derivation in Python from
the descriptor files of `test/psbt`, the receive and change addresses 0 to
30 of the native, nested and testnet multisig wallets and the account keys
of the abandon seed: every multisig value of MS-01, MS-03, MS-04, MS-05,
MS-10, MS-11, NET-06 and SD-06 is right. The two addresses of TOOL-10 (24
words taproot, and a passphrase on testnet) are right too, and the P2WSH
address TOOL-11 scans is a valid bech32 address, as its refusal needs.

## Fifth pass: buffer copies and the stack, by analysis

On 2026-12-09, on the build `bfa88e67...0746` (the unreachable "SWITCH
CANCELLED" code removed the same day at the owner's request: the derivations
of a config switch are not cancellable, -208 B).

**Copies.** Every firmware source was compiled with GCC's static analyzer
(`-fanalyzer`) and the strictest overflow warnings (`-Wstringop-overflow=4`,
`-Wformat-overflow=2`, `-Wformat-truncation=2`, `-Warray-bounds=2`). Nine
warnings, read one by one, none a defect: `stack_paint()` writes below the
frame on purpose; `multi_sources[n]` is guarded and the count is never
negative; the title of `sel_sd_block_screen_generic()` is initialized; the
card deck count printed in `print_card_encoding_screen()` is at most 24, two
digits in a 4 byte buffer; `map_check()` reads again entries it has already
read, so the key length it compares is always set. The copies with a length
that comes from outside (the file name of a card, the vault title and text,
the KEF text, the scanned descriptor, the EFF password) were read by hand:
each has its bound before the copy.

**Stack.** `dryrun/stack_paths.py` adds up the frame sizes XC32 gives
(`-fcallgraph-info=su`, the project's options) along the call graph, with
the progress callbacks the graph cannot see added by hand. The deepest path
is 6,048 B of the 8,248 B stack: VAULT > MULTISIG DESCRIPTOR > FROM QR, the
animated UR scan and the fountain decoder (`scan_ur_message()` alone takes
1,560 B, `get_fountain_parts()` 1,488 B). Next come the PSBT review with a
multisig descriptor (5,872 B), IMPORT DESCRIPTOR from QR (5,848 B) and a PSBT
from an animated QR (5,672 B); every PBKDF2 path stays under 4,800 B. The
UART interrupt of the scanner adds its own frames during a scan, a few
hundred bytes. No recursion. About a quarter of the stack is left in the
worst case; device test SEC-02 (STACK PEAK after the heaviest flows) should
include a vault descriptor read by an animated QR and a multisig PSBT review.

## Sixth pass: requirements against tests

On 2026-12-11, `test/qa/trace.py` (new) crossed the 176 requirements in force
of the SRS with the 183 tests of the catalogue. Before: 66 requirements
validated by test were named by no test (all of them had one that covers them
at least in part, it just did not say so) and no test named a requirement that
does not exist. After a Requirements line was added to 123 tests: every requirement
validated by test is named by one; 16 are validated by analysis, review or
inspection. What reading them against each other found:

- **K1, owner to decide.** SR-WAL-005 asks for the fingerprint on the address
  screen: single sig shows only the index and the account (multisig does show
  the fingerprints of its cosigners).
- **K2, fixed in the SRS.** SR-WAL-010 said a config change is applied only
  with SAVE in CONFIG; since 2026-12-02 the SWITCH WALLET CONFIG question
  changes it too, with SET.
- **K3, fixed in the catalogue.** NEW-11 (a wrong word returns to the word
  list), BAK-01 (the SeedQR warning is once per session, not per power-on),
  TOOL-03 (the digits come from the timer, they are not rolled), SET-02 (says
  now that the other settings keep their value), HOST-05 (runs trace.py too).
- **K4, requirements no device test covers whole, owner to decide** (a fault
  that cannot be made on a normal unit; validation by review would fit them):
  SR-BL-003 (the file read differently while it is written, "FILE CHANGED"),
  SR-BL-007 (the bootloader refusing to start with the flash not locked) and
  SR-QR-004 (a scanner byte with a link error). SR-SET-003, a setting that
  cannot be written, was run here in the simulator
  (`dryrun/setting_failed.txt`): "SETTING NOT SAVED / FLASH WRITE FAILED", and
  the setting keeps its old value.
- **K5, owner to decide.** Nine tests check something no requirement asks for:
  SET-07 (the SETTINGS lists), TOOL-05 (RESOURCES), MS-02 and MS-09 (ADDRESSES
  without a descriptor, a descriptor that becomes inactive), VLT-03 (the red
  warning before the QR of a vault note that is a seed), UI-06 (help line),
  COMP-01, 02 and 06 (Cove, Specter, BlueWallet).

Every upper case text the SRS quotes was looked for in the firmware: all are
there.

The owner decided the same day: K1, the fingerprint is now on the single sig
address screen (device test WAL-02); K4, those three requirements are
validated by review; K5, left as it is.

## Seventh pass: requirements against the benches of the PC

On 2026-12-11. The 86 requirements verified by test were looked for in the
benches of the PC and the scripts of the simulator; each bench now names the
ones it checks ("Requirements (SRS)"), and `test/qa/trace.py` fails when one
has none. What had no test, or only part of one, got it:

- `test/bootflow/` (new): the update flow of the bootloader, its own sources
  over a mock flash and card: the hash and the signature shown before the
  question, the refusals without touching the flash, a file that changes while
  it is written ("FILE CHANGED"), a power cut at 312 of its 34,279 flash
  operations (never a half written application), the protection that does not
  take. 680 checks; four faults put in `main.c` on purpose were all found.
- `test/qr/` (new): the capacity of every QR version and level against the
  table of the standard, and the smallest version for every length.
- `test/repro/build_twice.sh` (new): both builds, twice, in two folders.
- `test/vault/`: a header half written by a power cut is never valid.
- Simulator, 10 scripts: words by QR in any case and KEF version 15, K over N,
  a scanner line with errors (`scan bad`), descriptors refused, the warnings
  page, a card changed before a file or a vault is written, long texts and
  seeds in QR FROM TEXT, a setting that cannot be saved, and a seed from mixed
  coins worked out in Python.

Two findings:
- **L1, fixed.** A code lost to a line error said "QR TOO LONG" in LOAD, SCAN
  ADDRESS and SEED RECOVERY; now "QR TOO LONG OR DATA LOST", as QR READER.
- **L2, accepted by the owner.** SR-REL-001 says a power cut never leaves a slot
  read as valid with other content. An unencrypted slot has a one byte
  checksum: if a card ever left a sector half new and half old, 1 time in
  about 256 it would read as a seed that is neither (in a simulation of 20,000
  mixed slots, 70). Cards write a sector whole, and the save is read back, so
  it takes a power cut on a card that does not. KEF slots and the vault are
  safe (tag and CRC-32). The owner keeps the checksum, for compatibility with
  older firmware; unencrypted saving is off from the factory. SR-REL-001 says so.

## Eighth pass: the device's own binary, and what no test runs

On 2026-12-11.

**The binary of XC32.** Every other bench runs the firmware built by the
compiler of the PC. `test/mplab/run_binary.py` (new) loads the application as
XC32 v6.00 built it (`-Os`, link time optimization, `fdabfbad...4ed3`) in the
MPLAB X simulator of the microcontroller and calls its functions. Patched out
are only the LCD, the delays, the wait for a key (always OK) and the menu
after signing. Eleven checks, all right: SHA-256, HMAC-SHA512, AES-256-GCM
with a wrong key refused, the keys of the abandon seed with its vault key,
and transactions native, nested, legacy and taproot signed byte for byte as
the independent Python signer, nested multisig as the firmware on the PC, and
one without its previous transaction left unsigned. In the binary the calls
that wipe secrets are still there, and the four routines of key arithmetic
read (`bn_inverse()`, `bn_mod()`, `bn_cmov()`, `bn_cnegate()`) have no jump
that depends on a value. It takes about 40 minutes. It opens ports 9003 and
9004 of the PC, so Windows asks about "Azul Zulu", the Java of MPLAB X: it
can be refused.

**Coverage.** `test/coverage/coverage.py` (new): the simulator battery and the
benches run 13,059 of the 15,019 lines that are in the device's binary, 86.9 %;
main.c 79.9 % (1,650 lines left), the signing, PSBT, descriptor, vault and KEF
files 95 to 99 %. `report.py` lists what is left by function. Decisions
(SR-QUA-002) are not measured yet, and a line that runs is not always checked.
Left to test first: multisig SCAN ADDRESS and descriptors in the vault by QR
or in two parts, the multisig page and the key owner texts of the review,
PSBTs in base64 from a card, XOR from the SD card, the BIP85 child of the
wallet, deleting dice and cards, and card and scanner failures.

## Ninth pass: secrets left in RAM, the bootloader binary, the critical gaps

On 2026-12-11.

**Secrets in RAM.** A new script command of the simulator, `ram PATH`, writes
the variables and the live stack of the firmware to a file, and
`test/sim/check_ram.py` (new) looks in it for everything the seed gives (see
HOST-07). `test/sim/ram_flows.py` (new) runs about 40 flows, each left with
BACK, WIPE or OK: every secret is found while the flow runs (the search
works) and must be gone once the main menu is back. Three findings, fixed:

- M1: the name of the last PSBT file stayed after UNLOAD
  (`psbt_source_name`): only privacy, it can name the payment. Wiped in
  `session_wipe()`.
- M2: the last word typed and its preview stayed in `word` / `result` of
  `main()` (`clear_string()` zeroes only the first character). `main()`
  never returns, so `stack_wipe()` never reaches its frame: both are now
  wiped by `secrets_wipe()`.
- M3, the important one: CREATE > DICE STRING HASH left the whole entropy of
  the new seed (`hash`) and the SHA-256 state of the dice text (`ctx`) in
  `main()` after UNLOAD, until power off (SR-SEC-002). Both are wiped once
  the entropy is copied.

With link time optimization other functions end up inside `main()`, with
their locals in its frame. `test/sim/dryrun/inlined.py` (new) lists them from
the debug data of the device's binary: `process_bip85_derivation()` (the
mnemonic, the BIP39 seed and the root key, all wiped by it), PSBT file names,
the account file text; nothing else secret. On the device's binary,
`test/mplab/run_binary.py ram` (new mode) signs two transactions, loads the
"ozone" seed with a passphrase and unloads it, and searches all 32 KB at each
step: 0 secrets after the transactions, 11 with the seed loaded (where they
belong: vault key, passphrase, root, coin and account keys, entropy), 0 after
unloading. The fixes cost 60 bytes of flash and 8 of RAM.

**The bootloader binary.** `test/mplab/run_boot.py` (new): the bootloader as
XC32 v6.00 built it (`90b47201...df54`), in the MPLAB X simulator. Its own
SHA-256 is right (one block, 1,452 bytes, three calls), and with it and the
public key in the binary, the algorithm of `boot_lms.c` accepts the release
signature of `signatures/001_...` and refuses it with a bit changed. Two
things the simulator cannot judge:

- `boot_lms_verify()` as compiled refuses every signature there. Traced to the
  simulator: the compiled code copies each chain value with unaligned stores
  (SWL / SWR), every instruction of the copy is right, and a 32 byte copy of
  that kind loses 14 bytes in the simulator (`run_boot.py` checks it each
  run). The same function is what verified signatures on the device with the
  previous build; the new build is checked by device test BOOT-03, still to
  run on it.
- The flash writer: the simulator never ends an erase of the program flash
  (`hexflash_begin()` stays in its first page). It stays covered by
  `test/bootflow` (mock flash, power cuts) and the BOOT device tests.

A lost byte in the simulator can only make a check fail, never pass, so the
passes of `run_binary.py` stand.

**Critical code no test ran.** New simulator scripts: `ms_big.txt`,
`ms_big_load.txt`, `ms_big_del.txt` (a 4 of 7 descriptor from `ms_big.py`,
its receive 0 worked out in Python, imported from a card, saved to the vault
in two records, loaded from there in single sig mode with the switch, deleted;
`check_vault.py` opens the vault before and after), `scan_ms.txt` (multisig
SCAN ADDRESS: change 0, and receive 25 only after +20, both derived by
`dryrun/verify_ms.py` from the xpubs of the file), `sign_b64.txt` (a PSBT as
base64 text on a card, signed and saved: byte for byte the Python signer's),
`bip85_wallet.txt` (WALLET > DERIVE > BIP85 CHILD SEED; `check_bip85.py`
turns the words on screen back into entropy and compares it with the BIP85
entropy worked out in Python, ac98dac5...b9ad) and `xor_sd.txt` (SEED WORD
XOR with one seed from the card). All gave the expected result; no firmware
change.

## Tenth pass: SD card and scanner failures, the last critical gaps

On 2026-12-11.

**SD card failures.** The simulator's card can now fail on request:
`card fail KIND,N[,M]` makes the Nth read or write from then on (and the M
after it) go wrong: `read` (a data error token), `write` (the card answers
write error and keeps the old data), `garble` (it answers accepted but stores
the block with its first byte changed: only a read back finds it), `pull`
(taken out as the block arrives); `card back` puts it back. `test/sim/sd_faults.py`
(new, about two hours) runs every operation that uses the card with each kind
at N = 1, 2... and again with ten failures in a row: seed slot (empty and in
use), KEF slot, vault note, vault open, slot list, slot load, PSBT file list,
load and save, INITIALIZE CARD, WIPE ALL CARD. It checks the screen (said
done, or said why in red, never silent or hung) and the card image (decoded
independently: slot checksum and entropy, `check_kef.py`, `check_vault.py`,
`fat_card` and `check_signed.py`, the marker and vault header, all 0xAA).
636 cases; what it found:

- S1, the important one: a write of the vault header that the card stored
  wrong was found by the read back ("SD WRITE ERROR"), but the header was
  left damaged, so the vault, every entry of it, no longer opened.
  `store_header()` in `vault.c` now writes it again, up to three times, from a
  copy of its used 226 bytes; one bad write is now recovered and the entry
  saved. A card that spoils every write cannot be helped, and says so.
- S2: the slot lists (LOAD and the other FROM SD) stopped at a slot that could
  not be read and showed the rest as empty, with no reason.
  `print_SD_preview()` now tries again and otherwise says red "READ ERROR" on
  that row.
- S3: choosing a slot to write when the marker could not be read said "CARD
  NOT INIT" (the card may be initialized); now "READ ERROR" (BAK-02 rev 4).
- Kept as it is (decided by the user): WIPE ALL CARD does not read back what
  it writes, so a card that accepts a write and stores something else still
  ends in "WIPE FINISHED" (it already says that the flash may keep old
  copies). Reading every sector back would double its time.
- Not a fault: a PSBT file left half written when the card is taken out is
  named "BAD FILE LEFT ON CARD" (it cannot be deleted without the card).

**Scanner failures.** `test/sim/scan_faults.py` (new) puts "scan off" (no
answer) and "scan bad" (a byte of every code with a parity error) in front of
eleven screens that read a code (QR READER, SCAN ADDRESS single sig and
multisig, KEF, words as text, passphrase, descriptor, UR and BBQr PSBT,
SEED RECOVERY, the editor's INSERT FROM QR): never a code taken, never hung,
BACK always leaves. The words of the refusals vary ("NO QR DETECTED",
"QR TOO LONG OR DATA LOST", "SCANNER SETUP FAILED", "UART BUFFER FULL" for a
line error during the animated scan).

**Critical gaps.** `ms_pages.txt` (the input page of a multisig PSBT with the
2-OF-3 script and the cosigner fingerprints, ours green and verified, and
DETAILS), `review_ms.txt` (REVIEW PSBT of it with no seed: "FP 73C5DA0A NOT
CHECKED" and "NO SEED: KEYS NOT CHECKED" in yellow), `dice_del.txt` (three
raw dice rolls deleted by holding BACK: 66 bits back to 60, the seed that of
NEW-03) and `cards_del.txt` (two cards deleted with DEL: 60 bits back to 50,
the abandon seed). The comment of `dice.txt` named the wrong seed ("abandon"
x10 "ability" "able"); the screen, and NEW-03, give "abandon" x11 "actual".

The firmware changes cost 116 bytes of flash and no RAM.

## Eleventh pass: the final binary, mutated inputs, the manual, decisions

On 2026-12-11, on `2a3d06ab...a56b` (214,270 B).

**The final binary.** `test/repro/build_twice.sh`: the same hex from two
folders. `test/mplab/run_binary.py`: the eleven checks pass on it (stack used
by the harness 4,464 B), and `run_binary.py ram`: 0 secrets after two
transactions, 11 with the ozone seed and passphrase loaded, 0 after
unloading it.

**Mutated inputs.** Each input is placed so that its last byte is the last
one before a page with no access (a read past its end stops the program;
the positive control does), and the code is built with the undefined
behaviour checks as traps (`-fsanitize=undefined,bounds`; there is no
AddressSanitizer for this MinGW). `test/fuzz/fuzz_parsers.c` (new) mutates
the seeds of each reader of outside data (bits, bytes, lengths, cuts, bytes put
in or taken out, pieces repeated or taken from another seed) and checks the
same answer twice and a result that holds together: multisig descriptors as
text and Coldcard file (and, when one is taken, its vault copy and its UR
CBOR read back to the same policy), descriptor CBOR, the packed vault copy,
KEF envelopes (base43, the envelope, a wrong key never opens), BBQr parts,
single part UR, base64 PSBT files, SEED RECOVERY addresses: 4,000,000 inputs,
no problem. `test_malicious.c --fuzz N SEED FILES` (built with `-DFUZZ_GUARD`)
mutates the 160 PSBTs of `test/psbt` and the corpus and runs each through
`psbt_parse()` and `psbt_plan_signing()` in the eleven wallet modes, twice,
and checks that whatever it would sign adds up (outputs = send + change,
inputs - outputs = fee): 100,000 mutated PSBTs, 308,605 runs that parsed,
12,990 that would sign, no problem. `test/fuzz/build_test.bat` runs both.

**The manual.** The full user manual is not published:
RESOURCES > USER MANUAL shows https://www.seedmate.net/lynx_um.html, and the
quick guide www.seedmate.net/start.html; both answer 404 (pending list). The
other links of RESOURCES work. Every screen text the quick guide quotes is
in the firmware; one path was out of date (UNENCRYPTED SD SAVE is under
SETTINGS > SEED SETTINGS now), corrected.

**Decisions.** `test/coverage/coverage.py` now also counts the outcomes of
every decision (each way out of an if, loop or switch, as gcc counts them)
in the code of the device, taken by any test of the PC: 7,807 of 11,014,
70.9 % (lines 13,291 of 15,038, 88.4 %). main.c 65.7 %, psbt.c 74.3 %,
psbt_sign.c 71.8 %, descriptor.c 72.9 %, vault.c 79.8 %, kef.c 90.5 %,
the AES-GCM 61.8 %, bip32.c 56.7 % (vendored code, much of it for curves
and modes the firmware does not use). SR-QUA-002 asks for 100 % or an
analysis of what is not run: far from it, the next work of the quality
programme.

## Twelfth pass: the stack again, power cuts, the screen rules

On 2026-12-12.

**Stack.** `dryrun/stack_paths.py` on the call graph of the build with no
heap: the deepest path is still 7,176 B (reviewing a multisig PSBT with its
descriptor), of the 8,752 B stack, 82 %, under the 7/8 that turns STACK PEAK
yellow (7,658 B). The path through the vault header write (`store_header()`,
272 B frame with its copy of the header) is 3,344 B.

**Power cuts.** `card fail cut,N` cuts the power as the Nth write arrives
(nothing of it written) and `card fail torn,N` half way (the first 256 bytes
new, the rest old); the run ends and the card image is written as left.
`test/sim/power_cuts.py` (new) does it at every write of: a seed to an empty
slot, a seed over another, a KEF slot, a vault note, a vault entry deleted,
a descriptor in two vault records, INITIALIZE CARD (at the first writes and
around the vault header and the marker) and a signed PSBT file; then powers on
with that card and opens what was written. All right but one thing:

- Seed slots: empty, the old seed or the new one; a torn slot reads as the
  new seed or as empty, never as another. KEF slots: either opened by the
  reference to the seed or not an encrypted slot. INITIALIZE: no marker, or
  the marker and an empty vault (the marker is written last). A PSBT file
  cut short is left with 0 bytes and refused when loaded.
- The vault, when the power fails half way through writing its header
  (sector 501): the header no longer reads, so the firmware shows "VAULT MAP
  DAMAGED / NOTHING IS WRITTEN / INITIALIZE THE CARD" and none of the entries
  opens, although their records are still on the card. A cut before or after
  that write leaves the state before or after, as it should. The advice
  INITIALIZE THE CARD would also erase the seeds kept on that card. For the
  user: keep a second copy of the header (sectors 200..500 are free), and
  change the advice.

**Screen rules.** `test/sim/screen_rules.py` (new) checks every reference
screenshot: only the colours of rule 7, nothing inside the button grid but
its lines and labels, titles light grey (or red / green) and centred.

- Nothing is drawn inside the button grid on any of the 556 screens.
- `ST7735_GREY` (0x7BEF) on 30 screens (READ ONLY of slot 1, the disabled
  letters of the word entry, WAITING FOR INPUT, the grid of the QR zoom, the
  grey OK of STRING HASH) where rule 7 gives dark grey 0x8410: now
  `ST7735_DARKGREY` (`screens.h`), no flash change.
- For the user: magenta marks the bits of the last roll, coin or card on the
  entropy screens (7 screens); it is not one of the colours of rule 7.
- For the user: 60 screens have no light grey title on the top line: the
  word lists (they start with "1 abandon" to fit 12 words), the text editor,
  and "READY TO SCAN" in cyan on the top line of the seed QR scan.

After the user's decisions of 2026-12-12: the vault header has a copy in
sector 500, written first on every change and read when the header is not
valid; `power_cuts.py` then passes all 54 cases, the screen of a vault with
both copies bad no longer advises INITIALIZE THE CARD (it says INITIALIZE
ERASES SEEDS), and magenta joins the palette of rule 7 (the bits of the last
entropy input). The battery passes; `build_sim.bat` now blanks sectors 500
and 501 for its card "initialized before the vault".

## Thirteenth pass: decision coverage and MISRA

On 2026-12-12. Decision coverage now counts the fuzz benches and an analysis
file (`test/coverage/justified.txt`) for the outcomes that cannot or need not
be taken; new tests in the benches of psbt, signing, descriptors, KEF and the
vault, and two simulator scripts: `ms_account.txt` (a descriptor with our key
at account 1: the switch is offered, also while another descriptor is loaded,
since the account is not set by a descriptor; saving it to the vault is
refused SWITCH TO ACCOUNT 1) and `sign_tap_all.txt` (taproot inputs that ask
for SIGHASH_ALL, never signed before in any test: 65 byte signatures that an
independent BIP340 / BIP341 check in Python verifies). 74.0 % of the outcomes
taken or justified (70.9 % taken before), the critical files from 89.8 % to
99.5 %; details in the pending list. No fault found by these tests.

MISRA C:2012: first run with cppcheck's addon, 7,016 findings in the
project's own code, `docs/misra.md`. One fixed: an array sized by its input
on the stack (`b58enc()`, rule 18.8).

## Fourteenth pass: texts that do not fit

On 2026-12-12. `test/ui/text_fit.py` (new, in the battery) reads the sources
for every text drawn at a literal place and checks that it fits: the screen
width, the button grid, titles, grid labels and help lines, and for texts with
numbers the digits they may take. Three found and fixed: the firmware version
on SETTINGS touched the left line of the button grid (one pixel of the last
character, on every SETTINGS screen: now from x 1); "PAGE n/m" of the PSBT
viewer would reach into the grid with 100 pages or more; "BATTERY TOO LOW AT
n MB" of WIPE ALL CARD would not fit with a card of 10 GB or more (now two
lines). The ten SETTINGS references changed only in the version lines.

## Fifteenth pass: AUTO UNLOAD everywhere, the long benches again

On 2026-12-13, on firmware 88346282 (no firmware change in this pass).
`test/sim/idle_sweep.py` (new, HOST-07 rev 2) runs each of the 41 flows of
`ram_flows.py` up to each of its keys, then ten minutes and a second without
a key, so the factory AUTO UNLOAD fires there through its `longjmp()`, and
writes the RAM: 1,536 points, at every one the AUTO UNLOAD screen (or the
main menu or start screen, where it does not run) and no secret of the flow
left (`check_ram.py clean`); with a wait of 5 s instead, the same search
finds 12 secrets, so it would see them. The long benches on the same
firmware: `build_twice.sh` (the same app and bootloader hex as published,
no heap, stack 8,752 B), `power_cuts.py` (every case), `sd_faults.py` (654
cases) and `run_binary.py` with `ram` on the MPLAB X simulator (the seven
transactions byte for byte, stack 4,736 B, 0 secrets after unloading, 11
with the ozone seed and passphrase loaded, 0 after): all pass.

## Sixteenth pass: power cuts in the flash of the MCU, the texts of the catalogue

On 2026-12-13, asked by the user. `test_settings.c` now cuts the write and the
erase of the settings page at single bits. Two findings: a record programmed
in part could be taken for one of an older firmware, with a KEF count nobody
chose, and a cut erase of the full page could bring back an older record. The
data sheet (DS60001387D, section 5.0) showed a worse one: reading a
double-word with more errors than the ECC corrects raises a bus error
exception, and both exception handlers were endless loops, so a page left like
that would have stopped the device at every start. Three pages are read at
every start: the settings, the page of the app's reset block (the first an
update erases and the last it writes) and the state page of the bootloader.

Fixed: such a page is erased and the device restarts, with the factory
settings and the notice "SETTINGS RESET", with no application (the update is
offered) or with no record (unofficial). A page that stays unreadable is told
and not erased without end. The bootloader now reads the whole page of the
reset block, so an erase cut after its first bytes survived no longer passes
for an application.

Benches: 1,121,008 cut writes and 20,000 cut erases of the settings page;
4,889 power cuts of the update flow that leave unreadable double-words (2,408
pages erased by the exception, always the old application whole, the new one
whole or none). These are models: the exception has not been seen on the chip,
which is what device tests SET-08 and BOOT-24 are for. (2026-12-27: seen on the
chip with the lab file of BOOT-24, and the bootloader recovered.)

`catalogue_texts.py` (it skipped the B85 tests, the texts of several lines and
the signing page: fixed) left one real difference: B85-01 and SR-B85-005 want
the fingerprint on BIP85 CHILD SEED of the main menu, which did not show it.
It does now.

## Seventeenth pass: random keys with the hardware failing under them

On 2026-12-13, asked by the user. `test/sim/monkey_faults.py` (new, HOST-13)
starts from the middle of the flows of `ram_flows.py` and presses up to 600
random keys on the undefined behaviour build while the card fails, is pulled
or changed, the scanner is cut off, damages bytes or shows a code, and the
cells go low. Then the hardware works again and nobody touches the device.

First run, 90 minutes on firmware e7bfe1bf: 4,024 runs, 1,284,375 keys, no
trap and no secret left. One defect, in five of the runs (the first, seed
1029): when the setup of the scanner fails, `scan_ur_message()` triggers it
again and again, and the ACK of each trigger restarted the AUTO UNLOAD time,
so with a scanner that answered again a loaded seed stayed on SCANNING PSBT
or SCANNING DESCRIPTOR for ever. Only bytes of a code count now (+4 B);
`idle_scan.txt` keeps the case. Another 230 runs of that session stopped
because `build_sim.bat` was making their card images again at the same time;
all of them, and the five, were repeated on the fixed firmware and pass.

Second run, 50 minutes on the fixed firmware (e2c4aec9): 2,070 runs,
661,937 keys. Two stopped (seeds 10565 and 11027), a fault of the simulator
and not of the firmware: a smaller card put in while WIPE ALL CARD wrote a
block was written past its end. The simulated card now behaves as a real one:
put in, it does not answer until a CMD0 starts it. With that, the simulator
battery passes, the two seeds pass, and 25 minutes more (1,062 runs, 346,985
keys) pass whole.

The bench sees what it should: on a copy where AUTO UNLOAD does not wipe, and
on one that waits without end for the card, it fails within two minutes. The
overrun of the third pass (H3), put back, was not found in one minute: random
keys rarely line it up, so a clean run is evidence, not proof.

Long benches on e2c4aec9: `build_twice.sh` (same hex twice), `run_binary.py`
(eleven checks, stack 4,736 B) and its `ram` (0 secrets after unloading) pass.

## Eighteenth pass: the decisions of main.c no test took

On 2026-12-14, asked by the user. The 66 % of the outcomes of `main.c` was
too low a figure: `coverage.py` did not count `ram_flows.py`,
`scan_faults.py` or the random keys. With them it was 83 %, and about 500 of
8,222 lines never ran. 31 new scripts run most of them: the confirmation and
review pages of unusual PSBTs (`review_psbts.py`), SCAN ADDRESS in every
script type, UR codes refused by name or read as a single part
(`ur_codes.py`), a scanner that fails in the middle of a scan, files that
must be refused, a descriptor from the vault, the rows of BIP85 PASSWORD,
OPSEC flows fed from a slot or the keyboard, SEED RECOVERY stopped. Results
are compared with Python where there is a value: passwords, XOR, shift,
addresses, the signed PSBT. The simulator has standard capacity cards too
(2 GB or less), which no bench had: the firmware writes and reads them right.

Two defects, both of text. From 1,000 BTC on, an amount and its label took one
character more than the line, so the last letter of BTC fell on the line under
it (the figures were whole): the decimals are not grouped from there on. And
SEED RECOVERY said "CORRECT YOUR BACKUP" when the words typed were the right
ones.

Now: main.c 96.7 % of the lines, 86.8 % of the outcomes and 87.4 % with the
justified ones; the whole firmware 96.8 %, 85.7 % and 86.5 %. What is left in
main.c is mostly parts of && and || conditions, card errors that
`sd_faults.py` makes (counted only with `coverage.py --long`, not run this
time) and stops for faults.

Then the bar of the QR scan: every progress bar starts white and fills in
green, but after UR CHECKSUM FAILED this one was emptied in black. White now
(firmware e695a1ce, only that colour: the battery, the PSBT bench and
`build_twice.sh` pass again, the binary was not run again on MPLAB X).

Firmware e9956dd1: the battery (142 scripts, 685 screenshots), the benches
that take code from main.c, `build_twice.sh`, `run_binary.py` (eleven checks)
and its `ram` pass.

## Nineteenth pass: animated QR codes read with losses

On 2026-12-14, asked by the user, on firmware e695a1ce (no change). Until now
the simulated scanner read every frame, and only pure parts. `ur_lib.py` is a
UR encoder with its fountain code written from the specification: the
generator, the fragments of 30 parts and 20 whole parts are those published
in the tests of bc-ur (two lists written from memory first were wrong and the
encoder right; the published ones are used). The scanner can now miss a share
of the frames of an animation and read another share wrong (`scan lossy`).

`lossy_scans.py` (HOST-14): 7,000 scans of four PSBTs, UR of 2 to 35 parts
joined at any point and BBQr, 100 to 400 ms a frame, up to 60 % missed and
20 % wrong: all end with the same review as without losses, none with parts
that are not enough. `scan_lossy.txt` signs a PSBT scanned so and gives the
signature of the Python signer.

What it showed: joined after the pure parts, as when the wallet has been
showing the code for some seconds, the scan is slower than it need be. Only
8 mixed parts are kept, so the rest of what is read is lost until one of them
solves. At 200 ms a frame, without losses, median and longest of 100 scans:

| Parts | Now | Enough in theory |
|---|---|---|
| 10 | 3 s, 7 s | 3 s, 4 s |
| 20 | 9 s, 18 s | 5 s, 7 s |
| 34 | 20 s, 29 s | 8 s, 9 s |

With 30 % of the frames missed and 34 parts: 29 s and 48 s, against 11 s and
16 s. It is time, not a wrong result.

Fixed on 2026-12-15 at the user's request: `fountain.c` became Gaussian
elimination over GF(2), kept in reduced row echelon form in the same block
(row i of the part buffer holds a combination whose lowest part is i, with a
64 bit mask of its parts), so every frame that adds information is kept and
the scan bar shows the rank. +33 B flash, -64 B RAM (the part lengths and
flags went), and the frame being reduced is no longer on the stack. The same
scans, 40 of each:

| Parts | Before | Now |
|---|---|---|
| 10 | 3 s, 7 s | 2.6 s, 4.2 s |
| 20 | 9 s, 18 s | 4.8 s, 6.8 s |
| 34 | 20 s, 29 s | 7.6 s, 8.6 s |
| 34, 30 % missed | 29 s, 48 s | 10.6 s, 14.4 s |

`lossy_scans.py` now fails a scan that reads more than one part over those
that were enough (one more can arrive while the last is checked): 400 cases
read 3,153 parts where 3,149 were enough, 3,000 more 23,972 where 23,965
were. The reproducible build gives the same hex twice. The PSBT, UR animator, BBQr and
fuzz benches and the simulator battery pass unchanged.

## Twentieth pass: constant time on the device binary

2026-12-15, at the user's request; informative, since the side channels of
audit IND-H9 are closed (`docs/security-audit.md`, section 16). New mode
`python run_binary.py ct` (HOST-15): the functions that handle secrets in the
XC32 build, each called alone on the MPLAB X simulator with 16 secrets (small
and large values, a single bit, every bit, random ones), timed with the core
timer, and every result compared with Python (curve arithmetic, AES and GHASH
of `test/kef/gen_kef.py`, `hmac`).

| Operation | Core timer ticks | Spread |
|---|---|---|
| curve multiplication k.G | 15,766,717 | 0 |
| inverse modulo n | 902,656 | 0 |
| product modulo n | 1,994 | 1 |
| AES-256 key schedule | 209 | 0 |
| AES-256 block | 987 | 0 |
| GHASH multiplication | 684 to 2,002 | 1,318 |
| `consteq()`, 32 bytes | 283 | 1 |
| HMAC-SHA512, 32 byte key | 34,953 | 1 |

A spread of one tick is the core timer, which counts every second cycle: the
same pattern shows in every operation, whatever the secret. Only the GHASH
multiplication depends on its key H, as the audit found. The disassembly of
the binary has no divide instruction in the code that handles secrets (the
64 bit divisions of libgcc serve amounts and texts). Not covered: the
simulator counts instructions, so a hardware latency that depends on the
data would only show on a device.

The new decoder of the nineteenth pass had inlined
`fountain_scratch_buffer()`, which the harness called: it takes the part
buffer at `fountain_ram` now. With it the device binary of that decoder
(`074846f7...7b5346`) signs every transaction of `run_binary.py` byte for
byte (11 of 11) and `run_binary.py ram` finds no secret after unloading.

## Twenty-first pass: MISRA rules with a real risk

2026-12-15, at the user's request (the approach of 2026-12-12). The MISRA
C:2012 check again (7,017 findings), and the findings of the rules that can
hide a defect (10.x, 11.x, 13.x, 16.x, 17.7 and a few more) in `psbt.c`,
`psbt_sign.c`, `descriptor.c`, `vault.c`, `kef.c` and `fountain.c` read one by
one with their code: 456, no defect (record and table in `docs/misra.md`).
The closest: seven `scalar_multiply()` whose return is not read, which leave
the point unwritten for k = 0 or k >= n; every call is preceded by the check
that excludes both. Each reason is in `test/misra/reviewed.txt`, and
`run_misra.py` now fails on a finding of those rules there without one
(HOST-16). No firmware change.

## Random keys again (2026-12-22)

`dryrun/build_ub.sh` had not linked since the wrappers of the curve functions
came into `sim.c` (2026-12-18), so `monkey_faults.py` could not run; fixed.
Run on the changes of this day it reported eight bytes of a chain code, or
"abandon ", in seven of about 650 runs. Neither is in the firmware:

- The chain code was in stack slots that no function had written since the
  wipe. On the device `stack_wipe()` fills that part; the simulator filled only
  the block that stands for the stack, not the PC's own. `sim_stack_top()` now
  clears it there too, and nothing is found.
- "abandon " is the start of a file name of the card, `abandon high r.psbt`;
  `check_ram.py` leaves out that one word alone.

A copy of the firmware with one wipe taken out (`bip84_receive_node_cache`)
is still caught in the three runs tried.

## The failure benches on the last changes (2026-12-22)

Run on the application 5e874b53 (the CRC of the card, the wipe at a processor
exception, the new questions and warnings), all passed:

- `sd_faults.py`: 1,224 cases. New kinds: one wrong bit in a block read, in
  the address of a command and in a block written. Once, it changes nothing,
  since the CRC finds it and it is sent again; ten times in a row, the reason
  is on screen and the card holds what the screen says.
- `power_cuts.py`, every operation and every write. It has one card image for
  all its operations, so two runs at once spoil each other: one of the first
  runs stopped for that reason and the whole bench was run again alone.
- `monkey_faults.py`: 500 runs, 152,547 keys, with the same three wrong bits
  among the failures.
- `ram_flows.py` (44 flows) and `idle_sweep.py` (AUTO UNLOAD at 1,581 waiting
  points): no secret left.
- `run_binary.py` and `run_binary.py ram` on the device's binary: the same
  signatures as the Python signers, and nothing of the seed left at STACK
  OVERFLOW, FAULT DETECTED and DEVICE ERROR.

Not repeated on this build: the fuzz benches, `scan_faults.py`,
`lossy_scans.py`, the coverage and the mutation tests.

## FORMAT FILES CARD (2026-12-23)

Run on the application 7130020c, all passed: `build_sim.bat` (168 scripts, 812
screenshots, 20 of them new), `test/sdfiles/`, `run_binary.py` (with `ram` and
`ct`), `build_twice.sh`, and
`sd_faults.py format` and `power_cuts.py format`, both new. The rest of
`sd_faults.py` and `power_cuts.py`, `scan_faults.py`, `ram_flows.py`,
`idle_sweep.py` (1,581 points), `monkey_faults.py` (300 runs), the fuzz
benches and the other host benches ran earlier the same day on the same code but for the fix below, which
only touches `sd_files_format()`.

- Found by `sd_faults.py format`: a card that keeps another byte than the one
  sent, without saying so, was called formatted. Every block is now read back
  (+68 B), and the format says it failed.
- `run_binary.py` no longer fitted: its harness sat at 0x9D03A000, where the
  application now ends. Moved to 0x9D03A800, up to the settings page.

Not repeated: `lossy_scans.py`, the coverage, the mutation tests, and the
benches of the bootloader, whose binary did not change.

## CLONE SEED CARD (2026-12-25)

The function has its own bench, `test/sdclone/`, four scripts of the simulator
(`clone*.txt`, their copies compared with the originals by `check_clone.py`),
and an operation of `sd_faults.py` (322 cases) and of `power_cuts.py`.

- Found by `monkey_faults.py` (run 41136), in code of before: looking for files
  on a card of the first Seedmate, whose sector 0 is a seed slot, left that
  slot in the sector buffer of FatFs after the seed was unloaded (its entropy
  with the one byte XOR of the slots). `sd_files_unmount()` now wipes the
  volume and the file, a card that does not mount included, and
  `session_wipe()` calls it. New flow of `ram_flows.py`, "files of an old
  card", which found that wiping in `session_wipe()` alone was not enough.
- Found reading the code: after "NOT THE ORIGINAL CARD", an empty slot said the
  same again instead of "SD READ ERROR"; and a copy cancelled after another
  card was marked cannot say "NOTHING WAS WRITTEN": it says "NO SEEDS WERE
  WRITTEN".
- `run_binary.py`: its harness moved to 0x9D03B800, over the settings page,
  since the application now ends past 0x9D03A800.

Run on the application c04625a2, all passed:
`build_sim.bat` (172 scripts, 851 screenshots), `build_twice.sh`, `sd_faults.py
clone`, `power_cuts.py clone`, `ram_flows.py` (48 flows), `idle_sweep.py` on 11
flows (the three of the clone among them), 300 runs of `monkey_faults.py`,
`test/sdclone/`, `run_misra.py` and `run_binary.py` (with `ram` and `ct`).

Run on 3796262c, the same code but for the two messages above: every operation
of `sd_faults.py` (1,784 cases) and `power_cuts.py`, `scan_faults.py`,
`idle_sweep.py` on the other flows (1,657 waiting points in all), 600 runs of
`monkey_faults.py`, the fuzz benches (1,598,674 inputs), and the benches of the
backup tool, the PSBTs, the SD files and the EFF list.

The vault, KEF, word and entropy benches ran on an earlier build of the day;
what they test did not change after it.

Not repeated: `lossy_scans.py`, the coverage, the mutation tests, and the
benches of the bootloader, whose binary did not change.

## The first save with a card put in late (2026-12-25)

Found by the user on the device: started without a card, the first save to SD
said "SD READ ERROR" and the second one worked. The simulator had not shown
it because its card forgot what it got before CMD0. A card that was just put
in is in its native mode: it ignores a command with a wrong CRC, as the read
sent before the start was until 2026-12-22, but one with a right CRC that does
not belong to that state is an illegal command, which the answer to the next
CMD0 reports (0x05). `sd_init()` took it for a card that does not start. The
card of the simulator now does the same, and the fault came out at once;
`sd_init()` sends CMD0 up to ten times (`late_card.txt`, also with a card that
does not answer the first three).

Run on the application bfcdb39b, all passed: `build_sim.bat` (173 scripts, 854
screenshots; 20 of them, with values of the timer, taken again since a start
without a card lasts a little longer), `build_twice.sh`, every operation of
`sd_faults.py` (1,784 cases) and `power_cuts.py`, `ram_flows.py`, 300 runs of
`monkey_faults.py`, `run_binary.py` (with `ram`), `run_misra.py` and
`test/opsec/`. Not repeated: `run_binary.py ct`, `idle_sweep.py`,
`scan_faults.py`, the fuzz benches, and those left out above.

After those runs only two texts changed: "LYNX" beside the version of the start
screen and the note of CARD CLONED removed (application caa966f2). Run again on
it: `build_sim.bat` (8 screenshots taken again), `build_twice.sh`,
`run_misra.py`, `screen_rules.py`, `test/opsec/`, `test/words/` and
`test/entropy/`.
