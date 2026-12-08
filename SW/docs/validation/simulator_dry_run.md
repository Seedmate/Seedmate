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
