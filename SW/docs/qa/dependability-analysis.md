# Seedmate firmware - Software Dependability and Safety Analysis (SDSA)

| | |
|---|---|
| Item | Seedmate Lynx firmware: application and bootloader, on the Lynx board |
| Issue | 1.8 |
| Date | 2026-12-31 |
| Status | Issue 1.8 approved by the project owner on 2026-12-31 |

## 1. Purpose and scope

This document looks for the ways the Seedmate software can fail, says what
each failure would do to the user, what the design does so that it does not
happen or is caught, and how that was checked. It is written for a reader
outside the project: someone who wants to review whether the device can be
trusted with a bitcoin seed.

Seedmate is an offline device: it creates and loads BIP39 seeds, makes
backups of them (paper, SD card, QR, Shamir shares) and signs bitcoin
transactions (PSBT). It has no radio, no USB and keeps no secret when it is
off: the seed lives in its RAM only while the user works with it. It has no
safety function in the sense of harm to people. What can go wrong is the
loss of the user's funds, or of the means to recover them.

The analysis follows ECSS-Q-ST-80C Rev.2 clause 6.2.2 (software dependability
and safety, with the hardware-software interaction analysis, HSIA, of
6.2.2.8), tailored to this product as the product assurance plan (SPAP)
says. The clause numbers in the headings are those of the standard.

How bad a failure would be (severity categories of the SPAP, section 4,
after ECSS-Q-ST-30 and -40):

| Cat | Name | What it means for the user |
|---|---|---|
| II | Critical | Funds lost or stolen; a seed revealed; a backup that does not restore the seed while the user believes it does |
| III | Major | The device or a stored item (vault entry, SD slot, settings) unusable until the user acts; nothing lost, since the seed is on the user's paper |
| IV | Minor | A wrong or confusing screen, a refusal that should not happen, a retry needed |

Category I (harm to people) does not apply.

This document covers faults: defects in the code, failures of the hardware,
of the power and of the SD card, and mistakes of the user that the software
should catch. An attacker who causes the same events on purpose is the
subject of the security analysis (`security-analysis.md`, SSA).

## 2. Method (6.2.2.3a)

1. Functional software failure modes and effects analysis (SFMEA, section
   3): for each function of the software requirements specification (SRS),
   the ways it can fail (a wrong result, no result, a result at the wrong
   time, an action nobody asked for), why, what the user would suffer, how
   bad it is, what in the design prevents or catches it, which requirement
   holds that provision, and which test checks it.
2. Hardware-software interaction analysis (HSIA, section 4): for each part of
   the board the software talks to (the interfaces of the hardware
   requirements specification, HWRS, section 4.2), what happens when that
   part fails and what the software does; and the other way round, what a
   software failure could do to the hardware.
3. Critical components (section 5): the pieces of software whose failure
   can reach category II, and what keeps their number and their exposure
   low.
4. Recommendations, with their status (section 6).

Sources: the SRS, the HWRS, the two security audits, the dry runs of the
simulator (`SW/docs/validation/simulator_dry_run.md`), and the benches that
inject faults: power cuts, SD card failures, scanner failures and random key
presses (`SW/docs/validation/host_benches.md`).

The tests are of two kinds, and the tables name both:

- Host benches run on a PC (index: `SW/docs/validation/host_benches.md`,
  ids HOST-nn). They compile the firmware's own source files, or run the
  firmware whole in a simulator of the device (`SW/test/sim/`, scripts named
  `*.txt` here), or run the binary built for the device on Microchip's
  simulator of the MCU (`SW/test/mplab/`). Each compares the firmware with
  something written apart from it: published test vectors, independent
  Python implementations, other wallets' tools.
- Device tests run by a person on a real unit, with the steps and the
  expected values in `SW/docs/validation/firmware_validation.html` (ids such
  as SEED-02, WALLET-04).

## 3. Functional SFMEA

### 3.1 How to read the table

Each row is one way a function can fail. "Cause" is what would make it
happen; "Effect" is what the user would suffer if nothing stopped it; "Cat"
is how bad that is (section 1); "Prevention" is what the design does about
it, with the requirement of the SRS that makes it mandatory; "Verification"
is the test that shows it works. Section 3.3 explains every row in plain
words: why the failure matters and why the provision is enough.

### 3.2 Table

| Id | Function | Failure mode | Cause | Effect | Cat | Prevention (requirement) | Verification |
|---|---|---|---|---|---|---|---|
| FM-01 | Seed creation | The seed is not the one the user's coins, dice or cards give | Defect in the bit mapping or the hash | The user cannot rebuild the seed from the same input elsewhere | II | Every source reproducible by the backup page and other tools (SR-ENT-010, SR-ENT-011, SR-ENT-013) | Backup bench, `check_spec.py`; device tests SEED-01, SEED-02 |
| FM-02 | Seed creation | Low entropy accepted | Unfair dice, cards not shuffled | Predictable seed | II | Entropy check warns (SR-ENT-008) | `test_entropy_check.c`; SEED-01 |
| FM-03 | Seed creation | Bits of a previous flow mixed in | Counter not reset | Wrong seed or memory overrun | II | Count and history reset before drawing, wipes on entry (SR-ENT-015) | Monkey on the undefined behaviour build, `dice.txt`; SEED-02 |
| FM-04 | Transcript | The user copies a word wrongly | User error | The backup does not restore | II | VERIFY TRANSCRIPT asked before the wallet (SR-SEED-006, SR-SEED-007) | `transcript*.txt`; SEED-05 |
| FM-05 | Seed load | A QR or a slot loads another seed than the one it holds | Scanner changing bytes; a wrong bit on the way from the card | Wrong wallet in use | II | RAW OUTPUT set and checked, bytes over 0x7F refused otherwise (SR-QR-005); Compact SeedQR only with its end (SR-SEED-003); every block of the card checked by its CRC (SR-SD-010) | `faults.txt`, `sd_crc.txt`, QR tests; SEED-04 |
| FM-06 | Backup to SD slot | Slot written wrong, success shown | Card fault, write lost | Backup unusable | II | Read back and decoded before "WRITE SUCCESS" (SR-BAK-004); a cloned card read again whole and compared before its marker is written (SR-SD-012) | `sd_faults.py` (HOST-09), `test_sdclone.c`; SEED-05, CARD-02 |
| FM-07 | Backup to SD slot | Another seed overwritten | The user picks a used slot | Seed lost if it was the only copy | II | "SLOT n IS IN USE" asked first (SR-BAK-006) | `sd.txt` |
| FM-08 | KEF backup | Encrypted backup cannot be opened | Defect, card fault | Backup unusable | II | Opened again and compared before it is offered (SR-BAK-005); slot read back | `test_kef.c` against Krux vectors, `kef*.txt` |
| FM-09 | Shamir split | Shares do not recombine, or one is taken for the seed | Defect, k over n; shares of two splits mixed; a share opened as a wallet | Seed not recoverable from the shares | II | k <= n (SR-SSS-002); the user told to label them, 30 minutes to copy them (SR-SSS-008); WALLET says that a share is one (SR-SSS-009); shares readable by the backup page (SR-SSS-006); merge checked in Python | Backup bench, `shamir*.txt`, `check_shamir.py`; OPSEC-01, DEV-02 |
| FM-10 | Shamir, obfuscation, cards | Result cannot be undone without this device | Defect, or this device lost | Backup unusable | II | Each format published, reproduced by the backup page and by code written from the specification alone (SR-SSS-006, SR-OBF-003, SR-CRD-004) | Backup bench, `check_spec.py`; OPSEC-01, OPSEC-02, SPEC-02 |
| FM-11 | Wallet keys | Keys of another seed shown | Keys kept from an earlier seed | Funds received on addresses of a seed the user does not hold | II | Cache bound to a hash of the seed and passphrase, checked at every entry (SR-WAL-003) | `bip85_wallet.txt`, `passphrase.txt`, `ram_flows.py`; DEV-02, WALLET-02 |
| FM-12 | Addresses | Wrong address shown | Defect in derivation or encoding | Funds sent to an address nobody controls | II | Checked against published addresses and an independent derivation; SCAN ADDRESS (SR-WAL-006) | `addresses.txt`, `check_address.py`, `dryrun/verify.py`; WALLET-01 |
| FM-13 | Signing | Signs something other than what was shown | Defect in the plan or the viewer | Funds lost | II | SSA R-01; every key claimed ours derived again (SR-SIG-006) | Hostile PSBT test suite (SR-SIG-013) |
| FM-14 | Signing | Invalid signature released | Defect, hardware fault | Transaction refused by the network, no loss | III | Every signature verified before release, "SIGNATURE CHECK FAILED" (SR-SIG-010) | `test_sign.c`, `check_signed.py` |
| FM-15 | Signing | Signature leaks the key | Defect in the nonce (RFC 6979) | Key computable from two signatures | II | Deterministic nonces, byte-identical to an independent signer (SR-SIG-010, SR-SIG-015) | `test_sign.c` vectors |
| FM-16 | Multisig | Change sent to a script we cannot spend | Wrong descriptor | Funds lost | II | Change checked against the script of every cosigner (SR-MS-007); address 0 shown for review (SR-MS-003) | `ms_attack.txt`, hostile suite with descriptor |
| FM-17 | Vault | Entry unreadable after a power cut | Write cut | Entry lost (the seed is not) | III | Header copy, nonces recorded first, read back (SR-REL-001, SR-VLT-003) | `power_cuts.py` (HOST-11) |
| FM-18 | Vault | Entry of another passphrase overwritten | Shared map of used records | That entry lost | III | The map is common to every key, so a record in use is never reused (SR-VLT-008) | `test_vault.c` |
| FM-19 | SD file save | Signed PSBT written wrong | Card fault | Wallet refuses it; sign again | IV | Read back and compared, removed if wrong (SR-SD-008) | `sd_faults.py` |
| FM-20 | SD writes | Seed card treated as a file card, or the other way | Card changed between check and write | Seeds erased | II | Card marker checked again after the confirmation (SR-SEC-004, SR-BAK-007); CLONE SEED CARD tells its two cards by their content in every pass (SR-SD-012) | `card_swap.txt`, `format_refused.txt`; CARD-01, CARD-04, CARD-02 |
| FM-21 | INITIALIZE / WIPE | Seeds erased by mistake | User error | Seeds lost if no other copy | II | Seeds counted and named in red, and the vault records in use; explicit confirmation with its own key, BACK cancels (SR-SD-001, SR-SD-002); FORMAT FILES CARD refuses a card with the marker, a seed or a vault (SR-SD-011), and CLONE SEED CARD one with seeds or a vault as its copy (SR-SD-012) | `init_card.txt`, `wipe.txt`, `format_refused.txt`; CARD-01, CARD-04, CARD-02 |
| FM-22 | Settings | Setting lost or changed | Power cut in a write | A setting back to its default (the defaults are the safe ones) | IV | Log with complements, defaults on a blank page, ECC recovery (SR-SET-004, SR-SET-006) | `test_settings.c`; SPEC-01 |
| FM-23 | AUTO UNLOAD | Fires in an operation and leaves a write half done | Long wait | As FM-17 | III | Fires only while a key is awaited; writes never wait for a key (SR-SET-005) | `idle_sweep.py`, `idle_scan.txt` |
| FM-24 | Wipes | A secret left in RAM after UNLOAD | Missing wipe | Seed or key readable by whoever gets the device on | II | Every copy wiped, dead stack wiped, at every return to the main menu (SR-SEC-002, SR-SEC-003) | `check_ram.py`, `ram_flows.py`, `idle_sweep.py`, `run_binary.py ram` (HOST-07); DEV-02 |
| FM-25 | Any screen | Device hangs | Removed card, silent scanner | The user powers off; nothing lost | IV | Sector budgets (SR-SD-007), timeouts (SR-SD-009); every wait calls `app_tasks()` | `sd_faults.py`, `scan_faults.py`, monkey (HOST-13) |
| FM-26 | Any screen | Stack overflow | Deep call path, large local variables | Memory corrupted | II | Stack sized from the call graph and measured; guard stops the device (SR-RES-002); no recursion, no arrays sized at run time (SR-RES-003, SR-QUA-003) | `stack_paths.py`, MISRA and `-Wvla` (HOST-16), fuzz (HOST-10), monkey (HOST-13); WALLET-04, SPEC-01 |
| FM-27 | Screens | Warning hidden under the button grid | Layout | User signs without seeing a warning | II | WARNINGS page when they do not fit; nothing drawn in the grid (SR-OPR-005) | `screen_rules.py`, `text_fit.py` (HOST-12); SIGN-04 |
| FM-28 | Update | Interrupted update | Power cut, card removed | No app; the bootloader runs again and retries | III | Whole file checked first (SR-BL-002); reset block written last (SR-BL-005) | Bootflow bench; BOOT-13 |
| FM-29 | Update | Wrong image installed | Corrupt file | Device runs a broken app | III | Hash shown and checked again while writing (SR-BL-003); every double word read back (SR-BL-010); app hash at every boot, an app that changed not started (SR-BL-012) | Bootflow bench, BOOT tests |
| FM-30 | Update | Bootloader or settings page erased | Defect in the address checks | Device needs a programmer, or settings lost | III | Records outside the app area refused (SR-BL-002); settings page never touched (SR-BL-008) | `check_pass1.c` (bootfiles bench) |
| FM-31 | Recovery tool | A wrong seed reported as found | Defect | User "corrects" a good backup into a wrong one | II | Found only when the derived address equals the scanned one (SR-TOOL-004); address and path shown (SR-TOOL-006) | `test_recovery.c` against an independent search; TOOLS-02 |

### 3.3 Explanation of each failure mode

**FM-01, the seed does not match the user's input.** The user makes a seed
by tossing coins, rolling dice or drawing cards. If the firmware turned that
input into bits in a way other than it claims, the seed would still be a
valid seed, but the user could not rebuild it from the same rolls with
another tool, and would be trusting the device blindly. The rule is that
every entropy source can be reproduced outside Seedmate: the same coins,
dice or cards typed into the backup tool page, into Ian Coleman's BIP39 tool
or into code written only from the published specification must give the
same 12 or 24 words. The backup bench runs the firmware's own functions and
the page's code on the same inputs and compares them; `check_spec.py`
implements the formats from the specification alone. On the device, SEED-01
(all heads gives a known seed; raw dice; poker cards; coins, dice and cards
against Ian Coleman's tool) and SEED-02 (dice string, checked by hand with
an independent SHA-256; random word pick; stopwatch) give known words for
known inputs.

**FM-02, low entropy accepted.** Loaded dice or a deck that was not shuffled
make a seed easier to guess. The firmware cannot make the user's source
fair, but it tests the input for the usual signs of a bad source
(chi-square of the faces or suits, runs of coins, a card repeated too often)
and shows a yellow warning when a test fails, so the user can redo it.
The tests are set so that a fair source warns about once in a thousand
sessions.

**FM-03, bits of a previous flow mixed in.** The entropy screens share a bit
counter. In the simulator's dry run, a counter left by a 24 word flow made a
later 12 word flow write past a small buffer (found by the build with the
compiler's undefined behaviour traps). The counter is now reset before the
screen is drawn and the history of rolls is wiped on entry and on leaving;
SEED-02 checks that coins and dice start empty after another entropy flow.

**FM-04, a word copied wrongly.** The commonest way to lose a seed is a word
written wrongly on paper. Before a new seed is used as a wallet, VERIFY
TRANSCRIPT asks each word in order among four choices, chosen so that a
word copied wrongly (a neighbour in the alphabetical list) is the one
picked. The user can skip it, but has to choose to.

**FM-05, a QR code loads another seed.** The QR scanner module, as it comes
from the factory, converts some byte values it takes for Japanese text into
another encoding. A Compact SeedQR (raw bytes) then reads as a different,
valid seed with no error. The firmware sets the scanner to pass bytes
unchanged (RAW OUTPUT) before every scan and reads the setting back; with a
scanner that does not confirm it, a seed QR with a byte over 0x7F is refused
with "SCANNER CHANGES BYTES". A Compact SeedQR is also taken only when what
follows the 16 or 32 bytes is the end of the code.

**FM-06, a slot written wrong but reported as written.** After writing a
seed to an SD slot, the firmware reads the sector back and decodes it again;
"WRITE SUCCESS" is shown only when the decoded seed equals the one on
screen. The SD fault bench makes the simulated card fail every read and
write of the operation in turn and checks that no failure ends in success.

**FM-07, another seed overwritten.** Before writing to a slot that already
holds a valid seed, the device asks "SLOT n IS IN USE" and needs a separate
key to overwrite it.

**FM-08, an encrypted backup that cannot be opened.** The KEF backup
(Krux's encrypted format) is decrypted again on the device and compared with
the seed before it is shown or saved, so a defect in the encryption would be
found before the user relies on it. The format is checked byte for byte
against Krux's own test vectors, and the bench opens the device's
envelopes with an independent Python implementation.

**FM-09, Shamir shares that do not recombine.** The split refuses k greater
than n, and the shares are joined again by an independent Python
implementation (Lagrange interpolation) in `check_shamir.py` and by the
backup tool page. Shares of two splits of the same seed look alike and join
into another valid seed with no error, and a split that AUTO UNLOAD cuts
cannot be continued: the split screen asks for a label on every share, the
shares wait at least 30 minutes, and the notice says when to discard those
copied (SR-SSS-008). What remains is a user who does not label them.

**FM-10, a backup that only this device can undo.** Shamir shares,
obfuscated words and the card order are Seedmate formats: no other wallet
reads them (the device says so with a yellow "SEEDMATE FORMAT" warning). If
the device were lost or a defect changed the format, the user would need a
way to undo them anyway. Each format is published in the backup tool page
(with test vectors and a prompt to rebuild it), the page reproduces the
firmware's results on the same inputs (backup bench), and `check_spec.py`
implements the formats from the published text alone and must pass every
vector. Seed XOR is not in this row: it is the standard operation of other
tools (for example Coldcard's Seed XOR), so any of them undoes it.

**FM-11, keys of another seed shown.** Deriving the wallet keys takes
seconds, so the firmware keeps them while the wallet is open. If it kept
them after the seed on screen changed (another Shamir share loaded, a BIP85
child loaded, a new passphrase), it would show addresses of a seed the user
is not holding, and funds sent there would be lost to the user. This cannot
happen, for these reasons, each visible in `main.c`:

- The keys are stored with a tag: the first 8 bytes of SHA-256 of the
  entropy, its size and the passphrase (`bip84_seed_tag_now()`).
- The only way into the wallet menu is `load_wallet_keys()`, which computes
  the tag of the seed on screen and uses the stored keys only if it is the
  same; otherwise it wipes them (and the kept BIP32 root and the vault key)
  and derives again. The kept root is checked the same way every time it is
  reused (`derive_root_with_progress()`).
- A new passphrase (keyboard, QR or vault) marks the keys as invalid before
  the derivation starts.
- Every return to the main menu wipes the keys and the tags.
- Two different seeds would need the same 64 bit tag to fool the check:
  about one chance in 2^64 for a pair, which is not a practical risk.

The simulator loads a BIP85 child after the parent's wallet
(`bip85_wallet.txt`) and changes passphrases (`passphrase.txt`) and checks
the addresses against an independent derivation; device tests DEV-02 (a new
seed shows only its own fingerprint and xpub) and WALLET-02 do the same
on a unit.

**FM-12, a wrong address.** Every address type the device shows (legacy,
nested, native segwit, taproot, multisig, mainnet and testnet) is compared
with the published addresses of the "abandon ... about" test seed and with
an independent Python derivation, also with other accounts and a
passphrase. SCAN ADDRESS lets the user check, on the device, that an address
the computer shows belongs to the seed.

**FM-13, signing something other than what was shown.** This is the main
risk of a signer and is covered as an attack in the SSA (R-01). In short:
every output called change is derived again from the seed, everything
else is shown as sent, and the hostile PSBT test suite (200 crafted PSBTs in
11 wallet modes, with frozen expected outcomes) checks the decision.

**FM-14, an invalid signature.** Every signature is verified against the
public key before it leaves the device; one that does not verify is not
released ("SIGNATURE CHECK FAILED"). An invalid signature only makes the
network refuse the transaction.

**FM-15, a signature that leaks the key.** A signature whose random number
(nonce) repeats or is biased reveals the private key. The nonces are
deterministic (RFC 6979, and BIP340 for taproot) and every test signature is
byte-identical to the one an independent signer makes, which would not be
the case with a broken nonce.

**FM-16, multisig change to a script we cannot spend.** With a descriptor
loaded, an output is called change only if its script is rebuilt from every
cosigner key of the descriptor; the user compares receive address 0 with the
coordinator when the descriptor is loaded.

**FM-17, a vault entry lost in a power cut.** Every change writes a copy of
the vault header first, then the header, each read back; the bench cuts the
power at every write of every vault operation and checks that the device
opens either the state before or the state after.

**FM-18, another passphrase's entry overwritten.** Entries of every seed and
passphrase share the card, and they cannot read each other. The map of used
records is common to all of them, so a record in use by any key is never
given to another.

**FM-19, a signed PSBT written wrong.** The file is read back and compared;
a wrong file is removed and the reason shown. Nothing is lost: the PSBT can
be signed again.

**FM-20, seed card and file card confused.** A seed card carries a marker in
its last sector of the first megabyte. The marker is checked when the user
chooses the card and again after the confirmation, just before writing, so a
card changed in between is refused.

**FM-21, seeds erased by INITIALIZE CARD or WIPE ALL CARD.** Both erase the
seeds on the card on purpose. Before anything is written: the device counts
the seeds on the card (with a progress bar), shows a red warning that names
what is erased, how many seeds ("3 SEEDS WILL BE ERASED", "CANNOT BE
UNDONE") and how many records its vault has in use, and waits for an explicit confirmation: the OK key labelled INIT
or WIPE on that screen; BACK cancels and nothing is written. WIPE ALL CARD
can also be stopped half way with BACK, and says where it stopped.

FORMAT FILES CARD, which makes a card for files, never erases seeds: a card
with the marker, with a seed in any slot (also one of the first Seedmate,
which has no marker) or with a vault is refused, and the same checks run
again on the card in the slot after the confirmation. What it can lose is
the files of a file card, copies of what a computer holds, and the red
warning says so before anything is written. A power cut or an error half way
leaves a card without a volume, which is formatted again: the partition
table is written last (`power_cuts.py`, `sd_faults.py`, `test_format.c`).

CLONE SEED CARD never writes on the original: the card to write on is refused
if it holds a seed or a vault record in use, before its red question and again after it, so
putting the original in again by mistake changes nothing. The copy carries
from its first write a mark of its own instead of the marker of a seed card;
the device writes only on the card with that mark, and changes it for the
marker only after reading the whole copy again and comparing it with the
hash of the original. A stop, an error or a power cut before that leaves a
card the device says is an unfinished copy, never one that looks complete
(`test_sdclone.c`, a cut at every write; `power_cuts.py`, `sd_faults.py`).

**FM-22, a setting lost.** Settings are records in a log with their
complements; a half written record is ignored and the previous one wins. A
page that the flash's error correction cannot read is erased and the device
restarts with the factory defaults, which are the safe ones (for example
SIGN WITHOUT PREV TX off), and says "SETTINGS RESET".

**FM-23, AUTO UNLOAD in the middle of a write.** AUTO UNLOAD only fires while
the device waits for a key; no write waits for a key, so it cannot cut one.
While the scanner is on it waits for the scan to stop. The bench lets AUTO
UNLOAD fire at every key of about 40 flows (about 1,500 screens).

**FM-24, a secret left in RAM.** Unloading the seed must remove every copy
of it and of what derives from it. The firmware wipes every buffer that held
the seed, the words, the passphrase, the keys, the Shamir shares, the QR and
SD buffers, and also the unused part of the stack (where functions that
have returned leave their local variables), at every return to the main
menu, at UNLOAD SEED and at AUTO UNLOAD. This is shown by searching memory:

- `check_ram.py` looks in a dump of the RAM for every form the seed can
  take: the entropy, the words and their indexes, the SeedQR digits, the
  BIP39 seed, every private key and chain code of the paths the device
  uses, the BIP85 children, the vault key and the passphrase.
- `ram_flows.py` runs about 40 flows in the simulator; it requires those
  secrets to be found while each flow runs (which proves the search works)
  and none once the main menu is back.
- `idle_sweep.py` does the same after AUTO UNLOAD fired at every screen of
  those flows.
- `run_binary.py ram` repeats the search on the binary built for the
  device, run on Microchip's MCU simulator, after two signatures.
- On a unit, DEV-02 checks that nothing of a session survives
  UNLOAD and UPDATE FIRMWARE.

RAM loses its content when the power is off; the device writes no secret to
the flash or the card unless the user asks for a backup.

**FM-25, the device hangs.** A card removed in the middle of a listing can
answer garbage that looks valid; every file system call has a budget of
sectors, SD writes a 500 ms timeout, and the scanner reads timeouts. The
random key bench checks that the device always answers the next key.

**FM-26, stack overflow.** The device has 32 KB of RAM and no operating
system: if the functions called one inside another used more stack than
there is, they would overwrite other data. Several measures, each checked:

- By construction: no recursion and no array whose size is decided at run
  time (MISRA rules 17.2 and 18.8, checked by cppcheck and by `gcc -Wvla`,
  HOST-16), no dynamic memory (`check_memory.py` fails if `malloc` is in the
  binary).
- By analysis: `stack_paths.py` adds the frame sizes the compiler reports
  along every path of the call graph of the device build; the deepest path
  is 7,304 B of the 8,776 B stack (the requirement asks for at least 8,176 B
  of stack).
- By measurement on the device: at power on the free stack is filled with a
  pattern, and SETTINGS > MCU SERIAL NUMBER shows the deepest point reached.
  WALLET-04 runs the heaviest flows (multisig and taproot signing, a compressed
  BBQr PSBT, a descriptor by QR) and records it: 6,304 B and 6,476 B in the
  last measurement, below the call graph estimate.
- At run time: the lowest stack word is checked at every key wait and every
  progress step; if it lost its pattern, the device wipes the variables and the stack,
  stops with "STACK OVERFLOW" and accepts no key. SPEC-01 forces this on a test build.
- By test: the fuzz bench (HOST-10) and the random key bench (HOST-13) run
  with the compiler's checks of array bounds and undefined behaviour as
  traps.

**FM-27, a warning hidden under the button grid.** Every screenshot of the
simulator (855 on 2026-12-27) is checked for anything drawn in the grid area, and
the sources for texts that would not fit; when the warnings of a signature
do not fit above the grid, a WARNINGS page lists them before SIGN.

**FM-28 to FM-30, a firmware update that goes wrong.** The bootloader reads
and checks the whole file before it erases anything, so a damaged file
leaves the current app working. It writes the app's start address last, so
an update cut by a power loss leaves no app that can start, and the
bootloader runs again and retries. It refuses any record outside the app
area, which protects the bootloader itself and the settings page. It hashes
the app at every boot and, when it changed, does not start it: it says so and
leads to the update from the SD card.

**FM-31, the recovery tool reports a wrong seed.** SEED RECOVERY declares a
seed found only when the address it derives equals the address the user
scanned, and shows that address and its path, so a wrong result would need
a second seed giving the same address.

## 4. Hardware-software interaction analysis (HSIA)

### 4.1 Hardware failures and the software's answer

Each row is a part of the board that fails, what the software does about it,
and how bad the result is after that (the category of section 1).

| Id | Interface (HWRS 4.2) | Hardware failure | What the software does | Cat after it | Requirement | Verification |
|---|---|---|---|---|---|---|
| HS-01 | Supply | Cells low, regulator drops out, the supply voltage falls | Measures the supply; "LOW BATT" under 3.10 V; refuses every SD write under 2.95 V before it starts, and names a write refused in the middle | III (FM-17 at most) | SR-REL-003, HR-PWR-006 | `battery.txt`; DEV-04 |
| HS-02 | Supply | Power cut at any instant | Vault and slots: header copy and read back; settings: log and ECC recovery; update: reset block last | III | SR-REL-001, SR-SET-004, SR-SET-006, SR-BL-005 | `power_cuts.py`, `test_settings.c`, bootflow bench; DEV-04 |
| HS-03 | Supply | Measurement fails | Gives 0, which never blocks; SETTINGS says "BATTERY NOT MEASURED" in red | IV | SR-REL-003 | Review of `battery_mv()`, simulator |
| HS-04 | Program flash | Uncorrectable error in the settings page | Erases the page and restarts with the defaults, "SETTINGS RESET" | IV | SR-SET-006 | SPEC-01 |
| HS-05 | Program flash | Uncorrectable error in the app's reset page or the bootloader's state page | The bootloader erases it and restarts, or "FLASH READ ERROR" | III | SR-BL-013 | BOOT-24 |
| HS-06 | Program flash | Bits changed in the app area | App hash at every boot, "APP CHANGED IN FLASH": not started, installed again from the SD card | III | SR-BL-012 | BOOT-22 |
| HS-07 | RAM | Corruption by a fault or a glitch | A comparison of an authentication tag that does not end as it must wipes the RAM and stops with "FAULT DETECTED"; signatures verified before release | III | SR-REL-002, SR-SIG-010 | `fault_stop.txt`, `run_binary.py ram` (HOST-07) |
| HS-08 | SD card | Removed, changed, answering garbage, write refused, slow | CRC on every command and block, sent again when wrong (a card that does not take it works without); sector budgets, 500 ms write timeout, every write read back, marker and vault ID checked again, the reason on screen | III | SR-SD-007, SR-SD-008, SR-SD-009, SR-SD-010, SR-VLT-004 | `sd_faults.py` (HOST-09), `sd_crc.txt`; CARD-04 |
| HS-09 | SD card | The card's controller keeps old copies | Said on screen after WIPE ALL CARD | II residual, accepted (SSA R-19) | SR-SD-002 | CARD-01 |
| HS-10 | QR scanner | Silent, not set up, wrong speed | Falls back to triggering each read, timeouts, the reason on screen; BACK always cancels | IV | SR-QR-003, SR-INS-001 | `faults.txt`, `scan_faults.py` |
| HS-11 | QR scanner | Line errors (overrun, framing, parity) | The code is refused, never stored with a wrong byte | IV | SR-QR-004 | `scan_error.txt` |
| HS-12 | QR scanner | Changes bytes (factory setting) | RAW OUTPUT set and read back; seed QR with bytes over 0x7F refused otherwise | IV | SR-QR-005 | `faults.txt` (`scan noraw`) |
| HS-13 | Buttons | Bounce, stuck key | Debounce; repeat only on UP and DOWN, never on the entropy screens and never on OK, BACK, LEFT, RIGHT, so a stuck key cannot confirm twice | IV | SR-HF-003 | Monkey (HOST-13), UI tests |
| HS-14 | Buttons | OK + BACK held at power on | Forced update by design; OK + RIGHT skips the decoy | IV | SR-BL-001, SR-DEC-001 | BOOT tests, `decoy_skip.txt` |
| HS-15 | Display | Dead or wrong display | Cannot be detected (the display is written, never read); the user sees it | III | — | Acceptance test of every unit (HWRS 5.9) |
| HS-16 | Activity LED | Dead | Nothing depends on it; the progress bar and the running step on screen say the same | IV | SR-PERF-002 | Acceptance test of every unit |
| HS-17 | Power LED | Dead | Nothing: the LED is wired to the supply, not to the software; the display lights up at power on and shows the device is on | IV | — (HR-PWR-008) | Acceptance test of every unit |
| HS-18 | Clock | The MCU's internal oscillator fails | Nothing can run without it: the processor, the display, the SD card and the scanner links all run from it, so the device shows nothing and does nothing; nothing is written, so nothing is lost | III | — | Acceptance test of every unit |
| HS-19 | Processor | An exception: a wrong address, a bus error, program flash its ECC cannot correct outside HS-04 and HS-05 | Wipes the RAM, with the stack taken from its top again, and stops with "DEVICE ERROR", the kind and address of the exception and "SECRETS WIPED" | III | SR-REL-004 | `cpu_stop.txt`; `run_binary.py ram` with two real exceptions (HOST-07) |

The timers that the software uses (timeouts, AUTO UNLOAD, the stopwatch) run
from the same clock as the processor, so a clock that runs is a timer that
runs; they cannot fail apart from it. The timer adds to the entropy of the
stopwatch only through a hash, and the seeds come from the user's input
(SR-ENT-007).

### 4.2 Software failures and their effect on the hardware

| Id | Software failure | Hardware effect | Prevention | Verification |
|---|---|---|---|---|
| SH-01 | The app writes over the bootloader or itself | Device needs a programmer | Flash write protected and locked before the bootloader starts the app (SR-BL-007, SR-SEC-006); "FLASH LOCK OK" shown in SETTINGS | BOOT tests, SETTINGS screen |
| SH-02 | Settings page written too often | Flash worn out | Log of 256 records per erase (SR-SET-004); a write only on a confirmed change | `test_settings.c` |
| SH-03 | SD written at low voltage | Card corrupted | Writes refused under 2.95 V (SR-REL-003) | PWR tests |
| SH-04 | Scanner's own flash reconfigured | Sensor changed for good | Only its RAM is written, never its flash (SR-INS-001) | Review of `gm861_override()` |
| SH-05 | Scanner left in continuous mode | Battery drain, codes read later by surprise | Every register restored on exit, mode first; error shown if it fails (SR-QR-009) | `scan_faults.py` |
| SH-06 | Loop that never waits | Battery drain, no answer to keys | Every wait calls `app_tasks()`; no busy loop without a timeout | Monkey (HOST-13) |
| SH-07 | Update flag left set | Bootloader starts on every reset | Flag in its own 16 B outside every stack (SR-RES-004), cleared by the bootloader | BOOT-23 |

### 4.3 Requirements from the HSIA (6.2.2.9a)

Every row of 4.1 and 4.2 names the requirement that holds it, and each of
those requirements has its verification and validation methods in the SRS
or the HWRS. HS-15 to HS-18 have no software requirement, since the software
can do nothing about them: they are covered by the acceptance test of every
unit (HWRS 5.9, and `manufacturing-acceptance-procedure.md`), which checks
the display, both LEDs and that the device starts.

## 5. Critical components and measures (6.2.2.4a)

The failure modes of category II come from the components below. "Measures"
says what reduces the chance that a defect in them reaches the user.

| Component | Failure modes | Measures |
|---|---|---|
| Entropy and seed encoding (`main.c` creation, `words_opt.h`, `wordpack.h`) | FM-01..FM-05 | Reproducible elsewhere; word list rebuilt from its official hash; entropy check |
| Backup formats (`sd_seed_encode()`, `kef.c`, `SSS/`, XOR, obfuscation, cards) | FM-06..FM-10 | Read back before success; independent implementations from the published specification |
| Derivation and addresses (`crypto/bip32.c`, `psbt_sign.c`, `segwit_addr.c`, `ms_wallet_address()`) | FM-11, FM-12, FM-16 | Independent Python derivation of every expected value; published vectors |
| Signing (`psbt.c`, `psbt_sign.c`, `psbt_plan_signing()`) | FM-13, FM-15 | Hostile PSBT test suite; independent signer; mutation tests (HOST-17); MISRA risky rules reviewed |
| Wipes and memory safety (`session_wipe()`, `stack_wipe()`, parsers) | FM-24, FM-26 | RAM search after every flow; fuzzing; stack guard; call graph |
| Screens of the signing flow and the warnings | FM-27 | Screen rule checks on every screenshot; text fit check |

The design keeps these few: no secret is stored, so no storage of secrets
can fail; every backup is checked by reading it back; every value shown is
checked against an implementation written apart from the firmware.

## 6. Recommendations and their status (6.2.2.5a)

| Id | Recommendation | Status |
|---|---|---|
| DR-REC-01 | Measure the deepest stack on the device (WALLET-04) at every release, since the call graph is an estimate | Closed: WALLET-04 is part of the validation of every release (`firmware_validation.html`) |
| DR-REC-02 | Check the display, the activity LED and the power LED in the acceptance test of every unit (HS-15 to HS-18) | Closed: in the acceptance procedure (`manufacturing-acceptance-procedure.md`, steps 4, 5, 7 and 9) |
| DR-REC-03 | Ask users in the manual to check a backup once by restoring it with another tool (FM-01, FM-06..FM-10) | Closed: user manual, section "Staying safe" |
| DR-REC-04 | If the vault ever had a separate map of used records per key, a record of another key could be reused (FM-18) | Closed: the map is common to every key by design (`docs/vault.md`), and `test_vault.c` checks it |

## 7. Use of the results (6.2.2.6a, 6.2.2.7a, 6.3.1.3a, 6.3.2.3a)

- The analysis is updated at each release, with the SSA (its section 11): a
  new function gets its rows in section 3, a new interface its rows in
  section 4.
- The system is the device: the results of section 4 go to the HWRS
  (requirements HR-PWR-006, HR-PWR-008, HR-ARC-*, and the acceptance test of
  HWRS 5.9) and the residual risks to the user manual.
- The requirement baseline (SRS) and the design take these results: every
  provision of sections 3 and 4 is a requirement of the SRS or the HWRS.

## 8. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.1 (corrections of the documentation review) | 2026-12-18 |
| Project owner | Approved, issue 1.2 (decisions on the audit of 2026-12-22) | 2026-12-22 |
| Project owner | Approved, issue 1.3 (the last decisions on the same audit) | 2026-12-23 |
| Project owner | Approved, issue 1.4 (FORMAT FILES CARD) | 2026-12-23 |
| Project owner | Approved, issue 1.5 (CLONE SEED CARD) | 2026-12-25 |
| Project owner | Approved, issue 1.6 (brought up to date) | 2026-12-27 |
| Project owner | Approved, issue 1.7 (a changed application is not started) | 2026-12-27 |
| Project owner | Approved, issue 1.8 (the new names of the device tests) | 2026-12-31 |

## 9. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.1 | 2026-12-15 | First draft. |
| 0.2 | 2026-12-16 | After the owner's review: written for readers outside the project (sections 1 and 2, how to read the tables, an explanation of every failure mode in 3.3, with the reasoning that FM-11 cannot happen); the device tests named (FM-01 and others); FM-10 for Shamir, obfuscation and cards (Seed XOR is a standard operation); FM-21 names the explicit confirmation; FM-24 and FM-26 list every test; HS-17 power LED and HS-18 clock failure added; the four recommendations closed. |
| 1.0 | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. |
| 1.1 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: the approval table brought up to date; DR-REC-02 names steps 4, 5, 7 and 9 of the acceptance procedure; FM-03, FM-06 and FM-18 name their requirements (SR-ENT-015, SR-BAK-004, SR-VLT-008, the first and last new in SRS 1.1) (DOC-18). |
| 1.2 | 2026-12-22 | FM-09: shares of two splits mixed and a split cut by AUTO UNLOAD (SR-SSS-008, device test OPS-10; audit of 2026-12-22, OP-02); a stack overflow and FAULT DETECTED wipe the memory before stopping (SR-RES-002, SR-REL-002); FM-14 and HS-07 corrected: FAULT DETECTED comes from the comparison of an authentication tag, not from the curve arithmetic; the stack and the hostile PSBT figures brought up to date. |
| 1.3 | 2026-12-22 | HS-08: the CRC of the SD card (SR-SD-010); HS-19 new: a processor exception wipes the memory and says so (SR-REL-004); FM-05: the CRC there too; FM-09: a share taken for the seed (SR-SSS-009); FM-21: the vault records in the erase warnings; the stack and screenshot figures brought up to date (audit of 2026-12-22, `SW/docs/security-audit.md` section 19). Approved by the owner on 2026-12-23. |
| 1.4 | 2026-12-23 | FM-20 and FM-21: FORMAT FILES CARD (SR-SD-011), which refuses a card with seeds or a vault. Approved by the owner on 2026-12-23. |
| 1.5 | 2026-12-25 | FM-06, FM-20 and FM-21: CLONE SEED CARD (SR-SD-012). Approved by the project owner on 2026-12-25. |
| 1.6 | 2026-12-27 | Brought up to date, no failure mode or provision changed: the approval of issue 1.5 in its table, the number of screenshots (FM-27), SEC-02 named without its revision. Approved by the project owner on 2026-12-27. |
| 1.7 | 2026-12-27 | FM-28 to FM-30 and HS-06: an app changed in the flash is not started (SR-BL-012, decided by the owner on 2026-12-27). Approved by the project owner on 2026-12-27. |
| 1.8 | 2026-12-31 | The device tests named by their names of 2026-12-31 (the tests of the application joined into fewer and longer ones, with one check for each result; the table of old names is in `SW/docs/validation/firmware_validation.html`); no failure mode or provision changed. Approved by the project owner on 2026-12-31. |
