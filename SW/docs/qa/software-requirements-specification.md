# Seedmate firmware - Software Requirements Specification (SRS)

| Document | SM-SRS |
|---|---|
| Issue | 1.14 (approved by the project owner on 2026-12-27) |
| Date | 2026-12-27 |
| Software item | Seedmate Lynx application firmware (`SW/src`) and bootloader (`bootloader/src`) |
| Criticality category | B (`software-product-assurance-plan.md`, section 4) |

Structure after the DRD of the SRS, ECSS-E-ST-40C Rev.1 Annex D.

## 1. Introduction

This document states what the Seedmate firmware shall do, each requirement
with an identifier, a verification method and a validation method
(ECSS-Q-ST-80_0720238). It is written from the behaviour the firmware has
today (`SW/CLAUDE.md`), the decisions of the project owner and the audits.
Requirements are the reference: when the firmware and a requirement differ,
one of them is wrong and a nonconformance is raised.

## 2. Applicable and reference documents

As `software-product-assurance-plan.md`, section 2.

## 3. Terms

As `software-product-assurance-plan.md`, section 3, and:

| Term | Meaning |
|---|---|
| Seed | The BIP39 entropy (128 or 256 bits) and its mnemonic of 12 or 24 words |
| Loaded seed | A seed present in RAM and shown or usable on the device in the current session |
| Session | From loading a seed to the return to the main menu, AUTO UNLOAD or power off |
| Wallet | The keys derived from the loaded seed and passphrase: single sig (BIP44, BIP49, BIP84, BIP86) or multisig (BIP48) |
| Seed card | An SD card initialized by the device to hold seeds and the vault (marker in sector 2047) |
| File card | An SD card with a FAT file system, for PSBTs, descriptors and firmware: FAT12, FAT16 or FAT32 for the application, FAT16 or FAT32 for a firmware update by the bootloader (not exFAT: FORMAT FILES CARD makes such a card FAT32, SR-SD-011) |
| Grid | The 2 x 3 button grid at the bottom right of the screen (BACK, UP, OK / LEFT, DOWN, RIGHT) |

## 4. Software overview

### 4.1 Function and purpose

An offline device for Bitcoin seeds: create, load and back up seeds; split
and join them (Shamir, XOR); derive keys, passwords and child seeds; show
addresses and extended public keys; review and sign transactions (PSBT); keep
encrypted notes on a seed card (vault). Around these, SD card and QR code
functions: initialize, wipe and erase seed cards, read and write files on a
file card (PSBTs, descriptors, extended keys, firmware updates), read and
show any QR code, and make a QR code from a text or a password.

### 4.2 Environment

- MCU: PIC32MM0256GPM036, 256 KB flash, 32 KB RAM, no secure element, no
  hardware random generator, internal oscillator.
- Display: ST7735, 160 x 128 pixels, colour, SPI1.
- Buttons: six push buttons (BACK, UP, OK, LEFT, DOWN, RIGHT).
- SD card slot: SPI3.
- QR scanner: GM861, UART2, 115200 bps.
- Activity LED: RA2.
- Supply: alkaline cells through a 3.3 V regulator; the cells do not reach
  the MCU, which measures its own supply (VDD) against its internal band gap,
  so a low cell is seen only once the regulator drops out.
- No radio, no USB data connection, no network of any kind.
- The hardware and its interface to the firmware are specified in `hardware-requirements-specification.md`.

### 4.3 Relation to other systems

The device exchanges data only through the SD card, QR codes it reads and QR
codes it shows: PSBTs with wallet software (Sparrow, Nunchuk, Electrum,
Specter, Cove...), wallet descriptors, extended public keys, and seed backups
read by other devices (SeedQR, KEF of Krux).

### 4.4 Constraints

- The firmware fits the 238 KB of flash left by the bootloader and the
  settings page, and the 32 KB of RAM with its stack.
- No dynamic memory; no floating point; no network code.

## 5. Requirements

### 5.1 General

Every requirement has: an identifier `SR-<area>-<number>`, stable once
published (a requirement removed keeps its number, marked deleted); the text,
with "shall"; the verification method (Ver.) and the validation method
(Val.), each T, A, R or I (`software-product-assurance-plan.md`, section 3), or "-" for a
requirement deleted; the source it comes from
(Src.): a project rule of `SW/CLAUDE.md` (Rule 1..Rule 10), a feature, a
standard of RD3 or an audit finding (Audit and its identifier, for example
Audit IND-H7). The upper level is the
project owner's intent, recorded in those sources (this firmware has no
system specification above it).

### 5.2 Functional requirements

#### 5.2.1 Seed creation (ENT)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-ENT-001 | The firmware shall create a seed of 12 or 24 words, the size chosen by the user, from each of these sources: coin tosses, dice rolls (raw bits), dice string hash, poker cards, words picked at random by the user (for example drawn from a bag), stopwatch (when enabled), and the XOR of 2 to 4 seeds (MIX ENTROPY); and a 24 word seed by TRIPLE MNEMONIC (SR-ENT-012). | T | T | Feature |
| SR-ENT-002 | Coin tosses shall give one bit each, heads 0 and tails 1. | T | T | Feature |
| SR-ENT-003 | Raw dice shall give, per face, 1 = 01, 2 = 10, 3 = 11, 4 = 0, 5 = 1, 6 = 00, until the size is reached; a last roll giving one bit more shall have that bit dropped. | T | T | Feature |
| SR-ENT-004 | The dice string hash shall take at least 50 rolls for 12 words and 99 for 24, at most 500, and the entropy shall be the first 16 or 32 bytes of the SHA-256 of the faces as typed; in the 0-5 mode the screen shall show the faces as rolled and each 6 shall be hashed as 0. | T | T | Feature |
| SR-ENT-005 | Poker cards shall give 5 bits for cards 0..31, 4 bits for 32..47 and 2 bits for 48..51 (card = suit x 13 + rank; ranks A..K, suits C D H S), until the size is reached; bits past the size shall be dropped. | T | T | Feature |
| SR-ENT-006 | Words picked at random by the user shall give the entropy of their indexes, and the checksum of the last word shall be computed again and shown to the user, with the bits of the word picked and those of the word that carries the right checksum. Before the first word the firmware shall say that the words must be drawn at random, never chosen. | T | T | Feature |
| SR-ENT-007 | The stopwatch source shall hash every timer sample (SHA-256, prefix "SEEDMATE STOPWATCH") and count 8 bits per press; it shall be offered only when its setting is on. | R | T | Audit L4 |
| SR-ENT-008 | For coins, raw dice, poker cards and the dice string hash, the firmware shall test the entropy entered (chi-square, runs, card repetitions, suit balance at p = 0.001) and, when a test fails, warn in yellow with the counts and let the user use it or discard it all. | T | T | Feature |
| SR-ENT-009 | The firmware shall let the user delete the last coin, die roll or card before the size is reached, and return to the size menu with none entered. | R | T | Feature |
| SR-ENT-010 | Every source of creation shall be reproducible by the backup tool page, which shall give the same seed for the same input (host bench `test/backup`). | T | T | Backup tool |
| SR-ENT-011 | A seed made from coin tosses, raw dice or poker cards shall be the one that another tool or device gives from the same tosses, rolls or cards (for example Ian Coleman's BIP39 tool with its binary, dice and card entropy types), so the user can check it without trusting Seedmate. | T | T | Independent check |
| SR-ENT-012 | TRIPLE MNEMONIC shall take 24 words (typed, from a QR code or an SD slot) and search, changing only the second half, for a 24 word seed whose two halves are also valid 12 word seeds, and show the three seeds. | T | T | Feature |
| SR-ENT-013 | A seed made by the dice string hash shall be the one that another tool gives from the same string: the SHA-256 of the faces as typed, its first 16 or 32 bytes taken as the BIP39 entropy (for example a SHA-256 tool and Ian Coleman's BIP39 tool with hex entropy), so the user can check it without trusting Seedmate. | T | T | Independent check |
| SR-ENT-014 | The firmware shall create no seed entropy of its own: a seed shall come only from the user's input (SR-ENT-001; the stopwatch samples are hashed, SR-ENT-007), and the Shamir coefficients as SR-SSS-004 says. Values that only need to be unique (the IV of a KEF envelope, the vault ID and the first counter of a vault) shall be the SHA-256 of the key press timing pool, the timers and a counter or a label, so that two of them never repeat. | R | R | Security analysis R-20, R-21, audit IND-C3 |
| SR-ENT-015 | Every entropy screen shall start from an empty count and an empty history, whatever an earlier flow left, and no input shall be counted past the size chosen. | T | T | Dry run H3 |

#### 5.2.2 Seed loading and display (SEED)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-SEED-001 | The firmware shall load a seed from words typed with the buttons, from a QR code (SeedQR, Compact SeedQR, words, KEF version 20 or 15) and from an SD card slot (unencrypted or KEF). | T | T | Feature |
| SR-SEED-002 | Typed words shall be accepted only from the BIP39 English list, offering only the letters that continue a word of the list, and the last word only if its checksum is right, except in SEED RECOVERY, which takes the words of a damaged copy as they are (SR-TOOL-003). | T | T | BIP39 |
| SR-SEED-003 | A QR code shall be taken as a Compact SeedQR only when it has 16 or 32 bytes followed by nothing but CR, LF or NUL, and refused with "TEXT, NOT COMPACT SEEDQR" when those bytes are all printable text. | T | T | Audit A5 |
| SR-SEED-004 | A QR code of words shall be accepted in lower, upper or mixed case. | T | T | Audit IND-L1 |
| SR-SEED-005 | The words of the seed on screen shall be shown numbered, with their total. | R | I | Feature |
| SR-SEED-006 | A seed just created shall ask for its transcript to be verified before the wallet is opened, with a way to skip it; a seed loaded shall not ask. | R | T | Feature |
| SR-SEED-007 | VERIFY TRANSCRIPT shall ask every word in order among four choices (the right one and three near it in the list) and say which word is wrong. | R | T | Feature |

#### 5.2.3 Seed backups (BAK)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-BAK-001 | The firmware shall show the seed as SeedQR (version 2 ECC Q for 12 words, version 3 ECC M for 24) and as Compact SeedQR (version 1 or 2, ECC L, binary). | T | T | SeedQR |
| SR-BAK-002 | SeedQR backups shall be refused with the reason on screen while the SEEDQR setting is off, and preceded by a red warning once per session while it is on. | R | T | Rule 4 |
| SR-BAK-003 | The QR viewer shall show the code full screen and zoomed by tiles of at most 15 modules with grid lines and row and column numbers every 5 modules. | R | T | Feature |
| SR-BAK-004 | The unencrypted SD backup shall write the entropy XORed with one byte, its checksum and its size to one of slots 2..200, read it back and decode it before reporting success, and shall be refused with the reason while the UNENCRYPTED SD SAVE setting is off. | T | T | Feature |
| SR-BAK-005 | The encrypted backup (KEF) shall be compatible with Krux (base43, PBKDF2-HMAC-SHA256, AES-GCM, version 20), with the iterations of the KEF ITERATIONS setting plus Krux's random delta, its ID the master fingerprint of the seed alone (without the passphrase loaded, which the envelope does not hold), and shall be opened again and compared before it is shown or saved. | T | T | Krux KEF |
| SR-BAK-006 | Before writing a seed to a slot that holds one, the firmware shall ask for confirmation naming the slot. | R | T | Rule 4 |
| SR-BAK-007 | Seed writes shall require a valid seed card marker, checked when SD is chosen and again before each write, also after the question to overwrite a slot in use. | R | T | Feature |
| SR-BAK-008 | Slot 1 (sector 0) shall be read only. | R | T | Feature |
| SR-BAK-009 | A KEF envelope (version 20 or 15) read from a QR code or a slot shall show its ID, iterations and estimated time, ask the key, and allow another try after "NOT DECRYPTED / WRONG KEY OR DAMAGED DATA". | T | T | Krux KEF |
| SR-BAK-010 | The encrypted backup shall be shown as QR or saved to one of slots 2..200 of a seed card as a "SEEDMATE KEF" record, read back and compared, whatever the UNENCRYPTED SD SAVE setting. | R | T | Krux KEF |
| SR-BAK-011 | The backup tool page shall open an encrypted backup (KEF, versions 20 and 15) with its key, and read every seed slot, unencrypted or encrypted, with its share ID, from an image of the first 1 MB of a seed card; the formats shall be published so that an implementation written from them alone does the same (host benches `test/backup`, `check_spec.py`). | T | T | Backup tool |

#### 5.2.4 SD card management (SD)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-SD-001 | INITIALIZE CARD shall first count the seeds it would erase, then warn in red with that count and, when its vault holds any, the number of vault records in use (or that the map of the vault is damaged), then zero sectors 0..2046, write an empty vault header and read it back, and write the marker last. | R | T | Feature |
| SR-SD-002 | WIPE ALL CARD shall count the seeds of the first 1 MB, warn with the card size, that count and the vault records as SR-SD-001, overwrite every sector with 0xAA from sector 0, show its progress, stop on BACK saying where it stopped, and at the end say that the flash of the card may keep old copies. | R | T | Feature |
| SR-SD-003 | ERASE SECTOR shall accept only seed slots 2..200 and shall erase one only after a confirmation that names the slot; a card whose sector 0 is a boot sector or a partition table (a file card) shall be refused, before the confirmation and again after it ("NOT A SEED CARD"). | T | T | Feature, audit Neon AUD-M2 |
| SR-SD-004 | Seed slots shall be read whatever the marker, so cards of older hardware still load. | R | T | Feature |
| SR-SD-005 | The firmware shall read files of FAT12, FAT16 and FAT32 cards (root directory, long names up to 64 characters) and list them sorted by name, case ignored, 9 per page; a file past the first 99 directory entries shall be left out and the list shall say "MORE FILES NOT SHOWN". | T | T | Feature, Audit R5 |
| SR-SD-006 | The firmware shall write only new files, never replacing one, and only on a file card: a seed card shall be refused with "THIS IS A SEED CARD", checked again on the card in the slot after the confirmation. | T | T | Feature, audit IND-H14 |
| SR-SD-007 | Every file system operation shall have a sector budget, so a card removed or answering garbage cannot keep the device busy. | T | T | Feature |
| SR-SD-008 | Every file written shall be read back and compared, and a file that does not match shall be removed and the failure reported, saying so when it could not be removed; a file name taken from the card shall have no path separator, drive colon, wildcard or control character. | T | R | Feature |
| SR-SD-009 | Every SD command shall be bounded in time (a block write in 500 ms); a card removed or changed during an operation shall be reported ("SD CARD ERROR", "CARD REMOVED OR CHANGED") and nothing taken from it; standard and high capacity cards (byte and block addressing) shall both work, and a card put in after the power-on shall work at the first try. | T | T | Dependability analysis FM-25, HS-08 |
| SR-SD-010 | The firmware shall turn on the CRC of the SD card (CMD59) when it starts it, send the right CRC with every command and block, and check the CRC of every block read: one that arrives wrong, in either direction, shall be sent again, three tries in all, and then reported as an error, with nothing of it used. A card that refuses CMD59 shall be used without this check. The CRC shall be turned off in the card before the restart into the bootloader, which does not use it. | T | T | Audit 2026-12-22, OP-07 |
| SR-SD-011 | FORMAT FILES CARD shall format a card of 512 MB or more, of any capacity the device reads, as one FAT32 volume that the application, the bootloader and a computer read. It shall refuse a card with the marker of a seed card, with a seed in its first 1 MB or with a vault, before the confirmation and again on the card in the slot after it, and a card of another size put in meanwhile, writing nothing. It shall warn in red with the card size that every file is lost, show its progress, stop on BACK, read back every block it writes, write the partition table last so that a stop, an error or a power cut never leaves a volume half made, and say so when the card was not formatted. | T | T | Feature (owner, 2026-12-23) |
| SR-SD-012 | CLONE SEED CARD shall copy the seed slots and, at the user's choice, the vault of a seed card, or the slots of a card of the first Seedmate, to another card, through the RAM, in as many passes as they need, saying first what the card holds, how many times the cards are changed and that the copy opens the same wallets. It shall write nothing on the original; refuse to copy slots that are not encrypted while UNENCRYPTED SD SAVE is off; refuse as the copy a card with seeds or a vault, before a red confirmation and again after it; in every pass tell the original by its content and the copy by a mark of its own, naming any other card and writing nothing on it; read back every sector it writes and, at the end, read and compare the whole copy with the original; give the copy a vault ID of its own; and write the marker of a seed card last, so that a stop, an error or a power cut never leaves a card taken for a complete copy, and say that such a card may hold seeds. The seeds read shall be wiped when it ends, by any way out. | T | T | Feature (owner, 2026-12-25) |

#### 5.2.5 Shamir secret sharing (SSS)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-SSS-001 | Shamir split shall evaluate, per byte, f(x) = secret + c1 x + ... + c(k-1) x^(k-1) over GF(2^8) with polynomial 0x11B, for share IDs x = 1..n, with k 2..6 and n 3..9, and refuse a share ID 0 or a degree over k - 1. | T | T | Feature |
| SR-SSS-002 | The Shamir split screen shall never allow k over n. | T | T | Audit IND-H8 |
| SR-SSS-003 | Shamir merge shall recover the secret by Lagrange interpolation at 0 from k shares with different IDs, and refuse repeated IDs. | T | T | Feature |
| SR-SSS-004 | The Shamir coefficients shall be derived from the button press timing pool, the secret being split and the core timer, so they cannot be predicted without the secret, and the split shares shall start at share ID 1. | R | T | Feature, Audit IND-H8 |
| SR-SSS-005 | Entering SHAMIR shall first show, once per power-on, the yellow "SEEDMATE FORMAT" warning: other wallets cannot read the shares, recover them with Seedmate or the backup tool page. | R | T | Feature |
| SR-SSS-006 | The shares shall be readable by the backup tool page and by an implementation written from its published specification (host benches `test/backup`, `check_spec.py`). | T | T | Backup tool |
| SR-SSS-007 | A Shamir share saved to an SD slot (XOR or encrypted) shall keep its share ID with it, in a byte that older firmware and the first Seedmate wrote as zero and do not read; MERGE > FROM SD shall use the ID of the slot when it has one and ask for it when it has none, and the slot lists shall show it. | T | T | Simulator dry run F4 |
| SR-SSS-008 | The screen where K and N of a Shamir split are chosen shall tell the user to write on every share its K and N, its ID and a date, and that shares of another split do not work with these; the words of every share shall be shown with K and N beside the ID. While the shares are on the device, AUTO UNLOAD shall wait at least 30 minutes (never, when it is set to never) and, when it wipes them, shall say whether a share was never shown ("SPLIT NOT FINISHED", discard the shares copied) or ask whether every one was copied. | T | T | Audit 2026-12-22, OP-02 |
| SR-SSS-009 | When WALLET is opened on words the firmware knows to be a Shamir share (one of the split on screen, or one read from a slot that keeps its share ID), it shall first say that they are a share and not the seed, with its ID, that they open another wallet and how the seed is got back; BACK shall return to the words and NEXT open the wallet. | T | T | Audit 2026-12-22, OP-10 |

#### 5.2.6 XOR (XOR)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-XOR-001 | XOR shall combine 2 to 4 seeds of the same size byte by byte and compute the checksum again. | T | T | Feature |
| SR-XOR-002 | Each input shall be taken from the keyboard, a QR code or an SD slot, chosen before each one, with the inputs already loaded listed, and an input of another size shall be refused. | R | T | Feature |
| SR-XOR-003 | The result shall be reproducible by the backup tool page and by any tool that XORs the entropy of BIP39 seeds. | T | T | Backup tool |
| SR-XOR-004 | A result that is all zero (the inputs cancel out, as the same seed twice) shall be preceded by a yellow warning that its words are public; it shall not be refused, since the XOR also shows whether two seeds are the same. | T | T | AI audit 2026-12-20, F-011 |

#### 5.2.7 Obfuscation (OBF)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-OBF-001 | Obfuscation shall offer circular shift (left or right, n bits), NOT, add or subtract to every whole 11 bit group (mod 2048), XOR with a word index repeated every 11 bits, and byte swap, each giving a valid seed with a new checksum. | T | T | Feature |
| SR-OBF-002 | Entering OBFUSCATION shall first show, once per power-on, the yellow "SEEDMATE FORMAT" warning: other wallets cannot undo the obfuscation, recover it with Seedmate or the backup tool page. | R | T | Feature |
| SR-OBF-003 | Every obfuscation shall be undone by the backup tool page and by an implementation written from its published specification (host benches `test/backup`, `check_spec.py`). | T | T | Backup tool |

#### 5.2.8 Mnemonic to cards (CRD)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-CRD-001 | MNEMONIC TO CARDS shall give the card order of the entropy by the beam search of 8 paths (fewest decks first, then the shortest sequence) and the number of decks needed. | T | T | Feature |
| SR-CRD-002 | Entering MNEMONIC TO CARDS shall first show, once per power-on, the yellow "SEEDMATE FORMAT" warning: other wallets cannot read the card order, recover it with Seedmate, the backup tool page or Ian Coleman's BIP39 tool. | R | T | Feature |
| SR-CRD-003 | The card order shown, entered as card entropy in Ian Coleman's BIP39 tool, shall give the same seed, so the encoding can be checked with an independent tool. | T | T | Third party tool |
| SR-CRD-004 | The card order shall be read back by the backup tool page and by an implementation written from its published specification (host benches `test/backup`, `check_spec.py`). | T | T | Backup tool |

#### 5.2.9 BIP85 and derivations (B85)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-B85-001 | The firmware shall derive BIP85 child seeds of 12 or 24 words for an index chosen by the user, from the main menu (seed without passphrase) and from the wallet menu (seed with its passphrase). | T | T | BIP85 |
| SR-B85-002 | From the wallet menu, BIP85 passwords shall be derived from the seed and its passphrase in BASE64 (application 707764', 20 to 86 characters) and BASE85 (application 707785', 10 to 80 characters), for a length (21 by default) and an index chosen by the user; the format, length and index shall be kept for the session. | T | T | BIP85 |
| SR-B85-003 | The password shall be shown in groups of 4 characters with a yellow note that it is a secret, and as QR on request. | R | T | BIP85, Rule 4 |
| SR-B85-004 | Nostr keys shall be derived per NIP-06 (m/44'/1237'/account'/0/0) and shown as npub, and as nsec only after a yellow warning, once per session. | T | T | NIP-06, NIP-19 |
| SR-B85-005 | Every derivation shall show the fingerprint of the root it was derived from. | R | T | Rule 4 |
| SR-B85-006 | Loading a BIP85 child shall wipe every key of its parent, which cannot be gone back to. | R | R | Audit IND-H11 |

#### 5.2.10 Wallet (WAL)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-WAL-001 | The firmware shall derive the wallet keys of the seed on screen and its passphrase only when the wallet is opened, showing each phase of the derivation process, and BACK shall cancel the PBKDF2 of that opening (the only cancellable derivation: see SR-WAL-008 and SR-WAL-011). | R | T | Rule 4 |
| SR-WAL-002 | The wallet shall offer single sig legacy (m/44'), nested segwit (m/49'), native segwit (m/84') and taproot (m/86'), and multisig nested and native (m/48'/../1' and 2'), for accounts 0..255, on mainnet or testnet (coin type 0' or 1'). | T | T | BIP44/48/49/84/86 |
| SR-WAL-003 | The key cache shall be bound to the seed, its size and the passphrase, so the keys of another seed are never shown. | R | T | Feature |
| SR-WAL-004 | The extended public key shall be shown with its origin, as text and as QR (text, or UR crypto-account), and saved to a file card as a descriptor with its BIP380 checksum (single sig: always with the xpub or tpub, from whichever key page). | T | T | BIP380, BCR-2020-015 |
| SR-WAL-005 | Receive and change addresses shall be shown with their index, the account and the fingerprint, and as QR; each branch keeps its own index while the wallet is open. | T | T | Feature |
| SR-WAL-006 | SCAN ADDRESS shall look for a scanned address among receive and change 0..19 of the account (in multisig, the addresses of the loaded descriptor), and on request the next 20 each time. | R | T | Feature |
| SR-WAL-007 | A passphrase shall be taken from the keyboard, a QR code or the vault, shown in full before use, and refused when it is not printable ASCII on one line or does not fit. | R | T | Feature |
| SR-WAL-008 | A new passphrase shall derive the keys again and wipe the multisig keys of the old one. This derivation is not cancellable: BACK does nothing while it runs, and the passphrase reviewed is the one applied. | R | T | Audit IND-H11 |
| SR-WAL-009 | Testnet shall be marked in yellow next to the titles of every wallet screen and of the signing screens. | R | T | Rule 4 |
| SR-WAL-010 | Every change of account, mode, script type or network shall be made in CONFIG and applied only on SAVE, or in the SWITCH WALLET CONFIG question of a PSBT or a descriptor (SR-SIG-003) and applied only on SET. A multisig descriptor loaded for the seed and the account being set fixes the script type and the network of MULTI SIG ("SET BY THE DESCRIPTOR"), to its own ones also when MULTI SIG is chosen again after a change in SINGLE SIG; under another account it fixes nothing. | T | T | Rule 4, audit Neon AUD-L2 |
| SR-WAL-011 | A change of account, mode, script type or network (WALLET CONFIG, or the switch offered for a PSBT or a descriptor) shall derive from the BIP32 root kept since the wallet was opened, with no PBKDF2, shall not be cancellable while it derives, and shall always end in a valid pair of mode and script type. | R | T | Simulator dry run G2 |
| SR-WAL-012 | Before a passphrase is used, the screen that shows it in full shall name in yellow the spaces that cannot be seen there: at its start, at its end, and two or more together. The passphrase shall be used as entered, never trimmed. | T | T | Audit 2026-12-22, OP-06 |

#### 5.2.11 Multisig descriptors (MS)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-MS-001 | The firmware shall read multisig wallet descriptors `wsh(sortedmulti(...))`, `wsh(multi(...))` and their `sh(wsh(...))` forms with up to 7 cosigners, as text (BIP380 checksum verified when present), Coldcard setup file and UR crypto-output, from a QR code, an SD file or the vault, and refuse a key origin of more than 4 steps ("KEY PATH TOO LONG"), a Ypub / Upub key in a native wallet or a Zpub / Vpub key in a nested one ("XPUB TYPE MISMATCH"), a Coldcard file with Policy or Format twice, a vault copy with the same key twice, and keys that do not all end in /<0;1>/* or all in /0/*, in text and in the children path of every key of a UR crypto-output ("KEY PATHS NOT /<0;1>/*"). | T | T | BIP380, BCR-2020-010, audit IND-M9 |
| SR-MS-002 | A descriptor shall be refused unless this seed's key for the account, script type and network is one of its keys, naming the reason: "SWITCH TO ACCOUNT n", "MY KEY DOES NOT MATCH", "SWITCH TO NESTED SEGWIT" or "SWITCH TO NATIVE SEGWIT", "SWITCH TO TESTNET" or "SWITCH TO MAINNET", "MIXED NETWORKS". A descriptor with no key of this seed's master fingerprint ("MY KEY IS NOT IN IT") or with our key at an account over 255 ("ACCOUNT OVER 255") shall be refused before any switch is offered. Loading a descriptor (import or vault) shall first offer the switch of the wallet config to its network, script type and account in one question, a switch cancelled leaving the config as it was, and loading one from the vault in single sig mode the switch to multisig, shown and applied only with OK, as for a PSBT (SR-SIG-003); saving one to the vault shall change nothing. | T | T | Rule 4 |
| SR-MS-003 | A descriptor shall be shown for confirmation with its policy, checksum, fingerprints (ours in green) and receive address 0 before it is loaded. | R | T | Rule 4 |
| SR-MS-004 | Path numbers of 2^31 or more in a descriptor, and CBOR counts that do not fit, shall be refused, never wrapped. | T | T | Audit IND-H6 |
| SR-MS-005 | An account number over 255 in a descriptor or PSBT shall be refused with "ACCOUNT OVER 255". | T | T | Audit IND-H5 |
| SR-MS-006 | The user shall be able to export the loaded descriptor as a UR crypto-output animated QR and as a text file with its checksum. | T | T | Feature |
| SR-MS-007 | Multisig addresses shall be built from every cosigner key of the loaded descriptor. | T | T | Feature |

#### 5.2.12 Signing and reviewing (SIG)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-SIG-001 | The firmware shall read PSBTs version 0 (BIP174) from a file card (binary or base64) and from QR codes (UR crypto-psbt, animated or single, and BBQr). | T | T | BIP174 |
| SR-SIG-002 | The parser shall refuse a PSBT with more than 64 entries in a map, a duplicate key, a known field in the wrong form (a SIGHASH_TYPE not of 4 bytes included), or bytes after the last map, with "BAD FORMAT", and one with a size field not in its shortest form or running past the end of the data with "TRUNCATED"; an input whose map already has 64 entries shall not be signed ("INPUT HAS 64 FIELDS"), and a PSBT that spends the same outpoint in two inputs shall be refused ("DUPLICATE INPUT"). | T | T | BIP174, BIP371, audit IND-M9 |
| SR-SIG-003 | The firmware shall sign only inputs of the mode, script type, account and network chosen in CONFIG, and refuse the others naming what to change: "SWITCH TO SINGLE SIG" or "SWITCH TO MULTI SIG", "SWITCH TO LEGACY", "SWITCH TO NESTED SEGWIT", "SWITCH TO NATIVE SEGWIT" or "SWITCH TO TAPROOT", "SWITCH TO ACCOUNT n", "SWITCH TO TESTNET" or "SWITCH TO MAINNET". When switching the wallet config would make such a PSBT signable, it shall first offer the switch, showing the mode, script type, account, network and the account path before and after it, applied only with OK (BACK leaves the config and signs nothing); the PSBT is then checked again. No switch is offered to a network or script type a loaded multisig descriptor sets, nor to an account over 255. | T | T | Feature |
| SR-SIG-004 | The firmware shall sign only with SIGHASH_ALL (or SIGHASH_DEFAULT on taproot) and refuse any other with "SIGHASH NOT ALL". | T | T | Feature |
| SR-SIG-005 | A previous transaction in an input shall hash to its outpoint, have the output spent and agree with the WITNESS_UTXO of the input when both are there, or the PSBT shall be refused ("PREV TX MISMATCH"). Every input other than taproot shall carry its previous transaction, or the PSBT shall be refused ("PREVIOUS TX MISSING"; legacy "LEGACY NEEDS PREV TX"), unless the setting SIGN WITHOUT PREV TX (off from the factory) is on: then segwit inputs without it shall be signed, the warning "AMOUNTS NOT VERIFIED" shown on the confirmation and their amounts in yellow, and an input of another party (or one already signed) without it shall be accepted, of any type, legacy included, with the same warning; a legacy input that the device signs shall still be refused without it, since its signature commits to no amount. Turning that setting on shall first show a warning that the amounts and the fee cannot be checked. | T | T | Audit IND-H7, Audit L9, Audit R1, Owner, 2026-12-01 |
| SR-SIG-006 | Every key of the PSBT claimed as ours shall be derived again from the seed and compared; a key that does not match shall refuse the PSBT ("INPUT KEY MISMATCH", "CHANGE KEY MISMATCH"), except an input of a script type this firmware never signs, such as a plain P2SH whose redeem script is not segwit, or a path or script of another type carrying our fingerprint, refused with "TYPE NOT SUPPORTED". | T | T | Feature |
| SR-SIG-007 | An output shall be counted as change only when its key, derived again, is ours in the mode being signed; in multisig only when its script is built from every cosigner key of the loaded descriptor. | T | T | Feature, Audit S3 |
| SR-SIG-008 | Before signing, the firmware shall show every destination with its amount and whole address, the fee and the inputs, and offer SIGN only after every destination was shown. | R | T | Rule 4 |
| SR-SIG-009 | The confirmation shall show, when they apply, "HIGH FEE" (fee over 1/4 of what is sent, at least 1/10 of the inputs, or over 1,000 sat/vB), "BURNS BTC" (an OP_RETURN with an amount), "HIGH CHANGE INDEX" (an output of ours over the highest index + 100 of our inputs on its own branch, receive or change, or of all our inputs when none is on it, or at index 1,000,000 or more), "LOCKED FOR n BLOCKS / HOURS / DAYS" (the longest BIP68 relative lock of all the inputs) and "LOCKED UNTIL yyyy-mm-dd" (a binding nLockTime given as a date), "CHANGE NOT VERIFIED" (multisig change without a loaded descriptor) and "TO YOUR SINGLE SIG" or "TO YOUR MULTISIG" (an output to our key of the other mode, counted as sent), "NON-STANDARD OUTPUT" (an output script of no known type), all of them visible before SIGN, on a page of their own when they do not fit; and, while there is room, the branch and index of the verified change after "CHANGE VERIFIED" and a binding nLockTime given as a height ("LOCKTIME BLOCK n"). | T | T | Rule 4, Audit IND-H17, IND-M8 |
| SR-SIG-010 | Signatures shall be ECDSA with RFC 6979 nonces, low S and low R ground as embit does, retrying with a counter while the DER signature exceeds 70 bytes (segwit v0 and legacy) or BIP340 Schnorr with the BIP86 tweak (taproot), each verified before it is released. | T | T | BIP143, BIP340, BIP341, RFC 6979 |
| SR-SIG-011 | The signed PSBT shall be exported as an animated UR QR and as a new file "<name>-signed.psbt", as many times as asked. | T | T | Feature |
| SR-SIG-012 | REVIEW PSBT shall show a PSBT without a seed, with every key and owner marked as not checked, and without signing. There and before signing, an input or output for which the PSBT gives no key shall say so ("NO KEY INFO"), never that it belongs to someone else. | R | T | Feature |
| SR-SIG-013 | No PSBT built to deceive (the hostile PSBT test suite: the psbt_faker corpus, the invalid vectors of BIP174 and the project's own cases) shall make the firmware show as ours, or as change, an output that pays someone else. Every PSBT of the suite shall give its recorded outcome, refused with its reason or shown with the same outputs as ours, in every mode (host bench `test_malicious`); a sample of them shall be signed on the device. | T | T | Hostile PSBT suite |
| SR-SIG-014 | Taproot inputs shall be signed only on the BIP86 key path (the key of the PSBT x-only with no leaf hashes, and the script the P2TR of its BIP86 output key), never trusting TAP_INTERNAL_KEY or TAP_MERKLE_ROOT, with BIP340 signatures made with 32 zero bytes of auxiliary randomness. | T | T | BIP86, BIP340, BIP341 |
| SR-SIG-015 | Signatures shall be deterministic: the same PSBT signed with the same seed shall always give byte-identical signatures (RFC 6979 nonces with embit's low R rule for ECDSA, the signatures of SeedSigner and Krux, 32 zero bytes of auxiliary randomness for BIP340), so an independent tool can compute the signature expected and detect a device whose signatures leak its key; 20 runs out of 20 of the "Check my SeedSigner" test of testqrs.com (a new random test key and transaction each run, over the native segwit, taproot, nested and legacy types) shall match. | A | T | Independent check, RFC 6979, BIP340 |
| SR-SIG-016 | With a multisig descriptor loaded, a multisig input whose script is not built from the keys of that descriptor shall be refused ("INPUT NOT IN WALLET"), even when it holds our key. | T | T | Security analysis R-01 |
| SR-SIG-017 | A PSBT of up to 8,750 bytes shall be accepted, from QR codes or a file (binary or base64); a larger one shall be refused with "PSBT TOO BIG", and a descriptor file over that size with "FILE TOO BIG". | T | T | Feature |

#### 5.2.13 QR codes (QR)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-QR-001 | The firmware shall rebuild UR messages from animated QR codes with the fountain decoder (up to 35 parts of 250 bytes), use only frames with the part count, message length, checksum and fragment length of the first frame, keep every frame that adds information to those kept, so that a message is complete as soon as the frames read are enough, start from a cleared buffer, and refuse a message whose CRC-32 does not match. | T | T | BCR-2020-005, audit IND-H18 |
| SR-QR-002 | The firmware shall rebuild BBQr series (encodings H, 2 and Z) within the 11,952 bytes of its buffer and refuse a series of mixed files. | T | T | BBQr |
| SR-QR-003 | Every QR code read and refused during a scan shall be named on screen: "LOWER THE QR DENSITY", "UR MESSAGE TOO BIG", "UR OF ANOTHER MESSAGE", "NOT A UR:CRYPTO-PSBT QR" (or the UR type expected), "MIXED UR AND BBQR", and for BBQr "BBQR CODE NOT READABLE", "BBQR ENCODING UNKNOWN", "BBQR OF ANOTHER FILE", "BBQR PARTS DO NOT MATCH", "BBQR FILE TOO BIG", "BBQR DATA DAMAGED", "BBQR IS NOT A PSBT", "BBQR IS NOT TEXT". | R | T | Rule 4 |
| SR-QR-004 | The header of every UR frame shall be read within the frame, with part number at least 1 and a message length; a byte that the scanner link reports with an error (overrun, framing, parity) shall make the code refused, never stored; in an animated scan, when bytes are lost (a full receive buffer or a line error), the code being read and the next one shall be dropped ("CODE READ WITH ERRORS"), never decoded. | T | R | Audit IND-H6, IND-H18 |
| SR-QR-005 | Before every scan the firmware shall close the setting codes of the scanner in its RAM, so a QR code cannot reconfigure it, and set its RAW OUTPUT (bytes passed as they are in the code, no transcoding) and read it back; while RAW OUTPUT is not confirmed, a seed QR with a byte over 0x7F shall be refused ("SCANNER CHANGES BYTES") and QR READER shall name such a code "SCANNER CHANGES BYTES" in yellow. | R | T | Feature, scanner bug of 2026-12-01 |
| SR-QR-006 | QR READER shall show any code read, typed, without loading or saving it, and wipe it on exit. | R | T | Feature |
| SR-QR-007 | QR FROM TEXT shall make the smallest QR up to version 11 for up to 320 characters, and warn in red first when the text is a seed. | T | T | Feature |
| SR-QR-008 | The QR generator shall refuse data that does not fit the version and error correction level asked. | T | A | Audit IND-H5 |
| SR-QR-009 | After an animated scan the firmware shall restore every register of the scanner it changed, the mode first, and say so on screen when it cannot; the scanner shall never be left reading on its own. | R | T | Dependability analysis SH-05 |

#### 5.2.14 Vault (VLT)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-VLT-001 | The vault shall keep encrypted entries (notes, logins, passphrases, cards, passwords, multisig descriptors) on a seed card, with a key derived from the seed and passphrase by BIP85 (hex, 32 bytes, index 8377). | T | T | Feature |
| SR-VLT-002 | Each record shall be sealed with AES-256-GCM, its nonce derived from the key, counter, header and text, and its sector bound by the authenticated data. | T | R | Feature |
| SR-VLT-003 | The header shall record the nonces as used before any record is written, and every record shall be read back and decrypted after writing. | T | R | Feature |
| SR-VLT-004 | Every write shall check the marker, the vault ID and the counter of the card first, and leave the vault without writing ("CARD CHANGED") when the card is not the one opened; creating an empty vault shall check again, after its confirmation, that the card is initialized and its header sector blank. | T | T | Feature |
| SR-VLT-005 | Records of other seeds or passphrases on the same card shall not be shown nor counted. | T | T | Feature |
| SR-VLT-006 | Deleting an entry shall ask for a red confirmation. | R | T | Rule 4 |
| SR-VLT-007 | The QR code of a vault entry whose text is a seed shall be preceded by the red seed warning of SR-QR-007, the text tested with and without its title. | T | T | Rule 4 |
| SR-VLT-008 | A record sector in use by any seed or passphrase shall never be given to a new entry: the map of used records in the header is common to every vault key on the card. | T | R | Feature |
| SR-VLT-009 | The backup tool page shall open the vault of such an image with the seed and passphrase, without the device: every entry in use, multisig descriptors as text included, read by the copy of the header when the header is damaged, and by trying every record, with a warning, when both are; the format shall be published so that an implementation written from it alone does the same (host benches `test/backup`, `check_spec.py`). | T | T | Backup tool |

#### 5.2.15 Tools (TOOL)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-TOOL-001 | EFF PASSWORD shall make 1 to 12 words of the EFF short list 1 from 4 dice each, with optional digits, first letter capital and separator, and show its equivalent entropy in bits. | T | T | Feature |
| SR-TOOL-002 | The text editor shall edit printable ASCII with three layers, insert text from a QR code or an EFF password, and keep the old text on CANCEL; CANCEL with something typed, inserted or deleted shall ask first, and going back from the question shall keep every change. | R | T | Feature; Audit 2026-12-22, OP-23 |
| SR-TOOL-003 | SEED RECOVERY shall take a mnemonic of 12 or 24 words with any checksum, an optional passphrase and an address read by QR, and try in this order the words as typed, every swap of two words, every word replaced by one of the same first letter and every word replaced by any other, deriving only the candidates whose checksum is right. | T | T | Feature |
| SR-TOOL-004 | SEED RECOVERY shall derive each candidate at the script type and network of the address (1..., 3... as BIP49, bc1q, bc1p, and their testnet forms), at the account and address index given, or receive 0 to 19 when the index is not known, and refuse with the reason an address that is not valid, a multisig (P2WSH) one or one of another type. | T | T | Feature |
| SR-TOOL-005 | SEED RECOVERY shall show before it starts what it tries, the number of checks and the longest time, and during the search the phase, the word or words changed, the checks done, the time left and a progress bar, blink the activity LED, and stop with BACK at any time. | R | T | Rule 4 |
| SR-TOOL-006 | SEED RECOVERY shall show the seed found as what was changed (the words swapped, or the word and the one typed) and the address found with its path, load it with its passphrase, script type, network and account only with OK, and wipe the typed words and every candidate on leaving. | R | T | Rule 4 |
| SR-TOOL-007 | RESOURCES shall show as QR codes, each readable by a phone camera, the links of the user manual and of the pages of the project (backup tool, dice tester, word lists, security page), and OBFUSCATION > HOW TO the link of its explanation. Every link shall start with "https://". The links open on line; the backup tool can be saved and used with no connection, and RESOURCES shall say so on its entry ("USE IT OFFLINE"). | R | T | Feature |

#### 5.2.16 Settings (SET)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-SET-001 | The firmware shall keep these settings across power off and updates, with these factory defaults on a blank page, on a setting that a record lacks and on a record without its complements (firmware before 2026-12-06): SEEDQR off, UNENCRYPTED SD SAVE off, SIGN WITHOUT PREV TX off, decoy game off, STOPWATCH SEED off, AUTO UNLOAD 10 minutes (never, 5, 10, 20 or 30 minutes), KEF ITERATIONS 100,000 (10,000 to 300,000 in steps of 10,000). | T | T | Feature, audit IND-H13 |
| SR-SET-002 | Changing one setting shall keep every other one. | T | T | Audit IND-H2 |
| SR-SET-003 | Every change shall be confirmed on screen as permanent, and a failed write reported. Turning on SEEDQR or UNENCRYPTED SD SAVE shall first show its red or yellow warning, and STOPWATCH SEED a yellow note that the origin of its entropy cannot be verified (SIGN WITHOUT PREV TX: SR-SIG-005). | T | T | Rule 4 |
| SR-SET-004 | The settings log shall never program a slot twice without an erase, a half written record shall not be taken (every byte checked, the KEF field and flags2 by their complements, so a record programmed in part is never taken), and a new record shall go after the last slot used. | T | A | Feature |
| SR-SET-005 | AUTO UNLOAD shall wipe everything after the chosen time without a button press (at least 30 minutes on the shares of a Shamir split, SR-SSS-008) and say so on screen only after the wipe. The time shall restart with a key press, a progress step and a QR code read; it shall not run on the start and main screens, and while the scanner is reading it shall wait until the scan stops and the scanner is restored. | T | T | Audit IND-H1 |
| SR-SET-006 | When the settings page cannot be read (an uncorrectable ECC error, as a write or an erase cut by a loss of power can leave), the firmware shall erase it, restart with the factory defaults and say "SETTINGS RESET" once; if the page stays unreadable it shall stop as for any other exception (SR-REL-004) and not erase again. | T | T | Power cut bench, 2026-12-13 |

#### 5.2.17 Decoy (DEC)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-DEC-001 | When the decoy is enabled, the device shall start a snake game showing nothing of Seedmate from power-on (the bootloader draws only a bar, SR-BL-012), unless OK + RIGHT are held at power-on. The warnings of the bootloader come first, decoy or not: with an unofficial firmware, one changed in flash or a flash that cannot be read, the decoy hides nothing. | R | T | Feature |

#### 5.2.18 Bootloader (BL)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-BL-001 | The bootloader shall install `UPDATE.HEX` from a FAT16 or FAT32 SD card when the user selects UPDATE FIRMWARE in SETTINGS (the application sets the update flag and restarts), when there is no application, or when OK + BACK are held at power-on. | R | T | Feature |
| SR-BL-002 | The bootloader shall read and check the whole file (at most 1 MB; records, checksums, end record, addresses within the application area and a reset block) before touching the flash, and refuse a file for another device. A card whose file system header is out of range (sectors per cluster not a power of two, bytes per sector not 512, no FAT or more than two, a FAT size of 0 or of 2^30 sectors or more, a system area larger than the volume, a FAT32 root directory cluster outside the volume) shall be refused as "NOT FAT16 OR FAT32" before any flash is touched. The signing page shall refuse to sign a file that this check would refuse. | T | T | Feature, Audit P1, IND-M7, IND-M2 |
| SR-BL-003 | The bootloader shall show the SHA-256 of the file and ask OK before erasing, hash the file again while writing, and erase the application again if the two differ. | T | R | Feature |
| SR-BL-004 | The bootloader shall verify the LMS signature (RFC 8554) of `UPDATE.SIG` over the SHA-256 of the file and say "OFFICIAL FIRMWARE" in green or "UNOFFICIAL FIRMWARE" in red with the reason, letting the user install unofficial firmware after a warning. | T | T | RFC 8554 |
| SR-BL-005 | The bootloader shall write the application's reset block last, so an interrupted update leaves no application that can start. | T | T | Feature |
| SR-BL-006 | At every boot, the bootloader shall show the "UNOFFICIAL FIRMWARE" screen with the hash of the application before starting one not recorded as official. | R | T | Feature |
| SR-BL-007 | Before starting the application, the bootloader shall write protect the bootloader and the application flash until the next reset, lock the protection registers and read them back, and not start the application when they did not take ("FLASH NOT LOCKED", OK restarts). | R | R | Audit B2, IND-M1 |
| SR-BL-008 | The bootloader shall never touch the settings page. | T | T | Feature |
| SR-BL-009 | The bootloader shall refuse a card that is not FAT16 or FAT32 with "NOT FAT16 OR FAT32", leaving the application as it was. | R | T | Feature |
| SR-BL-010 | The bootloader shall read back every double word it programs and stop the update with a flash error when it differs. | R | A | Audit B4 |
| SR-BL-011 | The bootloader shall install an older version as well as a newer one (no anti-rollback), the signature being the check of origin. | R | T | Audit IND-H3 |
| SR-BL-012 | After an update, the bootloader shall record the SHA-256 of the application area as written; at every boot of an application it installed, it shall compute it again, drawing a progress bar and no text, start the application without a word when it matches (so that the start says nothing of the device, SR-DEC-001), with the start screen in view within 6 seconds of the power-on, and, when it differs, show "APP CHANGED IN FLASH" in red and never start it: OK shall lead to the update from the SD card, which installs an application again. | R | T | Audit IND-C2, decided by the user on 2026-12-05; audit 2026-12-22, OP-03; a changed application not started, decided by the user on 2026-12-27 |
| SR-BL-013 | At every start, before it trusts them, the bootloader shall read whole the page of the application reset block and its state page; one that cannot be read (an uncorrectable ECC error, as a power cut can leave) shall be erased and the device restarted, so it counts as no application or as no record of it, and one that stays unreadable shall be told ("FLASH READ ERROR"), never erased without end. | T | T | Power cut bench, 2026-12-13 |
| SR-BL-014 | At power-on the display shall stay dark until its first image is drawn: no white or random screen shall be seen. | R | T | Owner, 2026-12-26 |

### 5.3 Performance requirements (PERF)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-PERF-001 | The firmware shall answer a button press within 200 ms on every screen that waits for one. | A | T | Rule 4 |
| SR-PERF-002 | Every operation that can take 0.5 s or more on the device (a PBKDF2, a curve multiplication, which takes about 1.3 s, a signature, a pass over SD card sectors, a file read or written) shall show on screen what it is doing before it starts, with a progress bar and the step running when it has more than one step, and blink the activity LED every 150 ms while it runs. | T | T | Rule 4 |

### 5.4 Interface requirements (IF)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-IF-001 | The firmware shall exchange data only through the SD card, the QR scanner and the display, and shall not transmit any secret to the scanner. | R | I | Feature |
| SR-IF-002 | The file and QR formats shall follow their specifications of RD3, checked against official vectors or files of other wallets. | T | T | RD3 |
| SR-IF-003 | Colours shall keep one meaning on every screen (white data, gray title, yellow warning, orange selection, green success, red error, cyan progress, magenta the bits of the last entropy input). | R | I | Rule 7 |
| SR-IF-004 | The firmware shall work with the wallets Sparrow, Electrum and Nunchuk: each shall import the extended key or the descriptor the device exports and show the same receive and change addresses; the PSBTs each makes, single sig and multisig, brought to the device by each way the wallet offers (file, UR QR, BBQr), shall be reviewed with the amounts, addresses and fee the wallet shows, signed, and accepted back by the wallet as fully signed. | R | T | Interoperability |

### 5.5 Operational requirements (OPR)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-OPR-001 | Every flow shall be cancellable with BACK before any irreversible step. | R | T | Rule 4 |
| SR-OPR-002 | The firmware shall never sign, write to the SD card, export or change a setting without a confirmation that shows what will happen. | R | T | Rule 4 |
| SR-OPR-003 | Every refusal or failure shall name its specific cause on screen, in lines of at most 26 characters that fit the screen whole. | R | T | Rule 4 |
| SR-OPR-004 | Verified facts and unverified claims shall be shown apart, by colour and label. | R | T | Rule 4 |
| SR-OPR-005 | Every screen that waits for a button press shall show the grid with only the buttons that act, labelled with their action, except the screens where the grid does not fit or would hide what they show (full screen QR codes, the start screen, the decoy game); a button that also acts when held may be explained by a short note next to the grid. | R | I | Rule 6 |

### 5.6 Resources requirements (RES)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-RES-001 | The application shall fit 0x9D004000..0x9D03F7FF (238 KB) and leave the settings page untouched. | I | I | Rule 3 |
| SR-RES-002 | Static RAM shall leave at least 8,176 bytes of stack (8 KB less the 16 bytes at the top of RAM that hold the bootloader update flag, SR-RES-004), and the stack shall never overflow; an overflow shall stop the device with "STACK OVERFLOW", after wiping the variables and the stack as far as the damaged memory allows, and say "SECRETS WIPED" only once that is done. | A | T | Rule 3, Audit R2 |
| SR-RES-003 | The firmware shall use no dynamic memory and no recursion. | A | R | Rule 3 |
| SR-RES-004 | RAM address 0x80007FF8, in the last 16 bytes that the linker scripts of the application and the bootloader leave out of the RAM and so of both stacks, shall be used only for the bootloader update flag. | I | R | Rule 3 |

### 5.7 Design requirements and implementation constraints (DES)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-DES-001 | The application (`-Os`, link time optimization) and the bootloader (`-O2`) shall build with XC32 v6.00, both with `-Wall -Werror` and no compiler warning (the lto-wrapper note that the link time step runs serially is not one). | I | I | Build |
| SR-DES-002 | Third party code shall be used unchanged where possible; every local change shall be marked "Seedmate" and listed with its reason. | R | R | Reuse |
| SR-DES-003 | Code, comments, texts and documents shall be in English; reports of independent reviewers are kept as delivered, in their own language, with their dispositions in English. | R | R | Rule 1 |
| SR-DES-004 | The pseudo random generator of the UR decoder shall never be used for entropy. | R | R | Feature |

### 5.8 Security and privacy requirements (SEC)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-SEC-001 | The device shall keep no secret when off: no seed, key, passphrase, password or vault content shall be written to its flash. | R | I | Design claim |
| SR-SEC-002 | Every return to the main menu, UNLOAD SEED and AUTO UNLOAD shall wipe from RAM the seed, every copy of it and of what derives from it, the keys, the passphrase and the multisig wallet. | T | R | Feature, Audits A1-A3 |
| SR-SEC-003 | Buffers that held a secret shall be wiped as soon as they are no longer needed (SD sector buffer after a slot is read, QR buffers on exit, beam buffers after use). | T | R | Audits A1, IND-H11 |
| SR-SEC-004 | A seed card shall never be written by the file functions, and a file card never initialized by mistake. | T | T | Feature |
| SR-SEC-005 | The firmware shall install only what the user confirms after seeing the file hash and the signature result. | R | T | Feature |
| SR-SEC-006 | A running application shall not be able to rewrite the bootloader, its state page or itself; only the settings page shall stay writable. | R | T | Audit B2, B3 |
| SR-SEC-007 | No data of the user's real wallets and no personal data of the user shall be in the repository or the firmware. | I | I | Rule 5, Rule 10 |
| SR-SEC-008 | Every input from a QR code or the SD card shall be bounded before it is copied or indexed. | T | A | Audits IND-H5, IND-H6 |
| SR-SEC-009 | The ECDSA nonce inverse, the curve multiplication by a secret, the AES key schedule and block, HMAC-SHA512 and the comparison of authentication tags shall take a time independent of the secret; the GHASH multiplication of AES-GCM is the accepted exception (security analysis R-09). | T | R | Audit IND-H9 |

### 5.9 Portability requirements

None: the firmware is specific to its hardware.

Note: the firmware may be ported to other hardware in the future. Being open
source, anyone may do it; such a port is a new software item with its own
requirements and is not covered by this specification.

### 5.10 Software quality requirements (QUA)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-QUA-001 | Deleted in issue 0.3: a rule of the development process, not of the software; moved to `software-product-assurance-plan.md`, section 7.4. | - | - | Owner, 2026-11-28 |
| SR-QUA-002 | Statement and decision coverage shall be 100 % as the SPAP states (category B), with analysis for code not run on the host. | A | A | ECSS-E-ST-40_0860135 |
| SR-QUA-003 | The project's own code (not the third party code, adopted as published) shall build with `-Wall -Werror`, use no dynamic memory, and follow the rules of MISRA C:2012 as its compliance record states (`SW/docs/misra.md`): no violation of a mandatory rule, every required rule followed or covered by a deviation record of its own with its reason and compensation, every advisory rule applied or disapplied by name; and in the files that read outside data or handle secrets (`psbt.c`, `psbt_sign.c`, `descriptor.c`, `vault.c`, `kef.c`, `fountain.c`, `sd_clone.c`) every finding of the rules that can hide a defect shall be reviewed with its reason. | A | R | SPAP 7.3; owner, 2026-12-15 |

### 5.11 Reliability requirements (REL)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-REL-001 | A power cut during an SD write shall never leave the vault header or an encrypted slot in a state read as valid with other content, and shall leave the vault opening with its state before or after the change (a copy of the header, written first); an unencrypted slot (off from the factory) keeps the one byte checksum of the first Seedmate, for compatibility, which a sector half written by the card could match 1 time in 256. | T | T | Feature |
| SR-REL-002 | When a consistency check of the crypto library fails, which only a hardware fault or fault injection can cause, the device shall release no result, wipe the variables and the stack, stop with "FAULT DETECTED" and say "SECRETS WIPED". | A | A | Feature |
| SR-REL-003 | The firmware shall measure the supply voltage, show "LOW BATT" on the main menu under 3.10 V, and under 2.95 V refuse every SD card write before it starts, saying "BATTERY TOO LOW" and that nothing was written; a write refused during a long operation shall name the same cause; a measurement that fails shall block nothing and be shown as "BATTERY NOT MEASURED". | R | T | HR-PWR-006 |
| SR-REL-004 | A processor exception (an address with nothing in it or not aligned, an instruction that does not exist, program flash its ECC cannot correct) other than the one of SR-SET-006 shall wipe the variables and the stack, whatever the state of the stack, and stop the device with "DEVICE ERROR", the kind and the address of the exception for a report, and "SECRETS WIPED" once that is done. | A | A | Audit 2026-12-22 |

### 5.12 Maintainability requirements (MNT)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-MNT-001 | Deleted in issue 0.3: a rule of the development process, not of the software; moved to `software-product-assurance-plan.md`, section 9 (D5). | - | - | Owner, 2026-11-28 |
| SR-MNT-002 | Deleted in issue 0.3: a rule of the development process, not of the software; moved to `software-product-assurance-plan.md`, section 6.5. | - | - | Owner, 2026-11-28 |

### 5.13 Safety requirements

None beyond security (5.8): the device controls no physical process.

### 5.14 Configuration and delivery requirements (CFG)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-CFG-001 | The builds of the application and of the bootloader shall be reproducible: the same `.hex` from any clone or folder. | T | I | Reproducible build |
| SR-CFG-002 | Deleted in issue 0.3: a rule of the development process, not of the software; moved to `software-product-assurance-plan.md`, section 6.4. | - | - | Owner, 2026-11-28 |
| SR-CFG-003 | The version shall be shown on the start screen and in SETTINGS. | R | I | Feature |
| SR-CFG-004 | SETTINGS > MCU SERIAL NUMBER shall show the MCU serial number, the stack peak since power-on, whether the flash is locked ("FLASH LOCK OK" in green or "FLASH NOT LOCKED" in red) and the supply voltage; SETTINGS shall show the versions of the firmware and of the bootloader ("BOOT ?" for a bootloader without its tag). | R | T | Audit B3, Rule 3 |
| SR-CFG-005 | The distributed units shall show "OFFICIAL FIRMWARE" only for official releases: their bootloader shall hold a key used only to sign official releases, so no test version is taken as official. | I | I | Audit IND-H3 |

### 5.15 Data definition requirements (DAT)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-DAT-001 | The SD layout shall be: sector 0 legacy slot 1, sectors 1..199 slots 2..200, vault header copy 500, vault header 501, vault records 502..2046, marker 2047. | R | T | Feature |
| SR-DAT-002 | A stored format changed by a new firmware shall still be read as an older firmware wrote it (slots, vault records, settings records); a settings record without its complements (before 2026-12-06) is ignored instead and gives the factory defaults, since a record cut half way could look like one. | T | T | Rule 9 |
| SR-DAT-003 | The BIP39 English word list and the EFF short word list 1 shall be the official files word for word (the SHA-256 of the files rebuilt from the firmware lists checked by host benches). | T | I | BIP39, EFF |

### 5.16 Human factors requirements (HF)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-HF-001 | The texts of the interface (titles, menus, labels, messages) shall be in upper case. Data shall keep its own case: the BIP39 words and the fingerprint of a KEF ID shall be shown in lower case; passphrases, EFF and BIP85 passwords, vault entries, texts read from QR codes, file names, addresses, extended keys, descriptors, npub and nsec shall be shown exactly as they are, upper and lower case each where the data has it. | R | I | Rule 7 |
| SR-HF-002 | Each menu entry shall have a help line of up to 26 characters naming what it does, when the screen has room for it. | R | I | Feature |
| SR-HF-003 | UP and DOWN held down shall repeat (after 500 ms, every 120 ms), never on entropy screens; OK, BACK, LEFT and RIGHT shall never repeat, except BACK as DEL in the text editor (SR-HF-004), BACK held on the raw dice screen to delete rolls, and the numbers of a row that LEFT and RIGHT change (account, index, length). | R | T | Feature |
| SR-HF-004 | In the text editor, BACK (DEL) held down shall delete again at the same pace as SR-HF-003. | R | T | Feature |

### 5.17 Adaptation and installation requirements (INS)

| ID | Requirement | Ver. | Val. | Src. |
|---|---|---|---|---|
| SR-INS-001 | A new scanner shall be set up once as `SW/docs/scanner-setup.md` says; the firmware shall not write the scanner's flash. | R | T | Feature |

## 6. Validation requirements

The validation method of each requirement is its column Val. in section 5.
The device tests that carry out the methods T and I are those of
`SW/docs/validation/firmware_validation.html`; each names the requirements it
covers, in its text or in its Requirements line.

## 7. Traceability

The source of each requirement is its column Src. (backward trace). The
forward trace to the device tests and the reverse trace are checked by
`SW/test/qa/trace.py`: no requirement of validation method T without a test,
no test naming a requirement that does not exist, and the tests that name
none are listed. The same script checks the verification methods:
every requirement of verification method T is named by a bench of the PC
(`SW/test/`, the scripts of its simulator included).

## 8. Logical model

The application is one state machine (`state_t` in `main.c`): the main menu
and its functions (CREATE, LOAD, BIP85, OPSEC, TOOLS, SD CARD, RESOURCES,
SETTINGS); a loaded seed opens the words screen, from which SEED BACKUP and
the wallet menu (SIGN, PASSPHRASE, DERIVE, VAULT, XPUB, ADDRESSES, CONFIG,
UNLOAD SEED) are reached; every return to the main menu wipes the session.
The bootloader runs before it at every power-on. `SW/CLAUDE.md` describes
each state and function.

## 9. Open points for the project owner

None. The points the project owner decided in the review of issue 0.2
(2026-11-28) are now part of the requirements; the findings of the
independent QA review and what was done with each are in
`qa-documents-review-dispositions.md`.

## 10. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.1 (corrections of the documentation review) | 2026-12-18 |
| Project owner | Approved, issue 1.2 (SR-CFG-005 validated by inspection) | 2026-12-19 |
| Project owner | Approved, issue 1.3 (SR-MS-001, children path of a UR key) | 2026-12-20 |
| Project owner | Approved, issue 1.4 (decisions on the AI audit of 2026-12-20) | 2026-12-20 |
| Project owner | Approved, issue 1.5 (SR-WAL-005, an index per branch) | 2026-12-21 |
| Project owner | Approved, issue 1.6 (decisions on the audit of 2026-12-22) | 2026-12-22 |
| Project owner | Approved, issues 1.7 and 1.8 (the last decisions on the same audit) | 2026-12-23 |
| Project owner | Approved, issue 1.9 (SR-BAK-011 and SR-VLT-009) | 2026-12-23 |
| Project owner | Approved, issue 1.10 (SR-SD-011, FORMAT FILES CARD) | 2026-12-23 |
| Project owner | Approved, issue 1.11 (SR-SD-012, CLONE SEED CARD; SR-SD-009) | 2026-12-25 |
| Project owner | Approved, issue 1.12 (SR-BL-014; `sd_clone.c` in SR-QUA-003) | 2026-12-27 |
| Project owner | Approved, issue 1.13 (SR-BL-012, 6 seconds from the power-on to the start screen) | 2026-12-27 |
| Project owner | Approved, issue 1.14 (SR-BL-012, a changed application is not started) | 2026-12-27 |

## 11. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.3 | 2026-11-28 | After the owner's review of issue 0.2 and the independent QA review (`qa-documents-review-dispositions.md`). |
| 0.3 (draft changes) | 2026-11-29 to 2026-12-16 | The requirements changed with the firmware since issue 0.3 (the full list goes in issue 1.0, the v1.0 baseline), among them: the bootloader reads FAT32 too (file card term, SR-BL-001, SR-BL-009, 2026-12-02); the fountain decoder keeps every frame that adds information (SR-QR-001, 2026-12-15); the vault header copy in sector 500 (SR-DAT-001); the MISRA compliance record (SR-QUA-003); the links of RESOURCES (new SR-TOOL-007); on 2026-12-16 which data keeps its case (SR-HF-001), TYPE NOT SUPPORTED for a plain P2SH (SR-SIG-006) and SR-BAK-004 verified by test; on 2026-12-17, after a review for requirements missing against the security and dependability analyses, new SR-ENT-014 (the device's own random values), SR-SD-009 (time bounds, card removed, SDSC), SR-SIG-016 (input of another multisig wallet), SR-SIG-017 (PSBT size limit), SR-QR-009 (scanner restored), SR-VLT-007 (seed warning before a vault QR) and SR-DAT-003 (official word lists), and SR-SET-003 (warnings before risky settings), SR-SET-005 (what restarts AUTO UNLOAD), SR-HF-003 (keys that never repeat), SR-SEC-009 (every function that handles secrets, verified by test), SR-WAL-006 (multisig) and SR-CFG-004 (the bootloader version) extended; on 2026-12-17, after the Neon and Carbon AI audits (`SW/docs/security-audit.md` section 17), SR-SIG-005 (legacy inputs of another party), SR-QR-004 (codes dropped after lost bytes), SR-BAK-007 (the marker after the overwrite question), SR-SD-003 (a file card refused, verified by test) and SR-MS-001 (key branches). |
| 1.0 | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. Its content is issue 0.3 with the draft changes listed above. |
| 1.1 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`, DOC-17, DOC-19; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: SR-PERF-002 bounded at 0.5 s on the device, named examples, the bar only for operations of several steps, verified by the simulator's check of curve multiplications with nothing shown (HOST-06); SR-OPR-003 bounded by the screen (26 characters a line); SR-WAL-001 names SR-WAL-011; new SR-ENT-015 (entropy screens start empty, DSA FM-03) and SR-VLT-008 (the map of used records shared by every key, DSA FM-18); approval table added. |
| 1.2 | 2026-12-19 | SR-CFG-005 validated by inspection instead of test (owner, 2026-12-19): no unit was delivered before the release key of 2026-12-16, so every unit carries it and no unit trusts the retired test key; device test BOOT-20, which checked a delivered unit against a build of the retired key, removed. The inspection: the key of `boot_lms.c` is the one of `SW/signatures/SIGNATURES.md` and not the retired one (`test_lms.js`). |
| 1.3 | 2026-12-20 | SR-MS-001: the children path of every key of a UR crypto-output follows the rule of the text keys, /<0;1>/* or /0/* for every key (AI audit of 2026-12-20, F-004; fix decided by the owner). |
| 1.4 | 2026-12-20 | Decisions of the owner on the AI audit of 2026-12-20 (`docs/security-audit.md` section 18): SR-SIG-002 refuses a PSBT that spends one outpoint twice (F-008); SR-SIG-009 names a BIP68 relative lock and a nLockTime given as a date, shows a nLockTime given as a height and the path of the verified change, and takes the change index against our inputs on the change branch, with a cap (F-002, F-003); SR-ENT-006 asks for the words to be drawn at random (F-011); new SR-XOR-004, the warning of an all zero XOR (F-011). |
| 1.5 | 2026-12-21 | SR-WAL-005: RECEIVE ADDRESS and CHANGE ADDRESS keep an index each (asked by the owner on 2026-12-21; until then one index was shared, so receive 5 opened change at 5). |
| 1.6 | 2026-12-22 | Decisions of the owner on the audit of 2026-12-22 (`docs/security-audit_opus5_6.md`; `docs/security-audit.md` section 19): new SR-SSS-008 (labels of the Shamir shares, AUTO UNLOAD on them) and SR-WAL-012 (spaces of a passphrase); SR-SIG-009 (the longest relative lock, high fee over 1,000 sat/vB, the index against its own branch); SR-BL-012 and SR-DEC-001 (a healthy start draws a bar and no text; what the decoy cannot hide); SR-RES-002 (the memory wiped at a stack overflow); SR-SET-005 (at least 30 minutes on the shares of a split, as SR-SSS-008). Texts corrected to what the firmware does: SR-SIG-002 (which refusal says "TRUNCATED"), SR-MS-004 (2^31), SR-SEED-002 (SEED RECOVERY), SR-TOOL-007 (links that open on line). SR-ENT-010 keeps its text and is now true: the backup tool page makes the stopwatch, word pick and triple mnemonic seeds too. |
| 1.7 | 2026-12-22 | Further decisions of the owner on the same audit: SR-SIG-012 (an input or output without key data says "NO KEY INFO", never an address of someone else, OP-15); SR-REL-002 (the memory wiped at "FAULT DETECTED", verified by analysis of the memory of the real binary, HOST-07). SR-OPR-001 keeps its text and is now true on the stopwatch screen (OP-14). |
| 1.8 | 2026-12-22 | The last decisions of the owner on the same audit: new SR-SD-010 (CRC of the SD card, OP-07), SR-SSS-009 (WALLET on a Shamir share, OP-10) and SR-REL-004 (a processor exception wipes the memory and says so); SR-SD-001 and SR-SD-002 (the vault records in the warnings, OP-13), SR-TOOL-002 (CANCEL asks, OP-23), SR-TOOL-007 (complete links, "USE IT OFFLINE", OP-24), SR-SET-006 (names SR-REL-004). Issues 1.7 and 1.8 approved by the owner on 2026-12-23, with SR-SD-010 worded as three tries in all. |
| 1.9 | 2026-12-23 | The backup tool page reads the seed card (asked by the owner): new SR-BAK-011 (encrypted seeds and seed slots) and SR-VLT-009 (the vault). No change of the firmware. Approved by the owner on 2026-12-23. |
| 1.10 | 2026-12-23 | New SR-SD-011, FORMAT FILES CARD (asked by the owner for the first release); the file card term names it. Approved by the owner on 2026-12-23. |
| 1.11 | 2026-12-25 | New SR-SD-012, CLONE SEED CARD (asked by the owner for the first release); SR-SD-009 says that a card put in after the power-on works at the first try (found on the device). Approved by the project owner on 2026-12-25. |
| 1.12 | 2026-12-27 | After the review of the validation page and the specifications: new SR-BL-014 (no white screen at power-on, which device test BOOT-25 already checked); SR-QUA-003 names `sd_clone.c` among the files whose findings are reviewed, as done since 2026-12-25. Approved by the project owner on 2026-12-27. |
| 1.13 | 2026-12-27 | SR-BL-012: the time is counted from the power-on to the start screen, what a user can measure, and its limit is 6 seconds instead of 5 for the hash alone (about 5.5 s measured by the owner on the device in BOOT-22 on 2026-12-27; both the change and the limit asked by the owner). Approved by the project owner on 2026-12-27. |
| 1.14 | 2026-12-27 | SR-BL-012: an application that is no longer what the update wrote is not started any more; until now OK started it after the warning. Decided by the owner on 2026-12-27: no legitimate use needs it (a firmware of the user's own, installed from the card, has its right record), and a device that handles seeds must not run damaged code. Unofficial firmware is still installed and started with its warning (SR-BL-006). Approved by the project owner on 2026-12-27. |
