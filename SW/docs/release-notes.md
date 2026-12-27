# Seedmate firmware - release notes

## v2.0rc2 (release candidate 2, in progress; this build of 2026-12-27)

Changes since v2.0rc1 (application `afbf7d52...9019`, signed with index 0 on
2026-12-26, `signatures/000_2026-12-26_v2.0rc1/`):

- The screen no longer flashes white at power-on, nor when the application
  starts after the bootloader: the backlight is lit once the display is black
  (application and bootloader).
- CREATE > STOPWATCH: the entry is no longer named "TEST ONLY"; it is still off
  from the factory, and its warnings stay.
- Bootloader: an app that changed in the flash since it was installed is not
  started any more; OK leads to the update from the SD card.

A release candidate of the firmware for Seedmate Lynx (v2 hardware,
PIC32MM0256GPM036). It turns the offline seed calculator into an offline
Bitcoin signer: the device keeps no secrets, every seed is typed, scanned or
read from a card each session and wiped when it is unloaded.

Not the final 2.0: the whole device validation
(`docs/validation/firmware_validation.html`) is run on this build, and what
it finds goes into the next candidate.

### Seeds

- CREATE: 12 or 24 words from coins, dice (raw or a dice string hashed),
  BIP39 words, poker cards, MIX ENTROPY (XOR of 2 to 4 sources) and, when
  turned on in SETTINGS, the STOPWATCH. Coins, dice and cards are checked for
  fairness at the end, with a warning that never blocks.
- LOAD: by keyboard, from a seed card, or by QR: SeedQR, Compact SeedQR,
  the words as text, and Krux encrypted QR (KEF).
- SEED BACKUP: VERIFY TRANSCRIPT checks the paper copy word by word (asked
  for before the wallet of a new seed opens; it can be skipped), SeedQR and Compact SeedQR (off by
  default), encrypted backup (KEF, readable by Krux) as QR or on a seed card,
  and the unencrypted card slot (off by default).
- OPSEC: Shamir shares, SEED WORD XOR, obfuscation and MNEMONIC TO CARDS,
  each with a warning that other wallets cannot read the result; the backup
  tool page recovers them without the device, and since its version 3.0 also
  the encrypted backups, the seed slots and the vault of a card image. A Shamir split says how to label
  the shares and waits at least 30 minutes for them to be copied; opening the
  wallet of a share the device knows to be one says first that it is not the
  seed.
- BIP85 child seeds.

### Wallet and signing

- Single sig native segwit, nested segwit, taproot (key path) and legacy;
  multisig native and nested segwit (BIP48) with up to 7 cosigners; accounts
  0 to 255; mainnet, or testnet and signet.
- XPUB / ZPUB pages with QR (text or UR crypto-account) and the descriptor
  to a file card; receive and change addresses with QR; SCAN ADDRESS checks a
  scanned address against the wallet, also multisig.
- Multisig descriptors: import by QR (UR, BBQr or text, Sparrow's printed
  PDF), file card or vault, reviewed with the receive address 0 to compare;
  change and inputs are then checked against every cosigner key. EXPORT
  DESCRIPTOR as animated QR or file.
- SIGN: PSBTs by animated QR (UR or BBQr) or file card. An animated UR is
  complete as soon as the frames read are enough, also when the scan starts
  late in the animation or frames are missed. Every input and
  output is checked before the review: a flow diagram, one page per output
  with the whole address, the change verified against the keys, the fee and
  its rate, and warnings for a high fee (in proportion or over 1,000 sat/vB),
  burned coins, a far index of an output of ours, or a time lock (the longest).
  Signatures are deterministic and verified before release; ECDSA follows the
  low R rule of embit, so they are byte-identical to SeedSigner and Krux and
  can be checked on testqrs.com. The signed PSBT goes out as animated QR or a
  new file, never over the original.
- A PSBT or descriptor of another network, mode, script type or account
  offers to switch the wallet config to it, showing the change first.
- An input without its previous transaction is refused (its amount and the
  fee could not be verified, CVE-2020-14199), except taproot; SETTINGS > SIGN
  WITHOUT PREV TX allows it after a warning, with "AMOUNTS NOT VERIFIED" on
  the confirmation. Legacy inputs always need it.
- REVIEW PSBT (TOOLS) shows a PSBT without a seed and without signing.
- Passphrase from keyboard, QR or the vault; spaces that a screen cannot show
  are named before it is used.
- DERIVE: BIP85 child seed and password, Nostr keys (NIP-06).

### Vault

- Notes, logins, passphrases, card details, EFF passwords and multisig
  descriptors, encrypted on the seed card with a key derived from the seed
  and passphrase (AES-256-GCM). No secret is ever stored in the device,
  only its settings.

### Tools

- QR READER (shows any code, loads nothing), QR FROM TEXT, EFF PASSWORD from
  dice, REVIEW PSBT.
- SEED RECOVERY: a seed copied with one wrong word or two words swapped is
  found again with an address of it (single sig, any script type, mainnet
  or testnet, optional passphrase), offline; nothing is loaded without OK.

### SD cards

- Seed cards are prepared with INITIALIZE CARD and can be wiped with WIPE ALL
  CARD; both say first how many seeds and vault records the card holds. Seeds
  written by the first Seedmate still load. Files (PSBTs,
  descriptors, firmware updates) go on another card, FAT16 or FAT32: a card
  of 4 to 32 GB works as it comes from the shop.
- FORMAT FILES CARD makes any card of 512 MB or more a FAT32 card for files,
  without a computer: the way to use a card over 32 GB, which comes in
  exFAT. It refuses a card with seeds or a vault.
- CLONE SEED CARD makes a second seed card with the same seeds and vault, or
  the seeds only, without a computer. It says how many times the cards have to
  be changed (one for up to about 22 vault entries), reads the whole copy again
  and compares it, and never writes on the original. It also copies a card of the first Seedmate.

### Security

- Firmware updates from the SD card, checked by the bootloader: SHA-256 shown
  before anything is erased, LMS signature ("OFFICIAL FIRMWARE" or a red
  warning that still allows other firmware), the whole file checked before
  the flash is touched; it reads FAT16 and FAT32 cards. At every boot it
  checks that the app in the flash is still the one it installed, with a bar
  and no text when all is right, so the decoy game is not given away; an app that changed is not started, only
  installed again. The bootloader and
  the app are write protected while the app runs, and the bootloader itself
  is only ever written with a programmer.
- AUTO UNLOAD wipes everything after a time without a key (10 minutes from
  the factory). Every return to the main menu wipes the secrets and the stack.
- The QR scanner is locked against setting codes and set to pass bytes as
  they are (RAW OUTPUT) before every scan: from the factory it could change
  the bytes of a Compact SeedQR and load another seed. A scanner that does
  not keep RAW OUTPUT is not trusted with binary codes.
- The SD card is read and written with its CRC on: a wrong bit on the way is
  found and the block sent again, instead of giving another seed.
- Any stop of the device by an error (stack, hardware fault, processor
  exception) wipes the memory first and says so.
- Low battery: a warning under 3.10 V, no writes to the SD card under 2.95 V.
- The build is reproducible: the same `.hex` from any clone
  (`docs/reproducible-build.md`).

### Known limits

- Taproot signs the key path only: no taproot multisig, no miniscript, no
  legacy (P2SH) multisig.
- A PSBT up to 8,750 bytes; animated UR codes of low density only (BBQr low
  and medium); at most 35 UR parts.
- Cards over 32 GB come formatted exFAT, which the device does not read:
  use SD CARD > FORMAT FILES CARD first (it erases the card).
- An older firmware can be installed (no version check, by decision).
- With an unofficial firmware the bootloader says so at every start, also with
  the decoy game on: the decoy hides nothing then.

### Build

- SHA-256 of `UPDATE.HEX` (`BIP39_MCC.X.production.hex`) built from the
  sources of this release:
  `cdbea0d317a25c0ef11024d2336f865c9e68994b108a0f7fd1aec05364746b4b`.
- Built with XC32 v6.00, `-Os` and link time optimization (the bootloader
  `-O2`).
- Flash 227,119 B of 243,712 (93.2 %), RAM 23,932 B of 32,768 (73.1 %), no heap, stack 8,776 B.
- Bootloader (programmed at manufacturing; FAT32 and the boot check of the app):
  SHA-256 of `bootloader.production.hex`
  `95ea180ec9e5c6a9f325236224c638a7c3106630a41d27446b86d834beaa6d4a`, with the release key of 2026-12-16 (`signatures/SIGNATURES.md`; the key of 2026-11-11, which signed only test builds, is retired to `signatures/old_keys/`).
- Signature: not signed yet (to be recorded in `signatures/SIGNATURES.md`).
