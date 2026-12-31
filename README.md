<p align="center">
  <img src="assets/readme/lynx-front.jpg" alt="Seedmate Lynx" width="560">
</p>

<h1 align="center">Seedmate Lynx</h1>

<p align="center">
  <b>An offline, stateless device for Bitcoin seeds and transaction signing.</b><br>
  No radio. No USB. No secrets stored. Open hardware, open firmware, reproducible builds.
</p>

<p align="center">
  <a href="https://www.seedmate.net">www.seedmate.net</a> ·
  <a href="https://www.seedmate.net/lynx_um.html">User manual</a> ·
  <a href="SW/docs/release-notes.md">Release notes</a> ·
  <a href="AUDIT.md">Audit the project</a> ·
  <a href="SECURITY.md">Report a problem</a>
</p>

---

Seedmate Lynx creates, loads, backs up, splits and transforms BIP39 seeds,
and signs Bitcoin transactions (PSBT), single sig and multisig. It talks to
the outside world only through QR codes and an SD card, and it forgets
everything when the seed is unloaded: the seed is entered from your own
backup each session, and nothing secret is ever written to the device.

> **Status: release candidate `v2.0rc2`. No unit has shipped yet.**
> The first release waits until the device validation is complete and the
> design has been verified independently. Every known risk and every problem
> found is public, and new reviewers are welcome: see [AUDIT.md](AUDIT.md).

## How you use it

1. Switch it on and load your seed from your own backup: typed, by QR code or
   from an SD card. Or create a new one.
2. Export the public key once, by QR code or file, to a wallet such as Sparrow.
   That wallet watches the balance and prepares the transactions.
3. To spend, scan the transaction (or read it from a card), check every
   destination, the change and the fee on the device, and sign.
4. The signed transaction goes back by QR code or card, and the wallet sends it.
5. Unload the seed or switch off: the device holds no secret again.

## Why Seedmate

- **Stateless by design.** No seed, key or passphrase is ever stored on the
  device: not in flash, not on a hidden chip; the flash keeps only your
  preferences (the settings). A lost or stolen device holds nothing to
  extract. Everything secret is wiped from RAM when you unload the
  seed, at every return to the main menu and after an idle time.
- **Air gapped.** No radio, no antenna, no USB. Data comes in by QR code or
  SD card and goes out the same way, and every byte from outside is treated
  as hostile.
- **Runs on AAA cells.** Three replaceable AAA batteries give at least 15
  hours of use. Nothing to charge and no charging port, so there is never a
  reason to plug it into anything.
- **See inside.** Transparent covers on both sides show every part of the
  board: tampering can be spotted at a glance, and the board compared with
  the published photographs and design files without opening the device.
- **No intermediaries.** Each unit is shipped directly by the maker, with no
  reseller or warehouse in between.
- **Your entropy.** Seeds come from coins, dice, cards or words drawn at
  random, with statistical checks of coins, dice and cards; every method can be
  reproduced with other tools, so you never have to take the device's word
  for it. With coins, raw dice and cards the bits are shown as you enter
  them and map straight to the words, so you can check the seed by hand
  with a printed word list, no other device or tool needed (only the
  checksum bits of the last word take a SHA-256).
- **You see what you sign.** Every input and output is checked against the
  seed first; change is called change only when its key is verified; every
  destination must be shown before SIGN appears; refusals say why in plain
  words, and verified facts and unverified claims never share a colour.
- **Not another embit signer.** Unlike the signers built on the Python
  library embit, the firmware is C with its own Bitcoin and signing code,
  on a few small, widely reviewed C libraries: trezor-crypto (secp256k1,
  BIP32), Brian Gladman's AES-GCM and public domain SHA-256 / SHA-512.
  Its signatures are deterministic and, on purpose, bit for bit those of
  SeedSigner and Krux, so third party tools can check them.
- **Verifiable firmware.** Updates are signed with a post-quantum hash based
  signature (LMS, RFC 8554). The bootloader shows the SHA-256 of the file
  before it installs, checks the app at every boot, does not start one that
  changed, and locks the flash before starting it. The build is reproducible, and the flash is left
  readable on purpose, so anyone can compare a unit with the published build.
- **Verified like flight software.** Developed under a quality programme
  after the ECSS space software standards (criticality B): a written
  specification where every requirement says how it is verified and
  validated; about 1,400 checks on the real device, each one recorded as
  pass or fail; 855 simulator screens compared on every run; benches that compare
  results with published test vectors or an independent implementation;
  security and dependability analyses; and an open call for independent
  review, with a reward ([AUDIT.md](AUDIT.md)). Details in [How it is verified](#how-it-is-verified).
- **Open.** Firmware, bootloader, schematics, PCB, enclosure, the test
  benches and the quality records are all in this repository.

## A look at the screens

<table>
  <tr>
    <td align="center"><img src="assets/readme/screen-psbt-flow.png" width="320" alt="Transaction flow"><br><sub><b>Transaction flow.</b> Inputs, outputs and fee in proportion, before anything else.</sub></td>
    <td align="center"><img src="assets/readme/screen-multisig-confirm.png" width="320" alt="Multisig signing confirmation"><br><sub><b>Confirm what you sign.</b> Destination, fee rate, change verified against every cosigner.</sub></td>
    <td align="center"><img src="assets/readme/screen-warnings.png" width="320" alt="Warnings page"><br><sub><b>Warnings first.</b> Unverified amounts, change that is not yours, burned coins.</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="assets/readme/screen-descriptor-review.png" width="320" alt="Multisig descriptor review"><br><sub><b>Multisig wallets.</b> Descriptor checked, our key found, address 0 to compare.</sub></td>
    <td align="center"><img src="assets/readme/screen-seed-recovery.png" width="320" alt="Seed recovery"><br><sub><b>Seed recovery.</b> Finds a wrong or swapped word from one known address.</sub></td>
    <td align="center"><img src="assets/readme/screen-entropy-check.png" width="320" alt="Entropy check"><br><sub><b>Entropy check.</b> Loaded dice or a badly shuffled deck are caught.</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="assets/readme/screen-kef-backup.png" width="320" alt="Encrypted backup"><br><sub><b>Encrypted backup (KEF).</b> Krux compatible, decrypted again before it is offered.</sub></td>
    <td align="center"><img src="assets/readme/screen-transcript.png" width="320" alt="Transcript verified"><br><sub><b>Verify your paper copy.</b> Word by word, before the wallet opens.</sub></td>
    <td align="center"><img src="assets/readme/screen-vault.png" width="320" alt="Vault"><br><sub><b>Encrypted vault.</b> Notes, logins, passphrases and multisig wallets on the seed card.</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="assets/readme/screen-main-menu.png" width="320" alt="Main menu"><br><sub><b>Main menu.</b> A help line names what each entry does.</sub></td>
    <td align="center"><img src="assets/readme/screen-nostr.png" width="320" alt="Nostr keys"><br><sub><b>Nostr keys (NIP-06).</b> Derived from your seed; the npub is safe to share.</sub></td>
    <td align="center"><img src="assets/readme/screen-initialize-card.png" width="320" alt="Initialize card warning"><br><sub><b>Nothing destructive by surprise.</b> What is erased is named, seeds counted first.</sub></td>
  </tr>
</table>

<sub>Screens from the firmware simulator (`SW/test/sim/`), which runs the
unchanged firmware sources on a PC; each one is a reference image of the
test battery. The test seed is the public "abandon ... about".</sub>

## What it does

**Create and load seeds**
- 12 or 24 words from coins, dice (raw bits or a dice string hash), poker
  cards, words picked at random, a stopwatch (optional), or the XOR of 2 to 4
  seeds (MIX ENTROPY); TRIPLE MNEMONIC (a 24 word seed whose two halves are
  also valid 12 word seeds).
- Statistical checks of coins, dice and cards before the seed is used.
- Load from the keyboard, a QR code (SeedQR, Compact SeedQR, words, Krux KEF)
  or an SD card slot; verify the paper transcript word by word.

**Back up**
- SeedQR and Compact SeedQR with zoomable tiles to copy by hand, encrypted
  KEF envelopes compatible with Krux (QR or SD card), unencrypted SD slots
  (off unless you turn them on).
- Shamir Secret Sharing over BIP39 (k of n), Seed XOR, obfuscations and
  mnemonic to playing cards; all of them, the encrypted backups, the SD
  slots and the vault can be recovered without the device with the [offline backup page](https://seedmate.github.io/Seedmate_HTML_backup/),
  which also publishes the specification of every format with test vectors.
- SD cards prepared on the device, without a computer: a card for seeds
  (INITIALIZE CARD), a copy of it, seeds and vault, on a second card
  (CLONE SEED CARD), and a FAT32 card for files (FORMAT FILES CARD).

**Wallet and signing**
- Single sig Native SegWit (BIP84), Nested SegWit (BIP49), Taproot key path
  (BIP86) and Legacy (BIP44); accounts 0 to 255; mainnet and testnet / signet.
- Multisig P2WSH and P2SH-P2WSH with up to 7 cosigners, from output
  descriptors, Coldcard setup files or UR crypto-output; every multisig input
  and change output is checked against the script built from all cosigner
  keys.
- PSBT (BIP174) from animated QR (UR crypto-psbt, BBQr) or the SD card; the
  signed PSBT goes out as an animated QR or a file, for Sparrow and other
  coordinators.
- A PSBT for another account, script type or network offers to switch the
  wallet, showing the old and the new path, instead of only failing.
- Addresses with QR, on-device address check (SCAN ADDRESS), xpub export as
  text, UR crypto-account or a wallet descriptor file, and the multisig
  descriptor exported again as an animated UR QR or a file.
- For Sparrow, Electrum, Nunchuk, BlueWallet, Specter Desktop, Cove and
  Krux, each with its compatibility test in the device catalogue.

**More**
- BIP85 child seeds and passwords, Nostr keys (NIP-06), EFF dice passwords.
- An encrypted vault on the seed card (AES-256-GCM, key derived from the seed
  and passphrase) for notes, logins, passphrases and multisig wallets.
- SEED RECOVERY: finds a seed with a wrong, similar or swapped word from an
  address it is known to have received to.
- A QR reader, QR from text, and a PSBT review without a seed.
- An optional decoy game at power on.

## How it is verified

The firmware follows a quality programme after the European space standards
ECSS-E-ST-40C and ECSS-Q-ST-80C (criticality B): requirements with a test
for each, analyses of what can fail or be attacked, and an independent
reference for every value the device shows.

| What | How much | Where |
|---|---|---|
| Requirements | 199, each with its verification and validation method | [SRS](SW/docs/qa/software-requirements-specification.md) |
| Device tests | 1,399 checks on real units, in 62 tests, each check recorded as pass or fail; other wallets included | [catalogue](SW/docs/validation/firmware_validation.html) |
| Host benches | 48 on a PC, each against published vectors or an independent implementation | [index](SW/docs/validation/host_benches.md) |
| Hostile PSBTs | 200 crafted cases and the 20 invalid BIP174 vectors, in 11 wallet modes | `SW/test/psbt/test_malicious.c` |
| Firmware simulator | 173 scripts, 855 screens compared; card, scanner, power and battery faults injected | `SW/test/sim/` |
| Fuzzing | Every reader of outside data, with undefined behaviour as traps | `SW/test/fuzz/` |
| Mutation tests | 3,899 mutants of the signing code, 84 % detected, every survivor classified (2026-12-15) | [record](SW/docs/validation/mutation_tests.md) |
| Code coverage | 96.8 % of the lines of the device binary (measured on 2026-12-14) | `SW/test/coverage/` |
| Static analysis | MISRA C:2012 compliance record, risky rules reviewed one by one | [misra.md](SW/docs/misra.md) |
| Secrets in RAM | Searched for after 44 flows and 1,581 interrupted screens (2026-12-23) | HOST-07 in the catalogue |
| Analyses | Security (assets, attackers, 26 risks) and dependability (31 failure modes, hardware faults) | [security](SW/docs/qa/security-analysis.md), [dependability](SW/docs/qa/dependability-analysis.md) |
| Audits | The project's own security passes and five AI audits, every finding with its decision | [record](SW/docs/security-audit.md), [independent LLM](SW/docs/security-audit-independent_LLM.md), [Neon](SW/docs/security-audit-Neon-2026-12-16.md), [Carbon](SW/docs/security-audit_carbon.md), [skill](SW/docs/security-audit-skill-2026-12-20/report.md), [Opus 5.6](SW/docs/security-audit_opus5_6.md) |
| Reproducible build | The same `UPDATE.HEX` from any clone | [procedure](SW/docs/reproducible-build.md) |

The reviews so far were made with AI models (Carbon, Fable 5.2, Neon 4, Argon,
Opus 5.5 and Opus 5.6) and by the project owner. An independent review is what is
missing, and you can help: [AUDIT.md](AUDIT.md).

## Hardware

<p align="center">
  <img src="assets/readme/lynx-back.jpg" alt="Seedmate Lynx, back: three AAA cells and the QR scanner" width="480">
</p>

- MCU `PIC32MM0256GPM036` (256 KB flash, 32 KB RAM), no secure element:
  nothing secret is kept, so nothing needs one.
- 160 x 128 colour display, six buttons, activity LED and power LED.
- QR scanner module on a UART, treated as untrusted (it is set before every
  scan so that a QR code cannot reconfigure it).
- SD card slot.
- Three replaceable AAA cells; the supply is measured, and SD writes are
  refused before the cells get too low.
- A transparent case, so the board can be compared with the published
  photographs and design files.

Schematics, BOM, PCB and enclosure: [`HW/`](HW/).

## Build the firmware yourself

The same sources and tools always give the same `UPDATE.HEX`. Tools: MPLAB X
v6.35 (only its command line parts), XC32 v6.00 (free, no licence needed) and
the device pack PIC32MM-GPM-0XX_DFP 1.6.166. From a clean clone of a release
tag, in Git Bash on Windows:

```bash
cd SW
"/c/Program Files/Microchip/MPLABX/v6.35/mplab_platform/bin/prjMakefilesGenerator.bat" "BIP39_MCC.X@v2"
cd BIP39_MCC.X
export PATH="/c/Program Files/Microchip/MPLABX/v6.35/gnuBins/GnuWin32/bin:/c/Program Files/Microchip/xc32/v6.00/bin:$PATH"
make -B -f nbproject/Makefile-v2.mk SUBPROJECTS= .build-conf
sha256sum dist/v2/production/BIP39_MCC.X.production.hex
```

The hash must match the one in the release notes and the one the bootloader
shows before installing. The bootloader, and how to compare the flash of a
unit with the build, are in [`SW/docs/reproducible-build.md`](SW/docs/reproducible-build.md).

## Firmware update

Copy `UPDATE.HEX` and `UPDATE.SIG` of a release to a FAT16 or FAT32 card
(4 to 32 GB cards come FAT32; bigger ones come exFAT and need
`SD CARD > FORMAT FILES CARD` first) and
choose SETTINGS > UPDATE FIRMWARE, or hold OK + BACK at power on. Compare the
SHA-256 shown with the release notes, and look for the green "OFFICIAL
FIRMWARE" before you confirm. Guide: https://www.seedmate.net/FW_update.html.

## Using it safely

- Keep one SD card only for seeds and never put it in a computer; use another
  card for PSBTs, descriptors and firmware.
- Read every address and amount on the device, not on the computer.
- Restore a backup once with another tool to be sure it works.
- Unload the seed when you leave the device.
- Test with small amounts first.

More in the user manual, section "Staying safe", and at
https://www.seedmate.net/security.html.

## Repository

```text
SW/
  src/            firmware sources (main.c, psbt*, descriptor, vault, kef,
                  bbqr, fountain, sd_files, settings, screens ...)
    crypto/       trezor-crypto, trimmed (see crypto/README.md)
    fatfs/        FatFs R0.16
    tinf/         tinf 1.2.1 (inflate for BBQr)
    SSS/          Shamir
    QRCode-master/
    config/v2/    generated MCC / Harmony code and linker script
  BIP39_MCC.X/    MPLAB X project (configuration v2)
  test/           host benches, the firmware simulator, fuzzing, mutation,
                  coverage, MISRA, traceability
  tools/          offline UR / BBQr PSBT animator page
  signatures/     signing page (lms_sign.html) and the record of signatures
  docs/           design notes, audits, QA documents, validation, release notes
bootloader/       the 12 KB bootloader (update, signature check, app check)
HW/               hardware design files
assets/           images of this page
```

Key documents: [requirements](SW/docs/qa/software-requirements-specification.md) ·
[hardware requirements](SW/docs/qa/hardware-requirements-specification.md) ·
[product assurance plan](SW/docs/qa/software-product-assurance-plan.md) ·
[security analysis](SW/docs/qa/security-analysis.md) ·
[dependability analysis](SW/docs/qa/dependability-analysis.md) ·
[reuse file](SW/docs/qa/software-reuse-file.md) ·
[tailoring matrix](SW/docs/qa/tailoring-matrix.md) ·
[open work](SW/docs/pending.md).

The firmware of the first Seedmate (PIC32MM0064, no signing) is on the
branch [`maintenance-v1`](https://github.com/Seedmate/Seedmate/tree/maintenance-v1).
Its SD seed slots and Shamir shares still load on the Lynx.

## Third-party components

See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md): trezor-crypto with
Brian Gladman's AES / GCM, Shamir Secret Sharing, QRCode, SHA-256 and SHA-512,
Petit FatFs, FatFs, tinf, the generated Microchip code and the word lists.
How each is checked: [reuse file](SW/docs/qa/software-reuse-file.md).

## License

MIT, see below (third-party components keep their own licences).

MIT License

Copyright (c) 2026 Seedmate

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Disclaimer

Use at your own risk. The authors provide no warranty of correctness, fitness
or security.
