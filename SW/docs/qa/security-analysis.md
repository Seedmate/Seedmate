# Seedmate firmware - Software Security Analysis (SSA)

| | |
|---|---|
| Item | Seedmate Lynx firmware: application and bootloader |
| Issue | 1.9 |
| Date | 2026-12-31 |
| Status | Issue 1.9 approved by the project owner on 2026-12-31 |

## 1. Purpose and scope

This document is the security analysis and risk treatment plan that the
SPAP (section 6.3) leaves to the audits. It brings into one place what the
audits found and decided: the assets, the attackers and their ways in, the
risks, the measures taken, the requirement that holds each measure and how
it is verified, and the risk that remains. It covers the application, the
bootloader, the signing of releases and the development environment.

It does not repeat the findings: each risk names the audit finding (RD5:
`SW/docs/security-audit.md`, ids C, H, M, L, A, B, S, R, and OP-* of the audit of 2026-12-22; the independent
audit made with an AI language model, `SW/docs/security-audit-independent_LLM.md`, ids IND-*; an
audit by an outside person, when there is one, will be a separate file) and the decision
recorded in `SW/docs/pending.md`.

Method (AD1 5.11.3b, AD2 6.2.9.3a): an asset based threat analysis. The
assets and the security objectives come first (section 3), the attackers
and the paths they can use second (sections 4 and 5), then each pair of
path and asset is a risk, rated by its effect and by what the attacker
needs (section 7). The catalogues checked for missed threats are in
section 6. The analysis is updated as section 11 says.

## 2. References

| Id | Document |
|---|---|
| AD1 | ECSS-E-ST-40C Rev.1, clauses 5.11 |
| AD2 | ECSS-Q-ST-80C Rev.2, clause 6.2.9 |
| RD5 | Security audits: `SW/docs/security-audit.md` (with the decisions on the AI audits of December 2026, sections 17 to 19), `SW/docs/security-audit-independent_LLM.md`; those AI audits as delivered: `SW/docs/security-audit-Neon-2026-12-16.md`, `SW/docs/security-audit_carbon.md`, `SW/docs/security-audit-skill-2026-12-20/`, `SW/docs/security-audit_opus5_6.md` |
| SPAP | `software-product-assurance-plan.md` |
| SRS | `software-requirements-specification.md` |
| HWRS | `hardware-requirements-specification.md` |
| DSA | `dependability-analysis.md` (failure modes and hardware-software interaction) |
| SIG | `SW/signatures/SIGNATURES.md` (release signing procedure) |

## 3. Assets and security objectives

An asset is something an attacker could want, or could harm: the seed, the
funds it controls, the firmware, the user's privacy. For each, the table says
where it is while the device is in use, and the security objective: what
must stay true of it (that nobody else reads it, that nobody changes it, that
it is what it claims to be). The requirements in brackets are those of the
SRS that make the objective mandatory. Sections 5 and 7 then ask, for every
attacker and way in, whether one of these objectives could be broken.

| Id | Asset | Where it lives | Objective |
|---|---|---|---|
| AS-1 | The user's seed (entropy, words), BIP39 passphrase | RAM while loaded; the user's paper, SD slots, QR codes | Confidentiality: never leaves the device unless the user asks (backup); never kept when off (SR-SEC-001) |
| AS-2 | Keys derived from it (BIP32 root, account keys, BIP85 children, Nostr, vault key) | RAM while the wallet is open | Confidentiality; wiped with the seed (SR-SEC-002) |
| AS-3 | The user's funds | The blockchain; moved only by a signature | Integrity of what is signed: only what the user saw and confirmed (SR-SIG-003..009, SR-OPR-002) |
| AS-4 | Vault contents (notes, logins, passphrases, descriptors) | SD card, encrypted | Confidentiality and integrity (SR-VLT-002..004) |
| AS-5 | Encrypted (KEF) and unencrypted SD backups | SD card, QR | KEF: confidentiality by the user's key; XOR slot: obfuscation only, the user is told (SR-BAK-004, `print_sd_warning()`) |
| AS-6 | The firmware and the bootloader in flash | MCU program memory | Integrity and authenticity: what runs is what the user installed after seeing its hash and signature (SR-SEC-005, SR-SEC-006, SR-BL-004, SR-BL-012) |
| AS-7 | The release signing key (LMS, 24 words) | Paper of the project owner; the signing computer only while signing | Confidentiality; one index per file (SIG, IND-H16) |
| AS-8 | The entropy given by the user (coins, dice, cards, timing) | RAM during creation | Integrity: the seed is the one the user's input gives, reproducible elsewhere (SR-ENT-010, SR-ENT-011, SR-ENT-013) |
| AS-9 | The user's privacy (which device, which wallet) | The device itself, the repository | Discretion (HR-ARC-009, decoy SR-DEC-001); no real wallet or personal data in the repository (SR-SEC-007) |

## 4. Operational environment and assumptions

- E-1: the device has no radio, no USB and no external connector (HR-ARC-001,
  HR-ARC-002). Data goes in only by the buttons, QR codes and the SD card,
  and out only by the display and the SD card (HR-ARC-003, SR-IF-001).
- E-2: the device keeps no secret when off (SR-SEC-001). This is part of
  what the device is, not a setting: the seed is typed, scanned or read from
  the user's own backup each time, and wiped when the user unloads it or
  turns the device off. The decisions on side channels and on leaving the
  flash readable rest on this fact (`security-audit.md` section 16, IND-H9,
  IND-C1).
- E-3: the user is present for every operation, sees the screen, and can
  cancel with BACK before any irreversible step (SR-OPR-001).
- E-4: the computer and the wallet software that make PSBTs and show
  addresses may be compromised. The device trusts none of the data it
  receives (PSBT, descriptor, QR, files, update file).
- E-5: the QR scanner module is a third party part with its own firmware,
  treated as untrusted (IND-M14): it can send any bytes.
- E-6: anyone can read the flash with a programmer (CP off, IND-C1): the
  firmware holds nothing secret, and a user can compare the flash with the
  reproducible build (SR-CFG-001).
- E-7: the release signing computer is offline while the words are typed
  (SIG).

## 5. Attackers and attack surface

### 5.1 Attackers

The kinds of attacker the analysis considers, from the most likely (someone
who only controls the files and QR codes the user brings to the device) to
the least (a laboratory). "Means" is what each one has; "Goal" what each one
would try to obtain. Each risk of section 7 names the attackers (T-n) that
could cause it.

| Id | Attacker | Means | Goal |
|---|---|---|---|
| T-1 | Remote, through data the user brings | Crafted PSBT, descriptor, QR, file, card contents, update file (a compromised wallet or computer, E-4) | Make the device sign a theft, reveal a key, or run code |
| T-2 | Thief or finder of the device, off | The device, a programmer | Read secrets from flash |
| T-3 | Thief of the device while a seed is loaded | The device, buttons | Read the seed or sign |
| T-4 | Holder of the user's SD card | The card, a PC | Read the vault, slots, KEF backups; tamper with the vault |
| T-5 | Supply chain or evil maid | Physical access before delivery or while unattended: replace the firmware, add hardware | Run modified firmware that leaks or biases seeds |
| T-6 | Physical attacker with lab equipment | Power or EM side channels, glitching, while the user uses the device | Extract the key in use, skip a check |
| T-7 | Attacker of the release process | The repository, the build, the signing computer, the published files | Ship a firmware that the device shows as official |
| T-8 | Observer of the user | Looking at the device, its case, packaging | Learn that the user holds bitcoin |

### 5.2 Entry points

An entry point is a way data from outside reaches the software. The device
has no network, so every attack by data has to come through one of these.
"Code that reads it" names the source files that handle that data first: a
defect there is what an attacker would look for. "Bounded by" names the
requirements that limit what that code accepts, so that malformed or hostile
data is refused with a message instead of being processed: for example the
size of every field checked before it is copied (SR-SEC-008), counts and
lengths checked against the space left (SR-SIG-002), the number of sectors a
file system operation may read (SR-SD-007). Each of these requirements is
verified by the benches named in the risk register (section 7), above all
the fuzz bench (HOST-10), which feeds mutated inputs to every one of these
readers with the compiler's checks as traps.

| Id | Entry point | Code that reads it | Bounded by |
|---|---|---|---|
| EP-1 | PSBT (file or QR) | `psbt.c`, `psbt_plan_signing()` in `main.c`, `psbt_sign.c` | SR-SIG-002, SR-SIG-013, SR-SEC-008 |
| EP-2 | UR frames and BBQr parts | `fountain.c`, `sampler.c`, `bytewords.c`, `bbqr.c`, `tinf/`, `ur_encode.c` (single part decoder) | SR-QR-001..004 |
| EP-3 | Descriptors (text, Coldcard file, CBOR) | `descriptor.c` | SR-MS-001..005 |
| EP-4 | Seed QR codes, KEF envelopes, text QR | `validate_and_load_qr()`, `kef.c` | SR-SEED-003, SR-BAK-009 |
| EP-5 | Scanner bytes (UART) | UART2 interrupt ring, `qr_read_raw()` | SR-QR-005, IND-H18 |
| EP-6 | SD card: sectors, FAT file system, vault | `sd_files.c`, `fatfs/`, `vault.c`, slot readers | SR-SD-007, SR-VLT-004, SR-SEC-004 |
| EP-7 | Update file and signature | Bootloader `hex_flash.c`, `pff.c`, `boot_lms.c` | SR-BL-002..005, SR-BL-009 |
| EP-8 | Buttons | State machine of `main.c` | SR-OPR-001, SR-HF-003 |
| EP-9 | Settings page in flash | `settings.c` | SR-SET-004, SR-SET-006 |
| EP-10 | Power and the physical device | Hardware, ECC, fault handlers | SR-REL-001..003 |

## 6. Catalogues considered (AD1 5.2.2.1c)

| Catalogue | Used for | Where it shows |
|---|---|---|
| CWE Top 25 (memory safety, integer overflow, input validation, use of uninitialised data) | Parsers of EP-1..EP-7 | IND-H5, IND-H6, IND-H18, IND-M9; fuzz benches HOST-10 |
| Known attacks on hardware wallets and PSBT signers: fee attack CVE-2020-14199, change to another key or another wallet, multisig change hijack, fingerprint collision, mixed network, sighash flags, nonce reuse | Signing decision | Audit section 8, IND-H7, IND-M8, the hostile PSBT test suite (psbt_faker corpus, BIP174 invalid vectors, `OWN-*`), SR-SIG-013 |
| Side channels and fault injection on ECC (timing, power, glitch) | Crypto in use | IND-H9 (decided, section 16 of the audit), SR-SEC-009, SR-REL-002, HOST-15 |
| Firmware update attacks (downgrade, unsigned image, interrupted update, one time signature reuse) | Bootloader, signing page | Audit sections 9, 10, 13; IND-C2, IND-H3, IND-H15, IND-H16, IND-M1..M3 |
| Storage attacks (rollback, splicing, nonce reuse, card swap between check and use) | Vault, SD writes | Audit M3, IND-H12, IND-H14 |
| Entropy failures (weak RNG, biased input, predictable shares) | Seed creation, Shamir | SR-ENT-008, IND-C3, SR-SSS-004 |
| Data remanence (secrets left in RAM, card flash keeping old copies) | Wipes | Audits A1..A3, IND-H1, IND-H11, IND-M11, IND-M13; HOST-07 |

## 7. Risk register

Rating: effect A = funds lost or a seed revealed (category II of the SPAP),
B = a vault or backup unreadable or the device unusable until the user acts,
C = inconvenience. Likelihood is given by what the attacker needs: 1 = only
data the user brings (T-1), 2 = the user's card or the device, 3 = lab
equipment or the release process. A measure is the treatment; "Residual" is
what stays after it, and is accepted by the project owner's decision named.

| Id | Threat | Path | Effect / need | Measures (requirement) | Verification | Residual and decision |
|---|---|---|---|---|---|---|
| R-01 | A PSBT makes the device sign a payment other than the one shown (change to a foreign key, hidden output, fee inflated) | T-1, EP-1 | A / 1 | Every key claimed ours derived again (SR-SIG-006); change only when ours in the mode signed (SR-SIG-007); every destination, the fee and warnings shown before SIGN (SR-SIG-008, SR-SIG-009); multisig change and inputs checked against the descriptor (SR-MS-007, SR-SIG-016) | Hostile PSBT test suite, 200 hostile PSBTs and the 20 invalid BIP174 vectors in 11 modes, frozen outcomes (SR-SIG-013); simulator `hostile.txt`, `ms_attack.txt`, `ms_other.txt` | None known. The user must read the address on screen (E-3) |
| R-02 | Fee attack on segwit v0 inputs without their previous tx | T-1, EP-1 | A / 1 | Previous tx required except taproot (SR-SIG-005, IND-H7); with the setting SIGN WITHOUT PREV TX on, "AMOUNTS NOT VERIFIED" in yellow | `OWN-segwit_no_prev_tx`, `single+prevtx` mode | With the setting on, the user accepts unverified amounts (owner, 2026-12-01) |
| R-03 | Malformed input overflows a buffer or loops (code execution, crash, stack overflow) | T-1, EP-1..EP-7 | A / 1 | Bounds before every copy (SR-SEC-008); CompactSize and CBOR counts checked (SR-MS-004, SR-SIG-002); sector budgets (SR-SD-007); stack guard (SR-RES-002); no dynamic memory, no recursion, no VLA (SR-RES-003, SR-QUA-003) | Fuzz HOST-10 with undefined behaviour traps; `scan_fuzz.py`; monkey HOST-13; MISRA HOST-16; call graph stack 7,304 of 8,776 B | None known; the stack guard wipes the memory and stops the device |
| R-04 | A QR code reconfigures the scanner (e.g. to transcode bytes, change the output) | T-1, EP-5 | A / 1 (a Compact SeedQR read as another seed) | Setting codes closed before every scan, RAW OUTPUT set and read back (SR-QR-005); seed QR with bytes over 0x7F refused while RAW is not confirmed | `faults.txt` (`scan noraw`), device test SCAN-01 | An older sensor without RAW OUTPUT: refusal on screen |
| R-05 | A descriptor with a foreign key makes change go to another wallet | T-1, EP-3 | A / 1 | Our key must be in it (SR-MS-002); review with fingerprints and receive address 0 (SR-MS-003) | `test_descriptor.c`, `ms_refusals.txt` | The user compares address 0 with the coordinator, which may be the one that lies, and on the device of every other cosigner, as the user manual says |
| R-06 | A secret stays in RAM after UNLOAD, AUTO UNLOAD or a return to the main menu | T-3, T-6 | A / 2 | Wipes of every copy (SR-SEC-002, SR-SEC-003); stack wipe at every return to the main menu; AUTO UNLOAD (SR-SET-005) | `ram_flows.py`, `idle_sweep.py`, `run_binary.py ram` (HOST-07) | Data remanence in SRAM after power off is not addressed (no secret is kept by design, E-2) |
| R-07 | Seed or key read from flash | T-2 | A / 2 | No secret ever written to flash (SR-SEC-001); settings only (SR-SET-001) | Review; `check_ram.py` finds no secret in the settings file | None: there is nothing to read |
| R-08 | Thief uses a loaded seed | T-3 | A / 2 | AUTO UNLOAD (10 minutes by default, SR-SET-005); no PIN | `idle.txt`, `idle_sweep.py` | Accepted: a loaded seed is on screen two presses away (owner, IND-H9 decision, 2026-11-23); the user unloads it |
| R-09 | Side channel or glitch extracts a key while signing | T-6 | A / 3 | Constant time nonce inverse, curve multiplication, AES, HMAC and tag comparisons (SR-SEC-009); the fault handler and any processor exception wipe the RAM and stop (SR-REL-002, SR-REL-004); signature verified before release (SR-SIG-010) | HOST-15 (timing on the binary); review | Accepted: no protection against power or EM analysis (owner, 2026-11-23, audit section 16): an attacker with a probe in the device while it is in use would rather read the display bus, where the words pass in clear |
| R-10 | Modified firmware installed (evil maid, supply chain, malicious update) | T-5, T-7, EP-7 | A / 2 | Hash of the file shown and LMS signature verified (SR-BL-003, SR-BL-004); "UNOFFICIAL FIRMWARE" at every boot of an unsigned app (SR-BL-006); app hash checked at every boot, and an app that changed not started (SR-BL-012); flash locked before the jump (SR-BL-007, SR-SEC-006); reproducible build (SR-CFG-001) | bootflow bench, BOOT tests, HOST-08, `build_twice.sh` | A replaced bootloader, or an app changed together with its record or with the record erased ("NO RECORD") (programmer, case open), is not stopped by the device: the transparent case, the published photographs and the comparison of the flash with the build are the user's checks (HR-ARC-006, HR-ARC-007, IND-C1, owner 2026-12-05) |
| R-11 | Old firmware with a known bug installed | T-5, EP-7 | A / 2 | Signature and hash shown; no anti-rollback by decision (SR-BL-011) | BOOT tests | Accepted (owner, IND-H3, 2026-11-20): the user must be able to go back |
| R-12 | A test signature valid on units sold | T-7 | A / 3 | New release key for 2.0, test signatures not valid on delivered units (SR-CFG-005, IND-H3): made on 2026-12-16, in `boot_lms.c`, the old key retired to `signatures/old_keys/` | `test_lms.js` (the key of `SIGNATURES.md` is the bootloader's, the retired one is not); no unit was delivered before the new key, so none trusts the retired one | None; the key's words are protected as section 9 says |
| R-13 | Signing key leaked or an index used twice | T-7, AS-7 | A / 3 | 24 words only (IND-M5); `lms_sign.html` refuses an index without its row or used for another file (IND-H16); offline signing computer, live system without persistence (SIG) | `test_lms.js` HOST-03 | Depends on the owner following SIG (section 9) |
| R-14 | Vault read by the holder of the card | T-4, EP-6 | A / 2 | AES-256-GCM with the key from the seed (SR-VLT-002); nonces never repeated (SR-VLT-003) | `test_vault.c` against the Python reference | None without the seed |
| R-15 | Vault tampered: rollback, splice, bitmap changed, counter wrapped | T-4, EP-6 | B / 2 | Records authenticated with their sector (AAD); counter that would wrap refused (IND-H12); every write checks marker, ID, counter (SR-VLT-004); header copy (SR-REL-001) | `test_vault.c`, `power_cuts.py` | Accepted (owner, 2026-12-05): whoever holds the card can destroy it anyway; never a read or a forged entry |
| R-16 | Unencrypted SD slot read | T-4 | A / 2 | Off by default; yellow warning before use (SR-BAK-002 for SeedQR, `print_sd_warning()`); CLONE SEED CARD copies such slots only with that setting on, and says that the copy opens the same wallets (SR-SD-012) | SET tests, BAK tests | Accepted: the user chooses it knowing it is obfuscation only |
| R-17 | KEF backup brute forced | T-4 | A / 2 | 100,000 iterations by default and a protection level shown (IND-H13); the key is the user's | `test_kef.c` | Krux format kept (4 byte tag, v15): compatibility (owner, 2026-12-05); a weak key is the user's risk |
| R-18 | Card swapped between check and write (seed written to a file card or file to a seed card) | T-4, EP-6 | B / 2 | Marker checked again after the confirmation (IND-H14, SR-SEC-004, SR-BAK-007); FORMAT FILES CARD looks for the marker, seeds and a vault again after its question (SR-SD-011); CLONE SEED CARD the same for the copy, then tells each card by its content in every pass (SR-SD-012) | `card_swap.txt`, `format_refused.txt`, `clone_refused.txt`, `test_sdclone.c` | None known |
| R-19 | Old copies left in the card's flash after WIPE ALL CARD | T-4 | A / 2 | The screen says so in yellow, "DESTROY IT TO BE SURE" (IND-M13, SR-SD-002) | CARD-01 | Accepted: SPI cannot reach the card's spare blocks |
| R-20 | Weak or predictable entropy | T-5 (biased dice), firmware bug | A / 1 | The user's entropy only, reproducible elsewhere (SR-ENT-010, SR-ENT-011, SR-ENT-013); entropy check warns (SR-ENT-008); no hardware RNG used for seeds, and the values that only need to be unique hashed from the key press pool, timers and a counter (SR-ENT-014) | `test_entropy_check.c`, backup bench, `check_spec.py` | The user's source is the user's responsibility; a hardware noise source is noted for a future board (`pending.md`, not decided) |
| R-21 | Shamir shares predictable from the key press pool | T-1/T-5 | A / 2 | Coefficients hash the secret, the core timer and the pool (SR-SSS-004, IND-C3); the KEF IV and the vault ID hash the pool too (SR-ENT-014) | backup bench | None known |
| R-22 | A seed leaked through a QR code shown by mistake | T-8 (camera) | A / 2 | SeedQR off by default and red warning (SR-BAK-002); red warning before a text QR that is a seed (SR-QR-007) | `text_qr_seed.txt`, `vault_seed_note.txt` | The user decides to show it |
| R-23 | Secret sent to the scanner | EP-5 | A / 1 | The firmware sends only setting commands (SR-IF-001) | Review of `gm861_*`; simulator scanner model | None known |
| R-24 | Settings page corrupted to change behaviour (e.g. SIGN WITHOUT PREV TX on) | T-2 with a programmer, power cut | B / 2 | Record with complements and checks (SR-SET-004); ECC error recovered to defaults (SR-SET-006); the setting is shown in SETTINGS | `test_settings.c`, SPEC-01 | A programmer can write any setting, as it can write any firmware (R-10) |
| R-25 | Device identified as a bitcoin device | T-8 | C / 1 | No name or logo in view (HR-ARC-009); decoy game (SR-DEC-001); a healthy start draws a bar and no text (SR-BL-012) | HW inspection, `decoy_*.txt`, `test/bootflow`, BOOT-02 | Accepted. With an unofficial firmware the bootloader warns at every start, so the decoy hides nothing: the warning matters more (owner, 2026-12-22) |
| R-26 | Real wallet or personal data published in the repository | T-7 | A / 1 (privacy) | SR-SEC-007; project rules 5 and 10; metadata checked before a binary goes in | Review before every commit | Depends on the review |

## 8. Components by security sensitivity (AD1 5.11.3l, AD2 6.2.9.4a)

| Class | Components | Why | Measures to reduce them |
|---|---|---|---|
| S1: decides what is signed or installed | `psbt.c`, `psbt_sign.c`, `psbt_plan_signing()` and `psbt_check_owner()` in `main.c`, `descriptor.c`, bootloader `hex_flash.c`, `boot_lms.c`, `boot_sha.c` | A defect moves funds or runs foreign code | Kept free of UI; independent references (Python signer, official vectors); hostile suite; MISRA risky rules reviewed one by one (`test/misra/reviewed.txt`); coverage over 89 % of outcomes with the rest justified |
| S2: handles secrets | `kdf.c`, `bip85.c`, `vault.c`, `kef.c`, `SSS/`, `crypto/`, the wipes of `main.c` (`session_wipe()`, `secrets_wipe()`, `stack_wipe()`) | A defect reveals a seed or key | Vendored crypto unchanged where possible (SR-DES-002); RAM searched for secrets after every flow (HOST-07); constant time where it matters (HOST-15) |
| S3: parses outside data | `fountain.c`, `sampler.c`, `bytewords.c`, `bbqr.c`, `tinf/`, `sd_files.c`, `fatfs/`, `recovery.c` (address parser), bootloader `pff.c` | A defect corrupts memory | Bounds (SR-SEC-008), fuzzing (HOST-10), sector budgets |
| S4: the rest | Screens, menus, settings, snake, tools | A defect shows a wrong screen | Simulator battery, screen rules (HOST-12) |

The number of S1 and S2 components is kept low by design: no network
stack, no file system in the bootloader beyond Petit FatFs reading one
file, no secret storage, no PIN, no hardware RNG driver.

## 9. Development environment (AD1 5.2.4.10a, 5.11.2d, 5.11.5.6h/i, AD2 6.1.4b)

| Item | Constraint | Where |
|---|---|---|
| Source | Every change reviewed and committed by the project owner (SPAP 5); no real wallet or personal data (R-26) | SPAP 6.4 |
| Build | Reproducible from a clean clone with XC32 v6.00; the hash of a release is published and anyone can rebuild it | `docs/reproducible-build.md`, SR-CFG-001 |
| Tools | The compiler and MPLAB X come from Microchip's site; their versions are recorded; third party code is vendored and checked against upstream (`crypto/README.md`, fatfs byte-identical to ff16.zip, tinf to v1.2.1) | SPAP 6.6 |
| Signing computer | Offline while the words are typed, a live system without persistence, the browser closed afterwards; the hash of `lms_sign.html` compared with a copy that did not travel on the same stick | SIG |
| Signing words | 24 words on paper, never typed on a networked computer | SIG |
| Test data | Never a real wallet (rule 5). The benches use public test seeds: "abandon ... about" (12 and 24 words, the seed of the published BIP84 vectors) for most expected values, the official BIP39 vectors ("legal winner ...", "letter advice ...", "zoo ... wrong", with the passphrase TREZOR), a seed whose entropy is not all zero ("ozone drill ...") for the RAM searches, cosigner seeds made from a fixed text hashed (`gen_descriptor.py`), the master keys of the BIP32 and BIP85 vectors, and random seeds and words from a fixed generator seed (recovery search, constant time bench, fuzz, random keys, scans with losses), so a run can be repeated | CLAUDE.md, `host_benches.md` |
| Sanitisation of media | The stick that carried the update to the signing computer is formatted after use; the live system keeps nothing; the words are never photographed; a computer or stick that held the words of a signing key is destroyed or wiped before reuse | To add to SIG (recommendation REC-04) |
| Records of sanitisation | A line in `SIGNATURES.md` for each signing session: date, media used, wiped or destroyed | To add to SIG (REC-04) |

## 10. Residual risks for the users (AD1 5.11.5.5b)

These are in the user manual (`lynx_um.html`, section "Staying safe"), in
plain words, with the advice to restore a backup once with another tool:

1. Read every address and amount on the device's screen, not the computer's (R-01, R-05).
2. Unload the seed when leaving the device; AUTO UNLOAD is a last resort (R-08).
3. The device does not protect against lab attacks while a seed is loaded (R-09).
4. A device that was out of your hands may have a replaced bootloader: compare it with the photographs and the flash with the published build (R-10).
5. The device installs older firmware if you choose it: check the version and the signature result (R-11).
6. An unencrypted SD backup is not encrypted; a wiped card may keep copies; destroy cards that held seeds (R-16, R-19).
7. A KEF backup is as strong as its key (R-17).
8. Your coins, dice or cards are the entropy: use fair ones and shuffle well (R-20).
9. Never show a SeedQR where a camera can see it (R-22).

## 11. Updates and reviews (AD1 5.11.3k, 5.11.4e, 5.11.5.6; AD2 6.2.9.6a)

- At every release (test readiness review, SPAP 6.1): the register of
  section 7 is checked against the changes since the last release; a new
  entry point, asset or component of class S1 or S2 gets its risk entry.
- After every audit: its findings are mapped to the risks here (new risk,
  new measure, or new residual).
- After an incident or a new public attack on hardware wallets or PSBT
  signers: the catalogue of section 6 is extended and the register checked.
  Reports from users arrive as `SECURITY.md` (repository root) says; each
  is recorded in `field-security-reports.md` with the date and the risk it
  touches, and its trend is reviewed at each release.

## 12. Recommendations

| Id | Recommendation | Status |
|---|---|---|
| REC-01 | Generate the release LMS key and put its public key in `boot_lms.c` before units ship (R-12) | Closed on 2026-12-16 (key made, bootloader rebuilt, `2f08a95d...464e`); the first release candidate signed with it on 2026-12-26 (index 0, v2.0rc1); no unit was delivered with the retired key, so its device test (BOOT-20) was removed on 2026-12-19 |
| REC-02 | Carry section 10 into the user manual | Closed: user manual, section "Staying safe" (2026-12-16) |
| REC-03 | Keep a register of field security reports (section 11) | Started: `field-security-reports.md` (2026-12-16); a first version from public reports on similar devices is to research (`pending.md`) |
| REC-04 | Add media sanitisation and its record to the signing procedure (section 9) | Open: owner's decision |

## 13. Traceability (AD1 5.2.2.1d, 5.11.4d)

Every measure of section 7 names its SRS requirement; every requirement of
area SEC and every requirement whose source is an audit finding traces back
to a risk here:

| Requirement | Risks |
|---|---|
| SR-SEC-001 | R-07, R-24 |
| SR-SEC-002, SR-SEC-003 | R-06 |
| SR-SEC-004 | R-18 |
| SR-SEC-005, SR-SEC-006 | R-10 |
| SR-SEC-007 | R-26 |
| SR-SEC-008 | R-03 |
| SR-SEC-009 | R-09 |
| SR-SIG-002..009, SR-SIG-013, SR-SIG-014, SR-SIG-016 | R-01, R-02, R-03 |
| SR-SIG-010, SR-SIG-015 | R-09 (nonces: a key computable from two signatures) |
| SR-MS-002..005, SR-MS-007 | R-01, R-03, R-05 |
| SR-QR-001..005 | R-03, R-04 |
| SR-QR-007 | R-22 |
| SR-VLT-002..004 | R-14, R-15 |
| SR-BAK-002, SR-BAK-004, SR-BAK-005, SR-BAK-007 | R-16, R-17, R-18, R-22 |
| SR-SSS-004 | R-21 |
| SR-ENT-008, SR-ENT-010, SR-ENT-011, SR-ENT-013, SR-ENT-014, SR-ENT-015 | R-20 |
| SR-BL-002..007, SR-BL-011, SR-BL-012, SR-CFG-001, SR-CFG-005 | R-10, R-11, R-12 |
| SR-SET-004..006 | R-08, R-24 |
| SR-REL-001 | R-15, R-24 |
| SR-REL-002 | R-09 |
| SR-RES-002, SR-RES-003 | R-03 |
| SR-IF-001 | R-23 |
| SR-DEC-001 | R-25 |
| SR-SD-002 | R-19 |
| SR-SD-007 | R-03 |
| SR-QUA-003 | R-03 |

## 14. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.1 (corrections of the documentation review) | 2026-12-18 |
| Project owner | Approved, issue 1.2 (R-12 without BOOT-20) | 2026-12-19 |
| Project owner | Approved, issue 1.3 (decisions on the audit of 2026-12-22) | 2026-12-22 |
| Project owner | Approved, issue 1.4 (the last decisions on the same audit) | 2026-12-23 |
| Project owner | Approved, issue 1.5 (FORMAT FILES CARD) | 2026-12-23 |
| Project owner | Approved, issue 1.6 (CLONE SEED CARD) | 2026-12-25 |
| Project owner | Approved, issue 1.7 (brought up to date) | 2026-12-27 |
| Project owner | Approved, issue 1.8 (a changed application is not started) | 2026-12-27 |
| Project owner | Approved, issue 1.9 (the new names of the device tests) | 2026-12-31 |

## 15. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.1 | 2026-12-15 | First draft, from the audits of RD5 and their decisions. |
| 0.2 | 2026-12-16 | After the owner's review: the tables of sections 3, 5.1 and 5.2 explained; no conditional wording on secrets stored (E-2, R-09, section 11): this device never stores one; test data listed as used; REC-02 closed, REC-03 started; the independent audit file named `security-audit-independent_LLM.md`; hostile suite counts. |
| 1.0 | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. |
| 1.1 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: the approval table brought up to date; device test QR-07 named in R-04; section 13 traces SR-SIG-010, SR-SIG-015, SR-SIG-016, SR-QR-007, SR-ENT-014, SR-ENT-015, SR-REL-001, SR-SD-007 and SR-QUA-003 (DOC-18). |
| 1.2 | 2026-12-19 | R-12 and REC-01: no unit was delivered before the release key of 2026-12-16, so device test BOOT-20 (a delivered unit against a build of the retired key) was removed (owner, 2026-12-19); SR-CFG-005 validated by inspection. |
| 1.3 | 2026-12-22 | R-25: the start of the bootloader without text and what the decoy cannot hide (audit of 2026-12-22, OP-03); R-01: the size of the hostile PSBT test suite. |
| 1.4 | 2026-12-22 | R-05: address 0 compared on every other cosigner's device (OP-25); R-09: a processor exception wipes the RAM too (SR-REL-004). Approved by the owner on 2026-12-23. |
| 1.5 | 2026-12-23 | R-18: FORMAT FILES CARD (SR-SD-011) and the card changed at its question; R-03: the size of the stack. Approved by the owner on 2026-12-23. |
| 1.6 | 2026-12-25 | R-16 and R-18: CLONE SEED CARD (SR-SD-012); two cards with the same vault get different vault IDs, and their nonces are hashes of the counter and the text, so entries written later on each never share one with another text. Approved by the project owner on 2026-12-25. |
| 1.7 | 2026-12-27 | Brought up to date, no risk or measure changed: the approval of issue 1.6 in its table, the stack figures of R-03, REC-01 (the first release candidate is signed), the audits of December 2026 named in RD5. Approved by the project owner on 2026-12-27. |
| 1.8 | 2026-12-27 | R-10: an app changed in the flash is not started (SR-BL-012, decided by the owner on 2026-12-27); what someone with a programmer can still do said in full. Approved by the project owner on 2026-12-27. |
| 1.9 | 2026-12-31 | The device tests named by their names of 2026-12-31 (the tests of the application joined into fewer and longer ones, with one check for each result; the table of old names is in `SW/docs/validation/firmware_validation.html`); no risk or measure changed. Approved by the project owner on 2026-12-31. |
