# Host test benches: the index for an audit

Every check of the firmware that runs on a PC, in one place: what each bench
checks, the reference it compares with (never a copy of the code under test,
SPAP section 5), the requirements it verifies, how to run it, what it must
print, and where its record is. The device tests are in
`firmware_validation.html`; the HOST section of that page records every run
of the benches below (who, when, firmware hash, result) in
`validation_results.json`.

Traceability is checked by a script: `test/qa/trace.py` reads the line
"Requirements (SRS): ..." at the top of every bench and simulator script and
crosses it with the SRS and the device tests (HOST-05). This index is kept
by hand; a bench added or changed updates its row here, in `SW/CLAUDE.md`
and, when its steps or expected result change, its HOST test (`rev`).

Paths are from `SW/` (the bootloader's from `bootloader/`). "PASSED" means the
bench ends with `ALL TESTS PASSED` or its own pass line and exit code 0.

## 1. Unit benches of the application (HOST-01)

Each compiles the firmware's own source files with gcc on the PC, unchanged
(or copied out of `main.c` by an `extract_*.py` script when the code lives
there), and checks them against independent references.

| Bench | Code under test | Reference | Requirements | Run |
|---|---|---|---|---|
| `test/psbt/test_psbt.c` | `psbt.c`, the UR join of `fountain.c` | Hand-made PSBTs (`gen_vectors.py`), BIP174 | SR-SIG-001, SR-SIG-002 | `test/psbt/build_test.bat` |
| `test/psbt/test_ur.c` | `ur_encode.c`, `bytewords.c` | Frames captured from Sparrow (`sparrow_frames.txt`), the BCR specifications | SR-QR-001, SR-IF-002 | same |
| `test/psbt/test_sign.c` | `psbt_sign.c` (sighashes, ECDSA, BIP340, BIP86), `psbt.c` | BIP143, BIP340 and BIP341 vectors; the Python signers `sign_abandon.py`, `gen_nested.py`, `gen_ms_nested.py`, `gen_legacy.py` (Bitcoin Core `sighash.json`), `gen_taproot.py`, `gen_high_r.py`, `gen_long_scripts.py`; parser limits on PSBTs built in the test | SR-SIG-002, 005, 010, 014, 015 | same |
| `test/psbt/test_descriptor.c` | `descriptor.c`, `ur_encode.c` (crypto-output) | `gen_descriptor.py`, `gen_ms_nested.py`, `gen_testnet.py` (independent BIP32, Base58, BIP380 checksum) | SR-MS-001..007, SR-DAT-002 | same |
| `test/psbt/test_malicious.c` | `psbt.c` and the signing decision of `main.c` (`extract_plan.py`) | The hostile PSBT test suite: the psbt_faker corpus (ShieldSigner, its truth file), the invalid BIP174 vectors, `OWN-*` of `gen_malicious_own.py`; outcomes frozen in `malicious_expected.txt` for 11 wallet modes | SR-SIG-002..009, 013, 014, SR-MS-005, 007, SR-SEC-008 | same (HOST-02) |
| `test/vault/test_vault.c` | `vault.c`, `bip85.c` | `gen_vault.py` (Python `cryptography` AES-GCM), the BIP85 vectors; a mock card with failing and corrupt writes | SR-VLT-001..005, SR-REL-001, SR-B85-001 | `gcc` line in its header |
| `test/kef/test_kef.c` | `kef.c` | `gen_kef.py` (pure Python AES/GCM), Krux v26.09.0 vectors | SR-BAK-005, SR-BAK-009 | header |
| `test/kdf/test_kdf.c` | `kdf.c` | `gen_kdf_vectors.py` (hashlib), RFC 4231, BIP39 | SR-IF-002 | `build_test.bat` |
| `test/derive/test_derive.c` | BIP85 passwords, `nostr.c` | `gen_derive.py`, BIP85 and NIP-06 vectors | SR-B85-002, SR-B85-004 | header |
| `test/words/test_wordlists.c` | `words_opt.h`, `wordpack.h`, word functions of `main.c` (`extract_words.py`), `validate_and_load_qr()` | The official BIP39 list (SHA-256), a plain search | SR-SEED-002, SR-SEED-003, SR-ENT-006, SR-DAT-003 | header |
| `test/eff/test_eff.c` | `EFF_short.c` | The official EFF list (SHA-256) | SR-TOOL-001, SR-DAT-003 | header |
| `test/entropy/test_entropy_check.c` | `entropy_check_ok()` of `main.c` (`extract_check.py`) | Statistical rates of fair and rigged sources | SR-ENT-003, SR-ENT-008 | header |
| `test/opsec/test_opsec.c` | XOR, triple, SD slot format of `main.c` (`extract_opsec.py`) | An independent search and the slot format built by hand | SR-XOR-001, SR-BAK-004, SR-ENT-012 | `build_test.bat` |
| `test/backup/` | Obfuscations, cards, Shamir, dice, word pick, stopwatch, triple mnemonic and SD seed slots of `main.c` (`extract_backup.py`), `kef.c`, and a vault written by `vault.c` and `descriptor.c` | The backup tool page (`check_page.js`; `check_cards.js` on the seed cards the simulator battery left in `test/sim/out/`, skipped without them) and an implementation written from its specification alone (`check_spec.py`) | SR-ENT-010, SR-SSS-006, SR-OBF-003, SR-CRD-004, SR-XOR-003, SR-BAK-011, SR-VLT-009 | `build_test.bat` (HOST-04) |
| `test/settings/test_settings.c` | `settings.c` | A mock flash: double writes, cut writes and erases, unreadable double-words | SR-SET-001..006, SR-DAT-002 | header |
| `test/sdfiles/test_sd_files.c` | `sd_files.c`, FatFs | RAM cards formatted FAT12/16/32 | SR-SD-005..008 | `build_test.bat` |
| `test/sdfiles/test_format.c`, `test_format_boot.c`, `check_fat32.py` | `sd_files_format()` (FORMAT FILES CARD) on 17 cards of 512 MB to 1 TB; every kind of write refused, stored wrong or stopped | FatFs and the bootloader's `pff.c` reading the card, and a check of every field written from the FAT specification | SR-SD-011 | `build_test.bat` |
| `test/sdclone/test_sdclone.c` | `sd_clone.c` (CLONE SEED CARD) with `vault.c`, on two cards in memory: 1,000 random cards by default (up to 200 slots and 1,545 records, blocks exactly full), another card put in, one bit changed in the original, reads and writes that fail or store something else, a power cut at every write; a page after the work block that cannot be written, undefined behaviour as traps | The copy compared sector by sector with the original by the bench | SR-SD-012, SR-VLT-004 | `build_test.bat` |
| `test/bbqr/test_bbqr.c` | `bbqr.c`, tinf | `gen_bbqr.py` (an encoder from the spec), 20,000 random deflate inputs | SR-QR-002, SR-SEC-008 | `build_test.bat` |
| `test/ur_anim/test_ur_anim.c` | `ur_encode.c`, `fountain.c`, `qrcode.c` | The animator page's own script (`gen_frames.js`) | SR-QR-001 | `build_test.bat` |
| `test/recovery/test_recovery.c` | `recovery.c` | `gen_recovery.py` (independent derivation, published BIP44/49/84/86 addresses) | SR-TOOL-003, SR-TOOL-004 | `build_test.bat` |
| `test/qr/test_qr.c` | `qrcode.c` capacity | The QR standard's capacity table | SR-QR-007, SR-QR-008 | header |
| `test/lms/test_lms.js`, `verify_lms.py` | The signing page `signatures/lms_sign.html`, `SIGNATURES.md` (the key in use and the bootloader's are the same; every row has its signature; the retired keys of `old_keys/` against their own records) | RFC 8554 test case 2, an independent Python verifier | SR-BL-004, SR-IF-002 | `node test_lms.js` (HOST-03) |

## 2. Bootloader benches (HOST-01, HOST-08)

| Bench | Code under test | Reference | Requirements | Run |
|---|---|---|---|---|
| `bootloader/test/test_boot_sha.c` | `boot_sha.c` | Python `hashlib` | SR-BL-003 | header |
| `bootloader/test/test_hex_flash.c` | `hex_flash.c` | The application hex | SR-BL-002, SR-BL-005 | header |
| `bootloader/test/test_boot_lms.c` | `boot_lms.c` | Signatures made by the page's script (`gen_lms_vectors.js`) | SR-BL-004 | header |
| `bootloader/test/test_pff.c`, `gen_cards.c` | `pff.c` | FAT16 and FAT32 cards made by the application's FatFs; bad boot sectors (FAT size 0, a system area that wraps, the FAT32 root cluster since 2026-12-17) | SR-BL-001, SR-BL-002, SR-BL-009 | header |
| `test/bootfiles/` | First pass of `hex_flash.c` | Bad update files from `gen_bad_hex.py`, `out/expected.txt` | SR-BL-002 | `build_test.bat` |
| `test/bootfiles/lab/` | Hex files of the lab steps of BOOT-16, BOOT-22 and BOOT-24, for the PICkit (not a bench) | A copy without changes must give the real unified hex; the one of BOOT-22 is started by the bootflow bench | SR-BL-007, SR-BL-012, SR-BL-013, SR-SEC-006 | `build_lab.sh` |
| `test/bootflow/test_boot_flow.c` | The bootloader's `main.c`, `hex_flash.c`, `boot_sha.c`, `boot_lms.c` | A mock flash, card and screen; a release of `signatures/` signed with the key in use (`000_2026-12-26_v2.0rc1`, the first); power cuts | SR-BL-002..008, 012, 013 | `build_test.bat FOLDER` |
| `test/mplab/run_boot.py` | The bootloader binary on the MPLAB X simulator | The newest release signature of the key in use | SR-BL-004 | HOST-08 |

## 3. The firmware simulator (HOST-06 and the runs on it)

`test/sim/` builds the whole application with a model of the display, keys,
SD card, scanner, flash settings and battery (`sim.c`), and runs scripts of
key presses; every screenshot is compared with its reference in `ref/`, and
the outputs (signed PSBTs, card images, QR codes read back from the screen)
with independent Python: `check_signed.py`, `check_vault.py`, `check_kef.py`,
`check_shamir.py`, `check_address.py`, `check_descriptor.py`, `check_bip85.py`,
`check_words.py`, `check_stopwatch.py`, `qr_decode.py`, `ur_read.py`. Each script names its
requirements in its first line.

| Run | What | Requirements (main) | Run | Test |
|---|---|---|---|---|
| `build_sim.bat` | 173 scripts, every flow of the firmware; no curve multiplication after a key before the activity LED is lit (rule 4) | SR-PERF-002 and most areas (see the scripts) | `test/sim/build_sim.bat` | HOST-06 |
| `ram_flows.py`, `idle_sweep.py`, `check_ram.py` | No secret in RAM after each flow and after AUTO UNLOAD at every screen | SR-SEC-002, SR-SEC-003, SR-SET-005, SR-SSS-008 | after `build_sim.bat` | HOST-07 |
| `sd_faults.py`, `scan_faults.py` | Every card operation with each failure, a wrong bit on the way among them (found by the CRC and sent again); the scanner off and with line errors | SR-SD-007, SR-SD-008, SR-SD-009, SR-SD-010, SR-SD-011, SR-SD-012, SR-REL-001, SR-QR-003 | after `build_sim.bat` | HOST-09 |
| `power_cuts.py` | A power cut at every write of each operation | SR-REL-001, SR-SD-008, SR-SD-011, SR-SD-012 | after `build_sim.bat` | HOST-11 |
| `screen_rules.py`, `../ui/text_fit.py` | Rules 6 and 7 on every screenshot; texts that would not fit, from the sources | SR-IF-003, SR-OPR-005, SR-HF-001 | `python screen_rules.py` | HOST-12 |
| `monkey_faults.py` (on `sim_ub.exe`) | Random keys with the card, scanner and battery failing; undefined behaviour as traps | SR-SEC-002, SR-SET-005, SR-REL-003 | after `dryrun/build_ub.sh` | HOST-13 |
| `lossy_scans.py` | Animated UR and BBQr read with missed and damaged frames | SR-QR-001, SR-QR-004 | after `dryrun/build_ub.sh` | HOST-14 |
| `dryrun/` tools | Dry run of the device catalogue: expected values derived again, scanner fuzz, stack paths | (record) | see `simulator_dry_run.md` | HOST-06 |

## 4. Whole-firmware and process checks

| Check | What | Reference | Requirements | Run | Test |
|---|---|---|---|---|---|
| `test/fuzz/` | Mutated inputs through every reader of outside data and the signing decision, against a page that cannot be read, UB as traps | Crash and invariant checks | SR-MS-001, SR-MS-004, SR-SIG-013, SR-SEC-008 | `build_test.bat` | HOST-10 |
| `test/mplab/run_binary.py` | The application binary as XC32 built it, on the MPLAB X simulator: keys, signing, vault, KEF | Byte-identical to the Python signers | SR-SIG-005, 010, 014, SR-WAL-002, SR-VLT-001, SR-BAK-005 | `python run_binary.py` | HOST-08 |
| `run_binary.py ct` | Time of the functions that handle secrets on the binary | 16 secrets each, results checked in Python | SR-SEC-009 | `python run_binary.py ct` | HOST-15 |
| `run_binary.py ram` | Secrets left in the RAM of the binary after unloading, and at the screens STACK OVERFLOW, FAULT DETECTED and DEVICE ERROR (two real exceptions), where nothing may be left | `check_ram.py` | SR-SEC-002, SR-RES-002, SR-REL-002, SR-REL-004 | `python run_binary.py ram` | HOST-07 |
| `test/repro/build_twice.sh` | Both builds from scratch in two folders give the same hex; no dynamic memory; stack size (`test/mem/check_memory.py`) | The other build | SR-CFG-001, SR-RES-002, SR-RES-003 | `bash build_twice.sh` | HOST-01 |
| `test/coverage/` | Lines and decision outcomes of the device binary that no bench reaches | `justified.txt` for those justified by analysis | SR-QUA-002 | `coverage.py`, `report.py` | (record in `coverage/`) |
| `test/misra/run_misra.py` | MISRA C:2012 (cppcheck), `gcc -Wvla`; the risky rules of the critical files reviewed one by one | `reviewed.txt`, `docs/misra.md` | SR-QUA-003 | `python run_misra.py` | HOST-16 |
| `test/mutation/` | Mutation tests: changes no bench detects, each survivor with its kind (`classify.py`) and, when read, its reason (`justified.txt`) | `survivors.txt`, `mutation_tests.md` | SR-QUA-002, SR-SIG-013, SR-SEC-008 | `mutate.py`, `simpass.py` | HOST-17 |
| `test/qa/check_srs.py`, `trace.py` | Form of the SRS, HWRS, register and tailoring matrix; requirements crossed with tests and benches | The documents themselves | all | `python check_srs.py`, `python trace.py` | HOST-05 |
| gcc `-fanalyzer` | Path sensitive static analysis of the project's own files | Each warning explained | SR-QUA-003 | command in `docs/misra.md` | (record in `misra.md`) |

## 5. Records and reports of these runs

| Record | Content |
|---|---|
| `docs/validation/validation_results.json` | Every run of every HOST and device test: result, firmware hash, date, tester |
| `docs/validation/simulator_dry_run.md` | The dry runs of the device catalogue on the simulator and what each found |
| `docs/validation/mutation_tests.md` | Mutation tests: method, results, the tests they added, what survives |
| `docs/misra.md` | MISRA compliance record, deviations, gcc analyzer |
| `test/coverage/justified.txt` | Code not reached by any bench, with the reason |
| `docs/security-audit.md`, `docs/security-audit-independent_LLM.md`, `docs/security-audit-Neon-2026-12-16.md`, `docs/security-audit_carbon.md`, `docs/security-audit-skill-2026-12-20/`, `docs/security-audit_opus5_6.md` | Security reviews; each finding names the bench or test that checks its fix |
| `docs/qa/security-analysis.md`, `docs/qa/dependability-analysis.md` | Analyses whose measures are verified by the benches named here |
