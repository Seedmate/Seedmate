# Project Documentation Review

- **Date:** 2026-12-17
- **Commit:** `b39f368` (`Fixes from the Neon and Carbon AI audits`)
- **Reviewer:** Independent AI reviewer (Gemini 4 Neon, Medium)
- **Scope:** Public and release documentation (`README.md`, `README.lynx.md`, `AUDIT.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `SW/docs/release-notes.md`, `SW/docs/reproducible-build.md`, `SW/signatures/SIGNATURES.md`, `SW/docs/manual/quick_guide.html`, `SW/docs/scanner-setup.md`, `SW/docs/datasheets/README.md`, `SW/src/crypto/README.md`), formal QA/ECSS documentation (`SW/docs/qa/`), technical specifications (`SW/docs/kef.md`, `SW/docs/vault.md`, `SW/docs/misra.md`, `SW/docs/flash-savings.md`, `SW/docs/help_lines.csv`), validation reports (`SW/docs/validation/host_benches.md`, `mutation_tests.md`, `simulator_dry_run.md`), and internal tracking (`SW/CLAUDE.md`, `SW/docs/pending.md`).

## Verified Baseline Metrics (on disk at review time)

- **App (`SW/BIP39_MCC.X/dist/v2/production/BIP39_MCC.X.production.hex`):** SHA-256 `dca4272fa2cbcd635e7156477113bbb29430e7a9b6544f74b6d9fe897ae05cd1` (`613,684 B`); Flash `215,335 B` (`88.4%` of `0x3b800`), RAM `23,916 B` (`73.0%` of `0x7ff0`).
- **Bootloader (`bootloader/dist/default/production/bootloader.production.hex`):** SHA-256 `e19cc1bb584bb76aeebcc2ed4bee3e1a57d098e83d68649c4cfb085075fdd7c9` (`45,220 B`); Flash `10,200 B` (`99.8%` of `0x27f0`), RAM `8,380 B` (`25.6%`).
- **SRS (`SW/docs/qa/software-requirements-specification.md`):** `186` active requirements (`190` total including `4` deleted; `150` with validation method `T`).
- **Simulator:** `148` scripts (`SW/test/sim/build_sim.bat`), `706` reference PNGs (`SW/test/sim/ref/`).
- **Automated checks:** `0` broken local relative Markdown links on disk, `0` stray `TODO`/`TBD` markers, `0` Rule 10 personal-data or local-path matches.

---

## 1. High Severity

### DOC-01 — QA documents linked from root docs are not tracked in git
- **Files:** `README.md:143,243-260`, `AUDIT.md:39-51,107-108,129`, `SECURITY.md:34-35,53`
- **Issue:** Eight QA files under `SW/docs/qa/` linked from public root documents (`software-requirements-specification.md`, `security-analysis.md`, `dependability-analysis.md`, `software-product-assurance-plan.md`, `software-reuse-file.md`, `tailoring-matrix.md`, `field-security-reports.md`, `qa-documents-review-dispositions.md`) exist on disk but are untracked (`git ls-files SW/docs/qa/` lists only `hardware-requirements-specification.md`). All those links will return 404 on GitHub unless tracked.

### DOC-02 — Outdated `UPDATE.HEX` SHA-256 and Flash usage in `release-notes.md`
- **File:** `SW/docs/release-notes.md:3,116-125`
- **Issue:**
  - Line 118 lists `UPDATE.HEX` SHA-256 as `f9388cc6d7b2170d91dea3c644f37f45c1ecdb0ae18dc36c9ee7616449f3f40f`, while the current built `.hex` on disk is `dca4272fa2cbcd635e7156477113bbb29430e7a9b6544f74b6d9fe897ae05cd1`.
  - Line 121 reports `Flash 215,171 B of 243,712 (88.3 %)`, while the current `.map` reports `215,335 B (88.4%)`.
  - Line 3 dates `v2.0rc1` as `2026-12-02`, while lines 124–125 cite the `2026-12-16` release key, the `2026-12-17` bootloader hash (`e19cc1bb...`), and `Signature: not signed yet`.

### DOC-03 — Wrong menu path for firmware and bootloader versions
- **Files:** `SECURITY.md:13-14`, `SW/docs/qa/manufacturing-acceptance-procedure.md:57`
- **Issue:** Both state that `SETTINGS > MCU SERIAL NUMBER` shows the firmware and bootloader versions. In the firmware (`SW/src/screens.c:1648-1662`) and `SR-CFG-004` (`SW/docs/qa/software-requirements-specification.md:427`), `FW` and `BOOT` versions are shown at the bottom left of the `SETTINGS` menu itself; `MCU SERIAL NUMBER` shows UDID, stack peak, flash lock status, and battery voltage.

### DOC-04 — Physical contradiction and incomplete pass/fail criteria in Manufacturing Acceptance Procedure
- **File:** `SW/docs/qa/manufacturing-acceptance-procedure.md:25-26,46-58`
- **Issue:**
  - Section 2 (line 25) requires *"The unit, assembled and closed, with new cells"*, yet Step 2 (line 47) programs the bootloader via test pads (`HR-PCB-007`), which `HR-ARC-005` (`SW/docs/qa/hardware-requirements-specification.md:132`) requires to be reachable **only with the case open**.
  - Steps 1 and 3 leave current and rail limits undefined (*"to set with the first batch"*); Step 1 does not reconcile with `HR-PWR-004` (zero current with the switch off).
  - No step checks the serial/manufacturer label (`HR-REG-002` / `HR-ARC-009`) or absence of a programming connector (`HR-ARC-005`).

### DOC-05 — Duplicate untracked `README.lynx.md` diverging from `README.md`
- **Files:** `README.lynx.md` vs `README.md`
- **Issue:** `README.lynx.md` (untracked) remains in the repository root after `README.md` was rewritten in `d3c9ab1`. It omits `SEED RECOVERY`, the decoy game, `AUDIT.md`/`SECURITY.md`/manual links, the power LED, and low-voltage SD write cutoff. Conversely, `README.md:35-36` omits mentioning that user preferences are stored in flash (which `README.lynx.md:52-53` and `SW/docs/release-notes.md:67-68` explicitly state).

### DOC-06 — Direct contradiction on hand-editing MCC/Harmony generated files
- **Files:** `SW/docs/qa/tailoring-matrix.md:258` vs `SW/docs/qa/software-reuse-file.md:175`
- **Issue:** `tailoring-matrix.md:258` claims *"Generated files are not hand edited (SW/CLAUDE.md)"*, directly contradicting `software-reuse-file.md:175`, which documents manual `"Seedmate"` edits in generated files (`interrupts.c`, `plib_uart2.c`, `plib_evic.c`, linker scripts) that must be re-applied after regeneration.

### DOC-07 — Stale `Planned, phase 1` / `Planned, phase 2` rows in Tailoring Matrix and SPAP
- **Files:** `SW/docs/qa/tailoring-matrix.md:77-78,250-251,278,285,346,349-350,357-358,360,385,492,600,614,620,647,667,809`, `SW/docs/qa/software-product-assurance-plan.md:208,344`
- **Issue:** SPAP line 344 marks Phase 2 (MISRA + coverage) **Done** and `tailoring-matrix.md:809` claims Phase 2 rows were updated, yet **12 rows** remain `Planned, phase 2` (e.g., line 346 *"Static analyser chosen in phase 2"*). Likewise, **5 rows** and SPAP line 208 still mark traceability as `Planned, phase 1` / *"next step"*, although `SW/test/qa/trace.py` is already implemented (SRS Section 7).

### DOC-08 — Unspecified batch scope and unresolved legal basis in Deviations & Waivers
- **File:** `SW/docs/qa/deviations-and-waivers.md:36-38`
- **Issue:** `DEV-001`, `DEV-002`, and `DEV-003` apply to `"First Lynx batch"` without naming the hardware revision or serial range (still open from `QA-03`). `DEV-001` (CE/EMC) and `DEV-002` (WEEE/battery) rely on *"Sold as a development board"*, whose legal applicability to cased consumer units remains unverified. `DEV-003` waives ESD testing (`HR-ENV-006`) without a compensating measure or reference to `HR-MFG-008`.

### DOC-09 — `SW/docs/kef.md` body contradicts both its header note and the firmware
- **File:** `SW/docs/kef.md:96-112`
- **Issue:** Sections 4 and 5 still describe the pre-implementation proposal (editable ID with open question, in-flow UP/DOWN iterations picker up to `500,000`, no `KEF_OUTPUT` menu for encrypted SD slots), contradicting Line 3 and the firmware (`app_defs.h:94` cap `300,000`, no ID editor, seed-only fingerprint without passphrase per AUD-M3).

### DOC-10 — `SW/CLAUDE.md` contradicts actual QR capacity code
- **File:** `SW/CLAUDE.md:133`
- **Issue:** States *"the QR library does not check capacity, `text_qr_bits()` does"*. `qrcode_initBytes()` has enforced capacity since 2026-11-20 (audit `IND-H5`), and `text_qr_bits()` was removed on 2026-12-06 (flash audit `A5`).

### DOC-11 — Duplicate and contradictory entries in `SW/docs/pending.md`
- **File:** `SW/docs/pending.md:31,43,67,109,110,116,122`
- **Issue:**
  - `SEED RECOVERY` is marked **done** at line 31 (`src/recovery.c`) and still **`open`** with an old estimate at line 122.
  - `README.md` is recorded as rewritten for Lynx at line 43 (`d3c9ab1`), while line 110 still says *"Not to be touched before then"* and treats `README.lynx.md` as untracked draft.
  - Line 109 says the bootloader needs FAT16, contradicting line 67 (FAT32 done 2026-12-02) and line 108.
  - Line 116 still specifies XC32 v5.10 and forbids `-Os` as PRO-only, contradicting XC32 v6.00 `-Os` + LTO (free, adopted 2026-12-09).

---

## 2. Medium Severity

### DOC-12 — Outdated simulator count in `README.md`
- **File:** `README.md:147`
- **Issue:** States `147 scripts, 702 screens compared`; current artifacts have `148 scripts` (`SW/docs/validation/host_benches.md:75`) and `706` reference PNGs in `SW/test/sim/ref/`.

### DOC-13 — Outdated `.gitignore` / hook instructions in `SIGNATURES.md`
- **File:** `SW/signatures/SIGNATURES.md:68,98-106`
- **Issue:** Claims `.SIG` and `.HEX` files are ignored by `.gitignore` and instructs adding a local pre-commit hook with `git add -f -- SW/signatures`. `.gitignore:54-56` already whitelists `!SW/signatures/.gitattributes`, `!SW/signatures/**/UPDATE.HEX`, and `!SW/signatures/**/UPDATE.SIG`.

### DOC-14 — Placeholders, empty release table, and incomplete bootloader snippet in `reproducible-build.md`
- **File:** `SW/docs/reproducible-build.md:23-24,80,95-102,167-171`
- **Issue:** Uses `<repository>` / `<release tag>` placeholders (lines 23–24); `## Published releases` (lines 167–171) is `(none yet)`; reproducibility on a second clean machine is still unverified (line 80); the bootloader build commands (lines 95–102) omit `export PATH` for `GnuWin32/bin` and `xc32/v6.00/bin`.

### DOC-15 — Pre-release placeholders in `AUDIT.md`
- **File:** `AUDIT.md:14,24-25`
- **Issue:** Lines 24–25 refer to *"the tag announced with this campaign"* without a concrete tag/commit yet. Line 14 limits the first-report reward specifically to reports *"made with Astra 6.3"* (confirm whether intentional and clear to external auditors).

### DOC-16 — Typo in third-party attribution (`THIRD_PARTY_NOTICES.md`)
- **File:** `THIRD_PARTY_NOTICES.md:288`
- **Issue:** Writes `ShieldSigner` instead of `SeedSigner`.

### DOC-17 — Unapproved drafts and open owner decisions across the QA suite
- **Files:** `SW/docs/qa/software-product-assurance-plan.md:353`, `hardware-requirements-specification.md:243,254`, `software-requirements-specification.md:5`, `dependability-analysis.md:471`, `security-analysis.md:287`, `software-reuse-file.md:6`, `tailoring-matrix.md:5`, `qa-documents-review-dispositions.md:18,21,28-30`
- **Issue:** All current QA revisions (`SPAP 1.1`, `HWRS 1.1` with 7 unconfirmed numeric values, `SRS 0.3`, `DSA 0.2`, `SSA 0.2`, `Reuse File 0.1`, `Tailoring Matrix 0.1` with undecided `D7`/`D8`) remain unapproved drafts; `SRS`, `Reuse File`, and `Tailoring Matrix` lack an Approval table. Open dispositions remain in `QA-03`, `QA-06`, `QA-13`, `QA-14` (matrix rows marked `Applied` against empty `validation_results.json`), and `QA-15` (missing AI model/version in `security-audit-independent_LLM.md`).

### DOC-18 — Cross-document mismatches in QA files
- **`SW/docs/qa/tailoring-matrix.md:615`:** States *"138 of 169 validation methods are T"* (SRS 0.3 has `186` active, `150` with `T`).
- **`SW/docs/qa/tailoring-matrix.md:796`:** Still marks the field security reports register as `Planned, phase 3`, contradicting `Applied` in lines 136, 695, 701, 703.
- **`SW/docs/qa/tailoring-matrix.md:391,594,618,625,635`:** Cites `SW/docs/manual` as the User Manual, contradicting SPAP line 217 (`lynx_um.html` outside this repo; `SW/docs/manual/` holds only `quick_guide.html`).
- **`SW/docs/qa/security-analysis.md:6,12-13,166,253-281,287`:** Approval table says `Issue 0.1` instead of `0.2`; line 166 has placeholder `QR-xx device tests`; Section 13 traceability omits `SR-SIG-016`, `SR-ENT-014`, `SR-SD-007`, `SR-QUA-003`, `SR-QR-007`, `SR-REL-001`, `SR-SIG-010`.
- **`SW/docs/qa/dependability-analysis.md:99,102,114,452`:** `DR-REC-02` cites *"steps 4 to 6"* of `manufacturing-acceptance-procedure.md` for display and LEDs (actual steps are 4, 5, 7, and 9); `FM-03`, `FM-06`, `FM-18` lack SRS requirement IDs.
- **`SW/docs/qa/software-product-assurance-plan.md:343`:** Groups SRS and tailoring matrix as `issue 0.2, 2026-12-16` (SRS is `0.3, 2026-12-17`; matrix is `0.1`).
- **`SW/docs/qa/qa-documents-review-dispositions.md:20,27`:** `QA-05` cites `SR-CFG-003` instead of `SR-CFG-004`; `QA-12` still lists `SR-SEC-009` verification as `R` (changed to `T` on 2026-12-17).

### DOC-19 — Ambiguous or non-quantified requirements in SRS and HWRS
- **SRS (`SW/docs/qa/software-requirements-specification.md`):**
  - `SR-WAL-001` (line 208): uses relative wording *"and the last requirement of this area"* instead of `SR-WAL-011`.
  - `SR-PERF-002` (line 332): *"about one second"* lacks a testable upper bound.
  - `SR-OPR-003` (line 349): *"in a short text"* has no length/fit bound.
- **HWRS (`SW/docs/qa/hardware-requirements-specification.md`):**
  - `HR-PWR-002` (line 143): *"15 hours of normal use"* does not specify a usage profile (backlight, scanner, SD duty cycle).
  - `HR-HMI-002` (line 156): *"at a size that the phones and wallets of the COMP tests read"* lacks a physical dimension/module-pitch criterion for Verification by Analysis (`Ver: A`).

### DOC-20 — Outdated technical details in `kef.md`, `vault.md`, `flash-savings.md`
- **`SW/docs/kef.md:130,134,159-160`:** Wrong UI strings (`"WRONG KEY OR DAMAGED QR"` vs `"WRONG KEY OR DAMAGED DATA"`; `"KRUX ENCRYPTED (KEF)"` vs `"ENCRYPTED SEED (KEF)"`) and outdated claim of a private HMAC-SHA256 in `kef.c` (now shared in `kdf.c`).
- **`SW/docs/vault.md:204-207,399-400`:** Section 5b says *"a damaged header is not a design case"*, contradicting the sector 500 backup header and 3x retry in lines 110–128 and 180; Section 11 still cites `169.4 KB` Flash used.
- **`SW/docs/flash-savings.md:244-245,387`:** Earlier claim of `5,504 B` free in `kseg1_boot_mem` is left unannotated even though lines 564–567 retract it as double-counted.

### DOC-21 — Validation reports predate commit `b39f368` (and internal table mismatch in `misra.md`)
- **`SW/docs/misra.md:30,192-211`:** Frozen at 2026-12-15 (`074846f7`), before `1cf5e85` and `b39f368`; summary table (lines 200–211) still shows pre-cleanup counts (`456`, rule `17.7: 78`) contradicting the prose above (`388`, rule `17.7: 10`).
- **`SW/docs/validation/mutation_tests.md:1,36,202-210`:** Baseline is `1cf5e85` with `12` unsettled `open` survivors and line numbers shifted by `b39f368`.
- **`SW/docs/validation/simulator_dry_run.md:3-5,883-894`:** Header still dated `2026-12-08` despite passes through `2026-12-15`; no pass recorded after `1cf5e85`/`b39f368`.
- **`SW/docs/validation/host_benches.md:59-60`:** Official-update benches (`test_boot_flow.c`, `run_boot.py`) remain blocked until a release is signed with the 2026-12-16 LMS key.

### DOC-22 — Stale superseded tails in `SW/docs/pending.md`
- **File:** `SW/docs/pending.md:26,28,29,54,59,63,68,72,87,95,102,126,140`
- **Issue:** Multiple rows keep outdated *"Still open / Not decided / To do"* paragraphs below top-of-cell updates that already closed them (e.g., KEF default `10,000` at line 72, `124 tests` and `WAL-14 fails` at line 59, stack `8,272 B` at line 68, *"testnet missing"* in Miniscript at line 140, `C1..L5` still open at line 29).

---

## 3. Low Severity

### DOC-23 — Minor ambiguities in `SW/docs/manual/quick_guide.html`
- **File:** `SW/docs/manual/quick_guide.html:6,74-75,96-97,134`
- **Issue:** Uses `"Seedmate"` without `"Lynx"`; references `SEED BACKUP > ...` without clarifying it is opened from the seed words screen (not the main menu); QR links to `www.seedmate.net/start.html` while `README.md:14` links to `www.seedmate.net/lynx_um.html` (both returned 404 in `simulator_dry_run.md:577-579`).

### DOC-24 — Missing runnable `-fanalyzer` command and script count typo
- **`SW/docs/validation/host_benches.md:97` -> `SW/docs/misra.md:213-224`:** `host_benches.md` points to `docs/misra.md` for the `gcc -fanalyzer` command, but `misra.md` describes the flags in prose without a runnable command line.
- **`SW/docs/validation/mutation_tests.md:27` vs `:38,216`:** Says `20 simulator scripts` in "How" vs `24 scripts` in "Results" and "Repeating it".

### DOC-25 — Minor third-party summary discrepancies
- **`THIRD_PARTY_NOTICES.md:15`:** Omits `USE_INVERSE_FAST = 0` (`options.h`) and the `ecdsa.c` edits listed in `SW/src/crypto/README.md:23-24`.
- **`SW/src/crypto/README.md:22`:** Says *"three edits marked 'Seedmate'"* in `aes/`, then lists four.

### DOC-26 — Stale draft/proposal notes, dates, and procedural nits
- **`SW/docs/help_lines.csv:25-53`:** All strings and char counts match `screens.c`/`main.c`, but `SEED RECOVERY` still says `Proposal of 2026-12-06`, implemented menus still say `(optional)`, and `XPUB PAGE` keeps `Alternative:` notes.
- **`SW/docs/qa/field-security-reports.md:20-46`:** Register is empty and does not define an ID format (e.g., `FSR-nnn`) despite line 20 requiring logged IDs.
- **`SW/docs/qa/manufacturing-acceptance-procedure.md:49,52,55,58`:** Step 4 says *"Switch on"* after Step 3 already had power on; Step 7 omits `yellow` and `magenta` from `SR-IF-003`; Step 10 assumes `UNENCRYPTED SD SAVE` is enabled without a step; Step 13 runs `WIPE ALL CARD` on the reusable test card without clarifying per-unit reuse.
- **Change-record / date nits:** `SRS` line 492 (`2026-12-16` vs `2026-12-17`), `software-reuse-file.md` lines 7/257 vs 175, `HWRS` line 254, `SPAP` line 360, `vault.md` line 4, `CLAUDE.md` line 3 (*"is being extended to sign PSBT"*), `pending.md` line 25 (`BAK-03 rev,` missing number).

### DOC-27 — Inconsistent relative path conventions
- **Files:** `SW/docs/scanner-setup.md:7`, `SW/docs/release-notes.md:11,102,124-125`, `SW/docs/reproducible-build.md:54,57`, `SW/docs/datasheets/README.md:17,32`, `SW/src/crypto/README.md:17,24`, `SW/docs/qa/software-product-assurance-plan.md:267`, `SW/docs/qa/security-analysis.md:194,208,212`, `SW/docs/qa/dependability-analysis.md:454`
- **Issue:** Documents mix paths relative to `SW/`, paths relative to the repository root, and paths relative to the document's own directory.
