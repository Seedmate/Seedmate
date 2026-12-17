# Seedmate - QA Documentation Review

| Field | Value |
|---|---|
| Reviewer | Independent AI reviewer - Google Gemini (Antigravity) |
| Date | 2026-11-28 |
| Base commit | `11732f9` (`2026-11-28`, `Add Lynx assembly procedure and v2 case parts`) + uncommitted working-tree state of `SW/docs/qa/` |
| Scope | `SW/docs/qa/software-product-assurance-plan.md` (`SM-SPAP` 1.0), `SW/docs/qa/software-requirements-specification.md` (`SM-SRS` 0.2), `SW/docs/qa/hardware-requirements-specification.md` (`SM-HWRS` 1.0), `SW/docs/qa/deviations-and-waivers.md` (`SM-DEV`), `SW/docs/qa/tailoring-matrix.md` (`SM-TAILOR` 0.1), and their checker `SW/test/qa/check_srs.py` |
| Review mode | Context-aware document review (method `R` per `SM-SPAP` 5.1; cross-checked against `SW/CLAUDE.md`, `SW/docs/pending.md`, `SW/docs/reproducible-build.md`, `SW/docs/scanner-setup.md`, `SW/signatures/SIGNATURES.md`, `SW/docs/validation/validation_results.json`, `THIRD_PARTY_NOTICES.md`, `SW/src/crypto/README.md`, `.gitignore`, and `SW/docs/security-audit*.md`; not a blind review) |

---

## 1. Executive Summary

The Seedmate quality assurance package in `SW/docs/qa/` establishes a remarkably clear, lean, and traceable ECSS Category B framework (`ECSS-E-ST-40C Rev.1` and `ECSS-Q-ST-80C Rev.2`) tailored to an open-source, air-gapped Bitcoin signing device:

- **Structural checks pass without error**: All **163** software requirements (`SR-`, across **31** areas) and **54** hardware requirements (`HR-`, across **9** areas) have unique identifiers matching their section codes, mandatory `"shall"` wording, valid verification and validation methods (`T`, `A`, `R`, `I`), and non-empty backward-traceability sources.
- **Tailoring accounting is exact**: All **574** clauses (`296` from `ECSS-Q-ST-80C Rev.2` and `278` from `ECSS-E-ST-40C Rev.1`) appear once in `tailoring-matrix.md`, every summary row in section 5 matches the table rows, all in-force (`D1`..`D6`) and proposed (`D7`, `D8`) deviations are accounted for, and copyrighted ECSS requirement text is properly excluded.
- **Clean separation of exceptions**: `deviations-and-waivers.md` (`SM-DEV`) cleanly separates product-level deviations/waivers (`DEV-001`..`DEV-003`) from process-level tailoring (`SM-SPAP` section 9).
- **Honest governance model**: `SM-SPAP` transparently states the single-owner / AI-developer structure, distinguishes technical independence from managerial independence (`D1`, `D2`), and clearly separates host-bench *Verification* from physical-device *Validation*.

At the same time, cross-checking the five documents against each other, against ISO/IEC/IEEE 29148 requirement quality rules (`ECSS-Q-ST-80_0720237`), EU regulatory rules, and the actual codebase/repository surfaced **20 observations** (**4 High**, **11 Medium**, **5 Low**), summarized below so each can be confirmed, rejected, or tracked per `SM-SPAP` section 5.1.

### Summary of Findings

| ID | Severity | Document(s) | Summary |
|---|---|---|---|
| **QA-01** | **High** | `SM-SRS`, `SM-HWRS` | Bootloader `FAT16`-only constraint is omitted from `SM-SRS` (`SR-BL-001`, `SR-SD-005`), creating a silent field-update trap on `FAT32` / `>32 GB` cards |
| **QA-02** | **High** | `SM-HWRS` | Legal conflict between `HR-ARC-009` (*no product name or logo on device, case, or packaging*) and mandatory EU manufacturer identification under `HR-REG-001` / `HR-REG-003` (EMC, RoHS, GPSR) |
| **QA-03** | **High** | `SM-DEV`, `SM-HWRS` | EU EMC / WEEE / Batteries "development board" exemption (`DEV-001`, `DEV-002`) is legally narrower than stated (B2B R&D facilities only), and `"First Lynx batch"` lacks a hardware revision or serial range |
| **QA-04** | **High** | `SM-HWRS` | Physical visibility requirements (`HR-ARC-006`, `HR-ARC-008`) and unquantified `VDD` bandgap measurement accuracy (`HR-PWR-006`) risk immediate nonconformance on the assembled Lynx hardware |
| **QA-05** | **Medium** | `SM-SRS` | Functional and security behaviour gaps between `SM-SRS` and the actual firmware (`>99` SD file skip, KEF on SD / KEF v15, factory setting defaults, Taproot key-path scope, flash-lock UI screen, anti-rollback policy) |
| **QA-06** | **Medium** | `SM-SPAP`, `SM-TAILOR` | Approved `SM-SPAP` 1.0 normatively cites draft `SM-TAILOR` 0.1 while **108 of 574** clauses (`Proposed D7`, `Proposed D8`, `Open`) are neither met nor covered by `D1`..`D6` |
| **QA-07** | **Medium** | All QA docs, `.gitignore` | Configuration-control discrepancy: four QA files are untracked, approved `SM-HWRS` 1.0 has uncommitted edits without raising its issue to `1.1`, and `.gitignore` (`*`) blocks `.py`/`.json`/BOM/Gerber files by default |
| **QA-08** | **Medium** | `SM-SPAP`, `SM-SRS` | Bootloader reproducible build, compiler flags (`-O2` vs `-O1`, `-Wall -Werror`), and binary hash publication are missing despite Category B equivalence (`SM-SPAP` 4) |
| **QA-09** | **Medium** | `SM-HWRS`, `SM-SRS` | Hardware-firmware interface inconsistencies: `SM-HWRS` 4.2 omits `VDD`/ADC supply sensing (`HR-PWR-006`), while `SM-SRS` 4.2 hardcodes MCU pins/buses that `SM-HWRS` 4.2 defers to design |
| **QA-10** | **Medium** | `SM-SPAP`, `SM-TAILOR` | Incomplete third-party reuse inventory: `SM-SPAP` 6.6 and `SM-TAILOR` (`O-RF`, `0720024`) omit `SSS/shamir`, `sha256.c`, `sha512.c`, and Microchip MCC generated code, and upstream commit hashes are missing |
| **QA-11** | **Medium** | `SM-SRS` | ISO/IEC/IEEE 29148 ambiguity and atomicity issues: open-ended ellipses (`"..."`), `"and the other mode warnings"` (`SR-SIG-009`), subjective wording, and process rules written as product requirements |
| **QA-12** | **Medium** | `SM-SRS` | Verification/validation method mismatches (`Ver. = R` where host tests `T` exist or fit; `Ver. = I` where static/timing analysis `A` or review `R` is required) and `R1`/`R2` source-tag collisions |
| **QA-13** | **Medium** | `SM-HWRS` | `NiMH` acronym vs `HR-PWR-001` alkaline-only rule, missing MCU code-protection fuse policy (`CP`), overly absolute zero-via rule (`HR-PCB-002`), and unquantified PCB/environmental parameters |
| **QA-14** | **Medium** | `SM-TAILOR` | Overstated `"Applied"` rows where evidence is currently empty (`validation_results.json`), depends on unwritten analyses (`0720318`), or calls one human + one AI `"two people"` (`0720009`, `0720058`) |
| **QA-15** | **Medium** | `SM-SPAP`, `SM-SRS` | Language/record conflict on `RD5`: `SW/docs/security-audit-independent.md` is in Spanish and lacks model/version metadata, conflicting with `SM-SPAP` 5.1, `SM-SPAP` 6.2, and `SR-DES-003` |
| **QA-16** | **Low** | `SM-SPAP` | `RD3` omits several normative specs implemented in the firmware (`BCR-2020-005`/`006`/`007`/`012`, `BIP67`, `BIP146`, `BIP173`/`350`, `SLIP-0132`, `NIST SP 800-38D`, `RFC 1924`, EFF wordlist) |
| **QA-17** | **Low** | `SM-SPAP` | `SPR` is defined in section 3 but never integrated into section 6.5, and Phase 3 release reports do not explicitly cover hardware revision/qualification reports |
| **QA-18** | **Low** | `SM-SRS`, `SM-TAILOR` | Minor synchronization and path drift (`SR-INS-001` `docs/scanner-setup.md` vs `SW/docs/...`; `SR-CFG-002` bare `SIGNATURES.md`; `SM-TAILOR` date `2026-11-25` with `2026-11-28` SRS counts and stale review status) |
| **QA-19** | **Low** | `SM-TAILOR` | Minor cell wording contradiction in row `5.7.2.2a (0860111)` (`Not applicable` vs `"None specified; the user manual"`) |
| **QA-20** | **Low** | `check_srs.py` | `SW/test/qa/check_srs.py` does not check cross-referenced `SR-`/`HR-` IDs inside `SM-SRS`/`SM-HWRS`, sequential ID numbering, or extra stale rows in `SM-TAILOR` section 5 |

---

## 2. Detailed Findings

### 2.1 High-Severity Findings

#### `QA-01` — Bootloader `FAT16`-only constraint omitted from `SM-SRS` (`SR-BL-001`, `SR-SD-005`)
- **Where**: `SM-SRS` section 3 (*Terms: "File card"*), `SR-SD-005` (line 142), `SR-BL-001`..`008` (lines 290-297).
- **Observation**: `SM-SRS` section 3 defines a *File card* as *"An SD card with a FAT file system, for PSBTs, descriptors and firmware"*, and `SR-SD-005` states that the firmware reads `FAT12, FAT16 and FAT32` cards. However, the bootloader uses Petit FatFs configured for **FAT16 only** (`bootloader/src/pffconf.h`; documented in `SW/CLAUDE.md` lines 127 and 145, and `SW/docs/pending.md` line 46). Standard SDHC cards (`4 GB` to `32 GB`) come formatted as `FAT32` from the factory: they work in the application for PSBTs and descriptors, but fail in the bootloader during firmware updates unless repartitioned/reformatted to `FAT16`.
- **Recommendation**: Explicitly state the `FAT16` requirement (plus the `1 MB` file size cap of audit `P2` and power-of-two cluster check of audit `P1`) in `SR-BL-001`/`SR-BL-002`, and clarify the *File card* definition in `SM-SRS` section 3 (until `FAT32` is added to the bootloader).

#### `QA-02` — Regulatory marking conflict between `HR-ARC-009` and `HR-REG-001` / `HR-REG-003`
- **Where**: `SM-HWRS` `HR-ARC-009` (line 131) vs `HR-REG-001` (line 193), `HR-REG-003` (line 195), `HR-REG-004` (line 196).
- **Observation**: `HR-ARC-009` requires: *"The device, its case and its packaging shall show no product name or logo."* Once `DEV-001` and `DEV-002` are closed for standard EU commercial sales, **Article 7(5)-(6) of the EMC Directive (2014/30/EU)**, **Article 7(f)-(g) of the RoHS Directive (2011/65/EU)**, and **Article 9(5)-(6) of the EU General Product Safety Regulation ((EU) 2023/988, GPSR)** legally require the manufacturer's name, registered trade name or registered trademark, and postal/electronic contact address to appear on the product — or, only where size/nature prevents it, on the packaging or accompanying documentation. Prohibiting any name on **both** the device/case **and** the packaging makes legal CE conformity impossible.
- **Recommendation**: Narrow `HR-ARC-009` so discretion applies to Bitcoin/wallet branding or logos on the exterior case while permitting legally required manufacturer identification (e.g., a neutral legal entity name and address on accompanying documentation/inner packaging where permitted, or on the serial label of `HR-REG-002`), and add **GPSR `(EU) 2023/988`** to `SM-HWRS` section 2.

#### `QA-03` — Narrow scope of EU "development board" exemption and undefined batch boundary in `SM-DEV`
- **Where**: `SM-DEV` `DEV-001`, `DEV-002`, `DEV-003` (lines 36-38).
- **Observation**:
  1. `DEV-001` (no EMC testing / no CE mark) and `DEV-002` (no WEEE/battery markings or producer registration) cite the reason *"Sold as a development board"*. Under **Article 2(2)(e) of Directive 2014/30/EU (EMC)** and the European Commission *Guide for the EMC Directive*, the evaluation-kit exemption applies **only** to custom-built evaluation kits **destined for professionals to be used solely at research and development facilities**. Selling a complete, cased, battery-operated unit to general retail end users as a "development board" does not satisfy that statutory exemption (nor WEEE/Batteries producer rules).
  2. All three open deviations apply to `"First Lynx batch"`, without naming a hardware revision (`HR-REG-002` / `HR-DOC-002`, e.g., `v2.0`) or serial number range (`SN ...`), making unit-level applicability unverifiable against `SM-DEV` section 2 (*"applies only to the units or releases it names"*).
- **Recommendation**: Specify the exact hardware revision ID and serial range (or batch size) for `"First Lynx batch"` in `SM-DEV`, and obtain regulatory review of the B2B/R&D sales conditions relied upon for `DEV-001` and `DEV-002`.

#### `QA-04` — Hardware visibility (`HR-ARC-006`, `HR-ARC-008`) and `VDD` measurement accuracy (`HR-PWR-006`)
- **Where**: `SM-HWRS` `HR-ARC-006` (line 128), `HR-ARC-008` (line 130), `HR-PWR-006` (line 142).
- **Observation**:
  1. `HR-ARC-006` requires *every* electronic part to be visible through the closed case without opening it, and `HR-ARC-008` requires the markings of *every* IC to be readable through the closed case. In a stacked assembly (`HW/Assembly/`: opaque 3D-printed frame, LCD module, QR scanner module, battery holder, and 2 mm acrylic plates), parts or IC markings mounted beneath the LCD, scanner, or frame can be physically occluded when the case is closed (already flagged as a concern in `SW/docs/pending.md` line 24).
  2. `HR-PWR-006` requires the MCU to measure its own supply voltage (`VDD`, downstream of the `3.3 V` regulator, measured via the PIC32MM internal `1.2 V` bandgap) so the firmware stops SD writes before `VDD` falls below the SD card minimum (`2.7 V`, `SR-REL-003` stops at `2.95 V`). Neither `HR-PWR-006` nor `SR-REL-003` specifies the **worst-case bandgap/ADC tolerance** over `0 °C..45 °C` (`HR-ENV-001`). If uncalibrated bandgap tolerance exceeds `±250 mV` (`~8%`), `2.95 V` nominal can fail to protect `2.70 V` or falsely block normal `3.3 V` operation.
- **Recommendation**: Reword `HR-ARC-006`/`HR-ARC-008` to reflect what is physically inspectable through the transparent windows when closed versus by opening the case with an Allen key (`HR-ARC-007`), and specify the required voltage-measurement accuracy (and whether per-unit calibration or worst-case bandgap tolerance analysis applies) in `HR-PWR-006`.

---

### 2.2 Medium-Severity Findings

#### `QA-05` — Firmware behaviours and security invariants missing from `SM-SRS`
- **Where**: `SM-SRS` sections 5.2, 5.6, 5.8, 5.14.
- **Observation**: `SM-SRS` section 1 states: *"Requirements are the reference: when the firmware and a requirement differ, one of them is wrong and a nonconformance is raised."* Comparing `SM-SRS` against `SW/CLAUDE.md` reveals several implemented behaviours and deliberate security rules that are either omitted or contradicted by silence:
  1. **`>99` root files skipped (`SR-SD-005`, audit `R5`)**: `SR-SD-005` requires listing files of `FAT12/16/32` cards sorted by name, 9 per page, without stating the `99`-entry stack index limit (`"MORE FILES NOT SHOWN"` past directory entry `98`). On a card with `100+` files, the firmware technically violates `SR-SD-005` as written.
  2. **KEF on SD slots and KEF `v15` import (`SR-SEED-001`, `SR-BAK-005`, `SR-BAK-009`)**: `SR-BAK-005` specifies KEF `v20` creation, and `SR-BAK-009` mentions reading a KEF envelope *"from a QR code or a slot"*, but no requirement specifies **writing** encrypted KEF backups to SD slots `2..200` (`"SEEDMATE KEF"` v1 sector wrapper, allowed even when `UNENCRYPTED SD SAVE` is off) or decrypting Krux KEF `v15` envelopes (`SW/src/kef.c`).
  3. **Factory defaults and ranges of settings (`SR-SET-001`)**: `SR-SET-001` says *"with the factory defaults on a blank page"* without stating what those security-critical defaults and allowed values are (`SEEDQR = OFF`, `UNENCRYPTED SD SAVE = OFF`, `DECOY = OFF`, `STOPWATCH SEED = OFF`, `AUTO UNLOAD = 10 min` among `never/5/10/20/30 min`, `KEF ITERATIONS = 10,000` among `10,000..300,000` step `10,000`).
  4. **Taproot signing scope (`SR-SIG-003`, `SR-SIG-010`)**: Does not state that Taproot signing is restricted to **BIP86 key-path spends** (refusing script-path / `leaf_count > 0` and ignoring untrusted `TAP_INTERNAL_KEY` / `TAP_MERKLE_ROOT`), nor that BIP340 Schnorr uses deterministic all-zero `aux_rand`.
  5. **Bootloader flash read-back (`SR-BL`, audit `B4`) and deliberate no-anti-rollback policy (`audit IND-H3`)**: `SR-BL` omits double-word read-back verification during flash programming (`nvm_write_dw()`) and does not record the intentional absence of firmware version anti-rollback (nor the pre-production LMS key rotation requirement so test signatures `0` and `1` are not accepted on shipped units).
  6. **Diagnostic & flash-lock screen (`HR-MFG-004` vs `SM-SRS`)**: `HR-MFG-004` requires every unit to *"show the expected versions and the flash locked on the FW's own screen"*, yet `SM-SRS` (`SR-CFG-003`, `SR-BL-007`, `SR-RES-002`) has no requirement for the application (`SETTINGS > MCU SERIAL NUMBER`) to read `NVMPWP`/`NVMBWP` and display `"FLASH LOCK OK"` / `"FLASH NOT LOCKED"`, `BOOT_VERSION`, MCU serial number, battery voltage, and stack peak.

#### `QA-06` — Approved `SM-SPAP` 1.0 depends on unapproved deviations and open clauses in draft `SM-TAILOR` 0.1
- **Where**: `SM-SPAP` header (line 9), section 9 (lines 297-310), section 10 (line 315); `SM-TAILOR` sections 3-5 (lines 47-99).
- **Observation**: `SM-SPAP` Issue `1.0` (approved `2026-11-25`) states in section 9: *"The plan follows AD1 and AD2 for category B, except where this table says otherwise. The clause by clause matrix ... is `tailoring-matrix.md`."* However, `SM-TAILOR` (`Issue 0.1`, draft) shows **108 of 574** clauses (`25` under `Proposed D7`, `7` under `Proposed D8`, and `76` `Open`) that are **neither met nor covered by `D1`..`D6`**.
- **Recommendation**: Once the owner reviews `SM-TAILOR` and decides `D7`, `D8`, the `D4` baseline wording, and the `Open` groups, update `SM-SPAP` to Issue `2.0` (per `SM-SPAP` line 9: *"2.0 for a change of criticality or of the deviations"*) so `SM-SPAP` section 9 and `SM-TAILOR` are mutually consistent.

#### `QA-07` — Git configuration-control state and `.gitignore` coverage gaps
- **Where**: `SM-SPAP` 6.2 (line 218), `SM-DEV` header (line 5), `SM-HWRS` header & section 8 (lines 5-6, 234-236), `.gitignore`.
- **Observation**:
  1. At `HEAD` (`11732f9`), `SM-SPAP`, `SM-SRS`, `SM-DEV`, and `SM-TAILOR` are untracked (`??`), while `SM-HWRS` (approved as `Issue 1.0` on `2026-11-25`) has uncommitted edits in the working tree (`M`, modified `2026-11-28`) while still claiming `Issue 1.0` and `Date 2026-11-25` (contrary to `SM-HWRS` section 8: *"A change raises the issue (1.1, 1.2...)"*).
  2. The root `.gitignore` ignores `*` by default and whitelists selected extensions (`!*.md`, `!*.c`, `!*.h`, `!*.html`, `!*.pdf`, `!*.step`, `!*.stl`, etc.), which **ignores** `.py`, `.js`, `.bat`, `.json`, `.xlsx`, `.zip`, `.3mf`, `.FCStd`, and Gerber layers unless added with `git add -f`. New QA scripts (`SW/test/qa/*.py`), validation records (`validation_results.json`), host bench runners, or hardware BOM/Gerber files (`HR-DOC-001`) can easily be omitted from commits without `git status` showing them.
- **Recommendation**: Either bump `SM-HWRS` to `1.1` if its requirements changed after `1.0` approval (or keep `1.0` if `1.0` has not yet been committed for the first time, aligning the approval date), and whitelist `SW/test/**`, `bootloader/test/**`, `SW/docs/validation/*.json`, and `HW/**` deliverables (excluding `HW/Assembly/3D/old/**`) in `.gitignore`.

#### `QA-08` — Bootloader excluded from reproducible-build and compiler-flag specifications
- **Where**: `SM-SPAP` sections 4, 6.4, 7.3; `SM-SRS` `SR-DES-001`, `SR-CFG-001`; `SW/docs/reproducible-build.md`.
- **Observation**: `SM-SPAP` section 4 places both the application firmware and the bootloader in Category B with identical rigor. However:
  - `SW/docs/reproducible-build.md` specifies reproducible build steps and hashes **only** for `SW/BIP39_MCC.X` (`UPDATE.HEX`), not for `bootloader/` (which is programmed onto every unit in manufacturing per `HR-MFG-004` and holds the root-of-trust LMS public key and flash-lock logic).
  - `SW/docs/pending.md` (line 23) notes that the bootloader builds with `-O2`, whereas `reproducible-build.md` states the project uses free-mode `-O1` so verifiers do not need an XC32 PRO license (`-O2` on XC32 normally requires a license or alters code generation across setups!).
  - `SR-DES-001` (*"build with XC32 v5.10 with `-Wall -Werror` and no warning"*) should clarify that it applies to **both** `SW/BIP39_MCC.X` and `bootloader/`.
- **Recommendation**: Extend `SW/docs/reproducible-build.md` and `SR-CFG-001` / `SR-DES-001` to cover `bootloader/` (including whether `-O2` in the bootloader requires an XC32 license for third-party reproducibility under `SM-SPAP` 5.2 point 2).

#### `QA-09` — Hardware-firmware interface discrepancies between `SM-HWRS` 4.2 and `SM-SRS` 4.2
- **Where**: `SM-HWRS` sections 1 and 4.2 (lines 18-19, 101-112); `SM-SRS` section 4.2 (lines 51-61).
- **Observation**:
  - `SM-HWRS` 4.2 purports to define the complete HW-FW interface, yet omits the **supply-voltage sensing interface** required by `HR-PWR-006` and `SR-REL-003` (specifically: cell voltage is *not* wired to an ADC pin; the MCU measures regulated `VDD` against its internal bandgap reference, meaning low-cell detection functions only once cell voltage enters LDO dropout).
  - `SM-HWRS` 4.2 omits the **Power LED** (hardwired to power rail vs MCU-driven, `HR-PWR-008`) — clarifying that it has *no* MCU interface is fine, whereas `SM-SRS` 4.2 hardcodes MCU part numbers, bus numbers, and GPIO pins (`PIC32MM0256GPM036`, `ST7735`, `SPI1`, `SPI3`, `GM861`, `UART2`, `RA2`) that `SM-HWRS` intentionally keeps out of the requirements baseline.
- **Recommendation**: Add the `VDD` / bandgap supply-measurement mechanism and LDO dropout coupling to `SM-HWRS` 4.2, and keep `SM-SRS` 4.2 aligned with `SM-HWRS` 4.2's abstraction boundary.

#### `QA-10` — Incomplete third-party software reuse list and missing upstream commit hashes
- **Where**: `SM-SPAP` 6.6 (lines 249-254); `SM-TAILOR` section 4 (`O-RF`, line 69), rows `0720024` (line 140), `0720142`-`0720143` (lines 303-304), `0720144` (line 305).
- **Observation**:
  1. `SM-SPAP` 6.6 and `SM-TAILOR` (`O-RF`) list six third-party components (*trezor-crypto, FatFs, tinf, QRCode, Petit FatFs, Gladman AES*), omitting four components documented in `THIRD_PARTY_NOTICES.md`:
     - `SW/src/SSS/` — Shamir Secret Sharing & `memzero` (Daan Sprenkels / SatoshiLabs, locally modified),
     - `SW/src/sha256.c` — Brad Conte (`crypto-algorithms`),
     - `SW/src/sha512.c` — WaterJuice (`WjCryptLib`),
     - `SW/src/config/v2/` & `bootloader/src/config/default/` — Microchip MCC/Harmony generated code (which `SM-TAILOR` row `0720144` explicitly says *"is treated as reused code"*, yet is absent from `SM-SPAP` 6.6 and `O-RF`).
     Row `0720024` (*Software alerts*) narrows the list even further to four items (*trezor-crypto, FatFs, tinf, QRCode*).
  2. `SM-TAILOR` row `0720143` marks *"Configuration status of reused software"* as **`Applied`** citing `crypto/README.md` and `THIRD_PARTY_NOTICES.md`, but neither file records the exact upstream git commit hash or release tag for `trezor-crypto`, `Gladman AES`, `SSS`, `QRCode`, `crypto-algorithms`, or `WjCryptLib` (only branch URLs).
- **Recommendation**: List all ten reused/generated components consistently in `SM-SPAP` 6.6 and `SM-TAILOR`, and record upstream commit hashes/tags when creating the Phase 3 reuse file (`O-RF`).

#### `QA-11` — ISO/IEC/IEEE 29148 ambiguity, completeness, and process-vs-product issues in `SM-SRS`
- **Where**: `SM-SRS` section 5.
- **Observation**:
  1. **Open-ended ellipses and unnamed cases**: `SR-MS-002`, `SR-SIG-003`, `SR-SIG-013`, and `SR-QR-003` use `"..."` inside `"shall"` clauses, and `SR-SIG-009` says *"and the other mode warnings, all of them visible before SIGN"* without naming them (hiding security-relevant warnings such as `"TO YOUR SINGLE SIG"` / `"TO YOUR MULTISIG"` from audit `S3` and unverified/addressless output warnings).
  2. **Subjective or imprecise terms**: `SR-OPR-003` (*"in a few words"*), `SR-PERF-002` (*"longer than about one second"* — accepted by owner in section 9, though device tests still need a clear pass/fail rule), `SR-REL-002` (*"A crypto check that cannot fail"* — better stated as *"Any internal cryptographic self-check or invariant failure (such as post-sign signature verification or `tc_fault_handler`)"*), and `SR-SEC-006` (*"rewrite ... itself"*, which should note the `0x1D03F800` settings page exception of `SR-BL-007`/`SR-RES-001`).
  3. **Process rules written as firmware requirements**: `SR-QUA-001` (*run benches on every change*), `SR-MNT-001` (*describe every function in `SW/CLAUDE.md`*), `SR-MNT-002` (*list open work in `SW/docs/pending.md`*), and `SR-CFG-002` (*record LMS index in `SIGNATURES.md` before signing*) are development/release **process** rules rather than behaviours or properties of the software item itself.
  4. **Large compound requirements**: Rows such as `SR-ENT-001`, `SR-SD-001`, `SR-SD-002`, `SR-SIG-009`, `SR-SIG-013`, `SR-BL-001`, and `SR-REL-003` bundle 4-7 distinct test conditions under a single ID, making Phase 1 test-to-requirement coverage coarser to audit.

#### `QA-12` — Verification/validation method mismatches and `Src.` identifier collisions in `SM-SRS`
- **Where**: `SM-SRS` section 5.
- **Observation**:
  1. **Host-testable logic marked `Ver. = R` instead of `T`**:
     - `SR-ENT-007` (SHA-256 stopwatch hashing with `"SEEDMATE STOPWATCH"` prefix and `8` bits/press),
     - `SR-BAK-004` (unencrypted SD slot XOR format, checksum, and size in slots `2..200`),
     - `SR-QR-004` (UR CBOR frame header bounds check, part `>= 1`, message length — already covered by host tests per `SW/docs/pending.md` line 25).
  2. **Inspection (`I`) used where Analysis (`A`) or Review (`R`) is needed**:
     - `SR-SEC-009` (*ECDSA nonce inverse constant time*): `Ver. = I` can check `USE_INVERSE_FAST == 0` in `options.h`, but verifying data-independent execution of `bn_inverse()` requires **Analysis (`A`)** or **Review (`R`)**, not mere visual inspection (`I`).
     - `SR-RES-003` (*no dynamic memory and no recursion*): verifying absence of direct/indirect recursion across the codebase requires static call-graph **Analysis (`A`)** or code **Review (`R`)**, not just `I`.
  3. **Device-testable UI confirmation marked `Val. = R`**: `SR-SET-003` (*"Every change shall be confirmed on screen as permanent, and a failed write reported"*) has `Val. = R`, whereas the confirmation step is directly exercised on the device (`T`, with `R` only for the unprovoked flash-write failure branch — i.e., `T, R`, which `check_srs.py` already supports!).
  4. **Collision in `Src.` identifiers**: `SM-SRS` 5.1 defines `R1..R10` as project rules from `SW/CLAUDE.md`, yet `SR-SIG-005` cites `"Audit IND-H7, L9, R1"` and `SR-RES-002` cites `"R3, audit R2"` (where `R1` and `R2` are second-pass security audit findings, while `SR-MNT-001` writes `"Project rule"` without a number). Prefixing project rules as `Rule 1`..`Rule 10` (or audit items consistently as `Audit R1`..`Audit R5`) avoids ambiguity in automated backward-traceability parsing.

#### `QA-13` — Hardware requirement ambiguities (`NiMH`, `CP` fuse, `HR-PCB-002`, environmental parameters)
- **Where**: `SM-HWRS` sections 3, 5.1, 5.2, 5.4, 5.6, 5.9.
- **Observation**:
  1. **`NiMH` acronym vs `HR-PWR-001`**: Section 3 defines `NiMH` (*Nickel metal hydride rechargeable cell*), which is never used in the text, while `HR-PWR-001` states *"powered by alkaline cells of a standard size ... and by nothing else"*. Because `3 x AAA` NiMH cells (`3.6 V` nominal) sit much closer to the `3.3 V` regulator dropout and the `3.10 V` / `2.95 V` thresholds of `SR-REL-003` than fresh alkalines (`4.5 V`), `SM-HWRS` (and the user manual) should either remove the stray `NiMH` acronym and warn against rechargeable cells, or explicitly state NiMH behaviour.
  2. **Missing MCU hardware security fuse requirement (`audit IND-C1`)**: `HR-MFG-004` checks runtime flash write-lock (`NVMPWP`/`NVMBWP`), while hardware code-readout protection (`FSEC.CP = OFF`, `AFSEC`/`AFICD`) is a deliberate architectural trade-off (open inspectability vs physical readout via ICSP pads `HR-ARC-005`/`HR-PCB-007`). Recording the intended `CP` / `JTAG` configuration-word policy in `HR-ARC` or `HR-MFG-004` closes that gap.
  3. **Overly strict PCB routing rule (`HR-PCB-002`)**: *"Every signal shall be routed on one layer, without changing layer, over a continuous reference plane..."* Literally forbidding **any** signal (even slow button/LED lines) from changing layer via a through-via on a 4-layer board is likely stricter than the actual v2 layout; scoping `HR-PCB-002` to clock/high-speed serial lines (`SPI`, `UART`) or allowing ground-return stitching vias avoids unnecessary waivers.
  4. **Unquantified hardware criteria**:
     - `HR-PCB-003`: does not define *"fast edges"* (rise-time threshold or net list) or target impedance.
     - `HR-PCB-004`: *"proper decoupling"* is subjective (`ISO/IEC/IEEE 29148`).
     - `HR-HMI-003`: *"ordinary indoor light"* has no illuminance range (e.g., `300-500 lux`).
     - `HR-ENV-001`..`002`: no dwell duration or standard reference (`IEC 60068-2-1` / `60068-2-2`) is given for operating and storage temperature tests.
     - `HR-MFG-008`: qualification test list omits `HR-HMI-001`..`003`, `HR-HMI-007`..`008`, and `HR-PCB-003` despite their `Val = T` prototype-level nature in section 1.1.

#### `QA-14` — Overstated `"Applied"` rows and terminology inaccuracies in `SM-TAILOR`
- **Where**: `SM-TAILOR` sections 6 and 7.
- **Observation**:
  1. **Empty validation record marked `"Applied"`**: Rows `6.3.5.11a (0720187)`, `6.3.5.33a (0720340)`, and `5.6.5a (0860735)` are marked **`Applied`** citing `SW/docs/validation/validation_results.json` (*"Validation results record the firmware hash, bootloader and test rev"*). In the repository today, `validation_results.json` is an empty template (`"version": ""`, `"sha256": ""`, `"results": {}`). The **mechanism** exists, while actual validation execution records belong to release readiness (`Planned, phase 1` / `Planned, phase 3`).
  2. **`"Applied"` outputs depending on `"Open"` security analyses**: Rows `6.2.4.8b (0720318)` (*"Protection chosen from the security analysis"*), `6.3.1.3b (0720336)`, and `6.3.2.3b (0720337)` are marked **`Applied`**, even though the software security analysis itself (`6.2.9.2a / 0720324` and `5.11.3a / 0860747`) is marked **`Open, analyses`**. Citing the security audits (`RD5`) is reasonable only if those rows note `"In part (from RD5 audits)"` or match `5.11.5.2a (0860769)` (*`Open, analyses` — "In part: SRS area SEC from the audits"* — note the direct inconsistency between `0720337 = Applied` in Q-80 and `0860769 = Open, analyses` in E-40 for the exact same requirement!).
  3. **`"Two people"` vs `SM-SPAP` roles**: Rows `5.1.5.1a (0720009)` (*"Two people"*) and `5.7.1a (0720058)` (*"Two person project"*) describe the team as two people, contradicting `SM-SPAP` sections 3 and 5 (*one human project owner and one AI developer*).

#### `QA-15` — Language and metadata discrepancy on `RD5` (`SW/docs/security-audit-independent.md`)
- **Where**: `SM-SPAP` 2 (`RD5`, line 42), 5.1 (lines 129-131), 6.2 (line 218); `SM-SRS` `SR-DES-003` (line 339).
- **Observation**:
  1. `SM-SPAP` 6.2 states *"All documents are in English, in the repository, under configuration control by git"*, and `SR-DES-003` requires *"Code, comments, texts and documents shall be in English."* However, `RD5` includes `SW/docs/security-audit-independent.md`, which is written in **Spanish** and cannot be edited retroactively under `SM-SPAP` 5.1 point 2 (*"kept in the repository as delivered ... It is not edited afterwards"*).
  2. `SW/docs/security-audit-independent.md` currently lists the date, base commit (`209c74d`), and scope at its head, but omits the **AI model and version** required by `SM-SPAP` 5.1 point 2 (noted as open work in `SW/docs/pending.md` line 24).
- **Recommendation**: Add an explicit carve-out in `SM-SPAP` 6.2 and `SR-DES-003` for third-party / independent audit reports preserved verbatim in their original language (with English dispositions in `security-audit.md` / NCR register), and record the reviewer model/version in a companion header note or disposition record.

---

### 2.3 Low-Severity Findings

#### `QA-16` — Missing normative standards in `SM-SPAP` section 2 (`RD3`)
- **Where**: `SM-SPAP` section 2 (line 40); inherited by `SM-SRS` section 2 and `SR-IF-002`.
- **Observation**: `RD3` omits several specifications that `SM-SRS` and `THIRD_PARTY_NOTICES.md` rely on:
  - **Blockchain Commons UR**: `BCR-2020-005` (UR & fountain codes — `SR-QR-001` cites `"BC-UR"`, which is not defined in `RD3`), `BCR-2020-006` (`crypto-psbt`), `BCR-2020-007` (`crypto-hdkey`), and `BCR-2020-012` (Bytewords);
  - **Bitcoin specs**: `BIP67` (`sortedmulti` deterministic key sorting), `BIP146` (low-S ECDSA), `BIP173` & `BIP350` (Bech32 / Bech32m), `SLIP-0132` (extended public key version prefixes `ypub`/`zpub`/`Ypub`/`Zpub`/`upub`/`vpub`/`Upub`/`Vpub`);
  - **Crypto / encoding / wordlists**: `NIST SP 800-38D` (AES-GCM in vault and KEF), `RFC 2104` (HMAC), `RFC 8018` (PBKDF2), `RFC 1924` (Base85 alphabet for BIP85 passwords), and the **EFF Short Wordlist 1** (`SR-TOOL-001`).

#### `QA-17` — Unused `SPR` term and firmware-only wording of Phase 3 reports in `SM-SPAP`
- **Where**: `SM-SPAP` section 3 (`SPR`, line 58), section 6.5 (lines 239-245), section 10 (line 317); `SM-DEV` section 2 (lines 27-30).
- **Observation**:
  1. `SM-SPAP` section 3 defines `SPR` (*Software problem report*), never uses the acronym again, and relies on `SM-TAILOR` row `0720027` pointing to `SPAP 6.5` for the SPR-to-NCR interface. Adding one sentence in `SM-SPAP` 6.5 (*"A defect reported against a released version (SPR) is logged in the same register and dispositioned as an NCR"*) makes the link explicit.
  2. `SM-DEV` section 2 refers to `software-product-assurance-plan.md, phase 3` for the report of a *"new hardware revision or firmware release"*, whereas `SM-SPAP` Phase 3 only mentions per-release software reports. Clarifying where hardware qualification/verification reports live (in `SM-HWRS` section 7 or `SM-SPAP` Phase 3) aligns both documents.

#### `QA-18` — Minor path and date synchronization issues across `SM-SRS` and `SM-TAILOR`
- **Where**: `SM-SRS` `SR-CFG-002` (line 396), `SR-INS-001` (line 419), header (line 5) vs section 9 (lines 449-461); `SM-TAILOR` header (line 6), rows `0720237` (line 435), `0860098` (line 619), `0860130`-`0860131` (lines 665-666).
- **Observation**:
  - `SR-INS-001` writes `docs/scanner-setup.md` (relative to `SW/`), whereas other paths in `SM-SRS` use `SW/docs/...`; `SR-CFG-002` writes bare `SIGNATURES.md` instead of `SW/signatures/SIGNATURES.md`.
  - `SM-TAILOR` carries `Date: 2026-11-25`, yet row `0860098` was updated to `128 of 163` from the `2026-11-28` SRS (`0.2`), while rows `0720237` and `0860130`-`0860131` still state that the project owner's review of the SRS is pending (whereas `SM-SRS` section 9 records the owner's `2026-11-28` review and says *"No open point remains"*, leaving only formal `1.0` approval pending).

#### `QA-19` — Contradictory justification in `SM-TAILOR` row `5.7.2.2a (0860111)`
- **Where**: `SM-TAILOR` line 639 (`5.7.2.2a / 0860111`, *Training and support to the customer*).
- **Observation**: Status is `Not applicable`, while column *Where, or why* reads `"None specified; the user manual"`. Either customer training is `Tailored, D4` (*No customer; end-user operation is covered by `SW/docs/manual`*) or `Not applicable` (*No customer training contractually required*).

#### `QA-20` — Suggested hardening of `SW/test/qa/check_srs.py`
- **Where**: `SW/test/qa/check_srs.py`.
- **Observation**: `check_srs.py` cleanly validates requirement syntax, `SM-DEV` references, and `SM-TAILOR` counts, and can be strengthened with small checks to catch future drift automatically:
  1. Verify that every `SR-<AREA>-<nnn>` or `HR-<AREA>-<nnn>` cross-referenced inside the text or `Src.` column of `SM-SRS` and `SM-HWRS` exists in `all_ids` (e.g., `SR-IF-001`, `SR-REL-003`, `HR-PWR-006`, `SR-ENT-012`, `HR-PWR-002`, `HR-ENV-001`..`006`).
  2. Check contiguous numbering `001..N` within each area (allowing explicit `deleted` tombstones per `SM-SRS` 5.1).
  3. Verify that the number of data rows in `SM-TAILOR` section 5 (`Summary`) equals `len(counts)` (plus the `**Total**` row equal to `296 | 278 | 574`), so a leftover zero-count status row in the summary table cannot go unnoticed.

---

## 3. Recommended Priority Actions Before Closing Phase 1

1. **Resolve the four High findings first**:
   - Add the bootloader `FAT16` / `1 MB` update constraints to `SM-SRS` (`QA-01`).
   - Reconcile `HR-ARC-009` (*no name or logo*) with EU CE/EMC/RoHS/GPSR manufacturer identification rules (`QA-02`) and tighten `DEV-001`..`DEV-003` with batch/revision identifiers and verified EU legal scope (`QA-03`).
   - Clarify occluded-component visibility (`HR-ARC-006`/`008`) and `VDD` bandgap accuracy (`HR-PWR-006`) in `SM-HWRS` (`QA-04`).
2. **Close `SM-SRS` completeness and method items (`QA-05`, `QA-11`, `QA-12`) before promoting `SM-SRS` from `0.2` to `1.0`**:
   - Document the `99`-file directory cap, KEF SD/v15 support, factory setting defaults, Taproot key-path restriction, and the `SETTINGS > MCU SERIAL NUMBER` flash-lock/version display (`HR-MFG-004`).
   - Replace `"and the other mode warnings"` / `"..."` with explicit lists, disambiguate `Rule n` vs `Audit Rn` in `Src.`, and align `Ver.`/`Val.` methods on `SR-ENT-007`, `SR-BAK-004`, `SR-QR-004`, `SR-SEC-009`, `SR-RES-003`, and `SR-SET-003`.
3. **Align `SM-SPAP`, `SM-TAILOR`, `reproducible-build.md`, and `.gitignore` (`QA-06`..`QA-10`, `QA-14`, `QA-15`)**:
   - Extend reproducible-build and compiler-flag documentation to `bootloader/`, complete the 10-item third-party reuse list, align Q-80 `0720337` with E-40 `0860769`, and whitelist QA/test/validation/hardware artifacts in `.gitignore`.
