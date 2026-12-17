# Independent Security Audit Report — Seedmate Lynx

- **Repository:** `Seedmate` (`master`)
- **Commit audited:** `1cf5e85fabfe9a3aba12c92294f4698f78c8cda8` (*"Mutation tests of the signing code; plain P2SH is TYPE NOT SUPPORTED"*), including the uncommitted working tree state present on disk on 2026-12-16 (notably `AUDIT.md`, `SECURITY.md`, `SW/docs/qa/`, `SW/signatures/SIGNATURES.md`, and the 2026-12-16 LMS release key in `bootloader/src/boot_lms.c`)
- **Auditor / Model:** Gemini 4 Neon
- **Date:** 2026-12-16
- **Methodology:** Full static source review of all four in-scope areas defined in [AUDIT.md](../../AUDIT.md), cross-referenced against all seven known risk/audit lists (`AUDIT.md` §5), backed by standalone defensive host verification tests compiled against unmodified repository source files.

---

## 1. Executive Summary

Overall, the Seedmate Lynx codebase shows unusually strong engineering discipline for an embedded hardware wallet: a clean stateless architecture, thorough post-audit hardening from prior passes (`R1`–`R5`, `A1`–`A8`, `IND-C1`–`IND-L6`), strict RFC 8554 LMS verification in both bootloader and signing page, hardware flash write-protection lock + readback (`NVMBWP`/`NVMPWP`), a sound GF(2) RREF fountain decoder rewrite (`fountain.c`), and an extensive host/simulator test suite.

This independent audit identified **10 actionable findings** not covered (or newly re-exposed / incompletely fixed) in the seven known lists:

| ID | Severity | Classification | Area | Summary |
|---|---|---|---|---|
| **AUD-H1** | **High** | **NEW** | `SW/src/` (`recovery.h/.c`) | 8-byte stack buffer overflow in `TOOLS > SEED RECOVERY` via Bech32/Bech32m witness programs > 32 bytes (`prog[32]` vs. 40-byte decode) |
| **AUD-M1** | **Medium** | **NEW** | `SW/src/` (`vault.c`) | Vault dual-header write order overwrites the sole surviving backup header (sector 500) before repairing a torn primary header (sector 501), causing permanent `VAULT MAP DAMAGED` |
| **AUD-M2** | **Medium** | **NEW** *(missed sibling of `IND-H14`)* | `SW/src/` (`main.c`, `screens.c`) | SD card swap TOCTOU in `CONFIRM_SD_OVERWRITE` writes unencrypted seed/KEF onto a non-initialized FAT32 card; `ERASE SECTOR` never checks the seed-card marker |
| **AUD-M3** | **Medium** | **NEW** | `SW/src/` (`main.c`) | KEF encrypted export embeds the **passphrased hidden wallet's** master fingerprint in cleartext `id` despite displaying `"PASSPHRASE NOT INCLUDED"` and disallowing ID edits |
| **AUD-M4** | **Medium** | **REGRESSION / INCOMPLETE FIX** *(of `IND-H7`)* | `SW/src/` (`main.c`) | `LEGACY NEEDS PREV TX` is bypassed for foreign or already-signed inputs when `SIGN WITHOUT PREV TX` (`prevtx_optional`) is enabled, violating `SR-SIG-005` |
| **AUD-L1** | **Low** | **NEW** *(incomplete fix of `IND-M7`)* | `bootloader/src/` (`pff.c`) | 32-bit unsigned wraparound in `pf_mount()` BPB system-area check and unvalidated FAT32 `BPB_RootClus < 2` causing MBR reads as root directory |
| **AUD-L2** | **Low** | **NEW** *(extends `IND-M9`)* | `SW/src/` (`main.c`) | `ms_wallet_active()` misclassifies Legacy/Taproot as Native SegWit multisig; `WALLET > CONFIG` locks Script/Network on a stale descriptor after switching modes |
| **AUD-L3** | **Low** | **NEW** | `SW/src/` (`main.c`) | Single-sig descriptor file export embeds `zpub`/`ypub` inside `wpkh()`/`sh(wpkh())` when saved from page 2 (invalid BIP380) |
| **AUD-L4** | **Low** | **NEW** | `SW/src/` (`main.c`) | `descriptor_check()` rejects valid BIP380 descriptors lacking `[fp/path]` origin and can select an invalid account on a 4-byte fingerprint collision |
| **AUD-L5** | **Low** | **NEW** *(refinement of `A2`)* | `SW/src/` (`main.c`) | `stack_paint()` leaves the top ~96–160 bytes below `main()` unpainted when `AUTO UNLOAD` (`longjmp`) fires inside modal secret editors (`edit_bip39_passphrase`, `kef_ask_key`) |

Additional low-severity build/hygiene observations (including `lms_sign.html` unzeroed `Uint8Array` temporaries in `deriveKey`/`deriveC`, Windows backslashes in `configurations.xml`, `heap-size = 512` in bootloader config, untracked `SW/src/kef.c.ctu-info`, and the still-unfixed bootloader portion of known `IND-M2`) are recorded in Section 5.

---

## 2. Scope & Review Inventory

### 2.1 In-Scope Files Reviewed

1. **Application firmware (`SW/src/`):**
   - Core state machine, UI flows, SD/QR/signing/vault/KEF/recovery orchestration: [main.c](../src/main.c) (all 15,664 lines), [screens.h](../src/screens.h), [screens.c](../src/screens.c), [app_defs.h](../src/app_defs.h), [app_state.h](../src/app_state.h), [wordpack.h](../src/wordpack.h), [snake.c](../src/snake.c)
   - Bitcoin PSBT, signing, descriptors, recovery, BIP85, Nostr: [psbt.h](../src/psbt.h), [psbt.c](../src/psbt.c), [psbt_sign.h](../src/psbt_sign.h), [psbt_sign.c](../src/psbt_sign.c), [descriptor.h](../src/descriptor.h), [descriptor.c](../src/descriptor.c), [recovery.h](../src/recovery.h), [recovery.c](../src/recovery.c), [bip85.c](../src/bip85.c), [nostr.c](../src/nostr.c)
   - Vault, KEF, Shamir, KDF, settings, hashes, crypto: [vault.h](../src/vault.h), [vault.c](../src/vault.c), [kef.h](../src/kef.h), [kef.c](../src/kef.c), [settings.h](../src/settings.h), [settings.c](../src/settings.c), [kdf.c](../src/kdf.c), [sha256.c](../src/sha256.c), [sha512.c](../src/sha512.c), [shamir.c](../src/SSS/shamir.c), [memzero.c](../src/SSS/memzero.c), [segwit_addr.c](../src/crypto/segwit_addr.c), [bip32.c](../src/crypto/bip32.c), [ecdsa.c](../src/crypto/ecdsa.c), [bignum.c](../src/crypto/bignum.c) (lines 1–1600), [consteq.c](../src/crypto/consteq.c), [options.h](../src/crypto/options.h), [aesgcm.c](../src/crypto/aes/aesgcm.c)
   - QR / UR / BBQr / inflate / SD / peripherals / linker: [fountain.h](../src/fountain.h), [fountain.c](../src/fountain.c), [sampler.h](../src/sampler.h), [sampler.c](../src/sampler.c), [prng.c](../src/prng.c), [bytewords.c](../src/bytewords.c), [ur_encode.h](../src/ur_encode.h), [ur_encode.c](../src/ur_encode.c), [bbqr.h](../src/bbqr.h), [bbqr.c](../src/bbqr.c), [tinflate.c](../src/tinf/tinflate.c), [qrcode.h](../src/QRCode-master/src/qrcode.h), [qrcode.c](../src/QRCode-master/src/qrcode.c), [sd_files.h](../src/sd_files.h), [sd_files.c](../src/sd_files.c), [ff_ascii.c](../src/ff_ascii.c), [ffconf.h](../src/fatfs/ffconf.h), [TFT.c](../src/TFT.c), [SPI.c](../src/SPI.c), [p32MM0256GPM036.ld](../src/config/v2/p32MM0256GPM036.ld), [initialization.c](../src/config/v2/initialization.c), [exceptions.c](../src/config/v2/exceptions.c), [interrupts.c](../src/config/v2/interrupts.c), [plib_uart2.c](../src/config/v2/peripheral/uart/plib_uart2.c)
2. **Bootloader (`bootloader/src/`):**
   - [main.c](../../bootloader/src/main.c), [hex_flash.h](../../bootloader/src/hex_flash.h), [hex_flash.c](../../bootloader/src/hex_flash.c), [boot_lms.h](../../bootloader/src/boot_lms.h), [boot_lms.c](../../bootloader/src/boot_lms.c), [boot_sha.h](../../bootloader/src/boot_sha.h), [boot_sha.c](../../bootloader/src/boot_sha.c), [boot_ui.h](../../bootloader/src/boot_ui.h), [boot_ui.c](../../bootloader/src/boot_ui.c), [diskio.c](../../bootloader/src/diskio.c), [spi_boot.c](../../bootloader/src/spi_boot.c), [pffconf.h](../../bootloader/src/pffconf.h), [pff.h](../../bootloader/src/pff.h), [pff.c](../../bootloader/src/pff.c), [p32MM0256GPM036.ld](../../bootloader/src/config/default/p32MM0256GPM036.ld), [initialization.c](../../bootloader/src/config/default/initialization.c), [exceptions.c](../../bootloader/src/config/default/exceptions.c)
3. **Release signing page & signature ledger:**
   - [lms_sign.html](../signatures/lms_sign.html) (all 1,006 lines), [SIGNATURES.md](../signatures/SIGNATURES.md)
4. **Reproducible build docs & project configurations:**
   - [reproducible-build.md](reproducible-build.md), [configurations.xml (app)](../BIP39_MCC.X/nbproject/configurations.xml), [Makefile-v2.mk](../BIP39_MCC.X/nbproject/Makefile-v2.mk), [memoryfile.xml (app)](../BIP39_MCC.X/dist/v2/production/memoryfile.xml), [configurations.xml (bootloader)](../../bootloader/nbproject/configurations.xml), [Makefile (bootloader)](../../bootloader/Makefile), [Makefile-default.mk](../../bootloader/nbproject/Makefile-default.mk), [memoryfile.xml (bootloader)](../../bootloader/dist/default/production/memoryfile.xml), [build_twice.sh](../test/repro/build_twice.sh), [check_memory.py](../test/mem/check_memory.py)

### 2.2 Reference & QA Documentation Reviewed
[AUDIT.md](../../AUDIT.md), [SECURITY.md](../../SECURITY.md), [README.md](../../README.md), [README.lynx.md](../../README.lynx.md), [SW/CLAUDE.md](../CLAUDE.md), [security-analysis.md](qa/security-analysis.md), [dependability-analysis.md](qa/dependability-analysis.md), [software-requirements-specification.md](qa/software-requirements-specification.md), [software-product-assurance-plan.md](qa/software-product-assurance-plan.md), [deviations-and-waivers.md](qa/deviations-and-waivers.md), [security-audit.md](security-audit.md), [security-audit-independent_LLM.md](security-audit-independent_LLM.md), [pending.md](pending.md), [host_benches.md](validation/host_benches.md), [mutation_tests.md](validation/mutation_tests.md), [malicious_gaps.txt](../test/psbt/malicious_gaps.txt), [vault.md](vault.md), [kef.md](kef.md), [misra.md](misra.md).

### 2.3 Not Reviewed / Out of Scope
- Out-of-scope directories per `AUDIT.md` §1: `HW/` (schematics, PCB, BOM, 3D enclosure), `SW/tools/`, website, and `SW/test/` (except inspecting test harnesses relevant to confirming coverage gaps: `check_memory.py`, `power_cuts.py`, `ram_flows.py`, `stack_paths.py`, `build_twice.sh`, and running `test_lms.js`).
- Vendored FatFs R0.16 core (`SW/src/fatfs/ff.c`, ~7,000 lines) beyond its configuration (`ffconf.h`) and wrapper (`sd_files.c`), as well as `SW/src/crypto/aes/{aescrypt,aeskey,aestab,gf128mul}.c`, `ripemd160.c`, `secp256k1.c` (precomputed tables), and `SW/src/crypto/bignum.c` lines > 1600.
- Physical hardware testing on a PIC32MM board, XC32 compilation on a second machine, and physical side-channel / fault-injection lab measurements.

---

## 3. Detailed Findings

### [AUD-H1] 8-Byte Stack Buffer Overflow in `TOOLS > SEED RECOVERY` via Bech32/Bech32m Witness Programs (`NEW`)

- **Severity:** High
- **Status:** **NEW** (not in any of the seven known lists)
- **Locations:**
  - [SW/src/recovery.h](../src/recovery.h#L28-L33) (`rec_target_t.prog[32]`)
  - [SW/src/recovery.c](../src/recovery.c#L60-L75) (`recovery_parse_address()`)
  - [SW/src/crypto/segwit_addr.c](../src/crypto/segwit_addr.c#L191-L209) (`segwit_addr_decode()`)
  - [SW/src/main.c](../src/main.c#L9701-L9753) (`recovery_run()`)
- **Requirements violated:** `SR-SEC-008` (*"Every input from a QR code or the SD card shall be bounded before it is copied or indexed"*), `R-03`.

#### What Goes Wrong
`rec_target_t` allocates only 32 bytes for the decoded witness program:
```c
typedef struct {
    uint8_t type;                   // REC_*
    bool testnet;
    uint8_t len;                    // 20 or 32
    uint8_t prog[32];
} rec_target_t;
```
In `recovery_parse_address()` ([recovery.c](../src/recovery.c#L63)), `t->prog` is passed directly into `segwit_addr_decode()`:
```c
if (segwit_addr_decode(&ver, t->prog, &len, net ? "tb" : "bc", addr)) {
```
However, per BIP173 / BIP350, `segwit_addr_decode()` ([segwit_addr.c](../src/crypto/segwit_addr.c#L198-L206)) accepts up to 65 5-bit groups (1 witness version + 64 payload groups = 320 bits = **40 bytes**) and decodes all 40 bytes into `witdata` **before** checking witness version / length constraints:
```c
if (data_len == 0 || data_len > 65) return 0;
...
*witdata_len = 0;
if (!convert_bits(witdata, witdata_len, 8, data + 1, data_len - 1, 5, 0)) return 0;
if (*witdata_len < 2 || *witdata_len > 40) return 0;
if (data[0] == 0 && *witdata_len != 20 && *witdata_len != 32) return 0;
```
Consequently, scanning **either**:
1. Any valid BIP350 witness v1–v16 Bech32m address with a 33–40 byte witness program (`bc1p...` / `tb1p...` / `bc1z...`), **or**
2. Even an invalid Bech32 witness v0 (`bc1q...` / `tb1q...`) string whose payload decodes to 33–40 bytes (overflows before line 206 rejects it)

writes **up to 8 attacker-controlled bytes past `t.prog[32]`** on the stack frame of `recovery_run()` ([main.c](../src/main.c#L9703-L9711)), directly adjacent to local stack variables (`typed[24]`, `cand[24]`, `ent[32]`, `addr`, `it`, saved registers/return address), with stack protector disabled (`IND-L3`). Because `recovery_parse_address()` returns `NULL` (`REC_ERR_TYPE` or `REC_ERR_NOT_ADDRESS`), `recovery_run()` stays inside the `step == 1` scan loop ([main.c](../src/main.c#L9738-L9753)) with corrupted stack state. By contrast, all three other call sites in [main.c](../src/main.c#L8688) (`8688`, `8783`, `10206`) correctly declare `uint8_t prog[40]`.

#### Conditions
User opens `TOOLS > SEED RECOVERY`, enters a mnemonic, and scans a QR code supplied by an untrusted source (e.g., an untrusted computer, phone, or compromised wallet UI displaying a crafted 40-byte Bech32m/Bech32 string).

#### Defensive Proof / Reproduction
Verified by compiling a standalone host C unit test against unmodified `SW/src/recovery.c` and `SW/src/crypto/segwit_addr.c`, placing an 8-byte sentinel `guard[8] = {0xAA, ...}` immediately after `rec_target_t`:

```text
Case 1 (valid BIP350 v1 40-byte Bech32m): bc1pgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzmtkyu6
  sizeof(rec_target_t.prog) = 32, return=NULL, err=-3, target.len=40
  guard[0..7] after call = 42 42 42 42 42 42 42 42 (8 of 8 adjacent stack bytes overwritten!)
Case 2 (invalid Bech32 v0 40-byte payload): bc1q2424242424242424242424242424242424242424242424242424242424242424ucp43e
  return=NULL, err=-1 (rejected by segwit_addr_decode AFTER convert_bits)
  guard[0..7] after call = 55 55 55 55 55 55 55 55 (8 of 8 adjacent stack bytes overwritten!)
```

#### Recommended Fix
1. Decode into a local `uint8_t prog[40]` inside `recovery_parse_address()` and copy into `t->prog` only after validating `(ver == 0 && len == 20) || (ver == 1 && len == 32)` (and/or increase `rec_target_t.prog` to `uint8_t prog[40]`).
2. Harden `segwit_addr_decode()` to convert into an internal `uint8_t tmp[40]` and copy to `witdata` only after all length/version checks pass (or take an explicit `witdata_cap` argument).
3. Add a 40-byte Bech32m v1 and 40-byte Bech32 v0 test vector to `SW/test/recovery/test_recovery.c` under ASan.

---

### [AUD-M1] Vault Dual-Header Write Order Destroys Only Surviving Valid Header After a Prior Torn Write (`NEW`)

- **Severity:** Medium
- **Status:** **NEW** (not in any of the seven known lists)
- **Locations:**
  - [SW/src/vault.c](../src/vault.c#L181-L189) (`read_header()`)
  - [SW/src/vault.c](../src/vault.c#L236-L245) (`store_header()`)
- **Documentation / Requirement discrepancy:** Directly contradicts [SW/docs/vault.md](vault.md#L116-L124) and violates `SR-REL-001` (*"A power cut during an SD write shall never leave the vault header ... in a state read as valid with other content, and shall leave the vault opening with its state before or after the change"*) and `FM-17`.

#### What Goes Wrong
Sector 500 (`VAULT_HEADER_COPY_SECTOR`) was added on 2026-12-12 so the vault survives a torn write to sector 501 (`VAULT_HEADER_SECTOR`). However:
1. When sector 501 is damaged (e.g., from a previous power cut mid-write), `read_header()` ([vault.c](../src/vault.c#L183-L188)) silently falls back to sector 500 **without repairing sector 501**:
   ```c
   if (vault_header_valid(s)) { return VAULT_OK; }
   if (!vault_io_read(VAULT_HEADER_COPY_SECTOR, s)) { return VAULT_ERR_READ; }
   return vault_header_valid(s) ? VAULT_OK : VAULT_ERR_DAMAGED;
   ```
2. On the very next vault write or delete (`vault_reserve()`, `vault_commit()`, or `vault_delete()`), `store_header()` ([vault.c](../src/vault.c#L237-L244)) **unconditionally writes sector 500 FIRST**:
   ```c
   vault_status_t st = write_header_sector(VAULT_HEADER_COPY_SECTOR, s);
   if (st != VAULT_OK) { return st; }
   return write_header_sector(VAULT_HEADER_SECTOR, s);
   ```
Because sector 501 is *still invalid*, writing sector 500 first overwrites the **only valid header copy on the card**. If power is cut, the card is bumped, or an SD write error tears sector 500 during that write, **both** sectors 500 and 501 become invalid and the entire vault (including other passphrases' records sharing the card) becomes permanently unreadable (`VAULT MAP DAMAGED`).

#### Why Existing Tests Missed It
[SW/test/sim/power_cuts.py](../test/sim/power_cuts.py#L75-L87) only injects a single power cut and verifies read-only reopening (`OPEN_VAULT`); it never performs a subsequent write after recovering from a torn sector 501.

#### Defensive Proof / Reproduction
Verified by compiling a standalone host C unit test against unmodified `SW/src/vault.c` with a mock SD card (corrupting half of sector 501, reopening successfully via sector 500, then injecting a torn write on sector 500 during `vault_reserve()`):

```text
1. vault_header_create: st=0 (sector 500 valid=1, sector 501 valid=1)
2. After torn sector 501: sector 500 valid=1, sector 501 valid=0
3. vault_open after torn 501: st=0 (VAULT_OK=0), sector 501 still valid=0
4. vault_reserve with torn write on first header write: st=2, first sector written=500
   Afterwards: sector 500 valid=0, sector 501 valid=0
5. vault_open after failure: st=4 (VAULT_ERR_DAMAGED=4)
```

#### Recommended Fix
Track which header sector was valid during `read_header()` (or check `vault_header_valid(501)` inside `store_header()`):
- If sector 501 is invalid while sector 500 is valid, write **sector 501 first** (and read it back) before touching sector 500; or repair sector 501 immediately on the next write before advancing `write_counter`. This guarantees at least one valid header sector always remains intact across any sequence of single-sector torn writes.

---

### [AUD-M2] SD Card Swap TOCTOU in `CONFIRM_SD_OVERWRITE` Writes Seed/KEF to Non-Initialized FAT32 Card, and `ERASE SECTOR` Never Checks Card Marker (`NEW`)

- **Severity:** Medium
- **Status:** **NEW** *(missed sibling of known `IND-H14`, which only addressed `sd_save_file()` and `vault_create()`)*
- **Locations:**
  - [SW/src/main.c](../src/main.c#L13600-L13626) (`CONFIRM_SD_OVERWRITE`)
  - [SW/src/screens.c](../src/screens.c#L1521-L1526) & [screens.c](../src/screens.c#L1591-L1599) (`print_SD_preview()`, `sel_sd_block_screen_wr()`)
  - [SW/src/main.c](../src/main.c#L13040-L13041) & [main.c](../src/main.c#L13391-L13404) (`SD CARD > ERASE SECTOR`)
- **Requirements violated:** `SR-BAK-007` (*"Seed writes shall require a valid seed card marker, checked when SD is chosen and again before each write"*), and seed-card / file-card separation ([vault.md](vault.md#L32-L38)).

#### What Goes Wrong
1. **Card-swap TOCTOU in `CONFIRM_SD_OVERWRITE` ([main.c](../src/main.c#L13618-L13624)):**
   When overwriting an occupied slot in `SEED BACKUP > UNENCRYPTED SD` or `ENCRYPTED (KEF) > SD CARD`, the device checks `sd_marker_state()` in `SEL_SD_BLOCK_WR` (`main.c:13528`), prompts `"SLOT N IN USE / OVERWRITE?"`, and enters `CONFIRM_SD_OVERWRITE`. When the user confirms with `OK`:
   ```c
   black_screen();
   sel_sd_block_screen_wr(SDblock_pointer);
   estado = SEL_SD_BLOCK_WR;
   if (pulsed_bt == OK_BT) {
       if (kef_sd_mode) { sd_write_kef(sector, SDblock_pointer); }
       else { sd_write_seed(sector, SDblock_pointer); }
   }
   ```
   Crucially, `sel_sd_block_screen_wr()` calls `print_SD_preview()` ([screens.c](../src/screens.c#L1525)), which **unconditionally executes `sd_init()`** on whatever card is currently inserted — and lines 13621–13624 then call `sd_write_seed()` or `sd_write_kef()` **without re-checking `sd_marker_state()`** (or `battery_blocked()`). If the card is swapped to a FAT32 PSBT/file card while the overwrite screen is displayed, pressing `OK` initializes the FAT32 card and writes the **raw 1-byte-XORed seed entropy** (or KEF ciphertext) onto sectors 1..199 of a card destined to be inserted into an online PC, both leaking the seed onto a PC-bound card and corrupting the FAT32 volume.
2. **Missing marker check in `SD CARD > ERASE SECTOR` ([main.c](../src/main.c#L13040-L13041), [13391-13404](../src/main.c#L13391-L13404), [13603-13616](../src/main.c#L13603-L13616)):**
   `ERASE SECTOR` never calls `sd_marker_state()` on menu entry, on slot selection, or after confirmation. Inserting a non-initialized FAT32 card (e.g., the user's PSBT/firmware card) and confirming erase on slots 2..200 (`sectors 1..199`) silently zeros sectors 1..199 (FSInfo, backup boot sector, reserved/FAT sectors) instead of refusing `"CARD NOT INITIALIZED"`.

#### Reproduction Steps (Device / Simulator)
- **Part A (TOCTOU):** Enable `UNENCRYPTED SD SAVE`, load test seed `abandon ... about`, go to `SEED BACKUP > UNENCRYPTED SD` with an initialized seed card containing a seed in Slot 2, press `OK` on Slot 2 to reach `OVERWRITE?`, swap in a FAT32 file card, press `OK`. `print_SD_preview()` runs `sd_init()` on the FAT32 card and `sd_write_seed(1, ...)` writes the XORed entropy directly to sector 1 of the FAT32 card.
- **Part B (`ERASE SECTOR`):** Insert a FAT32 card, open `SD CARD > ERASE SECTOR`, choose Slot 2 (sector 1), press `OK`, confirm `OK`. Sector 1 of the FAT32 card is overwritten with zeros (`ERASE SUCCESS`).

#### Recommended Fix
1. In `CONFIRM_SD_OVERWRITE` (both `cMAIN_ERASESD` and seed/KEF write branches), check `battery_blocked()` and `sd_marker_state() == 0` immediately after `OK_BT` and *before* calling `sd_write_block()` / `sd_write_seed()` / `sd_write_kef()`.
2. In `SEL_ERASE_MODE` (`cERASE_SECTOR`), verify `sd_marker_state() == 0` before entering `SEL_SD_BLOCK` (consistent with `SEED BACKUP > SD` at [main.c](../src/main.c#L12377)).

---

### [AUD-M3] KEF Encrypted Export Leaks Hidden Passphrased Wallet Fingerprint in Cleartext ID Despite `"PASSPHRASE NOT INCLUDED"` (`NEW`)

- **Severity:** Medium
- **Status:** **NEW** (not in any of the seven known lists)
- **Locations:**
  - [SW/src/main.c](../src/main.c#L12202-L12237) (`kef_export_run()`)
  - [SW/src/main.c](../src/main.c#L2215-L2254) (`derive_root_pbkdf2()`, `derive_root_screen()`)
- **Related documentation:** [SW/docs/kef.md](kef.md#L3) (*"on export the ID is always the fingerprint (no option: decided on 2026-11-08)"*).

#### What Goes Wrong
`kef_export_run()` encrypts **only the raw BIP39 mnemonic entropy** (`data_array_256b`, no passphrase) and explicitly displays `"PASSPHRASE NOT INCLUDED"` on the notice screen ([main.c](../src/main.c#L12206)). However, lines 12216–12219 compute the cleartext KEF `id` (stored in plaintext in the QR / SD card and used as the PBKDF2 salt) by calling `derive_root_screen(KEF_TITLE, &root)`:
```c
// The ID, which is also the salt, is the fingerprint in lower case, as Krux
if (!derive_root_screen(KEF_TITLE, &root)) { return false; }
uint32_t fp = hdnode_fingerprint(&root);
memzero(&root, sizeof(root));
for (int i = 0; i < 8; i++) { id[i] = hex_lower[(fp >> (28 - 4 * i)) & 0xF]; }
```
`derive_root_screen()` -> `derive_root_with_progress()` -> `derive_root_pbkdf2()` derives the BIP32 root **with the currently loaded `bip84_passphrase`**. Because Seedmate removed Krux's option to edit the KEF `id`, a user who entered a hidden-wallet BIP39 passphrase in `WALLET > PASSPHRASE`, pressed `BACK` to the seed screen, and chose `SEED BACKUP > ENCRYPTED (KEF)` cannot prevent the **hidden passphrased wallet's master fingerprint** from being written in plaintext into the KEF QR / SD slot — even though the ciphertext only backs up the base mnemonic and the confirmation screen does not distinguish passphrased vs. base fingerprint (`"FINGERPRINT LEFT VISIBLE"`).

#### Security Impact
1. **Loss of plausible deniability:** Anyone who obtains the base 12/24 words (or decrypts the KEF envelope) can compare the base seed's master fingerprint against the cleartext KEF `id`. A mismatch immediately proves a hidden BIP39 passphrase exists.
2. **Offline passphrase brute-force oracle:** Given the base seed (decrypted from KEF or captured elsewhere) plus the cleartext 32-bit KEF `id`, an attacker can brute-force the BIP39 passphrase offline directly against the 32-bit master fingerprint (`PBKDF2 -> HMAC-SHA512 -> secp256k1 -> HASH160[:4]`) without needing any watch-only wallet, xpub, or on-chain address.
3. **Wallet linkability:** Links a base-seed backup directly to the hidden wallet's coordinator fingerprint (`[b4e3f5ed/...]`).

#### Defensive Proof / Reproduction
Verified deterministically using the public BIP39 test seed `abandon ... about` and test passphrase `TREZOR`:

```text
KEF ID check (public test seed 'abandon ... about'):
  Base seed (empty passphrase) fingerprint:        73c5da0a
  With passphrase 'TREZOR' fingerprint (KEF ID!):  b4e3f5ed
```
With `bip84_passphrase = "TREZOR"` loaded, `kef_export_run()` encrypts the 16-byte entropy of `abandon ... about` (base fp `73c5da0a`), displays `"PASSPHRASE NOT INCLUDED"`, yet writes `b4e3f5ed` into the cleartext KEF `id`.

#### Recommended Fix
In `kef_export_run()`, derive the KEF `id` fingerprint with an **empty passphrase** (matching the plaintext actually encrypted — `"PASSPHRASE NOT INCLUDED"`), or explicitly allow the user to choose/edit the KEF ID (and warn in yellow when `bip84_passphrase[0] != '\0'` that the passphrased wallet's fingerprint would be exposed).

---

### [AUD-M4] `LEGACY NEEDS PREV TX` Bypass When `SIGN WITHOUT PREV TX` Is Enabled (`REGRESSION / INCOMPLETE FIX OF IND-H7`)

- **Severity:** Medium
- **Status:** **Incomplete fix of known `IND-H7` / Regression introduced on 2026-12-01 (`prevtx_optional`)**
- **Locations:**
  - [SW/src/main.c](../src/main.c#L7050-L7092) (`psbt_plan_signing()`, input loop)
  - [SW/src/main.c](../src/main.c#L7161-L7172) (`psbt_plan_signing()`, `prevtx_optional` gate)
- **Documentation / Requirement discrepancy:** Directly violates `SR-SIG-005` ([software-requirements-specification.md](qa/software-requirements-specification.md#L238): *"unless the setting SIGN WITHOUT PREV TX (off from the factory) is on: then segwit inputs without it shall be signed ... **legacy inputs shall still be refused**") and contradicts the code comment at [main.c](../src/main.c#L7168) (*"legacy inputs were refused above in any case"*).

#### What Goes Wrong
In `psbt_plan_signing()`, the `LEGACY NEEDS PREV TX` check ([main.c](../src/main.c#L7080-L7084)) sits inside an `else if` chain *after* `plan->foreign++` (`7050-7053, 7071-7072`) and `plan->already_signed++` (`7073-7075`):
```c
} else if (!mine) {
    plan->foreign++;
} else if (in.finalized || psbt_input_has_sig_from(psbt, i, kp.key, kp.key_len) ||
           (kp.key_len == 32 && in.tap_key_sig)) {
    plan->already_signed++;
} else if (...) {
    ...
} else if (single_legacy() && !amount_verified) {
    plan->refuse = "LEGACY NEEDS PREV TX";
    return;
}
```
Prior to 2026-12-01, this omission (flagged in `IND-H7`) was masked because `plan->amounts_unverified` unconditionally caused refusal at line 7169. When `SIGN WITHOUT PREV TX` (`prevtx_optional`) was added on 2026-12-01, line 7169 was relaxed to:
```c
if (plan->amounts_unverified && !prevtx_optional) {
    plan->refuse = "PREVIOUS TX MISSING";
    return;
}
```
If `prevtx_optional` is enabled and the wallet is in `SINGLE SIG / LEGACY` (`BIP44`), a hostile coordinator can craft a multi-input legacy PSBT where:
- **Input 0** is ours (unsigned) and includes its real `NON_WITNESS_UTXO` (`amount_verified = true`, `plan->signable = 1`), while
- **Input 1** is either foreign **or** ours carrying a dummy `PARTIAL_SIG` or `FINAL_SCRIPTSIG`, and supplies only a forged `WITNESS_UTXO` (no `NON_WITNESS_UTXO`, `amount_verified = false`).

Input 1 hits `plan->foreign++` or `plan->already_signed++`, skipping line 7080 (`LEGACY NEEDS PREV TX`). Line 7169 skips `PREVIOUS TX MISSING` because `prevtx_optional == true`. The device allows signing Input 0 with a fabricated fee (showing yellow `"AMOUNTS NOT VERIFIED"` instead of refusing `"LEGACY NEEDS PREV TX"` as required by `SR-SIG-005`).

#### Defensive Proof / Reproduction
Verified by compiling a standalone host C unit test parsing a synthetic 2-input P2PKH PSBT with unmodified `SW/src/psbt.c` and executing the exact branch logic of `psbt_plan_signing()`:

```text
psbt_parse() = 0 (PSBT_OK=0), inputs=2, outputs=1
  Input 0: type=1, has_amount=1, amount=100000, amount_from_witness=0 -> amount_verified=1
  Input 1: type=1, has_amount=1, amount=500000, amount_from_witness=1 -> amount_verified=0
Result (single_legacy=1, prevtx_optional=1): signable=1, foreign=1, amounts_unverified=1, refuse=NULL (SIGNED!)
```

#### Recommended Fix
Check `(single_legacy() || type == PSBT_SCRIPT_P2PKH) && !amount_verified` **unconditionally** for every input (before the `foreign` / `already_signed` branches, or at line 7169: `if (plan->amounts_unverified && (!prevtx_optional || single_legacy())) { plan->refuse = single_legacy() ? "LEGACY NEEDS PREV TX" : "PREVIOUS TX MISSING"; return; }`), and add a hostile PSBT regression test with `prevtx_optional = true` to `SW/test/psbt/test_malicious.c`.

---

### [AUD-L1] Bootloader `pff.c` 32-Bit Unsigned Wraparound in BPB Validation & Unvalidated FAT32 `BPB_RootClus` (`NEW`)

- **Severity:** Low
- **Status:** **NEW** *(incomplete fix of known `IND-M7`)*
- **Locations:**
  - [bootloader/src/pff.c](../../bootloader/src/pff.c#L857-L888) (`pf_mount()`)
  - [bootloader/src/pff.c](../../bootloader/src/pff.c#L522-L534) (`dir_sdi()`)
- **Requirement discrepancy:** `SR-BL-002` (*"a system area larger than the volume shall be refused as NOT FAT16 OR FAT32"*).

#### What Goes Wrong
1. **32-bit unsigned wraparound ([pff.c](../../bootloader/src/pff.c#L859-L869)):**
   Seedmate's `IND-M7` hardening checks `buf[BPB_NumFATs-11] == 0 || buf[BPB_NumFATs-11] > 2 || fsize >= 0x80000000UL`, then multiplies `fsize *= NumFATs` (allowing `fsize` up to `0xFFFFFFFE`). Line 869 then evaluates:
   ```c
   if (tsect <= ld_word(buf+BPB_RsvdSecCnt-11) + fsize + fs->n_rootdir / 16) return FR_NO_FILESYSTEM;
   ```
   In 32-bit unsigned arithmetic, adding `RsvdSecCnt` (up to `65535`) and `n_rootdir / 16` (up to `4095`) to `fsize` (up to `0xFFFFFFFE`) **wraps around modulo 2^32**. For example, `BPB_FATSz32 = 0x7FFFFF00`, `BPB_NumFATs = 2`, `BPB_RsvdSecCnt = 0x0300`, `BPB_TotSec32 = 0x00020000` wraps `0xFFFFFE00 + 0x0300` to `0x00000100 < tsect`, bypassing the check, mounting the impossible volume as `FS_FAT32`, and wrapping `fs->database` (`line 887`) to `0x00000100`. Additionally, `fsize == 0` is never rejected.
2. **Unvalidated FAT32 `BPB_RootClus` ([pff.c](../../bootloader/src/pff.c#L883), [524-531](../../bootloader/src/pff.c#L524-L531)):**
   `fs->dirbase = ld_dword(buf+(BPB_RootClus-11))` is never validated to lie in `[2, fs->n_fatent)`. In `dir_sdi()`, `if (clst == 1 || clst >= fs->n_fatent)` runs *before* replacing `clst == 0` with `fs->dirbase`. Setting `BPB_RootClus = 1` (or `0`, or `>= n_fatent`) causes `clust2sect(clst)` to return `0`, and `pf_open("UPDATE.HEX")` reads sector `0` (the MBR/boot sector) as a FAT32 root directory.

#### Defensive Proof / Reproduction
Verified by compiling a standalone host C unit test against unmodified `bootloader/src/pff.c`:

```text
Case A (BPB 32-bit wraparound: FATSz32=0x7FFFFF00 * 2 + Rsvd=0x0300 = 0x100000100 -> 0x100):
  pf_mount() = 0 (FR_OK=0), fs_type=3 (FS_FAT32=3), n_fatent=0x0001FF02, database=0x00000100
Case B (FAT32 BPB_RootClus = 1):
  pf_mount() = 0 (FR_OK=0), dirbase=1, pf_open()=3, dir_reads_of_sector0=1
```

#### Recommended Fix
In `pf_mount()`:
1. Reject `fsize == 0` and compute the system-area check without overflow (e.g., `uint64_t sys = (uint64_t)ld_word(RsvdSecCnt) + fsize + fs->n_rootdir / 16; if (tsect <= sys) return FR_NO_FILESYSTEM;` or bound `fsize < 0x40000000UL`).
2. For FAT32, validate `if (fs->dirbase < 2 || fs->dirbase >= fs->n_fatent) return FR_NO_FILESYSTEM;` after line 883.

---

### [AUD-L2] `ms_wallet_active()` Misclassifies Legacy/Taproot as Native Multisig, and `WALLET > CONFIG` Locks Script/Network on a Stale Descriptor (`NEW`)

- **Severity:** Low
- **Status:** **NEW** *(extends known `IND-M9`, which noted only the missing `bip84_multisig_mode` check)*
- **Locations:**
  - [SW/src/main.c](../src/main.c#L5485-L5489) (`ms_wallet_active()`)
  - [SW/src/main.c](../src/main.c#L9295), [9352](../src/main.c#L9352), [9365](../src/main.c#L9365) (`config_draw()`, `config_step()`)
  - [SW/src/main.c](../src/main.c#L6721-L6722) (`descriptor_check()`)

#### What Goes Wrong
1. `ms_wallet_active()` checks `ms_wallet.nested == single_nested()`, where `single_nested()` is `(bip84_script == SCRIPT_NESTED)`. When `bip84_script` is `SCRIPT_LEGACY` or `SCRIPT_TAPROOT`, `single_nested()` evaluates to `false`, matching `ms_wallet.nested == false` for a Native SegWit P2WSH descriptor. Combined with the missing `bip84_multisig_mode` check (`IND-M9`), `ms_wallet_active()` returns `true` while in Single-Sig Legacy or Taproot mode, causing `psbt_plan_signing()` ([main.c](../src/main.c#L7128)) to display `"COSIGNER KEYS"`, `vault_new_descriptor()` ([main.c](../src/main.c#L10780)) to offer `CURRENT MS DESCRIPTOR`, and `psbt_check_owner()` ([main.c](../src/main.c#L5569)) to validate multisig outputs against the stale wallet.
2. In `WALLET > CONFIG`, `bool locked = multi && ms_wallet_loaded;` ([main.c](../src/main.c#L9295), `9352`, `9365`) checks raw `ms_wallet_loaded` instead of whether the loaded descriptor matches the current `account`/`network`/`script` (or clearing `ms_wallet_loaded` when switching away). If a user loads a Mainnet Native multisig descriptor, switches `MODE` to `SINGLE SIG`, changes `NETWORK` to `TESTNET` (or `SCRIPT` to `NESTED`), and switches `MODE` back to `MULTI SIG`, `CONFIG` immediately locks `SCRIPT` and `NETWORK` as `"SET BY THE DESCRIPTOR"` on the *mismatched* network/script (`TESTNET`), trapping the user until they toggle back to `SINGLE SIG`. Similarly, `descriptor_check()` ([main.c](../src/main.c#L6722)) disables config auto-switching (`!ms_wallet_loaded`) even though the loaded descriptor is inactive on the current network/account.

#### Recommended Fix
1. Change `ms_wallet_active()` to require `bip84_multisig_mode && (bip84_script == (ms_wallet.nested ? SCRIPT_NESTED : SCRIPT_NATIVE))`.
2. In `config_draw()` / `config_step()` / `descriptor_check()`, lock script and network only when the loaded descriptor actually matches the current seed/account (or unload `ms_wallet_loaded` when switching to another network/script).

---

### [AUD-L3] Single-Sig Descriptor Export Writes Invalid BIP380 (`zpub`/`ypub` Inside `wpkh()`/`sh(wpkh())`) From Page 2 (`NEW`)

- **Severity:** Low
- **Status:** **NEW** (not in any of the seven known lists)
- **Locations:** [SW/src/main.c](../src/main.c#L2571-L2598) (`account_file_text()`)

#### What Goes Wrong
`account_file_text()` passes `bip84_extended_key_page != 0` to `account_key_text()` (`main.c:2580`) and wraps the resulting string directly inside `wpkh(.../<0;1>/*)#checksum` or `sh(wpkh(.../<0;1>/*))#checksum` (`main.c:2591`). When the user saves the account file to SD while viewing the second XPUB page (`zpub`/`ypub`/`vpub`/`upub`), the exported `.txt` file contains e.g. `wpkh([73c5da0a/84h/0h/0h]zpub.../<0;1>/*)#<chk>`. Per BIP380, output descriptors only allow standard `xpub`/`tpub` version bytes; Bitcoin Core and strict BIP380 parsers reject `zpub`/`ypub` inside `wpkh()`/`sh(wpkh())`, contradicting the code comment at [main.c](../src/main.c#L2572-L2574).

#### Recommended Fix
In `account_file_text()`, always pass `false` (force `xpub`/`tpub`) to `account_key_text()` for single-sig descriptors (`account_key_text(bip84_multisig_mode && bip84_extended_key_page != 0, key)`).

---

### [AUD-L4] `descriptor_check()` Refuses Valid Origin-Less BIP380 Descriptors and Can Select Wrong Account on 4-Byte Fingerprint Collision (`NEW`)

- **Severity:** Low
- **Status:** **NEW** (not in any of the seven known lists)
- **Locations:** [SW/src/main.c](../src/main.c#L6705-L6716) (`descriptor_check()`)

#### What Goes Wrong
Before checking actual cosigner `(public_key, chain_code)` at lines 6737–6738, `descriptor_check()` pre-filters keys purely by 4-byte master fingerprint:
```c
for (int i = 0; i < w->key_count; i++) {
    const desc_key_t *k = &w->keys[i];
    if (desc_key_fingerprint(k) != bip84_master_fingerprint) { continue; }
    ours = true;
    if (k->origin_len == 4 && k->origin[0] == (48 | 0x80000000u)) { its_account = k->origin[2] & 0x7FFFFFFFu; }
}
if (!ours || its_account > BIP84_ACCOUNT_MAX) {
    psbt_sd_message("DESCRIPTOR REFUSED", ours ? ACCOUNT_OVER_TEXT : "MY KEY IS NOT IN IT");
    return false;
}
```
1. Any valid BIP380 multisig descriptor omitting `[fingerprint/path]` origin metadata (`k->has_origin == false`, so `k->fingerprint == 00000000`) is rejected with `"MY KEY IS NOT IN IT"` even though `descriptor.c` parses it and our exact `(public_key, chain_code)` is present (unless our master fingerprint is `00000000`).
2. If a second cosigner shares our 4-byte fingerprint (or a hostile descriptor appends a decoy key carrying our 4-byte fingerprint and `m/48'/0'/999'/2'`), line 6711 overwrites `its_account = 999 > BIP84_ACCOUNT_MAX`, causing line 6713 to reject a valid descriptor with `ACCOUNT OVER 255`.

#### Recommended Fix
Only apply the `its_account` switch logic when `k->has_origin` is true; check direct `(public_key, chain_code)` equality against `ms_account_node` even if no key has origin metadata; and do not let a second matching-fingerprint key overwrite an already-matched valid key's account.

---

### [AUD-L5] `stack_paint()` Leaves Top Stack Window Unpainted After `AUTO UNLOAD` (`longjmp`) From Modal Secret Editors (`NEW`)

- **Severity:** Low
- **Status:** **NEW** *(defense-in-depth refinement of `A2` / `SR-SEC-002` / `SR-SEC-003`)*
- **Locations:**
  - [SW/src/main.c](../src/main.c#L12071-L12088) (`stack_paint()`, `stack_wipe()`, `idle_recover()`)
  - [SW/src/main.c](../src/main.c#L4431-L4439) (`edit_bip39_passphrase()`)
  - [SW/src/main.c](../src/main.c#L12183-L12275) (`kef_ask_key()`, `kef_export_run()`)

#### What Goes Wrong
When `AUTO UNLOAD` fires while the user is inside a modal secret editor (`edit_bip39_passphrase()` holding `char draft[101]`, or `kef_export_run()`/`kef_ask_key()` holding `char key[201]`), `longjmp(idle_jump, 1)` returns directly to `main()` and skips those functions' `memzero()` epilogues. `idle_recover()` then calls `stack_wipe()` -> `stack_paint()`:
```c
volatile uint32_t *p = stack_floor();
volatile uint32_t *end = (volatile uint32_t *)__builtin_frame_address(0) - 8;
while (p < end) { *p++ = STACK_FILL; }
```
Because `end` stops 32 bytes below `stack_paint()`'s own frame, the bytes between `frame(stack_paint) - 32` and `frame(main)` (~96–160 bytes corresponding to the top of the abandoned callee's frame right below `main()`) are not wiped by `stack_paint()` and are only partially overwritten by saved registers of `idle_recover()`/`stack_wipe()`/`stack_paint()`. Notably, [SW/test/sim/ram_flows.py](../test/sim/ram_flows.py#L72-L78) tests `idle, KEF` only *after* `kef_export_run()` has returned, not while `AUTO UNLOAD` fires *inside* `edit_bip39_passphrase()` or `kef_ask_key()`.

#### Recommended Fix
Add a small helper called directly from `main()` after `idle_recover()` returns (or use a `volatile uint32_t pad[32]` zeroed inside `stack_wipe()` before `stack_paint()`), and add simulator RAM-wipe tests to `ram_flows.py` where `AUTO UNLOAD` fires mid-entry inside `edit_bip39_passphrase()` and `kef_ask_key()`.

---

## 4. Documentation vs. Code Discrepancies Summary (`AUDIT.md` §3.7)

| Document & Claim | Code Reality | Finding |
|---|---|---|
| `SW/docs/qa/software-requirements-specification.md` (`SR-SEC-008`): *"Every input from a QR code or the SD card shall be bounded before it is copied or indexed."* | `recovery_parse_address()` passes 32-byte `t->prog` to `segwit_addr_decode()`, which writes up to 40 bytes before validating length. | **AUD-H1** |
| `SW/docs/vault.md` (lines 116–122) & `SR-REL-001`: Dual header sector 500 + 501 ensures the vault survives torn header writes. | `read_header()` falls back to sector 500 without repairing 501; next write in `store_header()` always writes 500 first, destroying the only valid header if torn. | **AUD-M1** |
| `SR-BAK-007`: *"Seed writes shall require a valid seed card marker, checked when SD is chosen and again before each write."* | `CONFIRM_SD_OVERWRITE` initializes whatever card is in the slot via `print_SD_preview()` and writes seed/KEF without re-checking the marker; `ERASE SECTOR` never checks the marker. | **AUD-M2** |
| On-screen KEF warning (`main.c:12206`): `"PASSPHRASE NOT INCLUDED"` while `SW/docs/kef.md` (line 3) disables ID editing. | `kef_export_run()` writes the **passphrased** hidden wallet's master fingerprint into the cleartext KEF `id`. | **AUD-M3** |
| `SR-SIG-005` & `main.c:7168`: With `SIGN WITHOUT PREV TX` on, *"legacy inputs shall still be refused"*. | Foreign or already-signed legacy inputs without `NON_WITNESS_UTXO` bypass `LEGACY NEEDS PREV TX` and are accepted when `prevtx_optional` is on. | **AUD-M4** |
| `SR-BL-002`: *"a system area larger than the volume shall be refused as NOT FAT16 OR FAT32"*. | 32-bit wraparound in `pff.c:869` bypasses the check; `BPB_RootClus < 2` is not rejected. | **AUD-L1** |
| `main.c:2572-2574`: Single-sig file export outputs a valid BIP380 descriptor *"which Sparrow imports as a watch-only wallet with nothing left to choose"*. | When exported from XPUB page 2 (`zpub`/`ypub`), writes non-standard `wpkh([... ]zpub.../<0;1>/*)#...`. | **AUD-L3** |
| `SW/docs/reproducible-build.md` (lines 11–13, 146–153) & `SW/signatures/SIGNATURES.md` (lines 15, 126): | **Verified accurate:** no `__DATE__`/`__TIME__`/`__FILE__` in firmware/bootloader; `lms_sign.html` SHA-256 (`71237ABB...1A62`) and `boot_lms_public_key` (`00000006...0b66`) both match `SIGNATURES.md` byte-for-byte; `test_lms.js` passes all checks; flash address ranges match linker scripts. Minor build notes in §5. | Verified |

---

## 5. Additional Low-Severity / Build & Hygiene Observations

1. **`SW/signatures/lms_sign.html` unzeroed temporary buffers (`lines 248–257`):** While `withKey()` explicitly zeros `r.entropy`, `key.seed`, `tree`, and `shaWipe()`, `deriveKey()` (`lines 250–251`) passes `concat(ascii(...), entropy)` directly to `sha256()` and `deriveC()` (`line 256`) passes `concat(..., seed, ...)` directly to `sha256()`, leaving unzeroed temporary `Uint8Array` copies of raw `entropy` and `seed` on the JS heap until GC. (Low defense-in-depth note; complements known `IND-L6` regarding immutable JS strings in browser memory, already documented in `SIGNATURES.md:136-139`.)
2. **Reproducible build configuration hygiene:**
   - [SW/BIP39_MCC.X/nbproject/configurations.xml](../BIP39_MCC.X/nbproject/configurations.xml#L574) (`..\src\SSS`) and [bootloader/nbproject/configurations.xml](../../bootloader/nbproject/configurations.xml#L188) (`src\config\default`) use Windows backslashes in include paths. While [reproducible-build.md](reproducible-build.md#L20) explicitly specifies Git Bash on Windows, normalizing to forward slashes improves cross-platform portability.
   - [bootloader/nbproject/configurations.xml](../../bootloader/nbproject/configurations.xml#L270) still sets `heap-size` to `512` (the application zeroed `heap-size` to `0` on 2026-12-12).
   - Untracked static analysis artifact `SW/src/kef.c.ctu-info` (136 KB) is present inside `SW/src/` on disk (not tracked in git; should be deleted or gitignored before packaging releases).
3. **Bootloader Intel HEX parser laxity (`KNOWN — IND-M2`, unfixed in bootloader):** [bootloader/src/main.c](../../bootloader/src/main.c#L291-L360) still differs from `lms_sign.html`'s `hexProblem()`: `process_hex_file()` silently ignores text before `:`, `record_is_valid()` allows trailing hex/non-hex characters (`bytes * 2u > hex_chars` instead of `!=`), `hexRec[3]` is inspected at line 345 before `record_is_valid()` at line 349, and records appearing *after* `END_OF_FILE_RECORD` continue to be processed (potentially leaving up to 7 unaligned bytes unflushed). Because `lms_sign.html` strictly refuses all such files, official signed updates are unaffected, but unofficial HEX installs still encounter this lax parser. Marked **known (`IND-M2`)**.

---

## 6. Cross-Reference Against Known Lists (`AUDIT.md` §5)

All findings above were checked against all seven lists required by `AUDIT.md` §5:
1. [SW/docs/qa/security-analysis.md](qa/security-analysis.md) (§7, `R-01`–`R-26`)
2. [SW/docs/qa/dependability-analysis.md](qa/dependability-analysis.md) (`FM-01`–`FM-31`, `HS-01`–`HS-18`, `SH-01`–`SH-07`)
3. [SW/docs/security-audit.md](security-audit.md)
4. [SW/docs/security-audit-independent_LLM.md](security-audit-independent_LLM.md) (`IND-C1`–`C3`, `IND-H1`–`H18`, `IND-M1`–`M14`, `IND-L1`–`L6`)
5. [SW/docs/pending.md](pending.md)
6. [SW/test/psbt/malicious_gaps.txt](../test/psbt/malicious_gaps.txt)
7. [SW/docs/validation/mutation_tests.md](validation/mutation_tests.md) (12 open survivors)

### Known / Accepted Items Observed During Audit (Not Claimed as New)
- **Known (`IND-C1`, `R-09`):** Flash `CP = OFF` and exposed ICSP pads (intentional for flash read-back verification).
- **Known (`IND-C2`, `R-08`, `SR-BL-012`):** Bootloader checks full app flash SHA-256 on every boot (`app_check()`) and warns red on mismatch or unofficial firmware, while still allowing OK to start unofficial firmware by design.
- **Known (`IND-H3`, `R-11`, `SR-BL-011`):** No anti-rollback by design; old 2026-11-11 test key rotated to fresh 2026-12-16 release key (verified in `boot_lms.c` and `SIGNATURES.md`).
- **Known (`IND-H8`, `security-audit.md:244`):** `kef_new_iv()` hashes `sss_entropy_pool` without wiping `sss_entropy_pool` afterwards (mitigated for Shamir by hedging `expand_sss_coefficients()` with `data_array_256b` and `_CP0_GET_COUNT()`).
- **Known (`IND-H9`, `R-12`, `security-audit.md` §16):** Non-constant-time GHASH in `gf128mul.c`, unblinded EC point multiplication, and BIP340 `aux=0` (explicitly accepted by design; `USE_INVERSE_FAST=0` confirmed fixed).
- **Known (`IND-H12`):** Vault header authenticated by CRC-32 rather than a MAC (write-counter wraparound, sector-500 copy, and part-2 linkage mitigations present; dual-header ordering defect is new **AUD-M1**).
- **Known (`IND-H13`):** KEF v20 4-byte truncated GCM tag and v15 unkeyed SHA-256 integrity check (Krux v26.09.0 compatibility; default iterations raised to 100,000).
- **Known (`IND-M2`):** Bootloader Intel HEX parser laxity (fixed in `lms_sign.html`, still open in `bootloader/src/main.c`).
- **Known (`IND-M6`):** Watchdog timer `FWDTEN = OFF`.
- **Known (`IND-M9`):** `tap_merkle_root` ignored in BIP86-only signing, `psbt_view_multisig()` fingerprint display, and `ms_wallet_active()` missing `bip84_multisig_mode` (extended by new **AUD-L2**).
- **Known (`IND-L3`):** `-fstack-protector` disabled in XC32 (increases exploitability of new **AUD-H1**).
- **Known (`IND-L6`):** BIP39 words persist in JS strings in `lms_sign.html` until browser process exits (documented in `SIGNATURES.md`).
- **Known (12 open survivors in `mutation_tests.md` & `malicious_gaps.txt`):** Reviewed; none overlapped with **AUD-H1** or **AUD-M1**–**AUD-M4**.

---

## 7. Areas Audited and Confirmed Sound

- **LMS cryptography & signing tool (`bootloader/src/boot_lms.c`, `SW/signatures/lms_sign.html`):** Full RFC 8554 (`LMS_SHA256_M32_H10`, `LMOTS_SHA256_N32_W8`) verification and signing math match the specification byte-for-byte; deterministic `C` prevents leakage if the same `(q, message)` is re-signed; `lms_sign.html` enforces `SIGNATURES.md` pre-reservation, verifies all prior `UPDATE.SIG` files, verifies the derived public key against `SIGNATURES.md`, uses `textContent` exclusively (no XSS sinks), enforces strict CSP (`default-src 'none'`), and `node SW/test/lms/test_lms.js` passes 100%.
- **Bootloader flash write-protection & ECC recovery (`bootloader/src/main.c`, `hex_flash.c`):** `NVMBWP` and `NVMPWP` are programmed, locked, and read back before `JumpToApp()` (halting on lock failure); reset block `0x1D003800` is erased first and written last; double-words are read back uncached (`KSEG1`); ECC bus errors on reset/state pages are caught and recovered cleanly without infinite erase loops.
- **UR fountain decoder (`SW/src/fountain.c`, `sampler.c`, `bytewords.c`):** The 2026-12-15 GF(2) RREF Gaussian elimination rewrite is mathematically sound and bounds-checked against `FOUNTAIN_MAX_PARTS` and `FOUNTAIN_MAX_DATA`.
- **ECDSA / BIP340 signing & bignum (`SW/src/psbt_sign.c`, `crypto/ecdsa.c`, `crypto/bignum.c`):** Low-R grinding, low-S normalization, RFC 6979 deterministic nonces, BIP340 tagged hashes and even-Y negation, and `bn_multiply` preconditions (`k * s < 2^519`) were checked and confirmed sound.
- **Memory & stack budget (`SW/BIP39_MCC.X/dist/v2/production/memoryfile.xml`, `check_memory.py`):** Application static RAM is 23,916 of 32,752 bytes (`8,836` bytes free for stack, `0` heap), giving sufficient headroom for the deepest measured BBQr/Vault call path (~5.97 KB per `R2`), protected by `stack_check()`.
- **Static buffer wipes (`SW/src/main.c`):** Verified that `append_checksum()`'s static 33-byte buffer is wiped in `session_wipe()` (`main.c:12014`), `recovery_run()` is followed by `stack_wipe()` (`main.c:14372`), and `sd_save_file()` re-checks `sd_file_card_open()` after user confirmation (`main.c:7536`).
