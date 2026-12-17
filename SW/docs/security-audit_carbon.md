# Seedmate Lynx — Independent Security Audit Report (`Carbon`)

> Note (2026-12-17): Independent clean-slate AI security review (`Gemini 4 Carbon (High)`), conducted per `AUDIT.md` without reading concurrent unmerged review files.

| Field | Details |
|---|---|
| **Project** | Seedmate Lynx (`PIC32MM0256GPM036` air-gapped, stateless Bitcoin signer) |
| **Target Release** | `v2.0rc1` (pre-delivery release candidate) |
| **Repository Commit (`HEAD`)** | `1cf5e85fabfe9a3aba12c92294f4698f78c8cda8` (`2026-12-16 07:23:00 +0100`) |
| **Working-Tree State** | `HEAD` plus uncommitted `2026-12-16` LMS release-key rotation (`bootloader/src/boot_lms.c`, `SW/signatures/SIGNATURES.md`) and untracked ECSS QA dossier (`SW/docs/qa/*`, `AUDIT.md`, `SECURITY.md`) |
| **Audit Date** | `2026-12-17` |
| **Auditor / Model** | AI-Assisted Clean-Slate Review (`Gemini 4 Carbon (High)`) |
| **Methodology** | Manual line-by-line source inspection of firmware, bootloader, peripheral PLIBs, linker scripts, LMS signer, and build configs; cross-verification against the 179 SRS requirements (`SR-*`), threat model (`T-1`..`T-5`), dependability analysis (`HS-*`), prior audits (`security-audit.md`, `security-audit-independent_LLM.md`, `pending.md`), and host C / Node verification harnesses |

---

## 1. Executive Summary

Seedmate Lynx exhibits an unusually disciplined security architecture for a microcontroller-based Bitcoin hardware wallet: zero persistent secret storage, strict static memory allocation (zero heap, zero VLAs), deterministic ECDSA/Schnorr signing with pre-release signature verification, two-pass hash-verified bootloader updates with RFC 8554 post-quantum LMS signatures and hardware flash write-protection (`NVMPWP`/`NVMBWP` with `ULOCK` cleared and verified), and an extensive ECSS-style verification suite.

A clean-slate line-by-line review of all four primary targets in `AUDIT.md` — plus build configurations, offline HTML tools, repository hygiene, and QA specifications — identified **zero Critical vulnerabilities**, **8 New findings** (**1 High**, **2 Medium**, **5 Low**), and **1 Known finding** (**Medium**, `IND-M9`) whose prior closure rationale does not hold under the project's `T-1` compromised-coordinator threat model.

> [!IMPORTANT]
> The highest-impact new defect (**SM-NEW-01**, `High`) demonstrates why the `IND-H18.3` remediation in `scan_rx_callback()` (`SW/src/main.c:7991-7995`) fails on real `PIC32MM0256GPM036` silicon due to the Microchip Harmony generated PLIB/EVIC layer (`plib_evic.c` and `plib_uart2.c`) — code that is bypassed by the host simulator's `UART2_ErrorGet()` mock in `SW/test/sim/sim.c:283-307`. On hardware, a single UART2 framing (`FERR`) or parity (`PERR`) error causes both **acceptance of the corrupted byte** (violating `SR-QR-004`) and an **infinite `IPL1` interrupt livelock** that permanently starves `main()` (`IPL0`) and defeats `AUTO UNLOAD` (`SR-SET-005`), leaving all loaded wallet secrets in SRAM until power loss.

### Findings Summary Table

| ID | Status | Severity | Component | Title |
|---|---|---|---|---|
| **SM-NEW-01** | **New** *(shows why `IND-H18.3` fix fails on HW)* | **High** | Firmware (`plib_evic.c`, `plib_uart2.c`, `main.c`) | EVIC Natural-Priority Inversion and Unchecked FIFO Reads in `UART2` Accept Corrupted Bytes and Trigger Infinite `IPL1` Interrupt Livelock, Defeating `SR-QR-004` and `AUTO UNLOAD` (`SR-SET-005`) |
| **SM-NEW-02** | **New** | **Medium** | Release Signing & Reproducible Build (`.gitattributes`, `SIGNATURES.md`) | Missing `.gitattributes` Binary/Line-Ending Protection on `UPDATE.HEX` and `UPDATE.SIG` Alters Committed Release Hashes in Git and Invalidates LMS Signatures Outside Windows `autocrlf=true` |
| **SM-NEW-03** | **New** | **Medium** | Firmware (`main.c`, `bbqr.c`) | `scan_ur_message()` Clears `scan_rx_overflow` Without Discarding the Partial Frame and Pairs a 512-Byte Ring With 850-Byte Checksum-Free BBQr Frames, Allowing Silent Payload Truncation |
| **SM-KNOWN-01** | **Known (`IND-M9`)** | **Medium** | Firmware (`descriptor.c`) | Insufficient Closure of `IND-M9`: Per-Key Mixed Branches (`/0/*` vs `/<0;1>/*`) and Ignored `UR:CRYPTO-OUTPUT` CBOR `children` Path Pass `RECEIVE 0` Comparison While Diverging on Change |
| **SM-NEW-04** | **New** | **Low** | Firmware (`main.c`) | `psbt_check_owner()` Omits `bip84_multisig_mode` Check for Inputs When `ms_wallet` Remains Cached in Session, Rendering Unsigned Multisig Inputs in Green (`"MINE, MULTISIG (VERIFIED)"`) |
| **SM-NEW-05** | **New** *(+ residual Known `IND-M2.1`)* | **Low** | Bootloader & LMS Signer (`hex_flash.c`, `main.c`, `lms_sign.html`) | `hexflash_check_record()` and `hexProblem()` Validate Only Byte `0x1D003800` Rather Than Both Reset Words Required by `app_missing()` |
| **SM-NEW-06** | **New** | **Low** | Firmware (`main.c`) | `descriptor_check()` Ignores the Hardened Bit on BIP48 Account Origin Step `origin[2]` and Evaluates Only the Last Matching Fingerprint Key |
| **SM-NEW-07** | **New** | **Low** | Firmware (`main.c`, `screens.c`, `qrcode.c`, `vault.md`) | Vault `VIEW > QR` Exceeds `QR_MAX_VERSION = 11` (`321`-Byte Limit) for `322..400`-Byte Entries, Draws `"TEXT TOO LONG"` Without a Button Grid (`SR-UI-001`), and Diverges From `vault.md` |
| **SM-NEW-08** | **New** *(+ residual Known `IND-M7` wrap)* | **Low** | Build, Hygiene & Docs (`.gitignore`, `Makefile-genesis.properties`, `main.c`, `pff.c`, docs) | `.gitignore` Whitelist Exposes Machine-Specific MPLAB Properties (`SR-SEC-007` Path-Leak Trap), Residual `uint32_t` Wrap in `pff.c` `IND-M7` Check, Minor Shamir UI Arrow Bound, and Doc Discrepancies |

---

## 2. Scope and Review Inventory

### 2.1 Files Reviewed in Full (Line-by-Line)

| Area | Files Reviewed in Full |
|---|---|
| **Governance, QA & Prior Audits** | `AUDIT.md`, `SECURITY.md`, `README.md`, `README.lynx.md`, `THIRD_PARTY_NOTICES.md`, `.gitignore`, `SW/CLAUDE.md`, `SW/docs/pending.md`, `SW/docs/qa/security-analysis.md`, `SW/docs/qa/dependability-analysis.md`, `SW/docs/qa/software-requirements-specification.md`, `SW/docs/qa/software-product-assurance-plan.md`, `SW/docs/qa/software-reuse-file.md`, `SW/docs/qa/deviations-and-waivers.md`, `SW/docs/qa/field-security-reports.md`, `SW/docs/qa/manufacturing-acceptance-procedure.md`, `SW/docs/security-audit.md`, `SW/docs/security-audit-independent_LLM.md`, `SW/docs/vault.md`, `SW/docs/kef.md`, `SW/docs/misra.md`, `SW/docs/release-notes.md`, `SW/docs/validation/host_benches.md`, `SW/docs/validation/mutation_tests.md`, `SW/test/psbt/malicious_gaps.txt` |
| **Core Firmware (`SW/src/`)** | `main.c` (all 15,664 lines), `screens.h`, `screens.c` (all 2,002 lines), `app_defs.h`, `app_state.h`, `psbt.h`, `psbt.c`, `psbt_sign.h`, `psbt_sign.c`, `descriptor.h`, `descriptor.c`, `vault.h`, `vault.c`, `kef.h`, `kef.c`, `kdf.h`, `kdf.c`, `bip85.h`, `bip85.c`, `nostr.h`, `nostr.c`, `recovery.h`, `recovery.c`, `settings.h`, `settings.c`, `snake.h`, `snake.c`, `EFF_short.h`, `EFF_short.c`, `wordpack.h`, `words_opt.h` |
| **External Parsers & Storage (`SW/src/`)** | `bbqr.h`, `bbqr.c`, `fountain.h`, `fountain.c`, `sampler.h`, `sampler.c`, `prng.h`, `prng.c`, `bytewords.h`, `bytewords.c`, `ur_encode.h`, `ur_encode.c`, `tinf/tinf.h`, `tinf/tinflate.c`, `QRCode-master/src/qrcode.h`, `QRCode-master/src/qrcode.c`, `sd_files.h`, `sd_files.c`, `ff_ascii.c`, `fatfs/ffconf.h`, `fatfs/diskio.h` |
| **Vendored Cryptography (`SW/src/`)** | `sha256.h`, `sha256.c`, `sha512.h`, `sha512.c`, `SSS/shamir.h`, `SSS/shamir.c`, `SSS/memzero.h`, `SSS/memzero.c`, `crypto/README.md`, `crypto/options.h`, `crypto/bignum.c` (all 1,910 lines), `crypto/bip32.c`, `crypto/ecdsa.c`, `crypto/secp256k1.c`, `crypto/segwit_addr.c`, `crypto/ripemd160.c`, `crypto/consteq.c`, `crypto/fault_handler.h`, `crypto/fault_handler_noop.c`, `crypto/aes/aes.h`, `crypto/aes/aesopt.h`, `crypto/aes/aescrypt.c`, `crypto/aes/aeskey.c`, `crypto/aes/aestab.c`, `crypto/aes/aesgcm.h`, `crypto/aes/aesgcm.c`, `crypto/aes/gf128mul.c`, `crypto/aes/mode_hdr.h` |
| **Hardware Drivers & App Config (`SW/src/config/v2/`)** | `SW/src/TFT.h`, `SW/src/TFT.c`, `SW/src/SPI.h`, `SW/src/SPI.c`, `p32MM0256GPM036.ld`, `definitions.h`, `device.h`, `initialization.c`, `exceptions.c`, `interrupts.c`, `peripheral/evic/plib_evic.c`, `peripheral/uart/plib_uart2.c`, `peripheral/clk/plib_clk.c`, `peripheral/gpio/plib_gpio.c`, `peripheral/spi/spi_master/plib_spi1_master.c`, `peripheral/spi/spi_master/plib_spi3_master.c` |
| **Bootloader (`bootloader/`)** | `src/main.c`, `src/hex_flash.h`, `src/hex_flash.c`, `src/boot_lms.h`, `src/boot_lms.c`, `src/boot_sha.h`, `src/boot_sha.c`, `src/boot_ui.h`, `src/boot_ui.c`, `src/spi_boot.c`, `src/diskio.h`, `src/diskio.c`, `src/pffconf.h`, `src/pff.h`, `src/pff.c` (all 1,183 lines), `src/config/default/p32MM0256GPM036.ld`, `src/config/default/definitions.h`, `src/config/default/initialization.c`, `src/config/default/exceptions.c`, `src/config/default/interrupts.c`, `src/config/default/peripheral/clk/plib_clk.c`, `src/config/default/peripheral/evic/plib_evic.c`, `src/config/default/peripheral/gpio/plib_gpio.c`, `test/test_hex_flash.c`, `test/test_boot_lms.c` |
| **Release Signing, Build & Offline Tools** | `SW/signatures/lms_sign.html` (all 1,006 lines), `SW/signatures/SIGNATURES.md`, `SW/signatures/old_keys/2026-11-11/SIGNATURES.md`, `SW/signatures/.gitattributes`, `SW/test/lms/test_lms.js`, `SW/docs/reproducible-build.md`, `SW/BIP39_MCC.X/Makefile`, `SW/BIP39_MCC.X/nbproject/configurations.xml`, `SW/BIP39_MCC.X/nbproject/Makefile-v2.mk`, `SW/BIP39_MCC.X/nbproject/Makefile-genesis.properties`, `bootloader/Makefile`, `bootloader/nbproject/configurations.xml`, `bootloader/nbproject/Makefile-default.mk`, `bootloader/nbproject/Makefile-genesis.properties`, `SW/tools/ur_psbt_animator.html` (all 931 lines), `SW/docs/validation/firmware_validation.html` (lines 1–250 & `validation_results.json`), `SW/test/sim/sim.c` (lines 150–600) |

### 2.2 Items Not Reviewed or Out of Scope

1. **Untracked Concurrent Audit File**: `SW/docs/security-audit-Neon-2026-12-16.md` was intentionally **never opened or read** to preserve clean-slate independence.
2. **Upstream-Identical FatFs Core (`SW/src/fatfs/ff.c`)**: Verified via configuration (`ffconf.h`), ASCII hook (`ff_ascii.c`), and sector-budget/I/O boundary wrapper (`sd_files.c`) rather than a full line-by-line re-audit of upstream ChaN FatFs R0.16 (`ff16.zip`).
3. **Physical Hardware & Lab Testing**: Binary Altium CAD files (`.SchDoc`, `.PcbDoc`) were not opened, and physical power-analysis / voltage-glitch / ESD bench testing was not performed on physical units. All repository tracked and untracked files were scanned programmatically for metadata/path hygiene (`SR-SEC-007`).

---

## 3. Detailed Security Findings

---

### [SM-NEW-01] EVIC Natural-Priority Inversion and Unchecked FIFO Reads in `UART2` Accept Corrupted Bytes and Trigger Infinite `IPL1` Interrupt Livelock, Defeating `SR-QR-004` and `AUTO UNLOAD` (`SR-SET-005`)

- **Status**: **New** *(demonstrates why the `IND-H18.3` fix in `SW/src/main.c:7991-7995` fails on PIC32MM silicon for `FERR`/`PERR` and introduces an `IPL1` livelock)*
- **Severity**: **High**
- **Requirements / Analyses Affected**: `SR-QR-004`, `SR-SET-005`, Dependability Analysis `HS-11` (`SW/docs/qa/dependability-analysis.md:307`), Software Reuse File §3.10 (`SW/docs/qa/software-reuse-file.md:170-179`)
- **Locations**:
  - `SW/src/config/v2/peripheral/evic/plib_evic.c:59-61` (`EVIC_Initialize`)
  - `SW/src/config/v2/peripheral/uart/plib_uart2.c:58-80` (`UART2_ErrorClear`), `297-318` (`UART2_Read`), `376-399` (`UART2_ERR_InterruptHandler`), `408-420` (`UART2_RX_InterruptHandler`)
  - `SW/src/main.c:7986-8003` (`scan_rx_callback`)

#### Root Cause

The QR scanner (`GM861S`) is connected over `UART2` and modeled as an untrusted external peripheral (`Attacker T-2` / `HS-11`). Requirement `SR-QR-004` mandates that any UART receive error (framing `FERR`, parity `PERR`, or overrun `OERR`) abort the current scan without trusting the received bytes. Following `IND-H18.3`, `scan_rx_callback()` (`SW/src/main.c:7991-7995`) was updated to call `UART2_ErrorGet()`:

```c
static void scan_rx_callback(uintptr_t context) {
    (void)context;
    // Framing, parity or overrun on the line: drop the byte and mark the read
    // as bad, as an overflow does (audit IND-H18). UART2_ErrorGet() clears it.
    if (UART2_ErrorGet() != 0U) {
        scan_rx_overflow = true;
        (void)UART2_Read(&scan_rx_byte, 1);
        return;
    }
    scan_rx_store(scan_rx_byte);
    while (U2STAbits.URXDA) {
        scan_rx_store((uint8_t)U2RXREG);
    }
    (void)UART2_Read(&scan_rx_byte, 1);
}
```

On real `PIC32MM0256GPM036` hardware, this check works **only** for `OERR` (where `URXDA` stops advancing) and **fails completely** for framing (`FERR`) and parity (`PERR`) errors due to three interacting hardware/PLIB behaviors:

1. **EVIC Priority Tie Broken in Favor of `UART2_RX` Over `UART2_ERR`**:
   In `plib_evic.c:59-60`, both vectors are assigned identical Priority `1` and Subpriority `0`:
   ```c
   IPC14SET = 0x4U | 0x0U;      /* UART2_RX  (Vector 56): Priority 1 / Subpriority 0 */
   IPC14SET = 0x40000U | 0x0U;  /* UART2_ERR (Vector 58): Priority 1 / Subpriority 0 */
   ```
   On PIC32MM, when two simultaneous pending interrupts share identical priority and subpriority, the Enhanced Vectored Interrupt Controller resolves arbitration by **lowest natural vector number** (`_UART2_RX_VECTOR = 56` beats `_UART2_ERR_VECTOR = 58`).

2. **Popping `U2RXREG` Clears Hardware `FERR`/`PERR` Before `UART2_ErrorGet()` Runs, and `scan_rx_callback()` Drains the FIFO Without Checking Errors**:
   When a byte arrives with a framing error (`U2STAbits.FERR = 1`) or parity error (`PERR = 1`), the UART2 peripheral sets `U2STAbits.URXDA = 1`, `IFS1bits.U2RXIF = 1`, and `IFS1bits.U2EIF = 1` simultaneously.
   - Vector 56 (`UART2_RX_InterruptHandler`, `plib_uart2.c:408-420`) executes first and unconditionally pops `U2RXREG`:
     ```c
     while((_U2STA_URXDA_MASK == (U2STA & _U2STA_URXDA_MASK)) && (uart2Obj.rxSize > uart2Obj.rxProcessedSize) )
     {
         uart2Obj.rxBuffer[uart2Obj.rxProcessedSize] = (uint8_t )(U2RXREG);
         uart2Obj.rxProcessedSize++;
     }
     ```
   - On PIC32MM, `FERR` and `PERR` in `U2STA` are FIFO-top status bits reflecting **only the character currently at the top of the 4-deep RX FIFO**. Reading `U2RXREG` pops that entry and **immediately clears `U2STA.FERR` / `U2STA.PERR` in hardware**.
   - `UART2_RX_InterruptHandler` then invokes `scan_rx_callback()`, where `UART2_ErrorGet()` reads `U2STA & 0x0EU` *after* `U2RXREG` was popped (returning `0`), so `scan_rx_store(scan_rx_byte)` **stores the corrupted byte as valid data**. Moreover, lines `8000–8002` drain any trailing FIFO bytes via `while (U2STAbits.URXDA) { scan_rx_store((uint8_t)U2RXREG); }` without checking `U2STAbits.FERR`/`PERR` before each read.

3. **Latched `IFS1.U2EIF` Is Never Cleared Once `U2STA` Error Bits Drop to `0`, Trapping the CPU in an Infinite `IPL1` Interrupt Livelock**:
   Although popping `U2RXREG` clears `U2STA.FERR`/`PERR`, **`IFS1bits.U2EIF` remains latched (`1`) in the interrupt controller**. Inside `scan_rx_callback()`, `UART2_Read(&scan_rx_byte, 1)` calls `UART2_ErrorClear()` (`plib_uart2.c:58-80`) and then re-enables `U2EIE` (`plib_uart2.c:315`):
   ```c
   static void UART2_ErrorClear( void )
   {
       UART_ERROR errors = UART_ERROR_NONE;
       uint8_t dummyData = 0u;

       errors = (UART_ERROR)(U2STA & (_U2STA_OERR_MASK | _U2STA_FERR_MASK | _U2STA_PERR_MASK));
       if(errors != UART_ERROR_NONE)
       {
           /* ... */
           /* Clear error interrupt flag */
           IFS1CLR = _IFS1_U2EIF_MASK;
       }
   }
   ```
   Because `errors == UART_ERROR_NONE` (`0`), **`IFS1CLR = _IFS1_U2EIF_MASK` is skipped**! `UART2_Read()` then sets `IEC1SET = _IEC1_U2EIE_MASK`. The instant `UART2_RX_InterruptHandler` executes `eret`, `IFS1.U2EIF == 1 && IEC1.U2EIE == 1` vectors the CPU into `UART2_ERR_InterruptHandler` (`plib_uart2.c:376-399`):
   - `UART2_ERR_InterruptHandler` clears `IEC1CLR = _IEC1_U2EIE_MASK` (leaving `IFS1.U2EIF == 1`) and calls `scan_rx_callback()`.
   - `scan_rx_callback()` calls `UART2_ErrorGet()` -> `UART2_ErrorClear()` (which again sees `U2STA` error bits `== 0`, fails to clear `IFS1.U2EIF`, and returns `0`!), stores **duplicate copies of `scan_rx_byte`** into `scan_rx_ring` on every iteration until `scan_rx_overflow = true`, and calls `UART2_Read(&scan_rx_byte, 1)`, which sets `IEC1SET = _IEC1_U2EIE_MASK` — immediately re-entering `UART2_ERR_InterruptHandler` in an **unbreakable `IPL1` loop**.

```mermaid
sequenceDiagram
    participant HW as PIC32MM UART2 + EVIC
    participant RX as Vector 56: UART2_RX_ISR (IPL1)
    participant CB as scan_rx_callback()
    participant ERR as Vector 58: UART2_ERR_ISR (IPL1)
    participant MAIN as main() / AUTO UNLOAD (IPL0)

    Note over HW: Byte arrives with FERR=1<br/>URXDA=1, U2RXIF=1, U2EIF=1
    HW->>RX: Vector 56 < Vector 58 wins tie (both Pri 1, Sub 0)
    RX->>HW: Read U2RXREG -> pops FIFO, clears U2STA.FERR!<br/>(IFS1.U2EIF stays latched = 1)
    RX->>CB: callback()
    CB->>HW: UART2_ErrorGet() reads U2STA & 0x0E == 0
    Note over CB: Corrupted byte stored into scan_rx_ring!<br/>(Violates SR-QR-004)
    CB->>HW: UART2_Read(&scan_rx_byte, 1)<br/>UART2_ErrorClear() skips IFS1CLR (errors==0)<br/>Sets IEC1.U2EIE = 1
    loop Infinite IPL1 Livelock (MAIN at IPL0 never runs again)
        HW->>ERR: U2EIF==1 && U2EIE==1 fires immediately
        ERR->>HW: IEC1CLR = U2EIE (U2EIF still 1!)
        ERR->>CB: callback()
        CB->>HW: UART2_ErrorGet() == 0 -> stores duplicate scan_rx_byte<br/>UART2_Read() re-sets IEC1.U2EIE = 1 without clearing U2EIF
    end
    Note over MAIN: Starved forever (FWDTEN=OFF):<br/>BACK button dead, AUTO UNLOAD never wipes secrets!
```

#### Triggering Conditions & Impact

- **Trigger**: Any single framing error (missing stop bit, baud-rate glitch during GM861S setup/wake, ESD/EMI spike on the scanner line, or malformed pulse from an untrusted scanner module `T-2`) while `UART2` reception is armed (`SIGN > FROM QR`, `SCAN ADDRESS`, `IMPORT DESCRIPTOR > FROM QR`, `PASSPHRASE > FROM QR`, `VAULT` editor QR key, `LOAD > FROM QR`, or `TOOLS > QR READER`).
- **Security Impact**:
  1. **Silent Data-Integrity Bypass (`SR-QR-004`)**: Corrupted bytes from framing errors enter `scan_rx_ring` without setting `scan_rx_overflow` before the livelock fills the ring with duplicates.
  2. **Defeat of `AUTO UNLOAD` Secret Wipe (`SR-SET-005`)**: Because the Watchdog Timer is disabled (`#pragma config FWDTEN = OFF` in `SW/src/config/v2/initialization.c:79`) and `AUTO UNLOAD` relies on cooperative polling at `IPL0` (`idle_expired()`), the `IPL1` livelock freezes the CPU indefinitely while a wallet is loaded. `BACK` never responds and `AUTO UNLOAD` never runs, leaving the BIP39 entropy, mnemonic, passphrase, BIP32 private keys, and `vault_key` resident in SRAM until physical power removal or battery exhaustion.
- **Why Existing Tests Missed It**: `SW/test/sim/sim.c:283-307` mocks `UART2_Read()` and `UART2_ErrorGet()` directly without compiling `plib_uart2.c` or `plib_evic.c`; `run_binary.py` injects clean bytes into `U2RXREG` without `FERR`.

#### Defensive Verification Trace

State-transition trace on `PIC32MM0256GPM036` registers from initial state `uart2Obj.rxSize = 1`, `rxProcessedSize = 0`, `IEC1.U2RXIE = 1`, `IEC1.U2EIE = 1`:
1. Receive byte `0xA5` with stop-bit low (`FERR`): `U2STA = 0x0005` (`URXDA | FERR`), `IFS1` has `U2RXIF = 1`, `U2EIF = 1`.
2. EVIC compares `(Pri=1, Sub=0, Vec=56)` vs `(Pri=1, Sub=0, Vec=58)` -> dispatches Vector `56` (`UART2_RX_InterruptHandler`).
3. `plib_uart2.c:414` reads `U2RXREG` (`0xA5`) -> `U2STA` becomes `0x0000` (`URXDA = 0`, `FERR = 0`); `IFS1.U2RXIF` cleared at line `420`; `IFS1.U2EIF` remains `1`.
4. `scan_rx_callback()` -> `UART2_ErrorGet()` reads `U2STA & 0x0E == 0` -> executes `scan_rx_store(0xA5)` -> calls `UART2_Read(&scan_rx_byte, 1)`.
5. `UART2_ErrorClear()` reads `errors = U2STA & 0x0E == 0` -> skips `IFS1CLR = _IFS1_U2EIF_MASK`.
6. `UART2_Read()` executes `IEC1SET = _IEC1_U2EIE_MASK` with `IFS1.U2EIF == 1`.
7. Every subsequent `eret` immediately enters `UART2_ERR_InterruptHandler` (Vector `58`) at `IPL1` with zero exit condition.

#### Remediation

Apply all three defenses (and record the `Seedmate` change in `SW/docs/qa/software-reuse-file.md` §3.10 so MCC regeneration cannot silently revert it):

1. **Give `UART2_ERR` higher subpriority than `UART2_RX` in `plib_evic.c:59-60`**:
   ```c
   IPC14SET = 0x4U | 0x0U;         /* UART2_RX:  Priority 1 / Subpriority 0 */
   IPC14SET = 0x40000U | 0x10000U; /* UART2_ERR: Priority 1 / Subpriority 1 (higher than RX) */
   ```
2. **Check `U2STA` error bits *before* reading `U2RXREG` in both `plib_uart2.c:411-416` and `main.c:8000-8002`, and unconditionally clear `IFS1CLR = _IFS1_U2EIF_MASK` in `UART2_ErrorClear()`**:
   ```c
   /* In plib_uart2.c UART2_ErrorClear(): always clear latched U2EIF */
   IFS1CLR = _IFS1_U2EIF_MASK;

   /* In plib_uart2.c UART2_RX_InterruptHandler(): stop before popping U2RXREG on error */
   if ((U2STA & (_U2STA_OERR_MASK | _U2STA_FERR_MASK | _U2STA_PERR_MASK)) != 0U) {
       IEC1CLR = _IEC1_U2RXIE_MASK;
       return; /* Let UART2_ERR_InterruptHandler observe U2STA and clear the FIFO */
   }
   ```
3. **In `scan_rx_callback()` (`SW/src/main.c:7991-8002`)**, check `U2STA & (_U2STA_OERR_MASK | _U2STA_FERR_MASK | _U2STA_PERR_MASK)` **before** reading each `U2RXREG` byte inside the `while (U2STAbits.URXDA)` drain loop as well.

---

### [SM-NEW-02] Missing `.gitattributes` Binary/Line-Ending Protection on `UPDATE.HEX` and `UPDATE.SIG` Alters Committed Release Hashes in Git and Invalidates LMS Signatures Outside Windows `autocrlf=true`

- **Status**: **New**
- **Severity**: **Medium**
- **Requirements / Analyses Affected**: `SR-BL-002`, `SR-BL-004`, `SR-CFG-003`, `SR-CFG-005`, Primary Audit Targets #3 (`SW/signatures/SIGNATURES.md`) and #4 (`SW/docs/reproducible-build.md`)
- **Locations**:
  - `SW/signatures/.gitattributes:1-3`
  - `.gitignore:72-74`
  - `SW/signatures/SIGNATURES.md:23-24, 76-106, 131-132`
  - `SW/signatures/lms_sign.html:844` (`takeFile`)
  - `bootloader/src/main.c:313-323` (`process_hex_file`)

#### Root Cause

Both the offline release signer (`SW/signatures/lms_sign.html:844`) and the device bootloader (`bootloader/src/main.c:322`) compute the LMS-signed message as the raw byte-for-byte SHA-256 of `UPDATE.HEX`, including line-ending bytes (`0x0D` `CR` and `0x0A` `LF`).

On Windows — the canonical build host documented in `SW/docs/reproducible-build.md:20` — `xc32-bin2hex.exe` writes Intel HEX lines terminated with `CRLF` (`\r\n`). However, `SW/signatures/.gitattributes:1-3` disables Git line-ending conversion **only** for `lms_sign.html`:

```gitattributes
# The signing page is checked by its SHA-256 (SIGNATURES.md): git must give
# it byte for byte as committed, never with the line endings changed
lms_sign.html -text
```

Neither `*.HEX` / `*.hex` nor `*.SIG` / `*.sig` carries `-text` (or `binary`). When `UPDATE.HEX` is committed on Windows with Git's default `core.autocrlf=true`, Git strips every `CR` (`0x0D`) and stores an `LF`-only blob in the repository object database (`i/lf w/crlf`).

#### Defensive Verification Proof

Inspecting the repository's committed signed archive `SW/signatures/old_keys/2026-11-11/000_2026-11-11_v2.0b1_test/UPDATE.HEX` against row `0` of `SW/signatures/old_keys/2026-11-11/SIGNATURES.md:139` confirms that the blob stored inside Git does **not** match the signed SHA-256:

```text
$ git ls-files --eol SW/signatures/old_keys/2026-11-11/000_2026-11-11_v2.0b1_test/UPDATE.HEX
i/lf    w/crlf  attr/                   SW/signatures/old_keys/2026-11-11/000_2026-11-11_v2.0b1_test/UPDATE.HEX

Working-tree file (Windows CRLF, 14,192 lines):
  Size   : 622,844 bytes
  SHA-256: 5D9FE6CCA9624610872E4C8806CE6FEF9EE97BFA406C67D705F0FDB5C32CDB7A  (matches SIGNATURES.md & UPDATE.SIG)

Git index/repository blob (git cat-file blob :...):
  Size   : 608,652 bytes (14,192 CR bytes stripped!)
  SHA-256: FFCB5F09B0D43BAF12E65E82AB8CFAD24DA6AE0EBF879332FBA625671DE38592  (FAILS LMS verification!)
```

#### Triggering Conditions & Impact

1. **False Signature Failures on Linux, macOS, GitHub Raw Downloads, and Source Archives**: Any user, distributor, or auditor who clones the repository on Linux or macOS (`core.autocrlf` unset/`input`), clones on Windows with `core.autocrlf=false`, or downloads `UPDATE.HEX` from GitHub's web UI or `.tar.gz`/`.zip` release archives receives the `LF`-normalized file. Copying `UPDATE.HEX` + `UPDATE.SIG` from `SW/signatures/<release>/` to an SD card (as instructed in `SIGNATURES.md:87-88`) causes the bootloader to display a red **`"UNOFFICIAL FIRMWARE / BAD SIGNATURE"`** screen — conditioning users to bypass signature warnings via `"INSTALL IT ANYWAY?"` and breaking `node test_lms.js` (`SW/test/lms/test_lms.js:196`) on non-Windows runners.
2. **Undocumented OS Line-Ending Sensitivity in `reproducible-build.md`**: Running Microchip XC32 v6.00 on Linux produces identical flash bytes (`flash_hash`), but Linux `xc32-bin2hex` emits `LF` line endings rather than `CRLF`, yielding a different `BIP39_MCC.X.production.hex` SHA-256 unless line endings are specified.
3. **`.gitignore` Path Depth Mismatch**: `.gitignore:73-74` whitelists `!SW/signatures/*/UPDATE.HEX` and `!SW/signatures/*/UPDATE.SIG` (single directory wildcard `*`), which does not match `SW/signatures/old_keys/<date>/<folder>/UPDATE.*`, contradicting `SIGNATURES.md:98-106`.

#### Remediation

1. Expand `SW/signatures/.gitattributes` to freeze exact bytes for all signed artifacts and signatures before the first `v2.0` release signature is committed:
   ```gitattributes
   lms_sign.html -text
   *.HEX binary
   *.hex binary
   *.SIG binary
   *.sig binary
   ```
   *(Re-store the two archived `old_keys/2026-11-11/*/UPDATE.HEX` files in Git with their exact `CRLF` bytes so the Git blobs match `SIGNATURES.md` on every OS.)*
2. Update `.gitignore:73-74` to `!SW/signatures/**/UPDATE.HEX` and `!SW/signatures/**/UPDATE.SIG`, and align `SIGNATURES.md:98-106`.
3. Note explicitly in `SW/docs/reproducible-build.md:34-35` that `BIP39_MCC.X.production.hex` uses Windows `CRLF` (`\r\n`) record terminators as emitted by Windows `xc32-bin2hex.exe`.

---

### [SM-NEW-03] `scan_ur_message()` Clears `scan_rx_overflow` Without Discarding the Partial Frame and Pairs a 512-Byte Ring With 850-Byte Checksum-Free BBQr Frames, Allowing Silent Payload Truncation

- **Status**: **New**
- **Severity**: **Medium**
- **Requirements / Analyses Affected**: `SR-QR-004`, `SR-QR-003`, `SR-MS-001`, Dependability Analysis `HS-11`
- **Locations**:
  - `SW/src/main.c:7969` (`SCAN_RX_RING_SIZE 512u`)
  - `SW/src/main.c:8103` (`MAX_SCAN_BURST_LEN (MAX_UR_PAYLOAD_LEN * 2 + 50)` = `850`)
  - `SW/src/main.c:8150-8220` (`scan_ur_message` inner/outer receive loops; contrast with `qr_read_raw` at `main.c:8635`)
  - `SW/src/bbqr.c:66-71, 99-153` (`bbqr_add_part`)

#### Root Cause

Two discrepancies exist between single-shot QR scanning (`qr_read_raw()`) and animated/multi-format QR scanning (`scan_ur_message()`):

1. **`scan_rx_overflow` Does Not Invalidate `burst_buffer` in `scan_ur_message()`**:
   In `qr_read_raw()` (`SW/src/main.c:8635`), any UART error or ring overflow aborts the frame (`if (too_long || scan_rx_overflow) { return -1; }`).
   In contrast, `scan_ur_message()` (`SW/src/main.c:8150-8178`) drains `scan_rx_ring` inside `while (scan_rx_pop(&rx_char))` and dispatches `burst_buffer` immediately upon seeing `\r` or `\n` **without checking `scan_rx_overflow`**. Even when `scan_rx_overflow` is observed at the top of the outer loop (lines `8150–8153`), it only displays a yellow `"UART BUFFER FULL"` toast, sets `scan_rx_overflow = false`, and **leaves `burst_idx` and the partially dropped frame in `burst_buffer` intact** to be concatenated with subsequent UART bytes.

2. **512-Byte Ring Buffer vs. 850-Byte Checksum-Free BBQr Frames**:
   `SCAN_RX_RING_SIZE` is `512` bytes (`main.c:7969`), whereas `burst_buffer` accepts up to `849` characters (`main.c:8103`) to support Sparrow Medium BBQr frames (~`758` chars). At `9600` bps (`~1.04 ms/byte`), if the main thread spends `>250 ms` drawing SPI1 TFT status/progress text or decoding the previous frame before returning to `scan_rx_pop()`, a `758`-byte burst overflows the `512`-byte ring, dropping middle bytes while preserving the `B$...` header and trailing `\r\n`.

   For `UR:` frames, per-frame `CRC-32` catches dropped bytes. **BBQr (`B$...`), however, has no per-frame or whole-message checksum** (`SW/src/bbqr.h:7`):
   - In `B$H` (Hex), any even number of dropped characters remains valid hex.
   - In `B$2` (Base32), any multiple of 8 dropped characters (or any drop leaving `len mod 8` outside `{1, 3, 6}`) decodes without error (`bbqr.c:66-71`).
   - For a single-part BBQr (`total == 1`, e.g. `B$2U0100...` or `B$HU0100...` used for `IMPORT DESCRIPTOR > FROM QR`) or for the final part `idx == total - 1` of a multi-part series (`bbqr.c:130`), `bbqr_add_part()` enforces no exact length equality (`len <= st->part_len`), accepting the silently truncated payload as `BBQR_COMPLETE`.
   - Conversely, if an overflow truncates Part `0` (`idx == 0`) of a multi-part BBQr series, `st->part_len` locks onto the truncated byte count (`bbqr.c:124`), causing every subsequent intact frame to fail with `BBQR_ERR_MISMATCH` (`"DIFFERENT QR SERIES"`) until the user aborts the scan.

#### Defensive Verification Proof

Compiled and executed against unmodified `SW/src/bbqr.c`:
```text
Input frame after 8-char ring-overflow drop: "B$HU01007773682865646D756C746929"
[PROOF-F03] bbqr_add_part + bbqr_finish returned BBQR_COMPLETE on byte-dropped frame, len=12: 'wsh(edmulti)'
```

#### Remediation

1. Increase `SCAN_RX_RING_SIZE` from `512u` to `1024u` (`+512 B` static BSS, well within the `8,792 B` stack margin), ensuring an entire `850`-byte Medium BBQr frame fits in `scan_rx_ring` without relying on main-loop drain latency.
2. In `scan_ur_message()`, whenever `scan_rx_overflow` is observed (both inside the `scan_rx_pop()` loop before `\r`/`\n` dispatch and at the top of the outer loop), set `burst_tainted = true` and `burst_idx = 0`, discarding all incoming characters until the next `\r` or `\n` boundary clears `burst_tainted`.

---

### [SM-KNOWN-01] Insufficient Closure of `IND-M9`: Per-Key Mixed Branches (`/0/*` vs `/<0;1>/*`) and Ignored `UR:CRYPTO-OUTPUT` CBOR `children` Path Pass `RECEIVE 0` Comparison While Diverging on Change

- **Status**: **Known (`IND-M9` — Existing Closure Insufficient)**
- **Severity**: **Medium**
- **Requirements / Analyses Affected**: `SR-MS-001`, `SR-MS-004`, `SR-MS-006`, `SR-PSBT-008`, Threat Model `Attacker T-1` (compromised coordinator / malicious descriptor QR or file)
- **Locations**:
  - `SW/src/descriptor.c:265-277` (`parse_desc_key`)
  - `SW/src/descriptor.c:508-595` (`cbor_hdkey` ignoring CBOR map key `7`)
  - `SW/src/descriptor.h:21-22` (documented assumption)
  - `SW/src/descriptor.c:656-715` (`desc_format`)
  - `SW/docs/pending.md:32` (`IND-M9` closure record)

#### Why the Existing Closure Is Insufficient

In `SW/docs/pending.md:32`, `IND-M9` was closed with the rationale: `"/0/* written back as /<0;1>/* (same keys, same wallet)"`, and `SW/src/descriptor.h:21-22` states for `UR:CRYPTO-OUTPUT`: *"Children paths are not stored: branches 0 and 1 are assumed, and a wallet that used others would simply never match a PSBT."*

Both assumptions fail under `Attacker T-1` (a compromised desktop coordinator feeding a multisig descriptor and later a PSBT to Seedmate):

1. **Asymmetric Per-Key Branches in BIP380/BIP389 Text Descriptors (`CHECKSUM OK` in Green)**:
   In `parse_desc_key()` (`SW/src/descriptor.c:265-277`), each cosigner key independently accepts `/<0;1>/*`, `/0/*`, or `/1/*`, and discards which branch suffix was parsed:
   ```c
   if (len >= 8 && memcmp(s, "/<0;1>/*", 8) == 0) {
       s += 8; len -= 8;
   } else if (len >= 4 && (memcmp(s, "/0/*", 4) == 0 || memcmp(s, "/1/*", 4) == 0)) {
       s += 4; len -= 4;
   } else {
       return DESC_ERR_PATH;
   }
   ```
   Consider a valid BIP389 descriptor with a valid BIP380 checksum where Cosigner 1 has `/0/*` (unbranched) and Cosigner 2 (Seedmate) has `/<0;1>/*`:
   `wsh(sortedmulti(2, [fp1/48h/0h/0h/2h]xpub1/0/*, [fp2/48h/0h/0h/2h]xpub2/<0;1>/*))#y2ewa273`
   - Per BIP389, Bitcoin Core and Sparrow expand `<0;1>` into two descriptors while holding un-tupled keys at `/0/*`:
     - **Receive (branch 0)**: `sortedmulti(2, xpub1/0/*, xpub2/0/*)`
     - **Change (branch 1)**: `sortedmulti(2, xpub1/0/*, xpub2/1/*)`
   - On import, Seedmate verifies `#y2ewa273` (`CHECKSUM OK` in green) and computes **`RECEIVE 0, COMPARE:`** from `xpub1/0/0` and `xpub2/0/0` — **matching Sparrow / Bitcoin Core's `Receive #0` address character-for-character**, so user address comparison succeeds.
   - However, for **Change (`branch = 1`)**, Seedmate derives `sortedmulti(2, xpub1/1/k, xpub2/1/k)` instead of `sortedmulti(2, xpub1/0/k, xpub2/1/k)`.
   - **Consequence During `SIGN`**: A compromised coordinator (`T-1`) constructs a PSBT sending the user's change to `sortedmulti(2, xpub1/1/0, xpub2/1/0)` with `BIP32_DERIVATION` paths `.../1/0`. Seedmate verifies `1/0` against its internal `ms_wallet`, marks the output **green `CHANGE VERIFIED`**, and **hides it from recipient confirmation**, even though that script is absent from the user's BIP389 watch-only wallet in Sparrow/Core (and may be unspendable if Cosigner 1 is a policy-enforcing hardware wallet bound to the original BIP389 descriptor).
   - Likewise, an all-`/1/*` descriptor passes `CHECKSUM OK`, displays Change `#0` mislabeled as `RECEIVE 0, COMPARE:`, and silently rewrites to `/<0;1>/*` on `EXPORT DESCRIPTOR`.

2. **Ignored CBOR Map Key `7` (`children`) in `UR:CRYPTO-OUTPUT`**:
   In `cbor_hdkey()` (`SW/src/descriptor.c:568-580`), map key `7` (`crypto-keypath` `children`) is skipped via `cbor_skip()`. A crafted `UR:CRYPTO-OUTPUT` can specify `children = [0, false, 0, false]` (fixed non-wildcard `/0/0`) or `/0/*` for one cosigner; `RECEIVE 0, COMPARE:` matches Sparrow's first receive address identically, while `CHANGE` (`1/k`) and/or `RECEIVE 1..N` diverge.

#### Defensive Verification Proof

Compiled and executed against unmodified `SW/src/descriptor.c`:
```text
[PROOF-F04] Parsed mixed-branch BIP389 descriptor: res=0 has_checksum=1
[PROOF-F04] Original : wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub6DF8...HKon/0/*,[d90c6a4f/48h/0h/0h/2h]xpub6E64...L4oi/<0;1>/*))#y2ewa273
[PROOF-F04] Rewritten: wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub6DF8...HKon/<0;1>/*,[d90c6a4f/48h/0h/0h/2h]xpub6E64...L4oi/<0;1>/*))#52uf4srk
```

#### Remediation

1. **In `parse_text_descriptor()` / `parse_desc_key()` (`SW/src/descriptor.c:265-277`)**:
   - Reject `/1/*` (`DESC_ERR_PATH`).
   - Enforce **uniform branch syntax across all cosigner keys**: either every key uses `/<0;1>/*`, or every key uses `/0/*` (for two-line Sparrow PDF imports where line 1 is `/0/*`). Reject mixed `/0/*` + `/<0;1>/*` with `DESC_ERR_PATH`.
2. **In `cbor_hdkey()` (`SW/src/descriptor.c:568-580`)**:
   - Parse CBOR map key `7` (`children`, tag `304`) when present and verify that `components` is `[0, false, [], false]` (`/0/*`, uniform across all keys, as Sparrow encodes `UR:CRYPTO-OUTPUT`) or empty, rejecting fixed non-wildcard indices, hardened children, deeper subpaths, or non-`0` fixed branches with `DESC_ERR_PATH`.

---

### [SM-NEW-04] `psbt_check_owner()` Omits `bip84_multisig_mode` Check for Inputs When `ms_wallet` Remains Cached in Session, Rendering Unsigned Multisig Inputs in Green (`"MINE, MULTISIG (VERIFIED)"`)

- **Status**: **New**
- **Severity**: **Low**
- **Requirements / Analyses Affected**: `SR-UI-003` / `CLAUDE.md` Rule 4 (*"Verified facts and unverified claims must never share a color"*), `SR-PSBT-007`
- **Locations**:
  - `SW/src/main.c:5567-5589` (`psbt_check_owner`)
  - `SW/src/main.c:5927-5931` (`flow_input_color`)
  - `SW/src/main.c:6038-6048` (input detail page status string)
  - `SW/src/main.c:7019-7058` (`psbt_plan_signing`)

#### Root Cause

When a user loads a multisig descriptor during a wallet session (`ms_wallet_active() == true`, `ms_account_cached == true`) and later toggles `WALLET > CONFIG > MODE` from `MULTI SIG` to `SINGLE SIG` (`bip84_multisig_mode = false`, same account and network), `ms_wallet` remains cached in RAM.

In `psbt_check_owner()` (`SW/src/main.c:5567-5589`), outputs (line `5589`) check `bip84_multisig_mode`, whereas inputs (line `5568`) check only `ms_account_cached && ms_wallet_active()` without `bip84_multisig_mode`:
```c
if (o == PSBT_OWNER_MINE_MULTI) {
    o = (ms_account_cached && ms_wallet_active())
        ? psbt_verify_multisig_input(tx, i, &ms_wallet, &ms_account_node)
        : PSBT_OWNER_FP_ONLY;
}
```
Meanwhile, `psbt_plan_signing()` (`SW/src/main.c:7047`) signs multisig inputs only when `bip84_multisig_mode && ms_wallet_active()`. In a mixed PSBT containing both a single-sig input and a multisig input opened in `SINGLE SIG` mode, `psbt_plan_signing()` plans signing only for the single-sig input (`MINE 1/2`), yet the unsigned multisig input is rendered **green** (`"MINE, MULTISIG (VERIFIED)"`) instead of **yellow** (`"MY FP, MULTISIG MODE OFF"`).

#### Remediation

Add `bip84_multisig_mode &&` to the input multisig check in `SW/src/main.c:5568` to match line `5589` and `psbt_plan_signing()`.

---

### [SM-NEW-05] `hexflash_check_record()` and `hexProblem()` Validate Only Byte `0x1D003800` Rather Than Both Reset Words Required by `app_missing()`

- **Status**: **New** *(note: a separate post-`EOF` record parsing observation in `bootloader/src/main.c:345` remains open from **Known `IND-M2.1`**, already fixed in `lms_sign.html:434`)*
- **Severity**: **Low**
- **Requirements / Analyses Affected**: `SR-BL-001`, `SR-BL-003`, `SR-BL-005`
- **Locations**:
  - `bootloader/src/hex_flash.c:113-126` (`hexflash_check_record`)
  - `bootloader/src/boot_ui.c:84-87` (`app_missing`)
  - `SW/signatures/lms_sign.html:444-453` (`hexProblem`)
  - `SW/test/lms/test_lms.js:84` (test vector demonstrating the mismatch)

#### Root Cause

When `IND-H15` hardened `app_missing()` (`bootloader/src/boot_ui.c:84-87`), the boot check was updated to treat the application as missing whenever **either** 32-bit word of the 64-bit reset double-word `[0x1D003800..0x1D003807]` equals `0xFFFFFFFF`:
```c
bool app_missing(void) {
    const volatile uint32_t *reset = (const volatile uint32_t *)(USER_APP_RESET_ADDRESS | 0x20000000u);
    return reset[0] == 0xFFFFFFFF || reset[1] == 0xFFFFFFFF;
}
```
However, neither `hexflash_check_record()` (`bootloader/src/hex_flash.c:118`) nor `hexProblem()` (`SW/signatures/lms_sign.html:448`) was updated to match: both still require only that a data record touch the single byte `0x1D003800` (`first <= HEXFLASH_APP_PHYS_RESET && last >= HEXFLASH_APP_PHYS_RESET`).

Notably, the synthetic HEX in `SW/test/lms/test_lms.js:84` (`:020000041D00DD\n:0438000000000000C4\n:00000001FF\n`) writes only 4 bytes (`0x1D003800..0x1D003803`): it is accepted by `lms_sign.html` (spending a one-time LMS index) and by Pass 1 (`hexflash_check_record()`), erases the working application in Pass 2, commits `[0x00000000, 0xFFFFFFFF]`, and then triggers `app_missing() == true` (`"NO APP INSTALLED"`) on reboot.

#### Defensive Verification Proof

Compiled and executed against unmodified `bootloader/src/hex_flash.c`:
```text
[PROOF-F06] Pass 1 & Pass 2 accepted 4-byte reset record, but committed reset=[0x00000000, 0xFFFFFFFF] -> app_missing()=1!
```

#### Remediation

1. In `hexflash_check_record()` (`bootloader/src/hex_flash.c:100-126`) and `hexProblem()` (`SW/signatures/lms_sign.html:432-453`), accumulate the 8 bytes targeting `[0x1D003800..0x1D003807]` (initialized to `0xFF`) during Pass 1 and verify at `END_OF_FILE_RECORD` that neither 32-bit word is `0xFFFFFFFF` (matching `app_missing()`), and update the 4-byte test vector in `SW/test/lms/test_lms.js:84` to 8 bytes.
2. *(Also close residual Known `IND-M2.1` in `bootloader/src/main.c:345` by returning `HEXFLASH_ERR_RECORD` if any record appears after `end_of_file_found` is set, matching `lms_sign.html:434`.)*

---

### [SM-NEW-06] `descriptor_check()` Ignores the Hardened Bit on BIP48 Account Origin Step `origin[2]` and Evaluates Only the Last Matching Fingerprint Key

- **Status**: **New**
- **Severity**: **Low**
- **Requirements / Analyses Affected**: `SR-MS-002`, `SR-MS-003`
- **Locations**: `SW/src/main.c:6703-6714, 6747-6758`

#### Root Cause

In `descriptor_check()` (`SW/src/main.c:6707-6713`), steps `0`, `1`, and `3` of `m/48'/coin'/account'/script'` require exact hardened constants (`0x80000030u`, `coin`, `script_step`), whereas `k->origin[2]` checks `(k->origin[2] & 0x7FFFFFFFu) <= 255u` without checking `(k->origin[2] & 0x80000000u) != 0u`. An unhardened account step `48'/0'/2/2'` offers `"SWITCH WALLET CONFIG -> ACCOUNT 2"`, derives hardened `m/48'/0'/2'/2'`, and then fails with `"OUR KEY NOT IN DESCRIPTOR"`. Additionally, if multiple keys carry `my_fp`, `other_account` is overwritten by the last match rather than suppressing the switch if any key already targeted `bip84_account`.

#### Remediation

Require `(k->origin[2] & 0x80000000u) != 0u` in `SW/src/main.c:6711` and track `bool same_account_fp_seen` so `"SWITCH WALLET CONFIG"` is offered only when `my_fp` appears exclusively on another hardened BIP48 account.

---

### [SM-NEW-07] Vault `VIEW > QR` Exceeds `QR_MAX_VERSION = 11` (`321`-Byte Limit) for `322..400`-Byte Entries, Draws `"TEXT TOO LONG"` Without a Button Grid (`SR-UI-001`), and Diverges From `vault.md`

- **Status**: **New**
- **Severity**: **Low**
- **Requirements / Analyses Affected**: `SR-VLT-005`, `SR-UI-001` (`CLAUDE.md` Rule 6), Documentation fidelity (`AUDIT.md` §3.7)
- **Locations**:
  - `SW/src/vault.h:41-45` (`VAULT_TITLE_MAX 20`, `VAULT_TEXT_MAX 400`)
  - `SW/src/main.c:10554-10577` (`show_text_qr`), `10841-10861` (`vault_view`)
  - `SW/src/screens.c:1412-1426` (`draw_text_qr_view`)
  - `SW/src/QRCode-master/src/qrcode.c:81` (`QR_MAX_VERSION 11`)
  - `SW/docs/vault.md:357-358`

#### Root Cause

Vault notes/logins/cards allow `400` bytes of body + `20` bytes of title (`vault_view()` formats `"<title>\n<body>"`, up to `421` bytes; `PASSPHRASE` entries up to `400` bytes), whereas flash trim `A5` capped `qrcode.c` at `QR_MAX_VERSION = 11` (`321` bytes max in `MODE_BYTE` `ECC_LOW`). Viewing a `322..421`-byte mixed-case Vault entry and pressing `OK` (`QR`) safely fails `qrcode_initBytes()` (no overflow thanks to `IND-H5`), but `draw_text_qr_view()` (`screens.c:1421-1425`) fills a full white screen and prints `"TEXT TOO LONG"` (vs `"TOO LONG FOR A QR"` in `vault.md:358`) **with no 2×3 button grid** (violating `SR-UI-001` / Rule 6), while `show_text_qr()` (`main.c:10554-10577`) still enters its interactive zoom/pan key loop.

#### Remediation

Have `draw_text_qr_view()` return `bool`, and when `false`, display a standard black notice screen with title, `"TOO LONG FOR A QR"` (`<= 321 CHARS`), and `grid_back_only()`, returning directly to the Vault entry view.

---

### [SM-NEW-08] Repository Hygiene, Build Reproducibility Trap (`SR-SEC-007`), Residual `pff.c` Arithmetic Wrap, and Minor Code/Doc Discrepancies

- **Status**: **New** *(item 2 notes a residual arithmetic wraparound in the **Known `IND-M7`** fix)*
- **Severity**: **Low**
- **Requirements / Analyses Affected**: `SR-SEC-007` (`CLAUDE.md` Rule 10), `SR-UI-002`, `AUDIT.md` §3.7
- **Locations**:
  1. `.gitignore:6, 23-33`, `SW/BIP39_MCC.X/nbproject/Makefile-genesis.properties:5-10`, `bootloader/nbproject/Makefile-genesis.properties:8-12`
  2. `bootloader/src/pff.c:859-869` (`pf_mount` `IND-M7` guard)
  3. `SW/src/main.c:3706` & `SW/src/main.c:14096-14101`
  4. `bootloader/src/boot_sha.h:8-11` vs `bootloader/src/boot_sha.c:4-7`, and `THIRD_PARTY_NOTICES.md:58-59` vs `SW/docs/qa/software-reuse-file.md:68-71`

#### Details & Remediations

1. **`.gitignore` Tracks Machine-Specific `Makefile-genesis.properties` and Exposes `build/` / `dist/` XMLs (`SR-SEC-007` Privacy-Leak Trap)**:
   - Because `.gitignore:23-32` globally unignores `!*.xml`, `!*.properties`, `!*.html`, and `!*.X/nbproject/Makefile-*`, both `Makefile-genesis.properties` files are tracked in Git and dirtied whenever MPLAB X opens the project, recording `host.id=...` and the absolute path `proj.dir=...`. While currently cloned at a generic root path (no personal username leaked in those two files today; the known schematic PDF path item remains tracked in `SW/docs/pending.md:42`), **opening the project in MPLAB X from any user home directory automatically writes the developer's OS username into tracked `Makefile-genesis.properties`**, creating an immediate `SR-SEC-007` / Rule 10 leak trap. Likewise, `!*.xml` leaves generated `SW/BIP39_MCC.X/build/.../*.xml` and `dist/.../memoryfile.xml` files untracked (`??`).
   - **Remediation**: Add `**/Makefile-genesis.properties`, `**/Makefile-local-*.mk`, `**/Makefile-default.mk`, `**/Makefile-v2.mk`, `**/Makefile-impl.mk`, `**/Makefile-variables.mk`, `**/build/`, and `**/dist/` to Section 11 ("Never in git") of `.gitignore`, and `git rm --cached` `Makefile-genesis.properties` (`prjMakefilesGenerator` regenerates them cleanly).

2. **Residual 32-Bit Addition Wraparound in Bootloader `pff.c` (`Known — IND-M7` Arithmetic Edge Case)**:
   - In `bootloader/src/pff.c:859-869`, when `NumFATs == 2` and `FATSz32 == 0x7FFFFFFFUL`, `fsize` becomes `0xFFFFFFFEUL` without overflowing `*`, **but `ld_word(RsvdSecCnt) + fsize + fs->n_rootdir / 16` overflows 32-bit `DWORD` (`uint32_t`)** for any `RsvdSecCnt >= 2` (e.g., `32 + 0xFFFFFFFEUL == 30`), bypassing `if (tsect <= ...)`. Because all downstream reads remain bounded by `disk_readp(..., offset + count <= 512)` and `UPDATE_HEX_MAX` (`1 MB`), no RAM corruption occurs.
   - **Remediation**: Perform the `tsect <= (uint64_t)...` comparison in 64-bit arithmetic (or tighten `fsize >= 0x40000000UL`).

3. **Shamir Split Screen Down-Arrow Drawn Past `SSS_N` & Redundant `data_array_256b` Write in `TMR_INPUT`**:
   - `SW/src/main.c:3706` draws the down-arrow when `selected_share_id < cN_MAX` (`9`) instead of `selected_share_id < SSS_N` (unlike `SHOW_SEED` key handling at `main.c:14577`, which stops at `SSS_N`).
   - `SW/src/main.c:14096-14101` (`TMR_INPUT`) writes 256 timer bits into `data_array_256b[]` during `SHAMIR > SPLIT > FROM SD / FROM QR` that are immediately overwritten when the seed is loaded (cryptographic entropy is unaffected because the 16 `update_entropy_coefficients()` XOR mixes into `sss_entropy_pool` are preserved).

4. **Minor Documentation-vs-Code Discrepancies (`AUDIT.md` §3.7)**:
   - `bootloader/src/boot_sha.h:9` describes `boot_sha` as wrapping `SW/src/sha256.c`, whereas `bootloader/src/boot_sha.c:4-7` is an independent compact 16-word-ring SHA-256 implementation.
   - `THIRD_PARTY_NOTICES.md:58-59` §1a omits `SW/src/kef.c` under *"Used for"* and omits the `IND-H10` / `IND-M10` `aesgcm.c` changes listed in `SW/docs/qa/software-reuse-file.md:68-71`.

---

## 4. Positive Verification Matrix (Audit Areas With Zero New Defects Found)

| Subsystem | Verification Summary |
|---|---|
| **PSBT Parser & Structural Validation (`SW/src/psbt.c`)** | Canonical CompactSize varints rejecting `> 32`-bit lengths; strict ascending/duplicate key checks per BIP174 map; zero over-read across streaming `non_witness_utxo` TXID hashing; mandatory `non_witness_utxo` TXID match for SegWit v0 (`CVE-2020-14199` closed unless user explicitly enables `SIGN WITHOUT PREV TX`, which forces yellow `"AMOUNTS NOT VERIFIED"` warning and never permits Legacy without `non_witness_utxo`); Taproot commits to all input amounts and `scriptPubKey`s; `uint64_t` satoshi sums enforce `MAX_MONEY` (`21M BTC`) overflow guards and `inputs >= outputs`. |
| **ECDSA & Schnorr Signing (`SW/src/psbt_sign.c`)** | RFC 6979 deterministic `k` with low-`R` grinding and BIP146 low-`S` normalization; BIP340 Schnorr with even-`Y` private key negation, BIP86 TapTweaked key-path check rejecting `PSBT_IN_TAP_MERKLE_ROOT`, and `SIGHASH_DEFAULT`/`SIGHASH_ALL` enforcement; **every signature is cryptographically verified (`ecdsa_verify_digest` / `schnorr_verify`) before release**, halting the device on fault so a fault-injected signature cannot leak private key scalars. |
| **Seed Creation, BIP39/32/85, Shamir & Recovery (`main.c`, `kdf.c`, `bip85.c`, `shamir.c`, `recovery.c`)** | Statistical entropy tests warn without blocking or biasing raw user entropy; `MIX ENTROPY` XORs raw entropy bytes cleanly; `PBKDF2_HMAC_SHA512` precomputes pads and wipes intermediate states via `memzero()`; `shamir.c` uses fixed `SHAMIR_MAX_SHARE_COUNT` arrays (no VLAs), constant-time bitsliced GF(256) arithmetic, and checks duplicate/zero `x` coordinates. |
| **Vault & Krux KEF Encryption (`vault.c`, `kef.c`, `aesgcm.c`)** | Vault AES-256-GCM derives nonces as `HMAC-SHA256(vault_key, counter || header || plaintext)[:12]` (nonce-misuse resistant against SD rollback of sector `500`/`501` headers), binds sector number & part nibble in AAD, advances `write_counter` on card *before* writing ciphertext, reads back and decrypts before freeing old sectors, checks battery `>= 2.95 V` and `vault_id` against card swap, and wipes output buffer via `memzero()` using `consteq()` when GCM tag verification fails (`IND-H10`). |
| **UR Fountain, Bytewords, Deflate & FatFs (`fountain.c`, `ur_encode.c`, `tinflate.c`, `sd_files.c`)** | `fountain.c` caps `seq_len <= 35`, validates uniform `frag_len <= 250` and `msg_len` bounds, and verifies whole-message `CRC-32` after RREF assembly; `tinflate.c` enforces Kraft inequality (`sum > (1U << i)`) and strict `destLen` output cap (`bbqr.c` enforces non-overlapping in-place inflate buffer); `sd_files.c` enforces a per-operation sector-read budget (`SR-SD-007`), never overwrites existing PSBT files, and reads back written files. |
| **SRAM Secret Wiping & Stack Safety (`main.c`, `p32MM0256GPM036.ld`)** | `secrets_wipe()` + `stack_wipe()` execute on `UNLOAD`, every transition to `MENU_MAIN`, `AUTO UNLOAD` (`longjmp` -> `idle_recover()`), and before `SETTINGS > UPDATE FIRMWARE` warm reset (`main.c:15430-15431`). Static RAM is `23,916 B`, leaving `8,792 B` stack above `16 B` reserved reset/update flags (`0x80007FF0..0x80007FFF`). |
| **Bootloader & Offline LMS Signer (`bootloader/src/`, `lms_sign.html`)** | RFC 8554 `LMS_SHA256_M32_H10` / `LMOTS_SHA256_N32_W8` verifier checks `q < 1024`, parameter types, domain separators (`0x80`..`0x83`), and Merkle climb accurately; two-pass update verifies Pass 2 `written_hash == file_hash` before committing `0x1D003800` last and recording `BOOT_STATE` magic last; `_general_exception_handler()` recovers torn-flash ECC bus errors safely; `JumpToApp()` locks both `NVMBWP` and `NVMPWP` (below `0x1D03F800` settings page) with `ULOCK` cleared and read-back verified. `lms_sign.html` enforces strict `CSP: default-src 'none'`, 24-word BIP39 quantum security margin, deterministic `C`, pre-commit `SIGNATURES.md` index reservation, and read-back verification of saved `.HEX`/`.SIG` files. |
