# Findings: Seedmate Lynx (v2.0rc1)

- **Target:** Seedmate Lynx (`https://github.com/Seedmate/Seedmate.git`)
- **Commit:** `8d42fe8244549b52b36f417d2826838f134df6bc` (commit date `2026-12-19`)
- **Audit date:** `2026-12-20`
- **Method:** Read-only static security audit following `crypto-wallet-audit-skill`. All findings are purely defensive analyses and require human verification before action.

---

## [F-001] Bootloader lacks firmware anti-rollback protection and version binding
- **Severity:** Medium
- **Attacker:** input
- **Impact:** forgery
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-20 Bootloader & Firmware Update Integrity
- **Component:** bootloader / firmware update verification
- **Location:** `bootloader/src/main.c:455-524`, `bootloader/src/boot_lms.c:96-123`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`) and all earlier bootloader releases (no anti-rollback mechanism exists in the repository history).

**Evidence** (verbatim quote of the code read):
```c
// bootloader/src/main.c:463-478
    ui_text(82, "VERIFYING SIGNATURE", UI_CYAN);
    const char *problem = signature_problem(file_hash);

    // Confirmation before anything is erased (Rule 4), with the SHA-256 of
    // the file to compare with the published one
    if (problem == NULL) {
        ui_text(11, "OFFICIAL FIRMWARE", UI_GREEN);
        ui_text(20, "SIGNATURE VERIFIED", UI_GREEN);
        ui_text(82, "ERASE APP AND WRITE?", UI_WHITE);
    } else {
        ui_text(11, "UNOFFICIAL FIRMWARE", UI_RED);
        ui_text(20, problem, UI_RED);
        ui_text(82, "INSTALL IT ANYWAY?", UI_RED);
    }
    ui_text(30, "SHA-256 OF UPDATE.HEX", UI_WHITE);
    ui_hash(40, file_hash, UI_CYAN);
```

```c
// bootloader/src/main.c:236, 242-257
    return nvm_write_dw(BOOT_STATE_PHYS + 32u, official ? BOOT_OFFICIAL : 0u, BOOT_STATE_MAGIC);
}

static void app_check(void) {
    uint8_t h[32];
    ui_init();
    ui_screen("");                  // No title: a healthy boot is no warning (the red line below says it when it is)
    ui_text(82, "CHECKING THE APP", UI_CYAN);
    flash_hash(h);
    if (memcmp(h, (const void *)&BOOT_STATE[10], sizeof(h)) == 0) {
        ui_text(70, "APP OK", UI_GREEN);           // The result, seen before the app starts
        delay_ms(700);
        return;
    }
    ui_text(14, "APP CHANGED IN FLASH", UI_RED);
    ui_text(82, "", UI_WHITE);
    ui_grid(false, true);
    (void)wait_ok_back(false);
}
```

**Trace / execution path:**
1. User initiates an SD firmware update (`UPDATE.HEX` + `UPDATE.SIG`).
2. `bootloader/src/main.c:456-459` streams `UPDATE.HEX` through `process_hex_file(false)` and computes `file_hash = SHA-256(UPDATE.HEX)`.
3. `signature_problem(file_hash)` (`bootloader/src/main.c:279-287`) opens `UPDATE.SIG` and calls `boot_lms_verify(boot_lms_public_key, file_hash, asciiBuffer, ui_progress)`.
4. `boot_lms_verify()` (`bootloader/src/boot_lms.c:96-123`) verifies that the LMS signature is valid for `file_hash` under the pinned `boot_lms_public_key`, using the one-time leaf index `q` (`0 <= q < 1024`) strictly to reconstruct the Merkle root. Neither `boot_lms_verify()` nor `bootloader/src/main.c` extracts any firmware version number, compares `q` or a version header against any monotonic floor stored in `BOOT_STATE`, or warns when installing an older release.
5. Any older legitimately LMS-signed `UPDATE.HEX` + `UPDATE.SIG` passes with `problem == NULL`, displays green `"OFFICIAL FIRMWARE"` and `"SIGNATURE VERIFIED"` (`bootloader/src/main.c:468-471`), flashes the older image, writes its new `file_hash` and `flash_hash` into `BOOT_STATE` (`bootloader/src/main.c:520`), and thereafter boots cleanly with `"APP OK"` (`bootloader/src/main.c:248-251`).
6. Additionally, `BOOT_STATE` (`0x1D002800`) stores only the post-install flash hash (`BOOT_STATE[10..17]`) and `BOOT_OFFICIAL` flag without storing or re-verifying the LMS signature on boot; because `CP = OFF` is intentionally configured for reproducible-build verification, a physical attacker with an ICSP programmer can overwrite `BOOT_STATE` alongside flash (a documented physical-access trade-off, though distinct from the SD rollback vector above).

**Root cause:** The signed firmware artifact (`UPDATE.HEX`) and bootloader state page (`BOOT_STATE`) carry no monotonic firmware version or minimum-security-version counter, and the LMS leaf index `q` is not enforced as monotonic.

**Exploit scenario:** A compromised host PC or malicious intermediary preparing the user's update SD card substitutes an older, previously signed official Seedmate release (`UPDATE.HEX` + `UPDATE.SIG`) containing a security vulnerability patched in a newer release (for example, any pre-audit firmware signed under the same LMS root). Because the bootloader verifies the valid historical signature with zero version or rollback warning, the device presents green `"OFFICIAL FIRMWARE"` / `"SIGNATURE VERIFIED"` and downgrades the device silently unless the user independently compares the full 64-character SHA-256 against an out-of-band release announcement.

**Layer below:** `bootloader/src/boot_lms.c:96-123` (`boot_lms_verify`) checks only the RFC 8554 hash-based signature of `file_hash` with `q < 1024`; `SW/signatures/lms_sign.html` hashes and signs raw `UPDATE.HEX` bytes without embedding or signing a monotonic version header. The confirmation screen (`bootloader/src/main.c:468-478`) displays `"OFFICIAL FIRMWARE"`, `"SIGNATURE VERIFIED"`, and the 64-hex-character SHA-256 of `UPDATE.HEX`, without displaying a firmware version string.

**Follow-through:** `callers: bootloader/src/main.c:464 (signature_problem) -> bootloader/src/main.c:285 (boot_lms_verify) ; consumer: bootloader/src/main.c:468-520 (UI approval and state_write) ; release build: bootloader/nbproject/Makefile-default.mk (no anti-rollback or version macro present)`.

**Consequence trace:** Once the user approves the green `"OFFICIAL FIRMWARE"` prompt (`bootloader/src/main.c:480`), `process_hex_file(true)` erases the current app (`main.c:494-498`), programs the downgraded official firmware, commits the reset vector (`main.c:509`), and marks it `BOOT_OFFICIAL` (`main.c:520`). On every subsequent power-on, `app_check()` (`main.c:242-252`) hashes the downgraded flash, matches `BOOT_STATE[10..17]`, and prints `"APP OK"` in green with no warning. Calibrated to **Medium** (below the `input` × `forgery` ceiling) because the user must manually initiate the update via Settings, insert an SD card, and confirm past the displayed SHA-256, and the current pre-release `v2.0rc1` has minimal legacy LMS-signed release exposure today (impact grows immediately as signed versions accumulate).

**Remediation:**
1. Embed a fixed-offset signed metadata header inside the application image (or signed manifest hashed together with `UPDATE.HEX`) containing `fw_version` and `security_version` (monotonic integer), and display the parsed version string prominently on the update confirmation screen.
2. Persist `min_security_version` (and/or the highest verified LMS leaf index `q` — since LMS leaves are strictly one-time and monotonic per key!) inside `BOOT_STATE` (or a dedicated monotonic flash slot), and refuse (or warn in red as `"DOWNGRADE / ROLLBACK — OLDER FIRMWARE"`) whenever `incoming_security_version < stored_min_security_version` or `incoming_q < stored_max_q`.

---

## [F-002] Transaction timelocks (`nLockTime` and BIP-68 `nSequence`) omitted from mandatory signing confirmation and BIP-68 collapsed into RBF
- **Severity:** Medium
- **Attacker:** remote
- **Impact:** misdirect
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-18 Transaction Signing & Display Integrity (`TX-19`)
- **Component:** PSBT viewer & confirmation UI (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:837-846`, `SW/src/main.c:6143-6150`, `SW/src/main.c:6174-6225`, `SW/src/main.c:6302-6351`, `SW/src/main.c:7247-7403`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/psbt.c:837-846
bool psbt_signals_rbf(const psbt_t *psbt) {
    reader_t r;
    rd_init(&r, psbt->buf, psbt->tx_inputs_ofs, psbt->len);
    for (uint32_t i = 0; i < psbt->input_count && !r.err; i++) {
        rd_skip(&r, 36);
        rd_skip(&r, rd_varint(&r));
        if (rd_le32(&r) < PSBT_SEQUENCE_RBF_LIMIT && !r.err) { return true; }
    }
    return false;
}
```

```c
// SW/src/main.c:6143-6150 (optional DETAILS page only)
    // Locktime: block height or UNIX time, and replace-by-fee signaling
    if (psbt->locktime == 0) {
        (void)strcpy(line, "LOCK: NONE");
    } else {
        (void)fmt(line, "%s%u", (psbt->locktime < PSBT_LOCKTIME_THRESHOLD) ? "LOCK: BLK " : "LOCK: T ", (uint32_t)psbt->locktime);
    }
    if (psbt_signals_rbf(psbt)) { (void)strcat(line, " RBF"); }
    text_at(5, 65, line, ST7735_WHITE);
```

**Trace / execution path:**
1. A malicious coordinator supplies a PSBT with an arbitrary far-future `nLockTime` (e.g., block height `5,000,000` or Unix timestamp year 2050, with at least one input `nSequence < 0xFFFFFFFF`) or a BIP-68 relative locktime (`tx_version >= 2`, input `nSequence` bit 31 clear, low 16 bits non-zero — up to 65,535 blocks / ~1.2 years or 33,553,920 seconds / ~388 days).
2. `psbt_viewer()` (`SW/src/main.c:6302-6351`) opens on `page 0` (`SUMMARY`, `main.c:6057-6113`), which never displays `nLockTime` or `nSequence`. Pressing `OK` advances straight to `psbt_confirm_signing()` (`main.c:7247-7403`) without visiting `DETAILS` (`page 1`).
3. `psbt_confirm_signing()` (`main.c:7247-7403`) displays destination(s), fee, input count, and six warning flags (`amounts_unverified`, `change_unverified`, `high_change_index`, `burns`, `nonstandard`, `other_mode_out`), with zero display or warning for `nLockTime` or BIP-68 `nSequence`.
4. Even if the user navigates to optional `DETAILS` (`main.c:6143-6150`) and per-input pages (`psbt_view_input()`, `main.c:6174-6225`):
   - `DETAILS` prints raw `psbt->locktime` (`LOCK: T 2524608000`) without formatting Unix timestamps as human-readable dates or checking whether all inputs have `nSequence == 0xFFFFFFFF` (in which case consensus ignores `nLockTime`).
   - `psbt_signals_rbf()` (`psbt.c:837-846`) treats any `nSequence < 0xFFFFFFFE` as `"RBF"`, collapsing BIP-68 relative timelocks into the benign `"RBF"` tag.
   - `psbt_view_input()` (`main.c:6174-6225`) never prints `in.sequence` at all, so BIP-68 relative timelocks are completely invisible across every page of the UI.

**Root cause:** Transaction-level timelock semantics (`nLockTime` and BIP-68 `nSequence`) are excluded from `psbt_sign_plan_t` and `psbt_confirm_signing()`, and `psbt_signals_rbf()` conflates BIP-125 RBF signaling (`nSequence <= 0xFFFFFFFD`) with BIP-68 relative locktime encoding (`tx_version >= 2 && (nSequence & (1u << 31)) == 0`).

**Exploit scenario:** A malicious watch-only coordinator sets a far-future `nLockTime` or a maximum BIP-68 relative `nSequence` (e.g., `0x0000FFFF` = 65,535 blocks or `0x0040FFFF` ≈ 388 days) on a routine payment PSBT. The user reviews `SUMMARY` and `SIGN TRANSACTION?`, sees exact destination, amount, and fee with zero timelock warning, and signs. The resulting transaction cannot be mined until the deferred height/time passes (denying timely settlement or trapping a presigned/escrow flow); on `DETAILS`, a BIP-68 relative timelock is disguised solely as `"RBF"`.

**Layer below:** `SW/src/psbt_sign.c:72-97` (BIP-143) and `SW/src/psbt_sign.c:297-315` (BIP-341) commit verbatim to `tx.locktime` and every input's `nSequence` without imposing bounds or rejecting non-zero timelocks. `psbt_confirm_signing()` (`SW/src/main.c:7247-7403`) has no locktime or sequence display.

**Follow-through:** `callers: SW/src/main.c:6335 (psbt_viewer -> psbt_confirm_signing), SW/src/main.c:6149 (psbt_view_details -> psbt_signals_rbf) ; consumer: SW/src/psbt_sign.c:72-97, 297-315 (sighash commits verbatim locktime and sequence)`.

**Consequence trace:** Because BIP-143, BIP-341, and legacy sighashes commit directly to `nLockTime` and `nSequence`, the signed transaction is cryptographically valid and accepted by consensus once its locktime matures, while being unconfirmable until then. Funds are not permanently stolen (the user can double-spend unconfirmed inputs with another transaction once aware), matching `Impact: misdirect` and severity **Medium**.

**Remediation:**
1. Add `has_timelock` and `has_bip68_lock` flags to `psbt_sign_plan_t` in `psbt_plan_signing()`:
   - Flag active `nLockTime` whenever `psbt->locktime > 0` and at least one input has `nSequence != 0xFFFFFFFF` (note: anti-fee-sniping block heights near current height may optionally be shown as informational `LOCK: BLK N`, while Unix timestamps `>= 500,000,000` should be formatted as `YYYY-MM-DD UTC` and surfaced on `psbt_confirm_signing()`).
   - Flag BIP-68 relative locktime whenever `psbt->tx_version >= 2` and any input has `(seq & 0x80000000u) == 0 && (seq & 0x0000FFFFu) != 0`, decoding block count (`(seq & (1u << 22)) == 0`) or 512-second time intervals (`(seq & (1u << 22)) != 0`).
2. Surface active `nLockTime` and BIP-68 warnings on the mandatory `psbt_confirm_signing()` screen (or its dedicated `WARNINGS` page) and show per-input `nSequence` / BIP-68 lock on `psbt_view_input()`.

---

## [F-003] Change lookahead `max_index` mixes receive/change branches and incorporates witness-only inputs under `SIGN WITHOUT PREV TX`
- **Severity:** Medium
- **Attacker:** remote
- **Impact:** misdirect
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-17 HD Wallet & Seed Standards (`TX-17`, `TX-33`)
- **Component:** PSBT change gap-limit validation (`SW/src/main.c`)
- **Location:** `SW/src/main.c:6901`, `SW/src/main.c:7058`, `SW/src/main.c:7100-7103`, `SW/src/main.c:7201-7206`, `SW/src/main.c:7231`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:6901
#define PSBT_CHANGE_LOOKAHEAD 100       // Ours above the highest index of the inputs + this is flagged
```

```c
// SW/src/main.c:7058, 7099-7103
    uint32_t max_index = 0;                     // Highest address index among our inputs
...
        bool mine = owner == PSBT_OWNER_VERIFIED || owner == PSBT_OWNER_VERIFIED_MULTI;
        if (mine) {
            uint32_t index = psbt_path_element(&kp, multi_path ? 5 : 4);
            if (index > max_index) { max_index = index; }
        }
```

```c
// SW/src/main.c:7201-7206, 7231
        if (owner == PSBT_OWNER_VERIFIED) {
            plan->change += out.amount;
            if (psbt_path_element(&kp, 4) > max_index + PSBT_CHANGE_LOOKAHEAD) { plan->high_change_index = true; }
        } else if (owner == PSBT_OWNER_VERIFIED_MULTI) {
            plan->change += out.amount;             // Every cosigner key checked
            if (psbt_path_element(&kp, 5) > max_index + PSBT_CHANGE_LOOKAHEAD) { plan->high_change_index = true; }
        }
...
    if (plan->amounts_unverified && !prevtx_optional) {
        plan->refuse = "PREVIOUS TX MISSING";
        return;
    }
```

**Trace / execution path:**
1. In `psbt_plan_signing()`, `max_index` (`SW/src/main.c:7058`) is computed as the maximum address index across ALL owned inputs (`mine == true`, `main.c:7100-7103`), without checking whether the input's chain branch (`psbt_path_element(&kp, multi_path ? 4 : 3)`) is `0` (receive) or `1` (change).
2. Each verified change output (`PSBT_OWNER_VERIFIED` or `PSBT_OWNER_VERIFIED_MULTI`, `main.c:7201-7206`) is flagged with `plan->high_change_index = true` only if its address index exceeds `max_index + PSBT_CHANGE_LOOKAHEAD` (`max_index + 100`, 5× the standard BIP-44 gap limit of 20). Note also that `max_index + PSBT_CHANGE_LOOKAHEAD` is computed in 32-bit unsigned arithmetic without overflow clamping (if `max_index >= 0x7FFFFF9Cu`, adding `100` does not wrap because BIP-32 non-hardened indices are `< 0x80000000`, so overflow is prevented by `psbt_is_bip84_path()`).
3. Two distinct attack/failure mechanisms follow from this single `max_index` calculation:
   - **Cross-branch gap stretching (`TX-17`):** A wallet with high receive activity (e.g., spending receive UTXO `.../0/150`) and low change usage (e.g., last used change `.../1/5`) permits silent verified change up to `.../1/250` — 245 indices past the last used change address, well beyond standard BIP-44/84 gap-limit scanning (20). Furthermore, any malicious coordinator holding the user's account xpub can send a single 546-sat dust UTXO to a high receive index (e.g., `.../0/50000`) and include it (with a valid `non_witness_utxo`) in the PSBT, silently moving all of the user's change to `.../1/50100` without triggering `"HIGH CHANGE INDEX"`.
   - **Unverified witness-only input stretching (`TX-33`):** When opt-in `SIGN WITHOUT PREV TX` (`prevtx_optional == true`, `main.c:7231`) is enabled, `max_index` also incorporates SegWit v0 inputs whose `witness_utxo` was never verified against a `non_witness_utxo` prev-tx hash (`in.amount_from_witness == true`), allowing a PSBT-only claim on an unverified input to raise `max_index` during review.

**Root cause:** `psbt_plan_signing()` uses a single branch-agnostic `max_index` pooled across receive (`0`) and change (`1`) inputs with a wide `+100` lookahead (`5×` BIP-44 gap limit), and includes inputs regardless of `in.amount_from_witness`.

**Exploit scenario:** A compromised watch-only coordinator sweeps a user's wallet (or spends receive UTXO `0/150` — or funds a single dust UTXO to `0/50000` using the account xpub it already holds — and includes it alongside the user's real UTXOs) and directs 99% of the funds to change address `1/250` (or `1/50100`). Seedmate displays `"CHANGE VERIFIED"` (`main.c:7380`) with no `"HIGH CHANGE INDEX"` warning and omits the change address/path from the confirmation screen. If the user later restores their seed in standard wallet software (which scans with BIP-44 gap limit 20 on the change chain), the change balance appears missing — enabling ransom or accidental loss unless the user knows to rescan deep change indices manually.

**Layer below:** `psbt_confirm_signing()` (`SW/src/main.c:7352, 7379-7380`) displays `"HIGH CHANGE INDEX"` only when `plan->high_change_index` is true; otherwise it displays green `"CHANGE VERIFIED"` and hides the change address and derivation path from the confirmation screen.

**Follow-through:** `callers: SW/src/main.c:6335 (psbt_viewer -> psbt_plan_signing) ; consumer: SW/src/main.c:7352, 7379 (psbt_confirm_signing)`.

**Consequence trace:** Because the change output script (`.../1/250` or `.../1/50100`) is a valid P2WPKH/P2TR/P2WSH script derived from the user's own account and committed by `SIGHASH_ALL`, the signed transaction confirms normally on Bitcoin mainnet when spent from real UTXOs (including a coordinator-funded dust UTXO at `0/50000`). (In the sub-case where an attacker attempts to inflate `max_index` under `prevtx_optional == true` using a *non-existent* outpoint via a fabricated `witness_utxo`, `SIGHASH_ALL` commits to `hashPrevouts`, so that transaction would fail to confirm on-chain; however, the branch-mixing and dust-UTXO vectors produce fully valid, confirmable transactions.)

**Remediation:**
1. Track `max_receive_index` (`chain == 0`) and `max_change_index` (`chain == 1`) separately in `psbt_plan_signing()`, and enforce `PSBT_CHANGE_LOOKAHEAD` strictly against `max_change_index` for change outputs (and tighten `PSBT_CHANGE_LOOKAHEAD` from `100` to `20` to match the BIP-44 gap limit, or warn whenever change index `> max_change_index + 20` or exceeds an absolute sanity threshold such as `1000`).
2. Exclude inputs with `in.amount_from_witness == true` (except Taproot, or exclude dust inputs `< 1000` sats) from raising `max_change_index`, and display the change derivation path (`.../1/N`) on `psbt_confirm_signing()` whenever `N > 20`.

---

## [F-004] UR `crypto-output` CBOR multisig descriptor parser silently skips `children` derivation path (`DESC_ERR_PATH` bypass)
- **Severity:** Medium
- **Attacker:** input
- **Impact:** misdirect
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-18 Transaction Signing & Display Integrity / P-23 Air-Gap Parsers (`TX-35`)
- **Component:** Multisig descriptor CBOR parser (`SW/src/descriptor.c`)
- **Location:** `SW/src/descriptor.c:518-520`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`). (Note: commit `b39f3686`, `2026-12-17`, added `DESC_ERR_PATH` rejection for text descriptors at `SW/src/descriptor.c:205-220`, but `cbor_hdkey()` was left unchanged.)

**Evidence** (verbatim quote of the code read):
```c
// SW/src/descriptor.c:507-521 (cbor_hdkey)
            case 6:                                 // origin
                if (!cbor_origin(c, k)) { return DESC_ERR_FORMAT; }
                break;
            case 8:                                 // parent fingerprint
                if (!cbor_expect(c, CBOR_UINT, &v)) { return DESC_ERR_FORMAT; }
                k->parent_fp[0] = (uint8_t)(v >> 24);
                k->parent_fp[1] = (uint8_t)(v >> 16);
                k->parent_fp[2] = (uint8_t)(v >> 8);
                k->parent_fp[3] = (uint8_t)v;
                have_parent = true;
                break;
            default:                                // children, name...
                if (!cbor_skip(c)) { return DESC_ERR_FORMAT; }
                break;
```

**Trace / execution path:**
1. For text BIP-380/389 descriptors, `SW/src/descriptor.c:205-220` explicitly validates the derivation suffix on every cosigner key and returns `DESC_ERR_PATH` if it is not `/<0;1>/*` (or `/0/*` / empty as supported), preventing silent divergence between what the descriptor specifies and what Seedmate derives (`/<0;1>/*`).
2. For QR-imported `ur:crypto-output` (BCR-2020-010 / BCR-2020-007 `crypto-hdkey`) descriptors, `parse_cbor_output()` (`SW/src/descriptor.c:532-565`) calls `cbor_hdkey()` (`SW/src/descriptor.c:470-530`) for each cosigner key.
3. In `cbor_hdkey()`, CBOR map key `7` (`children`, `crypto-keypath` specifying child derivation steps after the xpub) is not handled; it falls into `default:` at line 518 (`// children, name...`) and is silently skipped via `cbor_skip(c)`.
4. Seedmate subsequently imports the wallet into `ms_wallet` assuming standard `/<0;1>/*` derivation for all cosigners (`ms_wallet_script()`, `SW/src/main.c:5590`), regardless of what `children` path the `ur:crypto-output` CBOR actually specified (e.g., `/<0;2>/*`, `/2/<0;1>/*`, or hardened/fixed children).

**Root cause:** `cbor_hdkey()` discards BCR-2020-007 map key `7` (`children`) via `default: cbor_skip(c)` instead of parsing and enforcing the same `/<0;1>/*` (or empty/wildcard) constraint checked for text descriptors.

**Exploit scenario:** A coordinator (either malicious or using a non-standard change branch in a `ur:crypto-output` QR code, such as `children = /<0;2>/*` or receive-only `/0/*`) exports a `ur:crypto-output` QR for multisig registration. Seedmate silently ignores `children`, derives `RECEIVE 0` at `/0/0` (which matches the coordinator's `/0/0` address!), and passes the user's manual `RECEIVE 0` comparison. Later, when signing transactions with change on `/1/*`, Seedmate approves the change as `"CHANGE VERIFIED"`, sending change to a derivation branch the backup descriptor / other cosigner coordinators do not scan.

**Layer below:** `desc_review()` (`SW/src/main.c:6624-6666`) displays threshold, `SORTEDMULTI` vs `MULTI`, checksum status, cosigner fingerprints, and `RECEIVE 0` (`ms_wallet_address(w, 0, 0, ...)`, `main.c:6634`) for manual comparison.

**Follow-through:** `callers: SW/src/descriptor.c:559 (parse_cbor_output) <- SW/src/descriptor.c:622 (desc_parse_cbor) <- SW/src/main.c:6770 (import_descriptor_from_qr) ; consumer: SW/src/main.c:6634, 6672 (desc_review, descriptor_check_and_load -> ms_wallet_script assumes /<0;1>/*)`.

**Why it still lands:** `desc_review()` (`SW/src/main.c:6634`) verifies only `RECEIVE 0` (`chain = 0, index = 0`) and never displays a change address (`chain = 1`). Any `ur:crypto-output` descriptor whose `children` branch matches receive `0/*` but specifies a different change path (e.g., `/<0;2>/*` or receive-only `/0/*`) produces the exact same `RECEIVE 0` address on both sides, passing `desc_review()` while silently diverging on change derivation.

**Consequence trace:** Once stored in `ms_wallet`, `ms_wallet_script()` (`SW/src/main.c:5590`) accepts and verifies change outputs on `/1/*` (`PSBT_OWNER_VERIFIED_MULTI`), signing consensus-valid Bitcoin transactions whose change lands on `/1/*` rather than the descriptor's CBOR `children` path.

**Remediation:** Handle `case 7:` (`children`) explicitly in `cbor_hdkey()` (`SW/src/descriptor.c:518`): parse the `TAG_KEYPATH` (`304`) CBOR structure and accept only an empty `children` path or standard unhardened wildcard paths matching Seedmate's derivation model (`/*`, `/0/*`, or `/<0;1>/*` — rejecting any other child components or hardened child steps with `DESC_ERR_PATH`).

---

## [F-005] Opt-in `STOPWATCH TEST ONLY` displays every raw `TMR1` entropy sample in plaintext hex on screen and skips entropy checks
- **Severity:** Medium
- **Attacker:** physical
- **Impact:** key-exposure
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-07 Zeroization & Secret Exposure / P-03 Fail-Safe Defaults / P-04 Entropy (`FM-T6`, `FM-T10`)
- **Component:** Seed creation (`STOPWATCH` mode, `SW/src/main.c`)
- **Location:** `SW/src/main.c:14217-14248`, `SW/src/main.c:4886-4942`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:14217-14248
            case TMR_INPUT:
                switch (pulsed_bt) {
                    case OK_BT:
                        time_now = TMR1;
                        if (main_pointer == cMAIN_create) {
                            int target = (size_pointer == cSIZE_12) ? 128 : 256;
                            sha256_update(&stopwatch_ctx, (const BYTE *)&time_now, sizeof(time_now));
                            bit_count_dice += 8;
                            last_input_len = 0;
                            if (bit_count_dice >= target) {
                                uint8_t hash[SHA256_BLOCK_SIZE];
                                sha256_final(&stopwatch_ctx, hash);
                                memzero(data_array_256b, sizeof(data_array_256b));
                                (void)memcpy(data_array_256b, hash, (size_t)target / 8u);
                                memzero(hash, sizeof(hash));
                                memzero(&stopwatch_ctx, sizeof(stopwatch_ctx));
                            }
                        } else {
                            ...
                        }
                        draw_hex16(dice_x_pointer, dice_y_pointer, time_now, 1, ST7735_WHITE, ST7735_BLACK, 1);
                        dice_xy_pointer_line_adjust();
                        if (check_dice_count_end()){
```

```c
// SW/src/main.c:4886-4942 (entropy_check_ok — no branch for cSEED_timer)
    if (dice_string != NULL || seed_pointer == cSEED_dice) {
        ...
    } else if (seed_pointer == cSEED_coin) {
        ...
    } else if (seed_pointer == cSEED_cards) {
        ...
    }
    return why == NULL || entropy_warning(why, l1, l2);
```

**Trace / execution path:**
1. Although `stopwatch_enabled` defaults to `false` (`SW/src/settings.h:22`), the feature is compiled into production firmware and toggleable via `SETTINGS > STOPWATCH`.
2. When generating a seed via `STOPWATCH TEST ONLY` (`main_pointer == cMAIN_create`, `seed_pointer == cSEED_timer`), `stopwatch_ctx` is initialized with the fixed domain tag `"SEEDMATE STOPWATCH"` (`SW/src/main.c:13370-13374`).
3. On each of the 16 (12-word) or 32 (24-word) button presses, `TMR_INPUT` reads `time_now = TMR1` (`main.c:14220`), hashes the 16-bit value into `stopwatch_ctx` (`main.c:14227`), and immediately draws the exact 16-bit value in plaintext hexadecimal onto the TFT display (`draw_hex16(...)` at `main.c:14246`). All previous samples remain visible in a grid on screen until the final press transitions away.
4. At completion (`check_dice_count_end()`, `main.c:4434`), `entropy_check_ok(NULL, 0)` is called (`main.c:4886-4942`). Because `entropy_check_ok()` only handles `cSEED_dice`, `cSEED_coin`, and `cSEED_cards`, `why` remains `NULL` and the check returns `true` unconditionally — even if `TMR1` were stuck at a constant value or suffered severe periodicity/clock coupling.

**Root cause:** Raw `TMR1` secret entropy inputs are rendered verbatim onto the TFT display (`FM-T6`), and `cSEED_timer` has no health/variance test in `entropy_check_ok()` (`FM-T10`).

**Exploit scenario:** A user who enables `STOPWATCH` in Settings and generates a wallet while in view of a CCTV camera, bystander, or reflection (even if they shield the device afterward when writing down the mnemonic words) exposes all `N - 1` (or all `N`) 16-bit `TMR1` hex samples on the screen grid. Because the final seed is strictly `SHA-256("SEEDMATE STOPWATCH" || t_0 || ... || t_{N-1})`, capturing `t_0..t_{N-2}` reduces full 128-bit or 256-bit seed recovery to at most `2^16 = 65,536` offline SHA-256 hashes (milliseconds on a laptop). Separately, if `TMR1` fails stuck or exhibits degenerate periodicity, no runtime check detects or warns about zero entropy.

**Layer below:** `SW/src/screens.c:55, 79, 1888-1889` labels the mode `"STOPWATCH TEST ONLY"` and displays `"FOR TESTING ONLY. DO NOT USE FOR REAL FUNDS."` when enabling it in Settings; `stopwatch_enabled` defaults to `false` (`SW/src/settings.h:22`). Neither control prevents visual capture once enabled, nor adds a `TMR1` health check.

**Follow-through:** `callers: SW/src/main.c:14248 (check_dice_count_end -> SW/src/main.c:4434 entropy_check_ok) ; consumer: SW/src/main.c:14234 (data_array_256b -> BIP39 mnemonic & BIP32 master seed)`.

**Consequence trace:** The 16/32 bytes copied from `sha256_final(&stopwatch_ctx, hash)` into `data_array_256b` (`main.c:14232-14234`) directly become the BIP-39 mnemonic entropy. Any observer who reads the on-screen hex values reconstructs the exact mnemonic and all derived private keys. Calibrated to **Medium** (below the `physical` × `key-exposure` High ceiling) because the feature is OFF by default and explicitly marked for testing only.

**Remediation:**
1. Replace `draw_hex16(..., time_now, ...)` at `SW/src/main.c:14246` with a non-secret progress indicator (e.g., `****`, press counter, or progress bar) so raw entropy inputs never appear on screen.
2. Add a `cSEED_timer` branch in `entropy_check_ok()` (`SW/src/main.c:4886-4940`) verifying that `TMR1` samples are not constant, repeated excessively, or tightly clustered (e.g., require non-zero variance / minimum distinct values across the 16/32 samples), or compile `STOPWATCH` out of production release builds (`#if STOPWATCH_TEST_BUILD`).

---

## [F-006] Unblinded `point_multiply()` with secret-indexed table lookup on deterministic ECDSA and unhedged BIP-340 Schnorr signing
- **Severity:** Low
- **Attacker:** lab
- **Impact:** key-exposure
- **Confidence:** Confirmed
- **Status:** code-confirmed
- **Principle:** P-06 Side-Channel Resistance / P-16 Cryptographic Primitives (`FM-A8`)
- **Component:** Elliptic curve scalar multiplication & signing (`SW/src/crypto/ecdsa.c`, `SW/src/psbt_sign.c`)
- **Location:** `SW/src/crypto/ecdsa.c:110-115`, `SW/src/crypto/ecdsa.c:252-274`, `SW/src/psbt_sign.c:616-642`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/crypto/ecdsa.c:110-115
void curve_to_jacobian(const curve_point *p, jacobian_curve_point *jp, const bignum256 *prime) {
  jp->x = p->x;
  jp->y = p->y;
  bn_zero(&jp->z);
  jp->z.val[0] = 1;  // Seedmate: z = 1, upstream draws a random z (blinding, audit C1)
}
```

```c
// SW/src/crypto/ecdsa.c:271-274
    bn_cnegate((sign ^ nsign) & 1, &jres.z, prime);
    point_jacobian_add(&pmult[bits >> 1], &jres, curve);  // Seedmate: direct index, upstream reads all 8 with point_select() (audit C2)
    sign = nsign;
  }
```

```c
// SW/src/psbt_sign.c:616-620, 641
bool psbt_taproot_sign(const uint8_t priv_key[32], const uint8_t pub_key[33], const uint8_t digest[32],
                       uint8_t sig[64], void (*on_verify)(void)) {
    const ecdsa_curve *curve = &secp256k1;
    static const uint8_t zero_aux[32];      // Deterministic nonces (BIP340 allows it)
...
        ok = bip340_sign_even(&d, qx, digest, zero_aux, sig);
```

**Trace / execution path:**
1. Seedmate derives ECDSA signing nonces purely deterministically via RFC 6979 (`SW/src/psbt_sign.c:236-256`) and BIP-340 Schnorr signing nonces with `aux = zero_aux` (`SW/src/psbt_sign.c:619, 641`).
2. Both paths compute `R = k * G` via `scalar_multiply()` -> `point_multiply()` (`SW/src/crypto/ecdsa.c:210-284`).
3. Because Seedmate has no hardware TRNG, two upstream `trezor-crypto` side-channel countermeasures were intentionally removed (documented in `SW/src/crypto/README.md:24`):
   - `curve_to_jacobian()` fixes `jp->z = 1` instead of multiplying projective coordinates by a random scalar `z` (`ecdsa.c:114`).
   - The 4-bit window loop accesses `&pmult[bits >> 1]` directly (`ecdsa.c:252, 272`) instead of scanning all 8 precomputed entries via constant-time `point_select()`.
4. **Physical side-channel characterization on `PIC32MM0256GPM036`:**
   - **Observable channel:** Power consumption (SPA/DPA on VDD / decoupling capacitor) and near-field electromagnetic radiation (EMA) from the MCU package. Note explicitly that `PIC32MM0256GPM036` has **no data cache** and executes SRAM loads in uniform cycles, so `&pmult[bits >> 1]` does **not** create a cache-timing leak; the leakage is power/EM Hamming-weight and address-bus switching correlated with the secret 4-bit window `bits >> 1` and unblinded intermediate coordinates (`z = 1`).
   - **Why it is amplified here:** Purely deterministic RFC 6979 ECDSA and unhedged BIP-340 Schnorr (`aux = 0`) execute the exact same unblinded scalar multiplication whenever the same PSBT/input is signed repeatedly, enabling multi-trace averaging to reduce noise during lab power/EM acquisition.
   - **Realistic measurement path:** Because Seedmate is stateless (no seed stored in flash), an attacker cannot steal an idle device and probe it offline; exploitation requires physical lab-grade power-rail or EM probing equipment positioned while the user actively has their seed loaded and signs transactions (e.g., an instrumented USB power supply or covertly modified hardware/enclosure).

**Root cause:** Absence of projective coordinate blinding (`z = 1`), secret-indexed window table lookup (`&pmult[bits >> 1]`), and unhedged deterministic nonces (`zero_aux`) eliminate power/EM masking during scalar multiplication.

**Exploit scenario:** An adversary with physical lab equipment (e.g., a modified power supply / EM probe during live signing) collects power or EM traces while the victim signs one or more transactions. Unblinded Jacobian arithmetic and secret-dependent `pmult` index transitions leak partial bits of signing nonce `k` (or private key `d` during `hdnode_fill_public_key`); recovering even a few bits of `k` across multiple ECDSA signatures allows lattice-based private key recovery, and repeated identical signings permit trace averaging.

**Remediation:**
1. Restore constant-time `point_select()` across all 8 `pmult[0..7]` entries in `SW/src/crypto/ecdsa.c:252, 272` (zero entropy needed, minimal RAM/cycle cost).
2. Re-enable projective coordinate blinding in `curve_to_jacobian()` (`ecdsa.c:114`) and pass non-zero `aux_rand` into `bip340_sign_even()` (`psbt_sign.c:641`) by deriving per-signature blinding masks from `SHA-256(priv_key || msg || sss_entropy_pool || TMR1 || _CP0_GET_COUNT() || counter++)` (safe even if timers are weak, since RFC 6979 / BIP-340 hedging and projective blinding preserve full security even with predictable auxiliary input!).

---

## [F-007] PSBT ownership classifier short-circuits on first matching-fingerprint entry and skips `kp.key` verification on multisig outputs
- **Severity:** Low
- **Attacker:** remote
- **Impact:** hardening
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-18 Transaction Signing & Display Integrity / P-23 Air-Gap Parsers (`TX-22`, `TX-23`)
- **Component:** PSBT ownership & change classification (`SW/src/main.c`, `SW/src/psbt.c`)
- **Location:** `SW/src/main.c:5596-5634`, `SW/src/psbt.c:568-580`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:5603-5634 (psbt_check_owner)
    for (uint32_t n = 0;
         is_input ? psbt_input_keypath(psbt, index, n, &kp) : psbt_output_keypath(psbt, index, n, &kp);
         n++) {
        if (!any) {
            *shown = kp;
            any = true;
        }
        if (!psbt_fp_is_mine(kp.fingerprint)) { continue; }

        *shown = kp;
        if (psbt_is_bip84_path(&kp)) {
            if (!psbt_bip84_key_matches(&kp, script, script_len)) { return PSBT_OWNER_MISMATCH; }
            return (!is_input && bip84_multisig_mode) ? PSBT_OWNER_OTHER_MODE : PSBT_OWNER_VERIFIED;
        }
        if (psbt_is_multisig_path(&kp)) {
            if (!ms_account_cached) { return PSBT_OWNER_FP_ONLY; }  // Multisig mode not active
            if (ms_wallet_active()) {
                // With the wallet descriptor every cosigner key is checked
                if (!ms_wallet_matches(&kp, script, script_len)) { return PSBT_OWNER_NOT_IN_WALLET; }
                if (!is_input) { return bip84_multisig_mode ? PSBT_OWNER_VERIFIED_MULTI : PSBT_OWNER_OTHER_MODE; }
            } else if (!is_input) {
                return PSBT_OWNER_MULTISIG_CHANGE;              // Needs the wallet descriptor
            }
            return psbt_multisig_key_matches(&kp, script, script_len, witness_script, witness_len) ?
                   PSBT_OWNER_VERIFIED_MULTI : PSBT_OWNER_MISMATCH;
        }
        return PSBT_OWNER_FP_ONLY;
    }
```

**Trace / execution path:**
1. **First-match short-circuit (`TX-22`):** `psbt_check_owner()` iterates `psbt_input_keypath()` / `psbt_output_keypath()` (which scan both `BIP32_DERIVATION` and `TAP_BIP32_DERIVATION` entries in map order, `SW/src/psbt.c:568-580`) and immediately `return`s on the **first** entry whose 4-byte fingerprint matches `psbt_fp_is_mine()`. Any subsequent entries — including a forged keypath entry under our fingerprint, duplicate entries for our fingerprint, or mixed ECDSA + Taproot derivation keys in the same map — are never inspected.
2. **Skipped `kp.key` verification on multisig outputs (`TX-23`):** On multisig outputs (`!is_input`, lines 5619-5627), `psbt_check_owner()` returns `PSBT_OWNER_VERIFIED_MULTI` / `PSBT_OWNER_OTHER_MODE` (when `ms_wallet_active()`) or `PSBT_OWNER_MULTISIG_CHANGE` (when no descriptor is loaded) **before** calling `psbt_multisig_key_matches()` at line 5628. Consequently, the public key `kp.key` supplied inside the output's `PSBT_OUT_BIP32_DERIVATION` entry is never compared against our derived multisig pubkey.

**Root cause:** Early `return` inside the keypath scan loop prevents full-map consistency checks and skips `psbt_multisig_key_matches()` on multisig outputs.

**Exploit scenario:** A malicious coordinator probing or spoofing a PSBT can:
- Prepend a benign-looking decoy `bip32_derivation` entry carrying our master fingerprint on an unsupported path (e.g., `m/0/0`) ahead of a forged `m/84'/0'/0'/1/0` keypath entry; `psbt_check_owner()` returns `PSBT_OWNER_FP_ONLY` instead of `PSBT_OWNER_MISMATCH`, suppressing the red `CHANGE KEY MISMATCH` / `INPUT KEY MISMATCH` refusal.
- Supply forged `kp.key` bytes under our fingerprint in a multisig output map; without a loaded descriptor this yields `PSBT_OWNER_MULTISIG_CHANGE` (warning only, signing allowed) instead of `CHANGE KEY MISMATCH`, and with a loaded descriptor it yields `PSBT_OWNER_VERIFIED_MULTI` without flagging the corrupted PSBT metadata.

**Consequence trace:** Neither sub-defect enables silent theft or misdirection of funds:
- In the decoy-entry case, `PSBT_OWNER_FP_ONLY` is NOT classified as verified change (`SW/src/main.c:7210-7213` counts it in `plan->send` and displays the full destination address on `psbt_confirm_signing()`).
- In the multisig output case with `ms_wallet_active()`, `ms_wallet_matches(&kp, script, script_len)` (`SW/src/main.c:5586-5592, 5623`) independently derives the entire `M-of-N` witness script from the device's registered `ms_wallet` and verifies `out.script` matches it byte-for-byte — so funds still pay the genuine multisig wallet. Without a loaded descriptor, `PSBT_OWNER_MULTISIG_CHANGE` is counted in `plan->send` (`main.c:7207-7209`) with `"CHANGE NOT VERIFIED"` warning.
Because the layer below prevents theft and silent misdirection, the residual impact is attack-detection/refusal suppression (`hardening`, severity **Low**).

**Remediation:**
1. Scan **all** keypath entries in `psbt_check_owner()`: reject (`PSBT_OWNER_MISMATCH`) if more than one entry carries our fingerprint, or if both ECDSA (`BIP32_DERIVATION`) and Taproot (`TAP_BIP32_DERIVATION`) entries appear in the same input/output map, or if a single-sig map contains multiple derivation entries.
2. On multisig outputs (`!is_input`), always verify `kp.key` against our derived key at `(chain, index)` (returning `PSBT_OWNER_MISMATCH` if `kp.key` disagrees) before returning `PSBT_OWNER_VERIFIED_MULTI` or `PSBT_OWNER_MULTISIG_CHANGE`.

---

## [F-008] Duplicate input outpoints not rejected — consensus-invalid PSBT double-counts input value and fee
- **Severity:** Low
- **Attacker:** remote
- **Impact:** hardening
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-23 Air-Gap Parsers / P-18 Display Integrity (`TX-27`)
- **Component:** PSBT parser & totals accounting (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:848-863`, `SW/src/main.c:7060-7152`
- **Distinct from:** `F-003` — `F-003` concerns change-index lookahead computation, whereas `F-008` concerns missing pairwise outpoint uniqueness validation across transaction inputs.
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/psbt.c:848-863
bool psbt_get_totals(const psbt_t *psbt, uint64_t *in_total, uint64_t *out_total) {
    bool ok = true;
    uint64_t sum_in = 0, sum_out = 0;

    for (uint32_t i = 0; i < psbt->input_count; i++) {
        psbt_input_t in;
        if (!psbt_get_input(psbt, i, &in) || !in.has_amount) {
            ok = false;
            continue;
        }
        sum_in += in.amount;
        if (sum_in > PSBT_MAX_MONEY) {
            ok = false;
```

**Trace / execution path:**
1. `psbt_parse()` (`SW/src/psbt.c:366-465`), `psbt_get_totals()` (`psbt.c:848-888`), and `psbt_plan_signing()` (`SW/src/main.c:7060-7152`) never verify that `(in.prev_txid, in.prev_vout)` pairs are unique across `i = 0 .. psbt->input_count - 1`.
2. If a PSBT lists the exact same valid UTXO (`prev_txid`, `prev_vout`, and matching `non_witness_utxo`) in two inputs `i` and `j`, both pass `psbt_prev_tx_matches()` (`main.c:7070`), `psbt_check_owner()`, and `psbt_get_totals()`.
3. `sum_in` counts the UTXO's amount twice, distorting both the displayed fee (`sum_in - sum_out`) and `high_fee` calculation (and allowing outputs exceeding actual unique input value to display a positive fee).

**Root cause:** Missing `O(n^2)` pairwise `(prev_txid, prev_vout)` uniqueness check in PSBT parsing or signing planning.

**Exploit scenario:** A malformed or malicious coordinator supplies a PSBT referencing the same UTXO twice. Seedmate accepts the PSBT, displays a fabricated fee based on the double-counted input sum, and produces signatures for a consensus-invalid transaction.

**Consequence trace:** Bitcoin consensus (`CheckTransaction`) unconditionally rejects any transaction with duplicate input outpoints, and `SIGHASH_ALL` commits to the full `vin` vector (`hashPrevouts` in BIP-143/BIP-341 and all inputs in legacy sighash, `SW/src/psbt_sign.c:72-97, 297-315`). Because the duplicate input cannot be stripped without invalidating the signature, the signed transaction cannot confirm on-chain and cannot result in theft. Residual impact is parser integrity / misleading fee display (`hardening`, severity **Low**).

**Remediation:** In `psbt_plan_signing()` (or `psbt_parse()`), add a pairwise check comparing `(in_i.prev_txid, in_i.prev_vout)` against all prior inputs `0 .. i - 1` (bounded by `PSBT_MAX_INPUTS` / PSBT buffer size, negligible cost on MCU) and refuse with `"DUPLICATE INPUT"` on any match.

---

## [F-009] Script-level timelocks (`OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`) not decoded on P2WSH/P2SH outputs
- **Severity:** Low
- **Attacker:** remote
- **Impact:** misdirect
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-18 Transaction Signing & Display Integrity (`TX-20`)
- **Component:** PSBT output script display (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:895-898`, `SW/src/main.c:6227-6299`
- **Distinct from:** `F-002` — `F-002` covers transaction-level `nLockTime` and input `nSequence` (BIP-68) fields, whereas `F-009` covers script-level `OP_CLTV` (BIP-65) and `OP_CSV` (BIP-112) opcodes inside PSBT-supplied output witness/redeem scripts.
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/psbt.c:895-898 (psbt_parse_multisig — only plain M-of-N OP_CHECKMULTISIG parsed)
bool psbt_parse_multisig(const uint8_t *script, uint32_t script_len, psbt_multisig_t *ms) {
    if (script == NULL || ms == NULL || script_len < 3) { return false; }
    if (script[script_len - 1] != 0xAEu) { return false; }      // OP_CHECKMULTISIG
```

**Trace / execution path:**
1. When a PSBT supplies `PSBT_OUT_WITNESS_SCRIPT` or `PSBT_OUT_REDEEM_SCRIPT` for a P2WSH or P2SH output (`SW/src/psbt.c:557-560`), `psbt_view_output()` (`SW/src/main.c:6227-6299`) calls `psbt_view_multisig()` which only recognizes standard bare `M-of-N OP_CHECKMULTISIG` scripts (`psbt_parse_multisig()`, `psbt.c:895-935`).
2. Any witness/redeem script containing BIP-65 `OP_CHECKLOCKTIMEVERIFY` (`0xB1`) or BIP-112 `OP_CHECKSEQUENCEVERIFY` (`0xB2`) (or Taproot script-tree timelock leaves) is not decoded or flagged; the output is shown solely as an opaque Bech32/Base58 address on `psbt_view_output()` and `psbt_confirm_signing()`.

**Root cause:** Output script inspection supports only plain `M-of-N` multisig scripts and does not scan PSBT-supplied output scripts for `OP_CLTV` (`0xB1`) / `OP_CSV` (`0xB2`) timelock opcodes.

**Exploit scenario:** A coordinator constructs a P2WSH output embedding a long-term `OP_CLTV` or `OP_CSV` timelock in `out.witness_script` (for instance, disguising a time-encumbered script output while displaying an ordinary `bc1q...` address). The device never alerts the user that the supplied output script contains a timelock constraint.

**Consequence trace:** Such an output is **never** blessed as verified change: `psbt_bip84_key_matches()` and `ms_wallet_matches()` reject it, so it is counted in `plan->send` (`SW/src/main.c:7212`) and its full address and amount are displayed on `psbt_confirm_signing()` (`main.c:7270-7295`). Furthermore, an attacker could simply omit `out.witness_script` from the PSBT to hide script contents behind the script hash anyway. Therefore, the gap is limited to not warning when the PSBT *does* disclose a timelocked output script — honestly rated **Low**.

**Remediation:** When `out.witness_script != NULL` or `out.redeem_script != NULL`, scan the script opcodes (skipping pushdata payloads properly) for `OP_CHECKLOCKTIMEVERIFY` (`0xB1`) and `OP_CHECKSEQUENCEVERIFY` (`0xB2`), and surface a yellow `"TIMELOCKED SCRIPT"` warning on `psbt_view_output()` and `psbt_confirm_signing()`.

---

## [F-010] First-error-wins refusal ordering in `psbt_plan_signing()` allows mild input refusals to mask `CHANGE KEY MISMATCH`
- **Severity:** Low
- **Attacker:** remote
- **Impact:** hardening
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-18 Transaction Signing & Display Integrity (`TX-34`)
- **Component:** PSBT signing policy planner (`SW/src/main.c`)
- **Location:** `SW/src/main.c:7136-7181`, `SW/src/main.c:7197-7200`, `SW/src/main.c:7225-7234`
- **Distinct from:** `F-003` — `F-003` concerns change-index lookahead computation, whereas `F-010` concerns refusal precedence between input-loop compatibility errors and output-loop cryptographic forgery errors.
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:7136-7149 (early returns during input loop)
        } else if (in.has_sighash && in.sighash != PSBT_SIGHASH_ALL &&
                   !(kp.key_len == 32 && in.sighash == PSBT_SIGHASH_DEFAULT)) {
            plan->refuse = "SIGHASH NOT ALL";
            return;
        } else if (single_legacy() && !amount_verified) {
            plan->refuse = "LEGACY NEEDS PREV TX";
            return;
        } else if (psbt_input_field_count(psbt, i) >= PSBT_MAP_MAX_ENTRIES) {
            plan->refuse = "INPUT HAS 64 FIELDS";
            return;
        }
```

```c
// SW/src/main.c:7197-7200, 7225-7234 (output check + intentionally deferred PREV TX refusal)
        if (owner == PSBT_OWNER_MISMATCH) {
            plan->refuse = "CHANGE KEY MISMATCH";
            return;
        }
...
    // ... After the outputs, so a wrong change key is named first.
    if (plan->amounts_unverified && !prevtx_optional) {
        plan->refuse = "PREVIOUS TX MISSING";
        return;
    }
```

**Trace / execution path:**
1. The firmware already recognizes refusal precedence at `SW/src/main.c:7225-7234`, deliberately deferring `"PREVIOUS TX MISSING"` past the output loop *"so a wrong change key is named first"*.
2. However, earlier refusals inside the input loop (`"SIGHASH NOT ALL"`, `"LEGACY NEEDS PREV TX"`, `"INPUT HAS 64 FIELDS"`, and `"SWITCH TO ACCOUNT N"` / `"SWITCH TO SINGLE/MULTI SIG"` / `"NOTHING TO SIGN"` at `main.c:7136-7181`) immediately `return` before the output loop (`main.c:7186-7220`) ever runs.
3. A PSBT containing both a benign-looking configuration/compatibility mismatch (e.g., an input on Account 1 or missing legacy prev-tx) and a maliciously forged change keypath (`PSBT_OWNER_MISMATCH`) displays only the mild input message (even offering a one-click `"SWITCH TO ACCOUNT ..."` prompt!) rather than immediately alerting the user to active host-wallet compromise (`"CHANGE KEY MISMATCH"`).

**Root cause:** Input-loop compatibility refusals return early instead of recording a deferred refusal priority table where cryptographic forgery refusals (`PREV TX MISMATCH`, `INPUT KEY MISMATCH`, `CHANGE KEY MISMATCH`) always outrank compatibility/config refusals.

**Exploit scenario:** A compromised coordinator probing a victim's Seedmate pairs a forged change output with an Account/Mode/SIGHASH/64-field trigger. Instead of tipping off the user that their host wallet is actively tampering with change keys, Seedmate shows a benign compatibility refusal.

**Consequence trace:** The transaction is still unconditionally refused and never signed (`plan->refuse != NULL`). Residual impact is loss of timely compromise attribution (`hardening`, severity **Low**).

**Remediation:** Record the highest-priority refusal across both loops rather than returning early on compatibility errors, ensuring cryptographic attack indicators (`PREV TX MISMATCH`, `INPUT KEY MISMATCH`, `CHANGE KEY MISMATCH`) always take precedence over compatibility/config refusals (`SWITCH TO ...`, `NOTHING TO SIGN`, `LEGACY NEEDS PREV TX`, `INPUT HAS 64 FIELDS`, `SIGHASH NOT ALL`).

---

## [F-011] `RANDOM WORD PICK` and `MIX ENTROPY` (Seed XOR) omit human-entropy warning and identical-input XOR cancellation guard
- **Severity:** Low
- **Attacker:** user-error
- **Impact:** key-exposure
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-04 Entropy / P-03 Fail-Safe Defaults (`FM-T4`, `FM-T10`)
- **Component:** Seed creation (`RANDOM WORD PICK`) & Seed XOR (`MIX ENTROPY`) (`SW/src/main.c`)
- **Location:** `SW/src/main.c:4633-4654`, `SW/src/main.c:14503-14580`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:4633-4654
static void xor_combine(BYTE *data, const BYTE *a, const BYTE *b, const BYTE *c, int len) {
    for (int i = 0; i < len; i++) { data[i] ^= a[i] ^ b[i] ^ c[i]; }
}

static int multi_input_store(int source, uint8_t **shares_input, uint8_t *share_indices,
                             uint8_t *sss_result, size_t len) {
    int n = multi_input_count();
    if (n > 0 && size_pointer != multi_input_size) { return MULTI_WRONG_SIZE; }
    if (n == 0) { multi_input_size = size_pointer; }
    if (n < (int)sizeof(multi_sources)) { multi_sources[n] = (uint8_t)source; }

    if (main_pointer == cMAIN_XOR) {
        if (xor_merge_words_available <= xor_pointer) {
            BYTE *slot = (xor_merge_words_available == 0) ? xor_merge_word1 :
                         (xor_merge_words_available == 1) ? xor_merge_word2 : xor_merge_word3;
            (void)memcpy(slot, data_array_256b, 32);
            xor_merge_words_available++;
            return MULTI_MORE;
        }
        xor_combine(data_array_256b, xor_merge_word1, xor_merge_word2, xor_merge_word3, 16 + size_pointer * 16);
        return MULTI_DONE;
    }
```

```c
// SW/src/main.c:14503, 14576-14580 (cSEED_word skips entropy_check_ok)
                                write_11bit_value(data_array_256b, word_number,  find_word_index(found));
...
                                    if (main_pointer == cMAIN_create) {
                                        print_checksum_screen();
                                        estado = SHOW_CHECKSUM_DETAILS;
                                        break;
                                    }
```

**Trace / execution path:**
1. **`RANDOM WORD PICK` (`cSEED_word`):** Selecting `CREATE > RANDOM WORD PICK` (`SW/src/main.c:13399-13407`) enters word selection directly with no warning screen cautioning that words must be drawn physically at random (unlike `POKER CARDS`, which shows `card_intro()` at `SW/src/main.c:12478-12490`). Only a brief menu help subtitle (`"DRAW WORDS ONE BY ONE"`, `SW/src/screens.c:78`) hints at external draws. At completion (`main.c:14507-14580`), `entropy_check_ok()` is never invoked, so even 11 identical words (e.g., `"abandon"` × 11) proceed directly to `SHOW_CHECKSUM_DETAILS` with zero warning.
2. **`MIX ENTROPY` / Seed XOR (`cMAIN_XOR`):** In `multi_input_store()` (`SW/src/main.c:4644-4654`), when combining 2, 3, or 4 seeds via `xor_combine()`, the code never checks whether two entered seeds are identical (or whether the XOR output is all-zero). If a user accidentally scans the same SeedQR twice in 2-of-2 XOR (or duplicates a pair in 4-of-4 XOR), `S ^ S = 0x00...00` silently produces the well-known all-zero mnemonic (`"abandon abandon ... about"` / `"abandon ... art"`), or cancels two of three inputs in 3-of-3 XOR (`S1 ^ S1 ^ S2 = S2`).

**Root cause:** Missing pre-entry warning + degenerate-input check on `cSEED_word`, and missing duplicate-input / zero-result guard in `multi_input_store()` for `cMAIN_XOR`.

**Exploit scenario:** A user mistakenly treats `RANDOM WORD PICK` as a "pick your own favorite words" brainwallet creator (yielding low-entropy crackable seeds), or accidentally double-scans the same SeedQR during 2-seed XOR (or 2-input `MIX ENTROPY`), generating the publicly swept all-zero `"abandon ... about"` seed with zero warning from the device.

**Consequence trace:** Both paths immediately derive valid BIP-39 mnemonics and active Bitcoin addresses from low-entropy or all-zero `data_array_256b` entropy. Because no external attacker forces these choices (`Attacker: user-error`), severity is capped at **Low**.

**Remediation:**
1. Display an explicit warning screen before `cSEED_word` entry (analogous to `card_intro()`) stating `"DRAW WORDS PHYSICALLY — NEVER PICK FROM MEMORY"`, and warn if all entered words are identical or have very low distinct count (e.g., `< 6` distinct words for 12 words).
2. In `multi_input_store()` (`SW/src/main.c:4644-4654`), reject duplicate XOR inputs (comparing the new `data_array_256b` against previously stored `xor_merge_word1..3` over `16 + size_pointer * 16` bytes) with `"DUPLICATE SEED"`, and also check that the final `xor_combine()` output is not all-zero.

---

## [F-012] Minor zeroization and entropy-pool hygiene gaps (`kef_new_iv`, `triple_search`, SHA local schedules, `gcm_end`)
- **Severity:** Info
- **Attacker:** physical
- **Impact:** hardening
- **Confidence:** Confirmed
- **Status:** code-confirmed
- **Principle:** P-07 Zeroization & Secret Lifetimes / P-05 Entropy Mixing Hygiene (`FM-A11`)
- **Component:** KEF IV generation, Triple Mnemonic search, SHA/GCM internals (`SW/src/main.c`, `SW/src/sha256.c`, `SW/src/sha512.c`, `SW/src/crypto/aes/aesgcm.c`)
- **Location:** `SW/src/main.c:12283-12295`, `SW/src/main.c:4683-4748`, `SW/src/sha256.c:46`, `SW/src/sha512.c:94`, `SW/src/crypto/aes/aesgcm.c:463`
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:12283-12295 (kef_new_iv — no memzero of digest/ctx, no pool ratchet/wipe)
static void kef_new_iv(uint8_t iv[KEF_IV_LEN]) {
    static uint32_t counter = 0;
    uint32_t mixed[3] = {TMR1, _CP0_GET_COUNT(), counter++};
    uint8_t digest[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, sss_entropy_pool, sizeof(sss_entropy_pool));
    sha256_update(&ctx, (const BYTE *)mixed, sizeof(mixed));
    sha256_update(&ctx, (const BYTE *)"KEF IV", 6);
    sha256_final(&ctx, digest);
    (void)memcpy(iv, digest, KEF_IV_LEN);
}
```

```c
// SW/src/main.c:4685-4722 (triple_search — stack buffers unzeroed on return)
    BYTE hash12_first[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    ...
        BYTE hash24[SHA256_BLOCK_SIZE];
    ...
        BYTE second_half_entropy[16] = {0};
    ...
        BYTE hash12_second[SHA256_BLOCK_SIZE];
```

**Trace / execution path:**
1. **`kef_new_iv()` (`SW/src/main.c:12283-12295`):** Hashes `sss_entropy_pool` (which accumulates keypress timing) into the cleartext KEF IV without calling `memzero(digest, sizeof(digest))`, `memzero(&ctx, sizeof(ctx))`, or wiping/ratcheting `sss_entropy_pool` afterward — inconsistent with `vault_new_id()` (`SW/src/main.c:11925-11927`) and `expand_sss_coefficients()` (`SW/src/main.c:863-864`), both of which explicitly wipe `sss_entropy_pool` and local hash contexts so public outputs cannot share pool state with later secret uses.
2. **`triple_search()` (`SW/src/main.c:4683-4748`):** Leaves `second_half_entropy[16]`, `hash12_first[32]`, `hash24[32]`, `hash12_second[32]`, and `ctx` on the stack on return (retained until the next `stack_wipe()` at `transition_to_main()`).
3. **SHA message schedules (`SW/src/sha256.c:46`, `SW/src/sha512.c:94`):** Local `m[64]` and `W[16]` arrays in `sha256_transform()` / `sha512_transform()` are not cleared before returning, leaving expanded hash blocks on the stack between `stack_wipe()` calls.
4. **`gcm_end()` (`SW/src/crypto/aes/aesgcm.c:463`):** Uses plain `memset(ctx, 0, sizeof(gcm_ctx))`, which `-flto -Os` can elide. Currently **mitigated in-tree** because every caller (`SW/src/vault.c:110, 128` and `SW/src/kef.c:193, 242`) immediately follows `gcm_end(&ctx)` with `memzero(&ctx, sizeof(ctx))`; changing `aesgcm.c:463` to `memzero()` prevents regression for future callers.

**Root cause:** Localized omissions of `memzero()` on intermediate stack buffers and missing `sss_entropy_pool` ratcheting in `kef_new_iv()`.

**Exploit scenario:** No direct remote exploit exists; `transition_to_main()` calls `stack_wipe()` (`SW/src/main.c:4565`) when unloading a seed, clearing dead stack frames. However, during an active session (before returning to main menu) or if a future caller invokes `gcm_end()` without manual `memzero()`, residual intermediate key/seed-derived bytes persist longer than necessary in SRAM.

**Remediation:**
1. In `kef_new_iv()` (`SW/src/main.c:12294`), ratchet or wipe `sss_entropy_pool` (e.g., `memzero(sss_entropy_pool, sizeof(sss_entropy_pool))` or overwrite with `SHA-256(digest || "RATCHET")`) and call `memzero(digest, sizeof(digest))` and `memzero(&ctx, sizeof(ctx))`.
2. Add `memzero()` for `second_half_entropy`, `hash12_first`, `hash24`, `hash12_second`, and `ctx` at the end of `triple_search()` (`SW/src/main.c:4747`), and wipe `m`/`W` in `sha256_transform()`/`sha512_transform()` (or ensure `stack_wipe()` runs immediately after `triple_search()`).
3. Replace `memset(ctx, 0, sizeof(gcm_ctx))` with `memzero(ctx, sizeof(gcm_ctx))` in `SW/src/crypto/aes/aesgcm.c:463`.

---

## [F-013] Non-security-blocking PSBT hardening gaps: unverified `PSBT_GLOBAL_XPUB` cross-check and absent sub-dust output warning
- **Severity:** Info
- **Attacker:** remote
- **Impact:** hardening
- **Confidence:** Confirmed
- **Status:** consequence-traced
- **Principle:** P-23 Air-Gap Parsers / P-18 Display Integrity (`TX-24`, `TX-29`)
- **Component:** PSBT details & output accounting (`SW/src/psbt.c`, `SW/src/main.c`)
- **Location:** `SW/src/psbt.c:582-587`, `SW/src/main.c:6152-6163`, `SW/src/main.c:7214-7220`
- **Distinct from:** `F-003` — `F-003` concerns change-index lookahead computation, whereas `F-013` covers unverified `PSBT_GLOBAL_XPUB` cross-checks and missing sub-dust output warnings.
- **Affected versions:** Current `v2.0rc1` (`8d42fe8244549b52b36f417d2826838f134df6bc`).

**Evidence** (verbatim quote of the code read):
```c
// SW/src/main.c:6153-6163
    uint32_t xpubs = 0;
    bool my_xpub = false;
    while (psbt_global_xpub(psbt, xpubs, &kp)) {
        if (psbt_fp_is_mine(kp.fingerprint)) { my_xpub = true; }
        xpubs++;
    }
    if (xpubs > 0) {
        (void)fmt(line, "XPUBS: %u", (uint32_t)xpubs);
        if (!psbt_inspect_only) { (void)strcat(line, my_xpub ? " (MINE IN)" : " (NOT MINE)"); }
        text_at(5, 75, line, (my_xpub || psbt_inspect_only) ? ST7735_WHITE : ST7735_YELLOW);
    }
```

```c
// SW/src/main.c:7214-7220
        psbt_script_type_t out_type = psbt_script_type(out.script, out.script_len);
        if (out.amount > 0 && out_type == PSBT_SCRIPT_OP_RETURN) {
            plan->burns = true;
        }
        if (out_type == PSBT_SCRIPT_UNKNOWN) { plan->nonstandard = true; }
```

**Trace / execution path:**
1. **`PSBT_GLOBAL_XPUB` consistency (`TX-24`):** `psbt_view_details()` (`SW/src/main.c:6153-6163`) counts global xpubs and checks only whether any matches `psbt_fp_is_mine()`, displaying `"XPUBS: N (MINE IN)"` without validating the xpub's key/chain code against our derived account xpub or cross-checking global xpubs against per-input/output `bip32_derivation` entries.
2. **Sub-dust output check (`TX-29`):** `psbt_plan_signing()` (`SW/src/main.c:7214-7220`) flags non-zero `OP_RETURN` burns (`plan->burns`) and unknown scripts (`plan->nonstandard`), and `psbt_get_fee()` rejects negative fees (`sum_out > sum_in`), but no warning is raised for sub-dust non-`OP_RETURN` outputs (e.g., `< 546` sats for P2PKH/P2SH, `< 330` sats for P2WSH/P2TR, `< 294` sats for P2WPKH), which standard Bitcoin Core nodes refuse to relay.

**Root cause:** `PSBT_GLOBAL_XPUB` is treated as informational metadata only, and `psbt_plan_signing()` omits script-type dust thresholds.

**Exploit scenario:** A malformed coordinator can display `"(MINE IN)"` on `DETAILS` using a spoofed global xpub carrying our 4-byte fingerprint (without affecting any ownership or signing decision), or construct a PSBT with a 1-sat non-`OP_RETURN` output that gets rejected by standard mempool relay policy after signing.

**Consequence trace:** `PSBT_GLOBAL_XPUB` is never trusted for input/output ownership or change verification (those always derive directly from the device's own `bip84_account_node` / `ms_wallet`), and exact output amounts in satoshis are shown on `psbt_confirm_signing()`. Neither issue can cause theft or misdirection; both are **Info** hardening notes.

**Remediation:**
1. If a `PSBT_GLOBAL_XPUB` carries our fingerprint, verify its serialized public key and chain code match our derived account key before displaying `"(MINE IN)"`.
2. Add a yellow `"DUST OUTPUT"` warning in `psbt_plan_signing()` for non-`OP_RETURN` outputs below standard relay dust limits (`294` sats P2WPKH, `330` sats P2TR/P2WSH, `546` sats P2PKH/P2SH).
