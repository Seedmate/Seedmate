# Transaction Semantics (binding & coverage): Seedmate Lynx (v2.0rc1)
- Commit: 8d42fe8244549b52b36f417d2826838f134df6bc  Date: 2026-12-19  Origin: https://github.com/Seedmate/Seedmate.git  Module: A

## Applicability
| TX id | Applies | Basis | Evidence |
|---|---|---|---|
| TX-01 | yes | psbt-parser-present | SW/src/main.c:5458-5494, 5596-5634 |
| TX-02 | yes | op-return-present | SW/src/psbt.c:865-876, 899, SW/src/main.c:7212-7217 |
| TX-03 | yes | segwit-v0-present | SW/src/psbt.c:499-518, SW/src/main.c:7070-7077, 7231-7234 |
| TX-04 | yes | single-and-multisig-present | SW/src/main.c:5613-5630, 7060-7220 |
| TX-05 | yes | multisig-descriptor-present | SW/src/main.c:6770-6845, 5528-5592 |
| TX-06 | yes | bip32-path-validation-present | SW/src/main.c:5406-5431 |
| TX-07 | yes | ecdsa-sighash-present | SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431 |
| TX-08 | yes | sighash-parsing-present | SW/src/psbt.c:457-460, SW/src/main.c:7136-7139 |
| TX-09 | yes | taproot-p2tr-present | SW/src/main.c:5470-5494, SW/src/psbt_sign.c:540-622 |
| TX-10 | yes | trusted-display-address-render | SW/src/main.c:6271-6273, 7276-7295 |
| TX-11 | yes | segwit-v0-and-v1-bech32-present | SW/src/psbt.c:915-923, SW/src/crypto/segwit_addr.c:177-189 |
| TX-12 | no | absent (PSBT v0 only; v2 rejected at parse) | SW/src/psbt.c:392 (`PSBT_ERR_UNSUPPORTED`); tokens[TX_MODIFIABLE, inputs_modifiable] — 0 hits |
| TX-13 | yes | multisig-descriptor-present | SW/src/descriptor.c:243-265, 545-591, 648-680 |
| TX-14 | yes | mainnet-and-testnet-present | SW/src/main.c:6947-6968, 7035-7043, 5412, 5426 |
| TX-15 | yes | fee-display-present | SW/src/psbt.c:883-888, SW/src/main.c:7235-7236, 7324-7339 |
| TX-16 | yes | psbt-map-parser-present | SW/src/psbt.c:441-476, 543-564, SW/src/main.c:5610-5633 |
| TX-17 | yes | change-index-lookahead-present | SW/src/main.c:7058, 7100-7103, 7201-7206 |
| TX-18 | yes | hd-path-prefix-check-present | SW/src/main.c:5406-5461 |
| TX-19 | yes | nlocktime-and-nsequence-present | SW/src/psbt.c:428, 837-846, SW/src/main.c:6143-6150, 6174-6225, 7247-7403 |
| TX-20 | yes | p2wsh-and-p2sh-outputs-present | SW/src/psbt.c:895-897; tokens[CHECKLOCKTIME, CHECKSEQUENCE, 0xb1, 0xb2, CLTV, CSV] — 0 hits |
| TX-21 | yes | change-ownership-check-present | SW/src/main.c:5470-5592, 5596-5634 |
| TX-22 | yes | input-output-keypath-iteration | SW/src/psbt.c:570-580, SW/src/main.c:5596-5634 |
| TX-23 | yes | fingerprint-and-key-check-present | SW/src/main.c:5596-5634 |
| TX-24 | yes | global-xpub-and-keypaths-present | SW/src/psbt.c:582-587, SW/src/main.c:6155, 6959 |
| TX-25 | yes | psbt-input-utxo-check-present | SW/src/psbt.c:499-523, 852-857, SW/src/main.c:7044-7052 |
| TX-26 | yes | dual-utxo-and-prevtx-hash-present | SW/src/psbt.c:499-511, SW/src/psbt_sign.c:209-225, SW/src/main.c:7070-7073, 7140-7144 |
| TX-27 | yes | psbt-container-parser-present | SW/src/psbt.c:366-465, 520, 852-880 |
| TX-28 | yes | output-script-classification-present | SW/src/psbt.c:890-901, SW/src/main.c:7212-7218, 7354 |
| TX-29 | yes | fee-and-total-accounting-present | SW/src/psbt.c:848-888, SW/src/main.c:7201-7236; tokens[dust, DUST] — 0 hits |
| TX-30 | yes | psbt-version-check-present | SW/src/psbt.c:172-193, 392, 406-411 |
| TX-31 | yes | input-ownership-check-present | SW/src/main.c:5470-5519, 5596-5634, 7079-7095 |
| TX-32 | yes | derivation-depth-check-present | SW/src/main.c:5408, 5422, 5631 |
| TX-33 | yes | segwit-v0-and-max-index-lookahead | SW/src/main.c:7058, 7100-7103, 7201-7206, 7231 |
| TX-34 | yes | multi-stage-refusal-plan | SW/src/main.c:7022-7239 |
| TX-35 | yes | multisig-descriptor-import-present | SW/src/descriptor.c:243-260, 518-520, 545, SW/src/main.c:5623, 6770-6845, 7092 |
| TX-36 | yes | ownership-and-script-parsing-present | SW/src/main.c:5596-5678, SW/src/psbt.c:890-901 |

## Decision inventory
| # | Decision | Site file:line | Subject | Reference | Ref provenance | Promotion | Domain | Verdict |
|---|---|---|---|---|---|---|---|---|
| D-01 | single-sig change/input ownership | SW/src/main.c:5613-5617, 5470-5494 | output/input scriptPubKey + `kp.key` | rebuilt scriptPubKey from `bip84_receive/change_node_cache` | V-DERIVED | derivation-recompute | partial (first matching-FP keypath only) | CLEAN (TX-01/21/31) / DEFECT (TX-22) |
| D-02 | active multisig change/input ownership | SW/src/main.c:5621-5629, 5588-5592 | output/input scriptPubKey (+ `kp.key` inputs only) | rebuilt witness script from registered `ms_wallet` | V-DEVICE / V-DERIVED | registered-policy-match | partial (omits `kp.key` check on outputs; stops at first FP) | CLEAN (TX-05/21) / DEFECT (TX-22/23) |
| D-03 | unloaded multisig output classification | SW/src/main.c:5625-5626, 7207-7209 | output claiming active multisig path | `ms_account_cached` + `kp.fingerprint` | V-PSBT | none (`PSBT_OWNER_MULTISIG_CHANGE` counted as send, not verified change) | partial (skips `kp.key` mismatch check) | DEFECT (TX-23: mild warning vs refusal) |
| D-04 | output total & fee accounting | SW/src/psbt.c:848-888 | `sum_in`, `sum_out`, `fee` | all input/output amounts (`<= PSBT_MAX_MONEY`) | V-PSBT promoted by `psbt_prev_tx_matches` | hash-binding (default) / none (if `prevtx_optional`) | total over outputs; lacks duplicate-outpoint & dust checks | CLEAN (TX-02/15/25/26) / DEFECT (TX-27/29) |
| D-05 | high change index warning | SW/src/main.c:7058, 7100-7103, 7201-7206 | output address index `kp[4]` or `kp[5]` | `max_index + PSBT_CHANGE_LOOKAHEAD` (`+100`) | V-PSBT (max across all `mine` inputs) | hash-binding (default) / none (if `prevtx_optional`) | partial (mixes receive+change branches; trusts witness-only when `prevtx_optional`) | DEFECT (TX-17, TX-33) |
| D-06 | network / coin-type gate | SW/src/main.c:7035-7043, 5412, 5426 | all input/output/global keypaths | `bip84_testnet` / `coin_type()` | V-DEVICE | registered-policy-match | total | CLEAN (TX-14) |
| D-07 | sighash gate | SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431 | `in.sighash` | `PSBT_SIGHASH_ALL` / `PSBT_SIGHASH_DEFAULT` | V-DEVICE | none (constant whitelist) | total over signed inputs | CLEAN (TX-07, TX-08) |
| D-08 | multisig descriptor registration | SW/src/main.c:6770-6845, SW/src/descriptor.c:578-591 | imported descriptor `w` | `ms_account_node` pubkey + chain_code + `desc_review` | V-DERIVED / V-USER | derivation-recompute + user-confirmation | partial (UR CBOR skips `children` key 7) | CLEAN (TX-05/13) / DEFECT (TX-35) |
| D-09 | timelock / RBF review display | SW/src/psbt.c:837-846, SW/src/main.c:6143-6150, 7247-7403 | `psbt->locktime`, `in.sequence`, output scripts | raw `locktime` / `< 0xFFFFFFFE` | V-PSBT | none (omitted from mandatory path; BIP-68 collapsed into RBF; no CLTV/CSV decode) | partial (omits mandatory confirm, finality gate, BIP-68, CLTV/CSV) | DEFECT (TX-19, TX-20) |
| D-10 | refusal precedence ordering | SW/src/main.c:7044-7234 | first error encountered in `psbt_plan_signing` | fixed loop order (inputs before outputs) | V-DEVICE | none | partial (early input refusals mask output `CHANGE KEY MISMATCH`) | DEFECT (TX-34) |

## Entry detail

### Entry TX-01 — change-path binding
- verdict: CLEAN
- decision_site: SW/src/main.c:5613-5625
- subject: output scriptPubKey
- reference: device-derived scriptPubKey from `bip84_receive_node_cache`/`bip84_change_node_cache` (single-sig) or registered `ms_wallet` (multisig) gated on `psbt_is_bip84_path()` / `psbt_is_multisig_path()`
- reference_provenance: V-DERIVED
- promotion: derivation-recompute
- promotion_site: SW/src/main.c:5458-5494, 5588-5592
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5406-5431, 5458-5494, 5588-5592
- residual_gap_excluded: §8 residual gaps (deriving at arbitrary PSBT path; `[-2] == 1` only; slicing last two elements) are excluded because `psbt_bip84_path()` (`main.c:5408-5415`) and `psbt_multisig_path()` (`main.c:5422-5430`) require exact depth 5/6, active `purpose'`, active `coin_type'`, exact `account == bip84_account_index` (`main.c:5460, 5498`), `chain <= 1`, and non-hardened `index`, then derive directly from device-held `bip84_receive/change_node_cache` or `ms_wallet`.
- attacker_capability: coordinator holding account xpub can only supply paths inside the active account's `/{0,1}/index` subtree; any other depth, account, coin_type, script purpose, or branch > 1 returns `PSBT_OWNER_FP_ONLY` (counted as external send)
- failure_direction: fail-closed (non-matching paths are counted in `plan->send` and displayed in full)
- false_positive_guard: signer enforces exact device-held wallet policy prefix
- severity_floor: High
- lead: none

```c SW/src/main.c:5458-5461
static bool psbt_is_bip84_path(const psbt_keypath_t *kp) {
    uint32_t account;
    return psbt_bip84_path(kp, &account) && account == bip84_account_index && !psbt_other_single_script(kp);
}
```

### Entry TX-02 — output accounting completeness (OP_RETURN)
- verdict: CLEAN
- decision_site: SW/src/psbt.c:865-876, SW/src/main.c:7201-7218
- subject: all transaction outputs including `OP_RETURN`
- reference: `sum_out` over `0..psbt->output_count-1` and `plan->send + plan->change`
- reference_provenance: V-DERIVED
- promotion: none (locally summed over signed unsigned tx outputs)
- promotion_site: SW/src/psbt.c:865-888
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/psbt.c:865-888, SW/src/main.c:7201-7217, 7353
- residual_gap_excluded: §8 residual gap (`if OP_RETURN:` exiting accounting) is excluded because `psbt_get_totals()` loops unconditionally over every output `0..output_count-1` summing `out.amount` into `sum_out` without branching on script type, and `psbt_plan_signing()` adds OP_RETURN value into `plan->send` (`main.c:7212`) while separately setting `plan->burns = true` (`main.c:7215`, displayed as `"BURNS BTC"` at `main.c:7353`).
- attacker_capability: coordinator cannot hide burned BTC in an OP_RETURN output; amount enters both `sum_out`/`fee` and `plan->send`, plus triggers `"BURNS BTC"` warning
- failure_direction: safe (full accounting + explicit burn warning)
- false_positive_guard: value-bearing OP_RETURN is both accounted and explicitly warned
- severity_floor: Medium
- lead: none

```c SW/src/main.c:7210-7218
        } else {
            if (owner == PSBT_OWNER_OTHER_MODE) { plan->other_mode_out = true; }
            plan->send += out.amount;
        }
        psbt_script_type_t out_type = psbt_script_type(out.script, out.script_len);
        if (out.amount > 0 && out_type == PSBT_SCRIPT_OP_RETURN) {
            plan->burns = true;
        }
        if (out_type == PSBT_SCRIPT_UNKNOWN) { plan->nonstandard = true; }
```

### Entry TX-03 — hash-bind segwit input amounts to previous transaction
- verdict: CLEAN
- decision_site: SW/src/main.c:7070-7077, 7231-7234
- subject: SegWit v0 input spent amount
- reference: `prev_tx` output amount hash-bound to `in.prev_txid` via `psbt_prev_tx_matches()`
- reference_provenance: V-PSBT
- promotion: hash-binding
- promotion_site: SW/src/psbt_sign.c:209-225, SW/src/main.c:7070-7077, 7231-7234
- domain: total (all non-taproot inputs under default `prevtx_optional == false`)
- domain_escapes: opt-in setting `SETTINGS > SIGN WITHOUT PREV TX` (`prevtx_optional == true`, OFF by default at `SW/src/main.c:154`, yellow warning `"AMOUNTS NOT VERIFIED"` at `main.c:7350`; recorded under contested choice `TX-Q5`, and its gap-limit interaction under `TX-33`)
- positive_evidence: SW/src/psbt_sign.c:209-225, SW/src/main.c:154, 7070-7077, 7231-7234
- residual_gap_excluded: §8 residual gap (trusting `witness_utxo` presence) is excluded under default configuration because `amount_verified = in.has_amount && !in.amount_from_witness` (`main.c:7076`) requires `in.prev_tx` to double-SHA256 hash to `in.prev_txid` (`main.c:7070`) and refuses `"PREVIOUS TX MISSING"` at `main.c:7231-7234`.
- attacker_capability: under factory default (`prevtx_optional == false`), coordinator cannot spoof SegWit v0 input amounts without breaking SHA-256 preimage resistance; Taproot inputs commit all input amounts/scripts under BIP-341 (`main.c:7184`)
- failure_direction: fail-closed by default (opt-in setting displays `"AMOUNTS NOT VERIFIED"`)
- false_positive_guard: opt-in `SIGN WITHOUT PREV TX` is a documented contested UX choice (`TX-Q5`), OFF by default
- severity_floor: High
- lead: none

```c SW/src/main.c:7070-7077
        if (in.prev_tx != NULL && (in.utxo_conflict || !psbt_prev_tx_matches(&in))) {
            plan->refuse = "PREV TX MISMATCH";
            return;
        }
        // Verified only when the amount was read from that previous tx: with an
        // output index past its outputs, the amount comes from WITNESS_UTXO (audit R1)
        bool amount_verified = in.has_amount && !in.amount_from_witness;
        if (!amount_verified) { plan->amounts_unverified = true; }      // Cleared below for taproot
```

### Entry TX-04 — input-type consistency before labelling change
- verdict: CLEAN
- decision_site: SW/src/main.c:5613-5630, 7060-7220
- subject: change output classification in presence of foreign or mixed-script inputs
- reference: active device wallet configuration (`bip84_multisig_mode`, `bip84_script`, `bip84_account_index`, loaded `ms_wallet`)
- reference_provenance: V-DEVICE
- promotion: registered-policy-match
- promotion_site: SW/src/main.c:5528-5532, 5613-5625
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5613-5630, 7070-7077, 7201-7213, 7341
- residual_gap_excluded: §8 residual gap (comparing change quorum against inputs where one injected foreign input widens accepted change) is excluded because Seedmate never derives its change policy from the PSBT's inputs; change is verified exclusively against the active device mode/script/account (and explicitly loaded `ms_wallet`), cross-mode outputs return `PSBT_OWNER_OTHER_MODE` (counted as `send` + warned), and all inputs require hash-bound `prev_tx` by default (`main.c:7070, 7231`).
- attacker_capability: injecting a foreign input cannot alter the device's active wallet policy or cause a malicious output to be accepted as change
- failure_direction: fail-closed (cross-mode outputs counted as send; foreign inputs counted in `"SIGN X OF Y INPUTS"`)
- false_positive_guard: policy is device-anchored rather than input-inferred
- severity_floor: High
- lead: none

```c SW/src/main.c:5613-5627
        if (psbt_is_bip84_path(&kp)) {
            if (!psbt_bip84_key_matches(&kp, script, script_len)) { return PSBT_OWNER_MISMATCH; }
            // Our single sig key is not change of a multisig wallet: the coins
            // would leave the shared wallet for this seed alone (audit S3)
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
```

### Entry TX-05 — bind multisig descriptor to device's own key
- verdict: CLEAN
- decision_site: SW/src/main.c:6795-6805, 6830-6836
- subject: imported multisig descriptor `w`
- reference: `ms_account_node.public_key` and `ms_account_node.chain_code` derived from loaded seed
- reference_provenance: V-DERIVED
- promotion: derivation-recompute
- promotion_site: SW/src/main.c:2267-2286, 6797-6799, 5528-5532
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:6795-6804, 6831-6836, 5528-5532, 5588-5592
- residual_gap_excluded: §8 residual gap (checking key only at spend time, leaving receive/change unbound) is excluded because `descriptor_check()` proves our full 33-byte `public_key` AND 32-byte `chain_code` are in `w->keys[]` at import time (`main.c:6797-6798`), requires user review (`desc_review()`, `main.c:6804`), binds `ms_wallet` to `bip84_seed_tag` and `bip84_account_index` (`main.c:6835-6836`), and both receive address display (`ms_wallet_address`) and change verification (`ms_wallet_matches`) derive strictly from `ms_wallet`.
- attacker_capability: coordinator cannot register a descriptor lacking our actual derived account xpub; without a loaded descriptor, multisig change is never marked verified (`PSBT_OWNER_MULTISIG_CHANGE`, counted as send)
- failure_direction: fail-closed (`"MY KEY IS NOT IN IT"` / `"MY KEY DOES NOT MATCH"`)
- false_positive_guard: descriptor registration requires exact pubkey + chaincode match
- severity_floor: Critical
- lead: none

```c SW/src/main.c:6796-6804
        for (int i = 0; i < w->key_count; i++) {
            if (memcmp(w->keys[i].public_key, ms_account_node.public_key, 33) == 0 &&
                memcmp(w->keys[i].chain_code, ms_account_node.chain_code, 32) == 0) {
                mine = i;
            } else if (desc_key_fingerprint(&w->keys[i]) == bip84_master_fingerprint) {
                mine_fp = i;
            }
        }
        if (mine >= 0) { return desc_review(w, mine, ok_label); }
```

### Entry TX-06 — constrain derivation path structure
- verdict: CLEAN
- decision_site: SW/src/main.c:5406-5431
- subject: PSBT input/output derivation path `kp->path`
- reference: fixed BIP-44/49/84/86 (depth 5) and BIP-48 (depth 6) structure with `chain <= 1` and `index < 0x80000000`
- reference_provenance: V-DEVICE
- promotion: none (structural schema invariant)
- promotion_site: SW/src/main.c:5408-5430
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5406-5431, 5458-5461, 5496-5499
- residual_gap_excluded: §8 residual gaps (6-level spliced path `m/44'/0'/0'/127/1/0`; non-standard branch `m/44'/0'/0'/127/0`) are excluded because `kp->path_len != 5` (single-sig) or `kp->path_len != 6` (multisig) and `chain > 1` are unconditionally rejected (`return false` -> `PSBT_OWNER_FP_ONLY` -> counted as external send).
- attacker_capability: coordinator cannot splice extra levels, use branch >= 2, or use a hardened address index
- failure_direction: fail-closed
- false_positive_guard: exact structural check on every element
- severity_floor: High
- lead: none

```c SW/src/main.c:5406-5416
static bool psbt_bip84_path(const psbt_keypath_t *kp, uint32_t *account) {
    *account = 0;
    if (kp->path == NULL || kp->path_len != 5) { return false; }
    *account = psbt_path_element(kp, 2) & ~PSBT_HARDENED;
    uint32_t purpose = psbt_path_element(kp, 0) & ~PSBT_HARDENED;
    return (psbt_path_element(kp, 0) & PSBT_HARDENED) && (purpose == 84 || purpose == 49 || purpose == 86 || purpose == 44) &&
           psbt_path_element(kp, 1) == (coin_type() | PSBT_HARDENED) &&
           (psbt_path_element(kp, 2) & PSBT_HARDENED) &&
           psbt_path_element(kp, 3) <= 1 &&
           psbt_path_element(kp, 4) < PSBT_HARDENED;
}
```

### Entry TX-07 — SIGHASH_SINGLE index overflow
- verdict: CLEAN
- decision_site: SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431
- subject: input `sighash_type`
- reference: `PSBT_SIGHASH_ALL` (and `PSBT_SIGHASH_DEFAULT` on Taproot)
- reference_provenance: V-DEVICE
- promotion: none (constant whitelist)
- promotion_site: SW/src/psbt_sign.c:73, 156, 431
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431
- residual_gap_excluded: n/a — no §8 row; `SIGHASH_SINGLE` is unconditionally refused both at planning and signing layers
- attacker_capability: coordinator cannot request `SIGHASH_SINGLE`
- failure_direction: fail-closed (`"SIGHASH NOT ALL"`)
- false_positive_guard: `SIGHASH_ALL`-only signer
- severity_floor: High
- lead: none

```c SW/src/main.c:7136-7139
        } else if (in.has_sighash && in.sighash != PSBT_SIGHASH_ALL &&
                   !(kp.key_len == 32 && in.sighash == PSBT_SIGHASH_DEFAULT)) {
            plan->refuse = "SIGHASH NOT ALL";
            return;
```

### Entry TX-08 — non-default sighash flags
- verdict: CLEAN
- decision_site: SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431
- subject: input `sighash_type`
- reference: `PSBT_SIGHASH_ALL` / `PSBT_SIGHASH_DEFAULT`
- reference_provenance: V-DEVICE
- promotion: none (constant whitelist)
- promotion_site: SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431
- residual_gap_excluded: §8 residual gap (signing arbitrary `sighash_type`) is excluded because every non-`ALL` (and non-`DEFAULT` on Taproot) flag is refused at both planning and sighash computation.
- attacker_capability: coordinator cannot induce signing with `NONE`, `SINGLE`, or `ANYONECANPAY`
- failure_direction: fail-closed (`"SIGHASH NOT ALL"`)
- false_positive_guard: §12 explicitly exempts `SIGHASH_ALL`-only signers (policy preference noted under `TX-Q2`)
- severity_floor: High
- lead: none

```c SW/src/psbt_sign.c:71-75
    if (sighash_type != PSBT_SIGHASH_ALL) {
        return false;
    }
```

### Entry TX-09 — taproot change output key recomputation
- verdict: CLEAN
- decision_site: SW/src/main.c:5470-5494
- subject: P2TR output scriptPubKey `[2..33]`
- reference: BIP-86 key-path-only tweaked output key computed by `psbt_taproot_output_key()` from device-derived `node.public_key`
- reference_provenance: V-DERIVED
- promotion: derivation-recompute
- promotion_site: SW/src/main.c:5477-5491
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5468-5494
- residual_gap_excluded: §8 residual gap (recomputing output key from PSBT-supplied `PSBT_OUT_TAP_INTERNAL_KEY`) is excluded because `psbt_bip84_key_matches()` ignores `TAP_INTERNAL_KEY` and `TAP_MERKLE_ROOT`, enforces `kp->leaf_count == 0` (`main.c:5472`), re-derives `node.public_key` from device cache (`main.c:5477-5481`), computes the BIP-86 empty-tree tweaked output key (`main.c:5486`), and compares all 32 bytes against `&script[2]` (any hidden script tree causes mismatch -> `CHANGE KEY MISMATCH`).
- attacker_capability: coordinator cannot inject a hidden taproot script tree or foreign internal key into a verified change output
- failure_direction: fail-closed (`"CHANGE KEY MISMATCH"`)
- false_positive_guard: BIP-86 key-path-only check refuses any tweaked script-tree change
- severity_floor: Critical
- lead: none

```c SW/src/main.c:5470-5491
static bool psbt_bip84_key_matches(const psbt_keypath_t *kp, const uint8_t *script, uint32_t script_len) {
    bool nested = single_nested(), taproot = single_taproot(), legacy = single_legacy();
    if (kp->key_len != (taproot ? 32u : 33u) || (taproot && kp->leaf_count != 0) ||
        psbt_script_type(script, script_len) !=
            (nested ? PSBT_SCRIPT_P2SH : taproot ? PSBT_SCRIPT_P2TR : legacy ? PSBT_SCRIPT_P2PKH :
             PSBT_SCRIPT_P2WPKH)) { return false; }

    HDNode node = (psbt_path_element(kp, 3) == 0) ? bip84_receive_node_cache : bip84_change_node_cache;
    bool match = hdnode_private_ckd(&node, psbt_path_element(kp, 4)) != 0;
    if (match) {
        hdnode_fill_public_key(&node);
        match = memcmp(taproot ? &node.public_key[1] : node.public_key, kp->key, kp->key_len) == 0;
    }
    if (match) {
        uint8_t hash[32];               // At offset 2 in every script, 3 in P2PKH
        if (taproot) {
            match = psbt_taproot_output_key(node.public_key, hash) && memcmp(hash, &script[2], 32) == 0;
        } else {
            single_script_hash(node.public_key, nested, hash);
            match = memcmp(hash, &script[legacy ? 3 : 2], 20) == 0;
        }
    }
```

### Entry TX-10 — address display completeness
- verdict: CLEAN
- decision_site: SW/src/main.c:6271-6273, 6329, 7276-7295
- subject: destination addresses rendered on TFT
- reference: complete address encoded from signed output `scriptPubKey`
- reference_provenance: V-DERIVED
- promotion: user-confirmation
- promotion_site: SW/src/main.c:6329, 7276-7295
- domain: total (every unverified destination must be visited before `SIGN` appears at `main.c:6329`)
- domain_escapes: none found
- positive_evidence: SW/src/main.c:6271-6273, 6329, 7276-7295
- residual_gap_excluded: §8 residual gap (abbreviated prefix/suffix address) is excluded because both `psbt_view_output()` and single-destination `psbt_confirm_signing()` render the entire address character-for-character (grouped in 4s up to 60 chars, 3 full lines for 62-char addresses) with no ellipsis, and `psbt_viewer()` gates `SIGN` until every non-verified output page has been viewed.
- attacker_capability: address grinding cannot spoof hidden middle characters because no characters are elided
- failure_direction: safe (full address rendered)
- false_positive_guard: complete character-by-character display on trusted TFT
- severity_floor: Medium
- lead: none

```c SW/src/main.c:7278-7295
        if (is_addr && n <= 60) {                   // Groups of 4, up to 3 lines
            for (size_t i = 0; i < n; i += 20) {
                size_t k = 0;
                for (size_t j = i; j < n && j < i + 20; j++) {
                    if (j > i && (j - i) % 4 == 0) { line[k++] = ' '; }
                    line[k++] = addr[j];
                }
                line[k] = '\0';
                text_at(5, y, line, ST7735_WHITE);
                y += 9;
            }
        } else if (!is_addr) {
            text_at(5, y, addr, psbt_no_address_color(&out));
            y += 9;
        } else {                                    // 62 characters: 3 plain lines
            draw_bip84_wrapped_text(addr, 5, y, PSBT_VIEW_LINE_CHARS - 1, 3);
            y += 9 * (int)((n + PSBT_VIEW_LINE_CHARS - 2) / (PSBT_VIEW_LINE_CHARS - 1));
        }
```

### Entry TX-11 — bech32 vs bech32m witness version encoding
- verdict: CLEAN
- decision_site: SW/src/psbt.c:915-923, SW/src/crypto/segwit_addr.c:177-189
- subject: witness v0 (`OP_0`) and v1 (`OP_1`) address encoding
- reference: BIP-350 rule (`witver == 0 -> BECH32`, `witver > 0 -> BECH32M`)
- reference_provenance: V-DEVICE (catalogue-only spec conformance)
- promotion: none
- promotion_site: SW/src/crypto/segwit_addr.c:180-188
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/psbt.c:921-922, SW/src/crypto/segwit_addr.c:180-188
- residual_gap_excluded: n/a — no §8 row
- attacker_capability: n/a (spec conformance)
- failure_direction: safe
- false_positive_guard: standard Pieter Wuille reference implementation
- severity_floor: Medium
- lead: none

```c SW/src/crypto/segwit_addr.c:180-188
    bech32_encoding enc = BECH32_ENCODING_BECH32;
    if (witver > 16) return 0;
    if (witver == 0 && witprog_len != 20 && witprog_len != 32) return 0;
    if (witprog_len < 2 || witprog_len > 40) return 0;
    if (witver > 0) enc = BECH32_ENCODING_BECH32M;
    data[0] = witver;
    convert_bits(data + 1, &datalen, 5, witprog, witprog_len, 8, 1);
    ++datalen;
    return bech32_encode(output, hrp, data, datalen, enc);
```

### Entry TX-13 — multisig threshold, cosigner set, ordering and duplicates
- verdict: CLEAN
- decision_site: SW/src/descriptor.c:262, 567, 578-591, 648-680
- subject: imported multisig policy (`threshold`, `keys[]`, `sorted`)
- reference: `1 <= m <= key_count`, pairwise distinct 33-byte `public_key`s, uniform network, `desc_review()` display
- reference_provenance: V-DEVICE / V-USER
- promotion: user-confirmation
- promotion_site: SW/src/main.c:6804
- domain: total
- domain_escapes: none found (note: UR CBOR `children` path skipping and `multi()` acceptance are evaluated under `TX-35`)
- positive_evidence: SW/src/descriptor.c:262, 567, 578-591, SW/src/main.c:6804
- residual_gap_excluded: n/a — no §8 row; duplicates rejected at `descriptor.c:586` (`DESC_ERR_DUPLICATE`), `m == 0 || m > key_count` rejected at `descriptor.c:262, 567`, and BIP-67 sorting is governed by `w->sorted`
- attacker_capability: coordinator cannot smuggle duplicate cosigner keys or invalid thresholds `m = 0` / `m > n`
- failure_direction: fail-closed (`"DUPLICATE KEY"`, `"BAD M-OF-N"`)
- false_positive_guard: `sortedmulti` lexicographical sorting is BIP-67 compliant
- severity_floor: High
- lead: none

```c SW/src/descriptor.c:578-590
static desc_result_t desc_finish(desc_result_t r, desc_wallet_t *out) {
    out->testnet = out->keys[0].testnet;
    for (uint8_t i = 0; r == DESC_OK && i < out->key_count; i++) {
        if (out->keys[i].testnet != out->testnet) { r = DESC_ERR_NETWORK; }
        // Longer than the array: it would be cut here, and the vault would not
        // load it back (audit IND-M9)
        if (out->keys[i].origin_len > DESC_ORIGIN_MAX) { r = DESC_ERR_ORIGIN; }
        for (uint8_t j = i + 1; j < out->key_count; j++) {
            if (memcmp(out->keys[i].public_key, out->keys[j].public_key, 33) == 0) { r = DESC_ERR_DUPLICATE; }
        }
    }
    if (r != DESC_OK) { (void)memset(out, 0, sizeof(*out)); }
    return r;
}
```

### Entry TX-14 — network / coin-type binding
- verdict: CLEAN
- decision_site: SW/src/main.c:7035-7043, 5412, 5426
- subject: PSBT keypaths and displayed address HRP/version bytes
- reference: active device network `bip84_testnet` (`coin_type()` 0 vs 1)
- reference_provenance: V-DEVICE
- promotion: registered-policy-match
- promotion_site: SW/src/main.c:6947-6963, 7035-7043
- domain: total (inputs, outputs, and global xpubs)
- domain_escapes: none found
- positive_evidence: SW/src/main.c:6947-6963, 7035-7043, 5412, 5426
- residual_gap_excluded: n/a — no §8 row; both cross-network and mixed-network PSBTs are refused (`SWITCH TO MAINNET`/`SWITCH TO TESTNET`), and signing derives keys strictly under `coin_type() | 0x80000000`
- attacker_capability: coordinator cannot trick a testnet-configured device into signing with a mainnet `m/*/0'/*` key
- failure_direction: fail-closed
- false_positive_guard: mainnet and testnet key spaces are strictly segregated
- severity_floor: Medium
- lead: none

```c SW/src/main.c:7035-7043
    if (psbt_has_coin(psbt, bip84_testnet ? 0 : 1)) {
        plan->refuse = bip84_testnet ? "SWITCH TO MAINNET" : "SWITCH TO TESTNET";
        // A switch helps only if no key path is of this network too, and not
        // while a multisig descriptor sets the network (as in CONFIG)
        if (!psbt_has_coin(psbt, bip84_testnet ? 1 : 0) && !(bip84_multisig_mode && ms_wallet_loaded)) {
            plan->switch_kind = PSBT_SWITCH_NETWORK;
        }
        return;
    }
```

### Entry TX-15 — on-device fee display (absolute and rate)
- verdict: CLEAN
- decision_site: SW/src/psbt.c:883-888, SW/src/main.c:7324-7339
- subject: displayed fee and fee rate
- reference: `sum_in - sum_out` computed on-device from validated amounts + estimated vbytes
- reference_provenance: V-DERIVED
- promotion: hash-binding (for `sum_in` under default `prevtx_optional == false`)
- promotion_site: SW/src/psbt.c:883-888, SW/src/main.c:7070, 7231, 7324-7339
- domain: total
- domain_escapes: none found (note duplicate-outpoint input inflation is tracked under `TX-27`)
- positive_evidence: SW/src/psbt.c:883-888, SW/src/main.c:7235-7236, 7324-7339
- residual_gap_excluded: §8 residual gap (sanity-checking fee magnitude alone) is excluded because amounts are hash-bound by default (`TX-03`), fee is computed on-device as `sum_in - sum_out`, both absolute amount (with explicit `SAT`/`BTC` unit) and `sat/vB` rate are rendered, and `HIGH FEE` warns whenever fee >= 10% of inputs or exceeds threshold of sent amount.
- attacker_capability: coordinator cannot supply a fake fee number
- failure_direction: safe
- false_positive_guard: integer-only BTC/sat formatting (`psbt_format_btc`, `psbt.c:929-954`)
- severity_floor: Medium
- lead: none

```c SW/src/main.c:7324-7339
    (void)strcpy(line, "FEE ");
    psbt_format_amount(plan->fee, &line[4]);
    bool has_rate = psbt_fee_rate_text(psbt, plan->fee, rate);
    if (has_rate && !plan->high_fee && strlen(line) + 1 + strlen(rate) <= PSBT_VIEW_LINE_CHARS - 1) {
        (void)strcat(line, " ");
        (void)strcat(line, rate);
        has_rate = false;
    }
    text_at(5, y, line, ST7735_YELLOW);
    y += 9;
    if (has_rate || plan->high_fee) {           // The warning shares the line of the rate
        (void)strcpy(line, has_rate ? rate : "");
        if (plan->high_fee) { (void)strcat(line, has_rate ? " HIGH FEE" : "HIGH FEE"); }
        text_at(5, y, line, ST7735_YELLOW);
        y += 9;
    }
```

### Entry TX-16 — treat unsolicited / unknown request metadata as untrusted
- verdict: CLEAN
- decision_site: SW/src/psbt.c:441-476, 543-564, SW/src/main.c:5610-5633
- subject: unknown/proprietary PSBT keys and `bip32_derivation` / `global_xpub` maps
- reference: `bip84_master_fingerprint` + key/script rebuild (unknown fields skipped)
- reference_provenance: V-DEVICE / V-DERIVED
- promotion: derivation-recompute
- promotion_site: SW/src/main.c:5470-5519, 5588-5592, 5610-5633
- domain: total
- domain_escapes: none found (note partial-sig check at `main.c:7133` runs only after `mine == true`, which is proven from script+key rebuild, excluding §8's annotation-keyed partial-sig bypass)
- positive_evidence: SW/src/psbt.c:441-476, SW/src/main.c:5610-5633
- residual_gap_excluded: §8 residual gaps (trusting `bip32_derivation`/`global_xpub` without rebuild; annotation-only partial-sig check) are excluded because unknown/proprietary keys are ignored by `psbt_get_input`/`psbt_get_output`, `global_xpub` never grants ownership, and `PSBT_OWNER_VERIFIED`/`VERIFIED_MULTI` require full script rebuild from device-derived keys (with `TX-22`/`TX-23` edge cases tracked in their own entries).
- attacker_capability: unknown/proprietary PSBT fields cannot feed any ownership or authorization gate
- failure_direction: safe
- false_positive_guard: unknown keys are safely ignored without influencing decisions
- severity_floor: High
- lead: none

```c SW/src/main.c:5610-5618
        if (!psbt_fp_is_mine(kp.fingerprint)) { continue; }

        *shown = kp;
        if (psbt_is_bip84_path(&kp)) {
            if (!psbt_bip84_key_matches(&kp, script, script_len)) { return PSBT_OWNER_MISMATCH; }
            // Our single sig key is not change of a multisig wallet: the coins
            // would leave the shared wallet for this seed alone (audit S3)
            return (!is_input && bip84_multisig_mode) ? PSBT_OWNER_OTHER_MODE : PSBT_OWNER_VERIFIED;
        }
```

### Entry TX-17 — gap-limit reachability across branches
- verdict: DEFECT
- decision_site: SW/src/main.c:7058, 7100-7103, 7201-7206
- subject: verified change output address index (`kp[4]` single-sig, `kp[5]` multisig)
- reference: `max_index + PSBT_CHANGE_LOOKAHEAD` (`+100`), where `max_index` is the max index across **both** receive (`chain 0`) and change (`chain 1`) inputs
- reference_provenance: V-PSBT (promoted by hash-binding only under default `prevtx_optional == false`)
- promotion: hash-binding (inputs only, not per-branch)
- promotion_site: SW/src/main.c:7100-7103
- domain: partial (does not separate receive branch `chain 0` from change branch `chain 1`; also sets `high_change_index` warning rather than refusal — `TX-Q1`)
- domain_escapes: a wallet with receive branch ahead of change branch (e.g., spending receive index 150 while change is at index 5) stretches `max_index` to 150, allowing change at index 250 with NO `"HIGH CHANGE INDEX"` warning — 245 indices beyond used change (exceeding standard BIP-44 gap limit of 20 by >12x)
- positive_evidence: none found (for per-branch gap isolation)
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator holds account xpub (baseline) — on any real wallet whose receive index exceeds its change index, coordinator can place change up to `max_receive_index + 100` silently with no warning, making change invisible to standard 20-gap wallet recovery
- failure_direction: under-warns — suppresses `"HIGH CHANGE INDEX"` warning on unreachable change indices when receive index > change index (and silently permits up to index 100 even when all inputs are at index 0)
- false_positive_guard: signer is explicitly enforcing a change lookahead (`PSBT_CHANGE_LOOKAHEAD = 100`), and `TX_SEMANTICS.md §10 TX-17` specifically names cross-branch `change_behind_receive` measurement as a confirmed TX-17 defect
- severity_floor: Medium
- lead: TXL-01

```c SW/src/main.c:7100-7103
        if (mine) {
            uint32_t index = psbt_path_element(&kp, multi_path ? 5 : 4);
            if (index > max_index) { max_index = index; }
        }
```

```c SW/src/main.c:7201-7207
        if (owner == PSBT_OWNER_VERIFIED) {
            plan->change += out.amount;
            if (psbt_path_element(&kp, 4) > max_index + PSBT_CHANGE_LOOKAHEAD) { plan->high_change_index = true; }
        } else if (owner == PSBT_OWNER_VERIFIED_MULTI) {
            plan->change += out.amount;             // Every cosigner key checked
            if (psbt_path_element(&kp, 5) > max_index + PSBT_CHANGE_LOOKAHEAD) { plan->high_change_index = true; }
        } else if (owner == PSBT_OWNER_MULTISIG_CHANGE) {
```

### Entry TX-18 — enforce hardened, in-scope derivation prefixes
- verdict: CLEAN
- decision_site: SW/src/main.c:5406-5461, 5496-5499
- subject: input and output derivation prefix
- reference: hardened `purpose'`, `coin_type'`, `account'` (and `script'` for BIP-48) matching active `bip84_account_index`, `bip84_script`, `bip84_testnet`
- reference_provenance: V-DEVICE
- promotion: registered-policy-match
- promotion_site: SW/src/main.c:5411-5413, 5425-5428, 5460, 5498
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5406-5461, 5496-5499
- residual_gap_excluded: n/a — no §8 row; non-hardened prefix elements or out-of-scope accounts/purposes are rejected (`PSBT_OWNER_FP_ONLY` -> never signed, never change)
- attacker_capability: coordinator cannot trigger cross-account or non-hardened prefix derivation
- failure_direction: fail-closed
- false_positive_guard: standard BIP-44/49/84/86/48 hardened prefix enforcement
- severity_floor: Medium
- lead: none

```c SW/src/main.c:5420-5431
static bool psbt_multisig_path(const psbt_keypath_t *kp, uint32_t *account) {
    *account = 0;
    if (kp->path == NULL || kp->path_len != 6) { return false; }
    *account = psbt_path_element(kp, 2) & ~PSBT_HARDENED;
    return
           psbt_path_element(kp, 0) == (48 | PSBT_HARDENED) &&
           psbt_path_element(kp, 1) == (coin_type() | PSBT_HARDENED) &&
           (psbt_path_element(kp, 2) & PSBT_HARDENED) &&
           (psbt_path_element(kp, 3) == (2 | PSBT_HARDENED) || psbt_path_element(kp, 3) == (1 | PSBT_HARDENED)) &&
           psbt_path_element(kp, 4) <= 1 &&
           psbt_path_element(kp, 5) < PSBT_HARDENED;
}
```

### Entry TX-19 — surface transaction-level time-deferral (`nLockTime` / BIP-68 `nSequence`)
- verdict: DEFECT
- decision_site: SW/src/psbt.c:837-846, SW/src/main.c:6143-6150, 6174-6225, 6302-6351, 7247-7403
- subject: transaction `nLockTime` (`psbt->locktime`) and per-input `nSequence` (`in.sequence`)
- reference: `PSBT_SEQUENCE_RBF_LIMIT` (`0xFFFFFFFE`) only; no finality check (`0xFFFFFFFF`), no Unix timestamp vs block height interpretation, no BIP-68 relative timelock check, and neither field appears on mandatory signing screens
- reference_provenance: V-PSBT
- promotion: none (omitted from mandatory review and confirmation screens)
- promotion_site: none found
- domain: partial (optional `DETAILS` page shows raw `locktime` integer and collapses all `sequence < 0xFFFFFFFE` into `"RBF"`; mandatory `FLOW -> DEST -> SIGN TRANSACTION?` path never displays either)
- domain_escapes: (1) far-future `nLockTime` (height or Unix timestamp, e.g., year 2035) is completely invisible on the mandatory signing flow; (2) BIP-68 relative timelocks (`tx_version >= 2`, bit 31 clear, low 16 bits non-zero, up to ~1 year in blocks or ~388 days in 512-second increments) are never decoded or shown — `psbt_view_input()` omits `in.sequence`, and `psbt_signals_rbf()` collapses them into `"RBF"` on the optional `DETAILS` page; (3) `DETAILS` page shows non-zero `nLockTime` without checking whether all inputs have `nSequence == 0xFFFFFFFF` (inert locktime)
- positive_evidence: none found
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator constructs the unsigned tx (baseline) — can set an arbitrary far-future `nLockTime` (height or timestamp) or BIP-68 relative `nSequence` lock while the mandatory review and confirmation screens look identical to an immediately confirmable spend
- failure_direction: under-warns — transaction-level confirmation deferral (including >1 year via `nLockTime` or ~1 year via BIP-68) is hidden on the mandatory signing path and mislabelled as `"RBF"` on the optional Details page
- false_positive_guard: ordinary anti-fee-sniping `nLockTime` and `0xFFFFFFFD` RBF are not the defect; omitting far-future `nLockTime` and collapsing BIP-68 relative locks into `"RBF"` across the mandatory signing flow is
- severity_floor: Medium (High where deferral exceeds a year)
- lead: TXL-02

```c SW/src/psbt.c:837-846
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

```c SW/src/main.c:6143-6150
    (void)strcpy(line, "LOCKTIME: ");
    fast_itoa(psbt->locktime, &line[10]);
    text_at(5, 34, line, ST7735_WHITE);

    if (psbt_signals_rbf(psbt)) {
        text_at(5, 44, "RBF: YES (REPLACEABLE)", ST7735_YELLOW);
    } else {
        text_at(5, 44, "RBF: NO", ST7735_WHITE);
    }
```

### Entry TX-20 — surface script-level timelocks (CLTV / CSV)
- verdict: DEFECT
- decision_site: SW/src/psbt.c:890-923, SW/src/main.c:6227-6299, 7276-7295
- subject: P2WSH / P2SH outputs carrying BIP-65 `OP_CHECKLOCKTIMEVERIFY` (`0xB1`) or BIP-112 `OP_CHECKSEQUENCEVERIFY` (`0xB2`) in `out.witness_script` / `out.redeem_script`
- reference: none — output scripts are rendered solely as opaque addresses (`bc1q...` / `3...`) with no opcode inspection
- reference_provenance: V-PSBT
- promotion: none
- promotion_site: none found
- domain: partial (standard address rendering only; script-level timelock opcodes are never decoded even when `out.witness_script` or `out.redeem_script` is present in the PSBT)
- domain_escapes: any P2WSH/P2SH output whose witness/redeem script embeds `OP_CLTV` or `OP_CSV` is displayed as an ordinary opaque address; note Seedmate never classifies such an output as verified change (`psbt_bip84_key_matches` / `ms_wallet_matches` require exact standard/multisig script equality), so it is always counted in `plan->send` and displayed as an external destination
- positive_evidence: none found (`tokens[CHECKLOCKTIME, CHECKSEQUENCE, 0xb1, 0xb2, CLTV, CSV] — 0 hits` in `SW/src/`)
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator supplying a P2WSH/P2SH payment (with `witness_script`/`redeem_script` attached, or opaque) can pay to a CLTV/CSV-locked script without the device decoding or warning about the consensus timelock; however, the output is never blessed as verified change and its full address is shown
- failure_direction: under-warns — fails to decode and surface script-level CLTV/CSV locks when `witness_script`/`redeem_script` is present
- false_positive_guard: external P2WSH/P2SH outputs without witness/redeem script are inherently opaque to any air-gapped signer; when `out.witness_script`/`out.redeem_script` IS present in the PSBT, the signer could decode and warn on CLTV/CSV but does not
- severity_floor: High (calibrated in Phase 3 by reachability: never blessed as change, full address verified by user)
- lead: TXL-03

```c SW/src/psbt.c:895-898
    if (len == 23 && s[0] == 0xA9 && s[1] == 0x14 && s[22] == 0x87) { return PSBT_SCRIPT_P2SH; }
    if (len == 22 && s[0] == 0x00 && s[1] == 0x14) { return PSBT_SCRIPT_P2WPKH; }
    if (len == 34 && s[0] == 0x00 && s[1] == 0x20) { return PSBT_SCRIPT_P2WSH; }
    if (len == 34 && s[0] == 0x51 && s[1] == 0x20) { return PSBT_SCRIPT_P2TR; }
```

### Entry TX-21 — prove change ownership by rebuilding from device-derived keys
- verdict: CLEAN
- decision_site: SW/src/main.c:5470-5494, 5588-5592, 5613-5630
- subject: output `scriptPubKey` claimed as change/self-transfer
- reference: rebuilt scriptPubKey from device-derived single-sig key or registered `ms_wallet` cosigner xpubs
- reference_provenance: V-DERIVED
- promotion: derivation-recompute + registered-policy-match
- promotion_site: SW/src/main.c:5485-5491, 5588-5592
- domain: total (every output labelled `PSBT_OWNER_VERIFIED` or `PSBT_OWNER_VERIFIED_MULTI`)
- domain_escapes: none for outputs marked verified change (unloaded multisig outputs return `PSBT_OWNER_MULTISIG_CHANGE` and are counted as `plan->send` + warned; decoy/forged-key edge cases are tracked under `TX-22` and `TX-23`)
- positive_evidence: SW/src/main.c:5470-5494, 5588-5592, 5613-5627, 7197-7213
- residual_gap_excluded: §8 residual gaps (annotation-only single-sig check; policy-shape-only multisig check) are excluded because single-sig rebuilds the exact `scriptPubKey` hash from device-derived `node.public_key` (`main.c:5485-5490`) and active multisig rebuilds the exact witness script from `ms_wallet` (which already proved our `ms_account_node` is inside it at `main.c:6797`) and checks `ms_script_matches()` against `out.script` (`main.c:5591`).
- attacker_capability: coordinator cannot make a repointed attacker `scriptPubKey` receive `PSBT_OWNER_VERIFIED` or `PSBT_OWNER_VERIFIED_MULTI`
- failure_direction: fail-closed (repointed single-sig -> `"CHANGE KEY MISMATCH"`; repointed active multisig -> `PSBT_OWNER_NOT_IN_WALLET`, counted as `plan->send`)
- false_positive_guard: honest external multisig outputs with our key in another quorum are shown as external send (`PSBT_OWNER_NOT_IN_WALLET`), not verified change
- severity_floor: Critical
- lead: none

```c SW/src/main.c:5588-5592
static bool ms_wallet_matches(const psbt_keypath_t *kp, const uint8_t *script, uint32_t script_len) {
    uint8_t ws[3 + 34 * DESC_MAX_KEYS];
    uint32_t len = ms_wallet_script(&ms_wallet, psbt_path_element(kp, 4), psbt_path_element(kp, 5), ws);
    return len > 0 && ms_script_matches(script, script_len, ws, len, ms_wallet.nested);
}
```

### Entry TX-22 — reconcile derivation annotations (surplus, decoy, mixed maps)
- verdict: DEFECT
- decision_site: SW/src/main.c:5596-5634, SW/src/psbt.c:570-580
- subject: all `PSBT_*_BIP32_DERIVATION` and `PSBT_*_TAP_BIP32_DERIVATION` entries in an input or output scope
- reference: first entry matching `psbt_fp_is_mine()` only
- reference_provenance: V-PSBT
- promotion: none (remaining entries after first match are never inspected; mixed ECDSA+Taproot maps are not forbidden; surplus entry count is never bounded by script capacity)
- promotion_site: none found
- domain: partial (loop exits on first entry matching `psbt_fp_is_mine()`)
- domain_escapes: (1) decoy entry carrying our master fingerprint on a non-standard path (e.g., `m/0'/0'`) placed ahead of a forged entry causes `psbt_check_owner()` to return `PSBT_OWNER_FP_ONLY` immediately (`main.c:5631`), suppressing `CHANGE KEY MISMATCH` / `INPUT KEY MISMATCH` refusal; (2) surplus/forged entry placed after a legitimate entry is never checked; (3) simultaneous ECDSA (`0x06`/`0x02`) and Taproot (`0x16`/`0x07`) derivation maps in the same input/output scope are silently accepted by `map_find_keypath()` (`psbt.c:572, 579`)
- positive_evidence: none found
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator holds account xpub and master fingerprint (baseline) — can insert arbitrary decoy/surplus/mixed derivation entries into any input or output map of the PSBT
- failure_direction: under-warns — suppresses `"CHANGE KEY MISMATCH"` / `"INPUT KEY MISMATCH"` attack refusals via decoy ordering and ignores surplus/mixed derivation annotations (note: decoy cannot cause a foreign `scriptPubKey` to be labelled verified change, because `PSBT_OWNER_FP_ONLY` counts as `plan->send`)
- false_positive_guard: BIP-371 permits multiple entries only when justified by a Taproot script tree, which Seedmate does not support (`leaf_count != 0` rejected at `main.c:5472`)
- severity_floor: Medium
- lead: TXL-04

```c SW/src/main.c:5603-5632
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
            ...
        }
        if (psbt_is_multisig_path(&kp)) {
            ...
        }
        return PSBT_OWNER_FP_ONLY;
    }
```

### Entry TX-23 — re-derive every claim naming our fingerprint and compare key material
- verdict: DEFECT
- decision_site: SW/src/main.c:5619-5630
- subject: multisig output `kp.key` claiming `psbt_fp_is_mine(kp.fingerprint)` on active multisig path
- reference: `ms_wallet_matches(&kp, script, script_len)` (when active) or `kp.fingerprint` + path only (when inactive) — neither compares `kp.key` against our derived key for `!is_input`
- reference_provenance: V-DEVICE (when `ms_wallet_active()`) / V-PSBT (when `!ms_wallet_active()`)
- promotion: registered-policy-match on `scriptPubKey` when active; `none` on `kp.key`
- promotion_site: SW/src/main.c:5623 (script only)
- domain: partial (inputs and single-sig outputs DO re-derive and compare `kp.key`; multisig outputs bypass `psbt_multisig_key_matches()`)
- domain_escapes: (1) when `ms_wallet_active()` is true and `!is_input`, line 5624 returns `PSBT_OWNER_VERIFIED_MULTI` after `ms_wallet_matches()` without checking `kp.key == derived_pubkey` (so a forged `kp.key` on a real wallet change output passes instead of refusing `CHANGE KEY MISMATCH`); (2) when `!ms_wallet_active()` and `!is_input`, line 5626 returns `PSBT_OWNER_MULTISIG_CHANGE` (counted as `send` + yellow `"CHANGE NOT VERIFIED"` warning) without checking `psbt_multisig_key_matches()`, so an output carrying a forged key under our fingerprint on an attacker's scriptPubKey produces a mild warning instead of hard-refusing `"CHANGE KEY MISMATCH"`
- positive_evidence: none found for multisig output `kp.key` comparison
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator holds master fingerprint and account xpub (baseline) — can place any foreign 33-byte pubkey under our fingerprint in a multisig output's `PSBT_OUT_BIP32_DERIVATION` map
- failure_direction: under-warns — fails to hard-refuse forged key material under our fingerprint on multisig outputs (though funds are NOT silently diverted as change: when inactive the output is counted in `plan->send` and displayed in full; when active `scriptPubKey` still provably pays `ms_wallet`)
- false_positive_guard: single-sig inputs/outputs (`main.c:5481`) and multisig inputs (`main.c:5515, 5628`) DO re-derive and compare `kp.key`
- severity_floor: High (calibrated in Phase 3 since neither branch labels a foreign `scriptPubKey` as verified change)
- lead: TXL-05

```c SW/src/main.c:5619-5630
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
```

### Entry TX-24 — cross-check fingerprint records naming the same key
- verdict: DEFECT
- decision_site: SW/src/psbt.c:582-587, SW/src/main.c:6155, 6959
- subject: `PSBT_GLOBAL_XPUB` master fingerprints vs input/output `bip32_derivation` fingerprints
- reference: none — `PSBT_GLOBAL_XPUB` is never cross-checked against input/output derivation entries or across scopes
- reference_provenance: V-PSBT
- promotion: none
- promotion_site: none found
- domain: partial (only counted on `DETAILS` and inspected for coin type in `psbt_has_coin()`)
- domain_escapes: a PSBT whose `PSBT_GLOBAL_XPUB` assigns a foreign fingerprint to our xpub (or where two scopes assign conflicting non-zero fingerprints to the same key) is accepted without contradiction error; note `PSBT_GLOBAL_XPUB` is never used by Seedmate for ownership decisions, limiting practical impact to parser-integrity
- positive_evidence: none found
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator constructs the PSBT (baseline) and can relabel `PSBT_GLOBAL_XPUB` fingerprints freely
- failure_direction: under-warns (fails to reject self-contradictory PSBT identity metadata; does not directly alter signing or change classification because Seedmate ignores `PSBT_GLOBAL_XPUB` for ownership)
- false_positive_guard: all-zero unknown fingerprints are exempt, only contradictory non-zero records should fail
- severity_floor: Medium (calibrated in Phase 3 because `PSBT_GLOBAL_XPUB` does not drive ownership)
- lead: TXL-06

```c SW/src/psbt.c:582-587
bool psbt_global_xpub(const psbt_t *psbt, uint32_t n, psbt_keypath_t *kp) {
    if (psbt == NULL || psbt->buf == NULL || kp == NULL) { return false; }
    reader_t r;
    rd_init(&r, psbt->buf, psbt->global_map_ofs, psbt->len);
    return map_find_keypath(&r, PSBT_GLOBAL_XPUB, 0, true, n, kp);
}
```

### Entry TX-25 — require complete UTXO description before accounting/signing
- verdict: CLEAN
- decision_site: SW/src/psbt.c:852-857, 883-888, SW/src/main.c:7044-7052
- subject: every input's UTXO amount & script
- reference: `in.has_amount` required on all `0..psbt->input_count-1`
- reference_provenance: V-DEVICE (completeness gate)
- promotion: hash-binding (when `prev_tx` present, required by default)
- promotion_site: SW/src/psbt.c:499-523, 852-857, SW/src/main.c:7044-7052
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/psbt.c:852-857, 883-888, SW/src/main.c:7044-7052
- residual_gap_excluded: §8 residual gap (presence != agreement) is handled in `TX-26`; an input with neither `witness_utxo` nor `non_witness_utxo` leaves `in.has_amount == false`, causing `psbt_get_totals()` -> `psbt_get_fee()` to fail and `psbt_plan_signing()` to refuse `"FEE UNKNOWN"`.
- attacker_capability: coordinator cannot omit UTXO data on any input
- failure_direction: fail-closed (`"FEE UNKNOWN"`)
- false_positive_guard: v0-only signer requires UTXO on every input
- severity_floor: High
- lead: none

```c SW/src/psbt.c:852-858
    for (uint32_t i = 0; i < psbt->input_count; i++) {
        psbt_input_t in;
        if (!psbt_get_input(psbt, i, &in) || !in.has_amount) {
            ok = false;
            continue;
        }
        sum_in += in.amount;
```

### Entry TX-26 — hash-bind UTXO to chain and reconcile dual forms
- verdict: CLEAN
- decision_site: SW/src/psbt.c:499-511, SW/src/psbt_sign.c:209-225, SW/src/main.c:7048-7050, 7070-7073, 7140-7144
- subject: `non_witness_utxo` vs `witness_utxo` and `in.prev_txid`
- reference: double-SHA256 of `non_witness_utxo` vs `in.prev_txid`; exact amount and scriptPubKey equality between `non_witness_utxo[vout]` and `witness_utxo`
- reference_provenance: V-DERIVED
- promotion: hash-binding
- promotion_site: SW/src/psbt_sign.c:209-225, SW/src/psbt.c:504-510
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/psbt.c:499-511, SW/src/psbt_sign.c:209-225, SW/src/main.c:7070-7073, 7085-7089, 7140-7144
- residual_gap_excluded: §8 residual gaps (dual UTXO disagreement, unbound legacy prev tx, legacy P2SH with witness_utxo only) are all explicitly excluded: `psbt.c:504-510` flags `in.utxo_conflict` on any mismatch or out-of-range vout; `main.c:7070` checks `psbt_prev_tx_matches(&in)` (double-SHA256 == `prev_txid`); `main.c:7140-7144` unconditionally refuses legacy inputs without verified `prev_tx`; `main.c:7085-7089` refuses plain P2SH.
- attacker_capability: coordinator cannot supply disagreeing dual UTXOs, a non-matching prev tx, or witness-only legacy inputs
- failure_direction: fail-closed (`"PREV TX MISMATCH"`, `"LEGACY NEEDS PREV TX"`, `"TYPE NOT SUPPORTED"`)
- false_positive_guard: valid single-form `non_witness_utxo` passes cleanly
- severity_floor: High
- lead: none

```c SW/src/psbt.c:499-511
    if (prev_tx != NULL) {
        if (read_prev_tx_output(prev_tx, prev_tx_len, in->prev_vout,
                                &in->amount, &in->script, &in->script_len)) {
            in->has_amount = true;
            in->amount_from_witness = false;
            if (witness_utxo != NULL &&
                (!w_ok || w_amount != in->amount || w_script_len != in->script_len ||
                 memcmp(w_script, in->script, w_script_len) != 0)) {
                in->utxo_conflict = true;
            }
        } else {
            in->utxo_conflict = true;
        }
```

### Entry TX-27 — refuse structurally-invalid containers (duplicate outpoints)
- verdict: DEFECT
- decision_site: SW/src/psbt.c:366-465, 848-888, SW/src/main.c:7060-7152
- subject: PSBT container validity, specifically uniqueness of `(prev_txid, prev_vout)` across inputs `0..psbt->input_count-1`
- reference: none — no pairwise outpoint uniqueness check exists
- reference_provenance: V-DEVICE (catalogue-only structural check)
- promotion: none
- promotion_site: none found
- domain: partial (version `== 0`, truncation, duplicate map keys, max 64 inputs/entries, and `amount <= PSBT_MAX_MONEY` ARE checked; duplicate outpoints across inputs are NOT checked)
- domain_escapes: a consensus-invalid PSBT listing the same `(prev_txid, prev_vout)` in two inputs passes `psbt_parse()`, `psbt_get_totals()`, `psbt_get_fee()`, and `psbt_plan_signing()`; `sum_in` counts the UTXO's value twice, inflating the displayed input total and fee (and allowing the device to sign both copies, though Bitcoin consensus rejects a transaction with duplicate outpoints, an attacker could strip one input only if SIGHASH allowed it — here SIGHASH_ALL binds all inputs, so the transaction itself is unbroadcastable, yet the signer approves and signs a malformed consensus-invalid transaction with double-counted fee/totals)
- positive_evidence: none found for duplicate-outpoint check (positive evidence for version/truncation/bounds/negative-amount at `SW/src/psbt.c:320-325, 392, 520, 867`)
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator constructs the unsigned tx (baseline) and can duplicate any `(prev_txid, prev_vout)` across two inputs along with its `non_witness_utxo`
- failure_direction: under-warns (accepts and signs consensus-invalid duplicate-outpoint PSBT with double-counted `sum_in` and `fee`; mitigated from direct theft by `SIGHASH_ALL` committing to the exact input vector)
- false_positive_guard: `TX_SEMANTICS.md §10 TX-27` explicitly lists `XTRAS.DUPLICATE_OUTPOINT` as a TX-27 defect
- severity_floor: High (calibrated in Phase 3 by `SIGHASH_ALL` preventing broadcast/splicing of the malformed tx)
- lead: TXL-07

```c SW/src/psbt.c:848-863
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
            break;
        }
    }
```

### Entry TX-28 — refuse or show raw unaddressable destinations
- verdict: CLEAN
- decision_site: SW/src/psbt.c:890-901, SW/src/main.c:5473-5475, 7212-7218, 7354
- subject: output `scriptPubKey` (witness version > 1, bare multisig, non-standard)
- reference: closed set of standard script types (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`, `OP_RETURN`)
- reference_provenance: V-DEVICE
- promotion: none (explicit type whitelist)
- promotion_site: SW/src/psbt.c:890-901
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/psbt.c:890-901, SW/src/main.c:5473-5475, 7212, 7218, 7354
- residual_gap_excluded: n/a — no §8 row; witness v2+ and bare multisig return `PSBT_SCRIPT_UNKNOWN`, cannot pass change verification, enter `plan->send`, and trigger `"NON-STANDARD OUTPUT"` warning
- attacker_capability: coordinator cannot classify an unaddressable destination as verified change
- failure_direction: fail-closed (counted as external send + `"NON-STANDARD OUTPUT"` warning)
- false_positive_guard: standard wrapped P2WSH / v0 / v1 outputs work normally
- severity_floor: Medium
- lead: none

```c SW/src/psbt.c:890-901
psbt_script_type_t psbt_script_type(const uint8_t *s, uint32_t len) {
    if (s == NULL || len == 0) { return PSBT_SCRIPT_UNKNOWN; }
    if (len == 25 && s[0] == 0x76 && s[1] == 0xA9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xAC) {
        return PSBT_SCRIPT_P2PKH;
    }
    if (len == 23 && s[0] == 0xA9 && s[1] == 0x14 && s[22] == 0x87) { return PSBT_SCRIPT_P2SH; }
    if (len == 22 && s[0] == 0x00 && s[1] == 0x14) { return PSBT_SCRIPT_P2WPKH; }
    if (len == 34 && s[0] == 0x00 && s[1] == 0x20) { return PSBT_SCRIPT_P2WSH; }
    if (len == 34 && s[0] == 0x51 && s[1] == 0x20) { return PSBT_SCRIPT_P2TR; }
    if (s[0] == 0x6A) { return PSBT_SCRIPT_OP_RETURN; }
    return PSBT_SCRIPT_UNKNOWN;
}
```

### Entry TX-29 — assert accounting invariants on-device (sub-dust outputs)
- verdict: DEFECT
- decision_site: SW/src/psbt.c:883-888, SW/src/main.c:7201-7236
- subject: `sum_in >= sum_out` (checked), high fee (checked), and sub-dust non-OP_RETURN outputs (unchecked)
- reference: `sum_in >= sum_out` (`psbt.c:885`), `PSBT_HIGH_FEE_OF_INPUTS`/`SENT` (`main.c:7235-7236`), no dust threshold constant
- reference_provenance: V-DERIVED
- promotion: none (locally summed)
- promotion_site: SW/src/psbt.c:883-888
- domain: partial (negative fees and high fees ARE caught; sub-dust non-OP_RETURN outputs are never flagged)
- domain_escapes: a non-OP_RETURN output with amount below Bitcoin Core's dust limit (e.g., 1–293 sats for P2WPKH, 1–545 sats for P2PKH) is accepted without a dust warning (though exact satoshi amount is displayed to the user)
- positive_evidence: SW/src/psbt.c:883-888, SW/src/main.c:7235-7236 (negative fee + high fee only; `tokens[dust, DUST] — 0 hits`)
- residual_gap_excluded: n/a — verdict is DEFECT (partial: missing dust warning)
- attacker_capability: coordinator can construct a sub-dust output (e.g., 1 sat) which standard nodes will refuse to relay or which is uneconomical to spend; exact satoshi amount IS shown on screen
- failure_direction: under-warns (omits sub-dust warning; low impact since exact satoshi amount is visible and negative/high fees are properly gated)
- false_positive_guard: negative fee (`sum_in < sum_out`) IS properly refused (`FEE UNKNOWN`) and high fee IS properly warned (`HIGH FEE`); only sub-dust flagging is absent
- severity_floor: High (calibrated in Phase 3 to Low/Info since fee >= 0 and high-fee invariants hold and only sub-dust UX flagging is missing)
- lead: TXL-08

```c SW/src/psbt.c:883-888
bool psbt_get_fee(const psbt_t *psbt, uint64_t *fee) {
    uint64_t sum_in, sum_out;
    if (!psbt_get_totals(psbt, &sum_in, &sum_out) || sum_in < sum_out) { return false; }
    *fee = sum_in - sum_out;
    return true;
}
```

### Entry TX-30 — gate key types on PSBT container version
- verdict: CLEAN
- decision_site: SW/src/psbt.c:392, 406-411, 441-476, 543-564
- subject: PSBT global version and per-scope key types
- reference: `version == 0` (`PSBT_GLOBAL_VERSION` check at `psbt.c:392`), exact `input_count` / `output_count` map count (`psbt.c:406-411`)
- reference_provenance: V-DEVICE
- promotion: none (v0-only parser)
- promotion_site: SW/src/psbt.c:392
- domain: total
- domain_escapes: none for decision impact — v2-only keys inside a v0 PSBT are ignored (not explicitly refused), and ZERO v2-only key types (`0x02..0x06` global, `0x0e..0x10` input, `0x03..0x04` output) are ever read by `psbt.c`, `psbt_sign.c`, or `main.c`
- positive_evidence: SW/src/psbt.c:392, 406-411, 441-476, 543-564
- residual_gap_excluded: §10 TX-30 false-positive guard explicitly states: *"A device that only ever emits and accepts one version, and refuses the other outright at the version field, is correct: cite that refusal rather than reporting a missing per-key gate."* `psbt_parse()` rejects any `PSBT_GLOBAL_VERSION != 0` (`PSBT_ERR_UNSUPPORTED`), binds input/output map counts to the global unsigned tx, and never reads any v2-only key.
- attacker_capability: coordinator cannot smuggle v2 fields into any display, change, or timelock decision
- failure_direction: safe
- false_positive_guard: v0-only signer refusing v2 at the version field with zero v2 key consumers
- severity_floor: High
- lead: none

```c SW/src/psbt.c:389-394
        } else if (type == PSBT_GLOBAL_VERSION && key_len == 1) {
            if (val_len != 4) { return PSBT_ERR_FORMAT; }
            uint32_t ver = (uint32_t)val[0] | ((uint32_t)val[1] << 8) |
                           ((uint32_t)val[2] << 16) | ((uint32_t)val[3] << 24);
            if (ver != 0) { return PSBT_ERR_UNSUPPORTED; }
        }
```

### Entry TX-31 — check input claims against the script the input commits to
- verdict: CLEAN
- decision_site: SW/src/main.c:5470-5519, 5613-5630, 7079-7095
- subject: input derivation claim (`kp.key`) vs committed `in.script` / `in.witness_script`
- reference: rebuilt `scriptPubKey` (single-sig + BIP-86 P2TR) and hash-checked `witness_script` + key membership (multisig)
- reference_provenance: V-DERIVED
- promotion: derivation-recompute
- promotion_site: SW/src/main.c:5485-5491, 5506-5516
- domain: total (every input carrying our fingerprint on an active single-sig/multisig path)
- domain_escapes: none found (decoy entry placed ahead of a valid entry is tracked separately under `TX-22`)
- positive_evidence: SW/src/main.c:5470-5519, 5613-5630, 7082-7095
- residual_gap_excluded: n/a — no §8 row; Taproot inputs check `leaf_count == 0` and match BIP-86 empty-tree tweaked output key directly against `&script[2]` (never trusting `PSBT_IN_TAP_INTERNAL_KEY` or `PSBT_IN_TAP_MERKLE_ROOT`), single-sig checks full `scriptPubKey` hash, and multisig checks `ms_script_matches()` + `psbt_multisig_has_key()` + re-derived pubkey (refusing `"INPUT KEY MISMATCH"` / `"INPUT NOT IN WALLET"`).
- attacker_capability: coordinator cannot attach our key to another party's coin on our active path and have it counted as `mine`
- failure_direction: fail-closed (`"INPUT KEY MISMATCH"`, `"INPUT NOT IN WALLET"`)
- false_positive_guard: foreign fingerprints are treated as `plan->foreign++` (collaborative spend)
- severity_floor: High
- lead: none

```c SW/src/main.c:5504-5518
static bool psbt_multisig_key_matches(const psbt_keypath_t *kp, const uint8_t *script, uint32_t script_len,
                                      const uint8_t *witness_script, uint32_t witness_len) {
    if (kp->key_len != 33 || witness_script == NULL ||
        !ms_script_matches(script, script_len, witness_script, witness_len, single_nested()) ||
        !psbt_multisig_has_key(witness_script, witness_len, kp->key)) {
        return false;
    }
    HDNode node = (psbt_path_element(kp, 4) == 0) ? ms_receive_node_cache : ms_change_node_cache;
    bool match = hdnode_private_ckd(&node, psbt_path_element(kp, 5)) != 0;
    if (match) {
        hdnode_fill_public_key(&node);
        match = memcmp(node.public_key, kp->key, 33) == 0;
    }
    memzero(&node, sizeof(node));   // Holds a private key
    return match;
}
```

### Entry TX-32 — refuse claims at paths too short for any wallet
- verdict: CLEAN
- decision_site: SW/src/main.c:5408, 5422, 5631, 7105-7113
- subject: derivation path length `kp->path_len`
- reference: exact depth 5 (`psbt_bip84_path`) or 6 (`psbt_multisig_path`)
- reference_provenance: V-DEVICE
- promotion: none (fixed length check)
- promotion_site: SW/src/main.c:5408, 5422
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5408, 5422, 5631, 7105-7113, 7178
- residual_gap_excluded: n/a — no §8 row; empty path (`m`) or 1-level path (`m/0`) fails `path_len != 5/6`, returns `PSBT_OWNER_FP_ONLY`, is never signed (`other_type = true` -> `"TYPE NOT SUPPORTED"`), and on outputs is counted as external send
- attacker_capability: coordinator cannot induce signing or change verification on master key or short paths
- failure_direction: fail-closed
- false_positive_guard: short paths on foreign keys are safely classified as `PSBT_OWNER_OTHER`
- severity_floor: Medium
- lead: none

```c SW/src/main.c:7105-7114
        if (!mine && ((owner == PSBT_OWNER_FP_ONLY && !single_path && !multi_path) ||
                      (type != PSBT_SCRIPT_P2WPKH && type != PSBT_SCRIPT_P2WSH && type != PSBT_SCRIPT_P2SH &&
                       type != PSBT_SCRIPT_P2TR && type != PSBT_SCRIPT_P2PKH))) {
            other_type = true;                  // A path or script we do not sign
        }
        if (owner != PSBT_OWNER_FP_ONLY && !mine) {
            plan->foreign++;
        } else if (!single_path && !multi_path) {
            plan->foreign++;                    // Our fingerprint on a path we do not sign
```

### Entry TX-33 — take change-rule evidence only from unforgeable inputs
- verdict: DEFECT
- decision_site: SW/src/main.c:7058, 7100-7103, 7201-7206, 7231
- subject: `max_index` used to bound silent change lookahead (`max_index + PSBT_CHANGE_LOOKAHEAD`)
- reference: maximum index across ALL `mine` inputs, including SegWit v0 inputs verified solely from `witness_utxo` when `prevtx_optional == true`
- reference_provenance: V-PSBT (under `prevtx_optional == true`)
- promotion: none (when `prevtx_optional == true`; hash-binding applies under default `prevtx_optional == false`)
- promotion_site: none found for `prevtx_optional == true`
- domain: partial (does not restrict `max_index` updates to hash-verified `amount_verified` or Taproot inputs)
- domain_escapes: when the user enables `SETTINGS > SIGN WITHOUT PREV TX` (`prevtx_optional == true`), a coordinator can append a foreign SegWit v0 input with a fabricated `witness_utxo` paying our key at e.g. index 50,000; `psbt_check_owner()` marks it `PSBT_OWNER_VERIFIED`, `max_index` jumps to 50,000 (`main.c:7102`), and a change output at index 50,100 passes with NO `"HIGH CHANGE INDEX"` warning! Our junk signature on the fabricated input is discarded by the coordinator (who signs its own UTXO), while our BIP-143 signature on our genuine input remains valid!
- positive_evidence: none found for excluding witness-only SegWit v0 inputs from `max_index`
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator holds account xpub (baseline) and can fabricate a `witness_utxo` paying our key at any non-hardened index (requires user to have enabled opt-in `SIGN WITHOUT PREV TX` setting; blocked under factory default `prevtx_optional == false` by `main.c:7231`)
- failure_direction: under-warns — suppresses `"HIGH CHANGE INDEX"` warning on an arbitrarily high, unrecoverable change index (e.g., 50,100) when `prevtx_optional` is enabled
- false_positive_guard: Taproot inputs commit all input scripts/amounts (BIP-341) and `non_witness_utxo` inputs are hash-bound; only witness-only SegWit v0 inputs under `prevtx_optional == true` are forgeable
- severity_floor: High (calibrated in Phase 3 by default-OFF `prevtx_optional` gating + yellow `"AMOUNTS NOT VERIFIED"` warning)
- lead: TXL-09

```c SW/src/main.c:7099-7103
        bool mine = owner == PSBT_OWNER_VERIFIED || owner == PSBT_OWNER_VERIFIED_MULTI;
        if (mine) {
            uint32_t index = psbt_path_element(&kp, multi_path ? 5 : 4);
            if (index > max_index) { max_index = index; }
        }
```

### Entry TX-34 — report the most serious finding, not the first
- verdict: DEFECT
- decision_site: SW/src/main.c:7044-7234
- subject: refusal reason `plan->refuse` shown when a PSBT contains both a mild input defect and an output attack (`CHANGE KEY MISMATCH`)
- reference: first-error-wins control flow (`return;` inside input loop before output loop runs)
- reference_provenance: V-DEVICE (catalogue-only)
- promotion: none
- promotion_site: none found
- domain: partial (only `PREVIOUS TX MISSING` was deferred past the output loop at `main.c:7225-7234`; earlier input refusals return before outputs are checked)
- domain_escapes: a coordinator combining a mild input refusal (`SIGHASH NOT ALL` at `7138`, `LEGACY NEEDS PREV TX` at `7143`, `INPUT HAS 64 FIELDS` at `7147`, `SWITCH TO ACCOUNT N` at `7175`, or `NOTHING TO SIGN` at `7178`) with a malicious forged change output (`CHANGE KEY MISMATCH` at `7198`) causes the signer to display the mild compatibility/account error instead of the attack alert
- positive_evidence: SW/src/main.c:7225-7234 (defers `PREVIOUS TX MISSING` only; lines 7138-7181 return early)
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator constructs the PSBT (baseline) and can add a benign input condition alongside a change-key attack
- failure_direction: under-warns (transaction is still refused, but the user sees a mild operational message rather than `"CHANGE KEY MISMATCH"`, masking coordinator compromise)
- false_positive_guard: `FEE UNKNOWN` / `PSBT READ ERROR` genuinely prevent accounting, whereas `SIGHASH NOT ALL`, `INPUT HAS 64 FIELDS`, `LEGACY NEEDS PREV TX`, and `SWITCH TO ACCOUNT` do not prevent checking outputs for `CHANGE KEY MISMATCH`
- severity_floor: Medium (calibrated in Phase 3: no funds move since tx is refused)
- lead: TXL-10

```c SW/src/main.c:7136-7151
        } else if (in.has_sighash && in.sighash != PSBT_SIGHASH_ALL &&
                   !(kp.key_len == 32 && in.sighash == PSBT_SIGHASH_DEFAULT)) {
            plan->refuse = "SIGHASH NOT ALL";
            return;
        } else if (single_legacy() && !amount_verified) {
            // A legacy signature does not commit to the amount: unless it was
            // read from the previous tx, the amount and the fee could be anything
            plan->refuse = "LEGACY NEEDS PREV TX";
            return;
        } else if (psbt_input_field_count(psbt, i) >= PSBT_MAP_MAX_ENTRIES) {
            // The signature would be a 65th entry, which no reader takes (IND-M9)
            plan->refuse = "INPUT HAS 64 FIELDS";
            return;
        } else {
            plan->signable++;
        }
```

### Entry TX-35 — prove multisig descriptor against inputs and refuse unsafe forms
- verdict: DEFECT
- decision_site: SW/src/descriptor.c:243-260, 518-520, 545-546, SW/src/main.c:5623, 7092
- subject: multisig descriptor form validation (UR CBOR `children` path; `multi()` acceptance) and input-first binding
- reference: `ms_wallet_matches()` on every multisig input (`main.c:5623, 7092` — **input-first binding IS enforced**); text parser enforces `/<0;1>/*` or `/0/*` (`descriptor.c:217-219`), **but** UR `crypto-output` CBOR parser `cbor_hdkey()` skips key 7 (`children`) unconditionally (`descriptor.c:518-520`)
- reference_provenance: V-PSBT / V-HOST (CBOR descriptor `children` field skipped)
- promotion: none (on CBOR `children` field; input-first binding IS promoted via `registered-policy-match` at `main.c:5623, 7092`)
- promotion_site: SW/src/main.c:5623, 7092 (input-first check); none found for CBOR key 7
- domain: partial (text descriptors check `/<0;1>/*` or `/0/*` and forbid mixed forms; UR CBOR descriptors ignore key 7 `children` completely)
- domain_escapes: a UR `crypto-output` CBOR descriptor whose cosigner HDKeys specify non-standard `children` paths (e.g., `/<2;3>/*`, `/99/*`, `/1/*`, or mixed branches across cosigners) is accepted without `DESC_ERR_PATH` and silently derived by Seedmate on `/<0;1>/*` — disagreeing with the coordinator's actual descriptor policy (and producing unrecoverable receive/change addresses if user imports a non-standard CBOR descriptor). Additionally, `multi()` (unsorted) is accepted alongside `sortedmulti()` (`descriptor.c:245, 545`) — verify in Phase 3 whether `desc_review()` displays `SORTED` vs `UNSORTED` clearly.
- positive_evidence: SW/src/main.c:5623, 7092 (proves input-first binding against forged descriptors at spend time); none found for CBOR key 7 validation
- residual_gap_excluded: n/a — verdict is DEFECT
- attacker_capability: coordinator generating a UR `crypto-output` QR can supply arbitrary `children` derivation paths inside CBOR key 7 without Seedmate rejecting them
- failure_direction: under-warns (silently ignores CBOR key 7 `children` path mismatch on multisig descriptor import; input-first binding at spend time still blocks a forged descriptor with wrong cosigners from verifying change on inputs from another wallet)
- false_positive_guard: input-first verification DOES hold on Seedmate (`INPUT NOT IN WALLET` at `main.c:7092` before output loop); defect is specifically the UR CBOR `children` bypass (mirroring the already-fixed text-descriptor issue `SM-KNOWN-01` at `descriptor.c:209`) and `multi()` review check
- severity_floor: Critical (calibrated in Phase 3: input-first spend protection holds, so impact is non-standard CBOR descriptor misinterpretation rather than arbitrary forged-descriptor change theft)
- lead: TXL-11

```c SW/src/descriptor.c:518-521
            default:                                // children, name...
                if (!cbor_skip(c)) { return DESC_ERR_FORMAT; }
                break;
        }
```

### Entry TX-36 — ownership and policy steps fail closed and never crash on valid input
- verdict: CLEAN
- decision_site: SW/src/main.c:5596-5678, SW/src/psbt.c:890-901
- subject: error/unexpected-script handling in ownership & policy helpers
- reference: explicit boolean/enum returns in bare-metal C (no exception swallowing or unhandled throws)
- reference_provenance: V-DEVICE (catalogue-only)
- promotion: none
- promotion_site: SW/src/main.c:5670, 5675
- domain: total
- domain_escapes: none found
- positive_evidence: SW/src/main.c:5506-5509, 5670-5677, SW/src/psbt.c:890-901
- residual_gap_excluded: n/a — no §8 row; non-multisig scripts (CLTV/CSV, nested P2SH, bare multisig) return `PSBT_SCRIPT_UNKNOWN` or `false` cleanly without crashing, and read failures in `psbt_owner_of()` fail closed to `PSBT_OWNER_MISMATCH`.
- attacker_capability: coordinator cannot crash or bypass ownership checks by supplying unusual valid scripts
- failure_direction: fail-closed
- false_positive_guard: C code checks every return value explicitly
- severity_floor: Medium
- lead: none

```c SW/src/main.c:5668-5678
    if (is_input) {
        psbt_input_t in;
        if (!psbt_get_input(psbt, index, &in)) { return PSBT_OWNER_MISMATCH; }
        return psbt_check_owner(psbt, true, index, in.script, in.script_len,
                                in.witness_script, in.witness_script_len, kp);
    }
    psbt_output_t out;
    if (!psbt_get_output(psbt, index, &out)) { return PSBT_OWNER_MISMATCH; }
    return psbt_check_owner(psbt, false, index, out.script, out.script_len,
                            out.witness_script, out.witness_script_len, kp);
```

## Defects observed
| TX id | Catalogue definition (verbatim) | Site file:line | Status | Principle | Severity floor | Lead |
|---|---|---|---|---|---|---|
| TX-17 | an output treated as owned despite lying beyond the wallet's gap limit or on a non-standard branch | SW/src/main.c:7058, 7100-7103, 7201-7206 | confirmed | P-17 | Medium | TXL-01 |
| TX-19 | transaction-level time-deferral not surfaced — an absolute nLockTime or relative BIP-68 nSequence deferral is hidden from the review screens, asserted without checking the nSequence gate that decides whether consensus enforces it at all, or only one locktime encoding is checked so the other is a free bypass | SW/src/psbt.c:837-846, SW/src/main.c:6143-6150, 6174-6225, 7247-7403 | confirmed | P-18 | Medium | TXL-02 |
| TX-20 | script-level timelock not surfaced — an output locked by BIP-65 CLTV (absolute) or BIP-112 CSV (relative) shows only as an opaque P2WSH/P2SH address, hiding that consensus rejects any spend until the height/time condition is met | SW/src/psbt.c:895-898, SW/src/main.c:7276-7295 | confirmed | P-18 | High (calibrated in Phase 3) | TXL-03 |
| TX-22 | derivation-path annotations not reconciled against what the script can use — surplus entries, decoy entries naming keys we own but absent from the committed script, or a scope populating both ecdsa and taproot derivation maps at once; the parser records whatever it finds instead of checking the annotation set is consistent with the output | SW/src/main.c:5596-5634, SW/src/psbt.c:570-580 | confirmed | P-23 | Medium | TXL-04 |
| TX-23 | a derivation annotation names our master fingerprint or path but the claimed key material does not match what we would re-derive at that path, so an internally-plausible yet false ownership claim passes any check that compares only the fingerprint | SW/src/main.c:5619-5627 | confirmed (multisig outputs only) | P-18 | High (calibrated in Phase 3) | TXL-05 |
| TX-24 | the PSBT's own identity metadata disagrees with itself — a global xpub relabelled to a foreign master fingerprint while its derivation entries keep the real one, or two scopes assigning different fingerprints to the same key — and the parser accepts the internally-inconsistent records | SW/src/psbt.c:582-587, SW/src/main.c:6155, 6959 | confirmed | P-23 | Medium (calibrated in Phase 3) | TXL-06 |
| TX-27 | the parser accepts a structurally-invalid container — an unsupported global version field (1 or 3), a truncated or oversized field, a negative output amount, or one outpoint spent by two inputs (consensus-invalid, and its amount counted twice into the fee) — instead of refusing it before any signing logic runs | SW/src/psbt.c:848-863, SW/src/main.c:7060-7152 | confirmed (duplicate outpoint only) | P-23 | High (calibrated in Phase 3) | TXL-07 |
| TX-29 | the on-device accounting invariants are never asserted — negative fee, sub-dust output, or absurd fee magnitude pass because the code does not check sum(inputs) == sum(all outputs) + fee with fee >= 0 over the complete output set | SW/src/psbt.c:883-888, SW/src/main.c:7201-7236 | confirmed (sub-dust warning absent only) | P-18 | High (calibrated in Phase 3) | TXL-08 |
| TX-33 | the change rules trust evidence taken from inputs that could be fabricated — segwit v0 inputs described only by witness_utxo at more than one of our base paths license change at any of them, or a gap limit measured from the largest input index lets one fake high-index input stretch it — so the coordinator chooses where our change lands | SW/src/main.c:7058, 7100-7103, 7201-7206, 7231 | confirmed (under `prevtx_optional == true`) | P-17 | High (calibrated in Phase 3) | TXL-09 |
| TX-34 | the parser reports the first problem it meets, so a deliberate minor defect (a stray false input claim, a surplus entry) placed ahead of a real attack makes the user see a mild 'transaction problem' instead of an attack warning | SW/src/main.c:7044-7234 | confirmed | P-18 | Medium | TXL-10 |
| TX-35 | a multisig descriptor supplied mid-flow is trusted to identify change without first proving it derives the inputs being spent, or in a form (multi(), a non-/{0,1}/* ending) that lets ordering or branch be swapped — a forged descriptor holding our key and the attacker's cosigners derives the attacker's lookalike change and labels it 'your change' | SW/src/descriptor.c:245, 518-520, 545 | confirmed (UR CBOR `children` key 7 skipped + `multi()` check) | P-18 | Critical (calibrated in Phase 3) | TXL-11 |

## Open leads for Phase 3
| Lead | Question to resolve | Files to open | Why it matters |
|---|---|---|---|
| TXL-01 | Trace `max_index` + `PSBT_CHANGE_LOOKAHEAD` (`SW/src/main.c:7058, 7100-7103, 7201-7206`) across receive (`chain 0`) vs change (`chain 1`) branches and verify exact value of `PSBT_CHANGE_LOOKAHEAD`. | SW/src/main.c:5300-5350, 7058-7210 | High receive index stretches silent change window past BIP-44 gap limit of 20. |
| TXL-02 | Trace `psbt_viewer()`, `psbt_view_details()`, `psbt_view_input()`, `psbt_confirm_signing()`, and `psbt_signals_rbf()` to confirm complete omission of `nLockTime`/BIP-68 `nSequence` from mandatory signing screens and mislabelling of BIP-68 as RBF. | SW/src/psbt.c:837-846, SW/src/main.c:6130-6355, 7247-7403 | Coordinator can defer transaction confirmation (including >1 year) invisibly on the mandatory signing flow. |
| TXL-03 | Trace `psbt_view_output()` and `psbt_confirm_signing()` when `out.witness_script`/`out.redeem_script` contains CLTV/CSV opcodes (`0xB1`/`0xB2`). | SW/src/main.c:6227-6299, 7276-7295, SW/src/psbt.c:890-923 | Script-level timelocks in P2WSH/P2SH outputs are not decoded or surfaced when scripts are present in PSBT. |
| TXL-04 | Trace `psbt_check_owner()` (`SW/src/main.c:5596-5634`) and `psbt_sign()` (`SW/src/psbt_sign.c:624-683`) when a scope has decoy/surplus/mixed ECDSA+Taproot derivation entries; verify whether decoy hides `CHANGE KEY MISMATCH` or affects signing loop. | SW/src/main.c:5596-5634, SW/src/psbt.c:570-580, SW/src/psbt_sign.c:624-683 | First-match short-circuiting allows decoy entries to mask forged claims or prevent reconciliation. |
| TXL-05 | Trace multisig output paths in `psbt_check_owner()` (`SW/src/main.c:5619-5630`) both with and without an active descriptor to quantify exact impact of skipping `kp.key` re-derivation on `!is_input`. | SW/src/main.c:5588-5634, 7194-7213 | Forged key material under our fingerprint on multisig outputs avoids `CHANGE KEY MISMATCH` refusal. |
| TXL-06 | Confirm whether `PSBT_GLOBAL_XPUB` ever feeds any signing, display, or ownership logic beyond `DETAILS` count and `psbt_has_coin()`. | SW/src/psbt.c:582-587, SW/src/main.c:6155, 6959 | Determines severity of missing cross-scope fingerprint consistency check. |
| TXL-07 | Trace duplicate `(prev_txid, prev_vout)` handling across `psbt_parse()`, `psbt_get_totals()`, `psbt_plan_signing()`, and `psbt_sign()`. | SW/src/psbt.c:366-465, 848-888, SW/src/main.c:7060-7152, SW/src/psbt_sign.c:624-683 | Duplicate outpoint is consensus-invalid and double-counts `sum_in` and `fee`. |
| TXL-08 | Confirm whether sub-dust outputs receive any warning anywhere in `psbt_plan_signing()`, `psbt_view_output()`, or `psbt_confirm_signing()`. | SW/src/main.c:6227-6299, 7186-7375 | Determines if dust-output handling is purely a minor UX/standardness gap. |
| TXL-09 | Trace `max_index` stretching under `prevtx_optional == true` (`SW/src/main.c:7100-7103, 7201-7206, 7231`) and verify whether a fabricated `witness_utxo` on a foreign SegWit v0 input stretches `max_index` silently. | SW/src/main.c:7060-7234 | Under `SIGN WITHOUT PREV TX`, one fabricated witness-only input suppresses `HIGH CHANGE INDEX` for arbitrarily high change indices. |
| TXL-10 | Trace refusal precedence in `psbt_plan_signing()` (`SW/src/main.c:7044-7234`) to list every early mild refusal that can mask `CHANGE KEY MISMATCH`. | SW/src/main.c:7044-7234 | Attacker can downgrade the displayed attack refusal (`CHANGE KEY MISMATCH`) into a mild error screen. |
| TXL-11 | Trace UR `crypto-output` CBOR key 7 (`children`) skipping in `cbor_hdkey()` (`SW/src/descriptor.c:518-520`) AND check `desc_review()` (`SW/src/main.c`) for `multi()` vs `sortedmulti()` display. | SW/src/descriptor.c:205-265, 470-596, SW/src/main.c:6680-6845 | Non-standard CBOR `children` paths bypass `DESC_ERR_PATH`, silently deriving on `/<0;1>/*`; verify `multi()` display clarity. |

## Contested design choices
| TX-Q id | Observation | Site file:line | Positions |
|---|---|---|---|
| TX-Q1 | `HIGH CHANGE INDEX` (`psbt_path_element(&kp, 4/5) > max_index + PSBT_CHANGE_LOOKAHEAD`, lookahead = 100) is a dismissible yellow warning on `psbt_confirm_signing()` rather than a hard refusal. | SW/src/main.c:7203, 7206, 7352 | Warn-and-allow (Coldcard style) vs hard-reject past gap limit (SeedSigner fork style). Reported as `OBSERVATION` (ceiling Info), separate from the cross-branch/fabricated-input bugs in `TXL-01`/`TXL-09`. |
| TX-Q2 | Only `SIGHASH_ALL` (and Taproot `SIGHASH_DEFAULT`) is accepted; all non-default sighash flags (`NONE`, `SINGLE`, `ANYONECANPAY`) are unconditionally refused. | SW/src/main.c:7136-7139, SW/src/psbt_sign.c:73, 156, 431 | Strict `SIGHASH_ALL`-only safety vs opt-in support for PayJoin / collaborative `ANYONECANPAY` workflows. |
| TX-Q3 | Multisig descriptors are loaded per session (or from the encrypted SD Vault), bound to seed/account in RAM until unload; without a loaded descriptor, multisig change is counted as `send` with yellow `"CHANGE NOT VERIFIED"` warning (still signable). | SW/src/main.c:5625-5626, 6830-6845, 7207-7209 | Session-loaded / Vault-stored descriptor vs mandatory on-device persistent policy registration (BIP-388 / BSMS). |
| TX-Q5 | Full `non_witness_utxo` is required for all non-Taproot inputs by default (`prevtx_optional = false`), with an opt-in Settings toggle (`SIGN WITHOUT PREV TX`) that warns `"AMOUNTS NOT VERIFIED"` on confirmation. | SW/src/main.c:154, 7231-7234, 7350, SW/src/screens.c:1879-1881 | Always-require `non_witness_utxo` (Trezor) vs default-require with explicit opt-in toggle (Seedmate/Coldcard) for bandwidth-constrained QR signing. |

## Unresolved / missing artifacts
- None. All PSBT, signing, descriptor, and UI code was read directly from the pinned tree.

## Verdict block
```json
{"target":"Seedmate/Seedmate","commit":"8d42fe8244549b52b36f417d2826838f134df6bc","commit_date":"2026-12-19",
 "device_role":"signer",
 "psbt_versions":["v0"],
 "script_types":["p2pkh","p2sh-p2wpkh","p2wpkh","p2wsh","p2sh-p2wsh","p2tr"],
 "applicable":["TX-01","TX-02","TX-03","TX-04","TX-05","TX-06","TX-07","TX-08","TX-09","TX-10","TX-11","TX-13","TX-14","TX-15","TX-16","TX-17","TX-18","TX-19","TX-20","TX-21","TX-22","TX-23","TX-24","TX-25","TX-26","TX-27","TX-28","TX-29","TX-30","TX-31","TX-32","TX-33","TX-34","TX-35","TX-36"],
 "not_applicable":["TX-12"],
 "clean":["TX-01","TX-02","TX-03","TX-04","TX-05","TX-06","TX-07","TX-08","TX-09","TX-10","TX-11","TX-13","TX-14","TX-15","TX-16","TX-18","TX-21","TX-25","TX-26","TX-28","TX-30","TX-31","TX-32","TX-36"],
 "defect":["TX-17","TX-19","TX-20","TX-22","TX-23","TX-24","TX-27","TX-29","TX-33","TX-34","TX-35"],
 "unverified":[],
 "decisions_inventoried":10,
 "unbound_decisions":["SW/src/main.c:5625-5626","SW/src/main.c:7058,7100-7103","SW/src/psbt.c:837-846","SW/src/descriptor.c:518-520"],
 "leads":["TXL-01","TXL-02","TXL-03","TXL-04","TXL-05","TXL-06","TXL-07","TXL-08","TXL-09","TXL-10","TXL-11"],
 "contested":["TX-Q1","TX-Q2","TX-Q3","TX-Q5"],
 "unresolved":[]}
```
