# Mutation tests (2026-12-15)

A mutation test changes the code a little, one change at a time, and runs the
benches: if every bench still passes, the change "survives", and either a test
is missing or the change does not alter what the code does. It measures the
benches, not the code. Device test HOST-17.

## How

`test/mutation/mutate.py` copies `SW/src` and the benches into a work folder
outside the repository (it refuses one inside it), so no mutant can stay in the
code; after every run `git status src/` showed the sources untouched. Each
mutant is one change in a copy of one file:

- a relational operator (`<` and `<=`, `>` and `>=`, `==` and `!=`) or a logical one (`&&` and `||`);
- a decimal constant plus one;
- `return true` and `return false` swapped;
- the condition of an `if` forced false or true;
- a binary `+` and `-` swapped.

The files: `psbt.c`, `psbt_sign.c`, `descriptor.c`, the signing decision of
`main.c` (the regions `test/psbt/extract_plan.py` copies), `vault.c` and
`kef.c`. Each mutant is built with the benches that link its file
(`test_psbt`, `test_ur`, `test_sign`, `test_descriptor`, `test_malicious`, the
hostile PSBT test suite, `test_vault`, `test_kef`). Then:

1. `simpass.py`: the survivors of `main.c` through the simulator scripts that
   sign or review PSBTs (20 at first, 24 in the pass of the results below, 40
   in `simpass.py` today), with every screenshot compared with its reference.
2. `mutate.py --ub=1 --from=...`: the survivors again, built with index traps
   (`-fsanitize=bounds`) and locals filled with a pattern
   (`-ftrivial-auto-var-init=pattern`), so a mutant that only reads or writes
   one byte too far, or reads a byte it never set, is seen.

## Results

The current state, after five rounds (2026-12-15 and 16): a full pass with
`--ub` of every file with the tests of the first three rounds and the
simulator pass of `main.c` with 24 scripts (the signing and review ones), then
the survivors run again with the tests of rounds 4 and 5.

| File | Mutants | Not compiled | Survivors, first pass | Survivors now | Detected now |
|---|---|---|---|---|---|
| `psbt.c` | 1,050 | 1 | 240 | 103 | 90.2 % |
| `psbt_sign.c` | 532 | 0 | 187 | 155 | 70.9 % |
| `descriptor.c` | 1,063 | 24 | 250 | 143 | 86.2 % |
| `main.c` (signing decision) | 652 | 3 | 251 | 132 | 79.7 % |
| `vault.c` | 365 | 0 | 102 | 60 | 83.6 % |
| `kef.c` | 237 | 1 | 39 | 25 | 89.4 % |
| All | 3,899 | 29 | 1,069 | 618 | 84.0 % |

Earlier states: 823 survivors after the first round (78.6 %), 735 after the
second (81.0 %), 648 after the third. `main.c` has 19 mutants more than in the
first pass since the refusal of a plain P2SH changed (below). The list of the
618, with the column of each change, its kind and its function, is
`test/mutation/survivors.txt`, written by `test/mutation/classify.py`.

## What was missing (tests added)

No defect was found in the firmware: every new test passed against the code
as it is. What was missing were tests of these cases, now added:

- **Amounts over 2^32 sats (42.9 BTC).** No vector had one, so the high word of
  an amount could be lost unseen. `test/psbt/gen_long_scripts.py` (from the
  Python signers) and `test_sign.c`.
- **Scripts of 253 bytes or more in a signature hash** (the 3 byte length
  prefix), for segwit v0, legacy and taproot: a non-standard output of 300
  bytes, a script code of 260. Same files.
- **A previous transaction with a witness** in NON_WITNESS_UTXO, as wallets send
  it: its output and its txid read past the witness. And an output the previous
  tx does not have, and a WITNESS_UTXO that differs from it in amount, script
  or script length (`test_sign.c`, PSBTs built in the test).
- **The parser at its limits:** inputs and outputs of exactly 21 million BTC and
  one sat more, two outputs over it, a fee of 0; the exact RBF sequence; a PSBT
  version byte set in each position; the forms of the BIP174 and BIP371 fields
  (key and value lengths one under and one over); the CBOR byte string with 1,
  2 and 4 length bytes and a length past the data; CompactSize of 253, 65,535
  in 5 bytes (refused) and 65,536; multisig scripts with 1 and 16 keys, m = n,
  m > n, OP_RESERVED and CHECKMULTISIGVERIFY.
- **Taproot:** the signature hash refused when another input has no amount; the
  input count used as an index.
- **The signing decision** (hostile PSBT test suite, `gen_malicious_own.py`, 10
  new `OWN-*` vectors with their outcomes frozen in 11 modes): an input map of
  63 entries (signed) and of 64 (INPUT HAS 64 FIELDS); accounts 255 (the switch
  is offered) and 256 (ACCOUNT OVER 255); the multisig change at index 100 and
  101 past the inputs (HIGH CHANGE INDEX was only tested in single sig);
  SIGHASH_TYPE DEFAULT on a segwit input (refused) and ALL given explicitly
  (signed); an OP_RETURN of 1 sat (BURNS BTC); our key in a plain P2SH.
- **Descriptors** (`test_descriptor.c`): an xpub with a wrong Base58Check
  checksum; an xprv, an unknown version, a key starting with 04; the same key
  first and second (the duplicate search started one place late in the
  mutant); 2^31 as a path element; a fingerprint of 7 digits, with a g, cut by
  the end of the text; an origin step without h written back without it; a
  character the checksum does not take; 7 cosigners with m = 1, m = n, m = 0,
  m = n + 1, and 8 cosigners.
- **Vault** (`test_vault.c`): the list sorted with case ignored up to z and a
  shorter title first, each entry with its type; the progress callback; the
  bitmap layout of the format (older firmware reads it: bit n of byte n / 8),
  when set and when cleared; a full vault with sector 2046 in use (counted,
  listed, full); the counter at its last value and a carry into its top byte;
  the header written again up to three times; the record fields at their
  limits (title of 20, space and tilde, DEL, body of 452 and 453, type 0); an
  edit whose header cannot be written leaves the old record intact.
- **KEF** (`test_kef.c`): base43 of the longest envelope, outputs that fit
  exactly and one byte less; an envelope shorter than its ID (its payload length
  would wrap); the longest ID; 10,000 and 100,000,000 iterations stored and read
  back, one step more refused; the progress callback count and a stop.
- **A bench that hid failures:** `test/psbt/build_test.bat` did not check the
  exit code of `test_descriptor.exe`, so a failure there passed the bench. Fixed.

One outcome changed at the project owner's decision: our key in a plain P2SH
(its redeem script not segwit) was refused with "INPUT KEY MISMATCH"; since
2026-12-15 it says "TYPE NOT SUPPORTED" (`psbt_plan_signing()`, rule 4), also
for the corpus vector `XTRAS.LEGACY_P2SH_WITNESS_ONLY`, a legacy P2SH multisig.
Device test SIG-08 rev 5.

Second round (survivors analysed function by function):

- **Descriptors** (`test_mutation_round2()` of `test_descriptor.c`): an empty path
  element; the fingerprint digits 9 and F; the script names `zz(` and `(`;
  a closing parenthesis too many or missing; a Zpub in `sh(wsh())` and a Ypub
  in `wsh()` written as text; testnet set by tpub keys; half a byte order
  mark; spaces, tabs and comments around the line; the Coldcard file with a
  label in lower case, trailing spaces, junk after the policy, the format, a
  derivation or an xpub, 0 of 3, 3 of 3, 4 of 3, 2 of 4 with three keys, no
  policy, eight keys; the CBOR with unknown entries of every type to skip
  (array, map, tag, bytes, text, a negative number) and entries that cannot
  fit or of a reserved form, 0 of 3, 3 of 3, 4 of 3, a byte more, a byte less,
  a key starting with 04, a script tag of no wallet, a hardened flag that is
  not a boolean, an origin of odd count, an origin step not hardened; the vault
  copy with each header byte out of range and the wrong length, a key without
  its xpub data, a fingerprint without origin steps written back as
  `[fingerprint]`.
- **The parser** (`test_parser_round2()` of `test_sign.c`): a legacy previous tx
  whose spent txid starts with 01 (the bytes 01 01 after its input count are
  not the segwit marker); a previous tx with a byte too many; two inputs of 15
  million BTC; the CBOR head with the length in its first byte and the
  reserved form 27; an unsigned tx with no input, cut short or with a byte
  more; a version field of 3 bytes; the unsigned tx twice; an uncompressed key
  and a fingerprint alone as BIP32 derivations; Taproot derivations with a
  leaf, with more leaves than the value holds, with a path not of whole
  elements, in an input and an output; the Taproot internal key and merkle
  root read; output redeem and witness scripts; a long path cut with "...";
  a field added with exactly its room; base64 with spaces, tabs and line ends.
- **Signature hashes:** script codes of 252 and 253 bytes and an input paying to
  a script of 253 bytes in the BIP341 hash, the exact limit of the one byte
  length (`gen_long_scripts.py`).
- **The tool itself:** the first lists named a line, and a line can hold several
  operators of one kind; the record now gives the column of each change.

Rounds 3 to 5 (every survivor read; 2026-12-15 and 16):

- **Descriptors** (`test_mutation_round3()` of `test_descriptor.c`): the testnet
  Coldcard files with Vpub and Upub keys; a damaged xpub, a Ypub among Zpubs,
  1 of 1, files starting with Policy:, Format:, Derivation: or a key line, a
  file of plain xpub keys; in the CBOR the use-info network 1, coin type 1,
  network 2, an unknown use-info key, a key without its chain code, origins
  of 3 and of 5 steps, a step of 2^31, an unknown key in the top map; seven
  keys and fingerprints of one byte written back; a child number and an origin
  step with every byte set, read, packed and unpacked; a public derivation at
  index 0x7F010203 compared with the Python one (`gen_long_scripts.py`).
- **The parser** (`test_parser_round3()`): a BIP32 value not of whole elements,
  a Taproot one of a fingerprint alone, two leaves where one fits, unknown
  fields with a key of one or two bytes in inputs and outputs, a WITNESS_UTXO
  with a byte too many, an unsigned tx of its version alone, a path whose text
  just fits, a SIGHASH_TYPE with every byte set, the CBOR wrapper of a PSBT over
  65,535 bytes; a script of 300 bytes paid by an input in the BIP341 hash.
- **The signing decision** (23 more `OWN-*` vectors): P2SH-P2WPKH and P2SH-P2WSH
  with another key or no redeem script (still INPUT KEY MISMATCH), redeem
  scripts of 22 and 34 bytes that are not segwit (TYPE NOT SUPPORTED); inputs
  of others of every type signed (NOTHING TO SIGN) and a bare multisig and our
  fingerprint on a path never signed (TYPE NOT SUPPORTED); our key at paths
  that only look like BIP84 or BIP48 (chain 2, index hardened, purpose or
  account not hardened, script 3'); the change index after an input at 50,
  and two inputs at 50 then 0; the nested multisig wallet in native mode.
- **The hostile suite itself:** its outcome now says when the refusal offers to
  switch the wallet config (` +SWITCH`), part of what the user sees
  (SR-SIG-003); 800 frozen outcomes gained the mark, none changed otherwise.
- **The vault:** the sort with `z` on either side of the comparison.




## What survives

`classify.py` gives each survivor a kind. `equivalent` means read in the code
and its reason written in `test/mutation/justified.txt` (matched by file,
function, mutation and code, not by line); the others are given by the
pattern of the change, and those patterns were checked by reading samples (a
shift kept as `size` was the amount bug of the first round, so every shift
and byte assembly of that kind was read: those left are of bytes that are
zero for every value the device can meet).

| Kind | Count | Why no test detects it |
|---|---|---|
| size | 236 | A buffer size, a shift or an initial value with no effect on the result |
| equivalent | 129 | Read and found to change nothing; reason in `justified.txt` |
| masked | 68 | A reader that returns success without its output, or a refusal skipped, that a later check refuses the same way |
| interface | 66 | What a screen shows while working, or a cache of it |
| guard | 49 | A guard no caller reaches |
| 2^-127 | 38 | Paths of probability about 2^-127, or checks only a fault can trip |
| past-end | 20 | One byte read or written past the end with the same result (only an address sanitizer would see it; MinGW has none) |
| open | 12 | Not settled |

The 12 open: in `descriptor.c` when a CBOR key without origin steps keeps its
xpub data (514, two) and the optional outer output tag of crypto-output
(527, 528, four); in `main.c` the multisig path compared with the coin type at
account 0 (5383) and three branches of the counting that picks between a
switch, a refusal of the type and NOTHING TO SIGN (7045, 7065, 7071); in
`psbt.c` an output Taproot derivation of a bad form counted (552) and the
path text arithmetic (611).

## Run of 2026-12-22 (after the fixes of the outside audit)

`psbt.c` and `main.c` only, whose signing decision changed (longest lock, high
fee rate, index against its own branch); the table above is still that of
2026-12-15. 1,102 mutants of `psbt.c` (112 survive) and 734 of `main.c` (223
before the pass of `simpass.py`, not repeated). In the lines changed, five
survivors were missing tests: the branch of an input or of an output read
one step further in its path, and the highest index of a branch replaced by
the last one read. No defect: the three vectors added pass on the code as it
is (`OWN-branch_highest_first`, `OWN-branch_parity`, `OWN-ms_branch_parity`)
and kill them. The others in those lines have their reason in
`justified.txt`.

## Repeating it

```
python test/mutation/mutate.py C:/path/SW C:/temp/mutwork --ub=1
python test/mutation/simpass.py C:/path/SW C:/temp/mutwork --files=main.c --scripts=sign_sd,sign_taproot,sign_qr,ms,sign_legacy,sign_nested,hostile,ms_attack,ms_refusals,warnings,ms_testnet,testnet,tools,review_ms,confirm_pages,ms_pages,sign_b64,bbqr,scan_ms,addresses,review_mix,review_large,review_long_path,bad_files
python test/mutation/classify.py C:/temp/mutwork test/mutation/survivors.txt
```

About 25 minutes for the first command on 18 cores and 20 for the second
(`test/sim/build_sim.bat` must have run first: it copies the card images of
`test/sim/out`). `--from=RESULTS.json` runs only the survivors of an earlier
pass, after tests were added. A new survivor gets a test, or its reason in
`justified.txt`.
