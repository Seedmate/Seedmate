# Seedmate Lynx - outside audit, Claude Opus 5.6

| | |
|---|---|
| Commit audited | `6cada67` (branch `master`) |
| Firmware | SHA-256 `67422e43b736e8f7124730df545d44f0c625e4ec19c7dbce5071e2719661c174` (v2.0rc1) |
| Bootloader | SHA-256 `13edc2933ab0fed69590dfa2e728a7198757115edbd58d81afd6bc728f36e807` (BOOT 1.0) |
| Auditor | Claude Opus 5.6 (`claude-opus-5-6`), an AI language model |
| Date | 2026-12-22 |
| Changes made | None: no source, test or document was changed; this file is the only output |

This is the work of an AI model that also helped to write this project. It
was asked to look as an outsider would, but it is not an independent human
review, and nothing here was tried on a physical device.

## 1. Summary

No critical finding: nothing was found that makes the device sign something
other than what it shows, reveals a secret without the user asking for it, or
writes a wrong seed backup on its own.

The earlier audits looked hard at parsers, cryptography, wipes and hostile
PSBTs, and this one found little new there. What it found is mostly between
the device and the person: a screen that is true but says less than it
should, two functions that are right alone and dangerous together, and a
check that relies on something the user was never told to write down.

| Id | Severity | Title | Evidence |
|---|---|---|---|
| OP-01 | Medium | The relative lock warning shows the first lock, not the longest: 15 months shown as "LOCKED FOR 1 BLOCKS" | Reproduced |
| OP-02 | Medium | Shares of two splits of the same seed cannot be told apart, and merge into another valid seed | Reproduced |
| OP-03 | Medium | The decoy game is preceded at every power-on by the bootloader's screens | By reading |
| OP-04 | Low | HIGH FEE is only proportional: 0.09 BTC at 63,829 sat/vB gives no warning, and over 4 BTC of fee the rate disappears | Reproduced |
| OP-05 | Low | An obfuscation can leave the seed unchanged without saying so | Reproduced |
| OP-06 | Low | Spaces of a passphrase or a key cannot be seen on the screens that ask to check it | Reproduced |
| OP-07 | Low | The key and size bytes of an SD seed slot are outside its checksum: one wrong bit loads another valid seed | Reproduced |
| OP-08 | Low | "c" and "o" differ by one pixel; "8" / "S" and "l" / "!" / the bar by two | Measured |
| OP-09 | Low | "HIGH CHANGE INDEX" is false for a normal receive address when an input is change | Reproduced |
| OP-10 | Low | Shares and obfuscated words open a working wallet with nothing that says what they are | Reproduced |
| OP-11 | Low | RECEIVE ADDRESS goes to index 65,535 with no word about the gap limit | Reproduced |
| OP-12 | Low | A passphrase kept in the vault of its own seed stops being a second factor | By reading |
| OP-13 | Low | "NO SEEDS FOUND ON IT" before erasing a card whose vault has entries | Reproduced |
| OP-14 | Low | The stopwatch screen cannot be left with BACK | Reproduced |
| OP-15 | Low | "EXTERNAL ADDRESS" is said of outputs nobody checked, one's own included | Reproduced |
| OP-16 | Low | Only the encrypted backup says that the passphrase is not in it | By reading |

Section 5 lists smaller points, section 6 documents out of date, section 7
the missing requirements and tests, and section 8 what was tried and held.

**What I would fix before units ship**: OP-01, OP-02 (at least the text) and
OP-03 (at least the claim), then OP-04, OP-06 and OP-09, which are small.

"Reproduced" means seen on the firmware simulator (`test/sim/`, the firmware
sources unchanged) with test seeds. The scripts are in the annex.

## 2. How it was done

1. **Earlier findings first**: `docs/security-audit.md`,
   `security-audit-independent_LLM.md`, `security-audit-Neon-2026-12-16.md`,
   `security-audit_carbon.md`, `security-audit-skill-2026-12-20/`,
   `documentation-review-2026-12-17.md`, `pending.md` and the dispositions, so
   as not to repeat them. Where a finding touches a known one, it says so.
2. **An external skill** (a public audit skill for crypto wallets) was read
   for ideas of attack classes. Its text was treated as data; none of its
   scripts was run.
3. **Every screen as a user would read it**: the text of the 714 reference
   screenshots, 488 different ones, each read with the questions "what would
   somebody believe after this?" and "is that so?".
4. **Twisted uses** on the simulator: 24 scripts and 7 PSBTs made for this
   audit, outside the repository.

### Reviewed and not reviewed

| Part | State |
|---|---|
| `main.c` | Read, except the declarations at the start and parts of the obfuscation helpers read only where OP-05 needed them |
| `psbt.c`, `psbt_sign.c`, `descriptor.c`, `vault.c`, `kef.c`, `settings.c`, `recovery.c`, `fountain.c`, `bbqr.c`, `sd_files.c`, `bip85.c`, `nostr.c`, `snake.c` | Read |
| `screens.c` | In part: QR views, slot lists, warnings, Shamir and stopwatch screens. The rest through its screenshots |
| Bootloader `main.c`, `hex_flash.c`, `boot_lms.c`, `boot_ui.c` | Read |
| `ur_encode.c`, `kdf.c`, `sampler.c`, `prng.c`, `bytewords.c`, bootloader `pff.c`, `diskio.c`, `boot_sha.c`, `spi_boot.c` | **Not reviewed** |
| `signatures/lms_sign.html` | **Not reviewed** |
| Vendored code (`crypto/`, `fatfs/`, `tinf/`, `QRCode-master/`, `SSS/`), generated code (`config/`) | **Not reviewed** |
| Backup tool page and the web site | **Not reviewed** (another repository) |
| Hardware | **Not reviewed** |

Run on the unchanged tree, all passing: the benches psbt, opsec, recovery,
bbqr, words, entropy, sdfiles, derive, kef and vault; MISRA; `check_srs.py`;
`trace.py`; and `repro/build_twice.sh`, which gave both published hashes. Not
run: the whole simulator battery, fuzzing, mutation, and the settings and
bootloader benches.

## 3. Medium findings

### OP-01 The relative lock warning shows the first lock, not the longest

- **Where**: `psbt_relative_lock()`, `src/psbt.c:881-892`; shown at
  `src/main.c:7466-7474`.
- **What goes wrong**: the function returns the first input with a BIP68
  lock. A transaction can be mined only when **every** lock has passed, so the
  one that matters is the longest. With sequences 1 and 65,535 the
  confirmation says "LOCKED FOR 1 BLOCKS"; the funds are in fact held for
  65,535 blocks, about 15 months.
- **Conditions**: a PSBT with two or more inputs, made by a compromised
  coordinator (attacker T-1). The warning was added on 2026-12-20 for exactly
  this attacker (F-002), who gets round it with one more input. The harm is
  delay, not theft: if the coins are still unspent, the user can sign another
  transaction. Medium because it defeats the fix of a medium finding, and
  because a small number reassures more than no warning at all.
- **Reproduce**: annex, `a_lock.psbt`. Seen: yellow "LOCKED FOR 1 BLOCKS",
  green "SIGN 2 OF 2 INPUTS".
- **Fix**: go through all the inputs and keep the longest, comparing blocks
  as 600 s and time units as 512 s. With both kinds present, showing the
  longer one is enough. "1 BLOCKS" can become "1 BLOCK" on the way.
- **Why the tests missed it**: the vectors `OWN-relative_lock_blocks` and
  `OWN-relative_lock_time` have one input each.

### OP-02 Shares of two splits of the same seed cannot be told apart

- **Where**: `expand_sss_coefficients()`, `src/main.c:847`; the share screen
  and the slot, which keep the share ID only (`src/main.c:4185-4200`).
- **Known part**: that a wrong share, ID or K gives another valid seed
  without an error is known and accepted (L8, IND-H8), because the user can
  compare the fingerprint. **New here**: how easily an honest user gets there,
  and that nothing gives them the fingerprint to compare.
- **What goes wrong**: every split takes new random coefficients, so share 1
  of one split and share 2 of another do not belong together. Both say only
  "ID 1" and "ID 2". Nothing on paper, on screen or in the slot says which
  split a share comes from, or its K and N.
- **How it happens without an attacker**: the user splits 2 of 3 and copies
  share 1 to a steel plate. That takes more than ten minutes without a key
  press, so AUTO UNLOAD (10 minutes from the factory) wipes the session (seen
  on the simulator from the screen of share 2). The user splits again and goes on with share 2. All plates look right. Years
  later they merge into a seed with a valid checksum and an empty wallet. The
  same happens to whoever repeats a split to replace one lost share.
- **Reproduce**: annex, "Two splits". A second split of the abandon seed,
  its share 2 saved over share 2 of the first. The slot list shows "ID 1" and
  "ID 2" as if nothing had happened, and the merge gives, with no warning,
  `ready pink east virus sample transfer mention pitch injury shoulder kit
  reject`. With both shares of one split the same steps give the right seed.
- **Conditions**: no attacker. It is a loss of the backup, found when the
  backup is needed. Not critical by the definition of `AUDIT.md`, since the
  device never says that the backup is good, but it is the finding here most
  likely to cost somebody money.
- **Fix, cheapest first**:
  1. Text only: before the first share, a page with "WRITE ON EVERY SHARE:
     K OF N, THE ID, THE SEED'S FINGERPRINT", showing the three, and "ALL
     SHARES FROM THIS ONE SPLIT". The fingerprint needs a PBKDF2 (seconds, and
     the bar already exists).
  2. After a merge, show the fingerprint and ask to compare it, before the
     words.
  3. A set mark: two or three characters from a hash of the coefficients,
     shown with the ID ("ID 2 SET 7K") and kept in the slot, where unused
     bytes remain. A merge from SD can then refuse mixed sets. It must be
     taken from a one-way hash of all the coefficients, so it reveals nothing
     useful about the seed; this needs its own review, and the backup page's
     format specification would mention it.
  4. Offer a trial merge at the end of the split.
- **Related**: a seed QR, a KEF envelope and a card order of a share carry no
  ID at all; only the SD slot does.

### OP-03 The decoy game is preceded by the bootloader's screens

- **Where**: bootloader `src/main.c:242-256` (`app_check()`) and `:260`
  (`warn_unofficial()`), called at `:416-417`; `src/boot_ui.c:39`.
- **What goes wrong**: SR-DEC-001 says that with the decoy on the device
  "shall start a snake game showing nothing of Seedmate". Before the
  application, the bootloader runs:
  - with an official application: "BOOT 1.0", "CHECKING THE APP" with a
    progress bar, then green "APP OK" for 0.7 s, at **every** power-on;
  - with an application that is not official (built by the user, or written
    with a programmer): a red "UNOFFICIAL FIRMWARE", "NOT SIGNED BY SEEDMATE",
    which waits for a key.

  The first does not say the name, but no handheld game verifies its own
  firmware. The second names the project.
- **Conditions**: somebody makes the user turn the device on in front of them,
  which is what the decoy is for (R-25).
- **Why it was missed**: the simulator runs the application alone, and the
  check at every boot (IND-C2, 2026-12-05) is newer than the decoy. Device test
  BOOT-02 expects that power-on "goes straight into a Snake game and displays
  no Seedmate logo, version, or wallet menus": run to the letter it should
  fail, since "BOOT 1.0" is a version and the game is not the first screen.
- **Fix**: the bootloader can read the settings page, so with the decoy on it
  could do the check with a black screen and speak only when something is
  wrong; it has 24 B free in its main area and 192 B in the other, so this
  needs care. Without a code change: limit SR-DEC-001 and the text of the
  setting to "after the start-up check", and say in the manual that a decoy
  needs official firmware.

## 4. Low findings

### OP-04 HIGH FEE is only proportional

- **Where**: `src/main.c:7315-7316`; `psbt_fee_rate_text()`,
  `src/main.c:5916-5922`.
- **What goes wrong**: the warning needs a fee over 1/4 of what is sent or at
  least 1/10 of the inputs. An input of 1 BTC that sends 0.8 with a fee of
  **0.09 BTC** gets none: the screen shows "FEE 0.09 000 000 BTC" and
  "~63829.8 SAT/VB" in the same yellow as any fee. Also, over 4 BTC of fee the
  rate is not computed, to avoid a 32 bit overflow, and the line **is simply
  missing**: 5 BTC of fee on 100 BTC shows neither rate nor warning.
- **Conditions**: a mistake or a hostile coordinator, with a large amount. The
  fee is shown truly, so a user who reads it is safe; the warning is there for
  the one who does not.
- **Reproduce**: annex, `g_fee9pct.psbt` and `d_fee5btc.psbt`.
- **Fix**: warn also above a rate (for example 1,000 sat/vB) with a minimum
  fee to avoid noise. For fees over 4 BTC compute the rate in 64 bits or whole
  sat/vB.

### OP-05 An obfuscation can leave the seed unchanged

- **Where**: `apply_obfuscation()`, `src/main.c:12223`;
  `addsub_11bit_groups()`, `:3652`; `apply_1word_xor()`, `:5053`.
- **What goes wrong**: several settings do nothing, and the result is shown as
  any other. The user files the plain seed believing it is obfuscated.
  - CIRCULAR SHIFT by 128 for 12 words, or 256 for 24. 128 takes about 16 s
    with UP held.
  - WORDS ADD/SUB by 2048, or a multiple. The amount has no upper limit.
  - 1 WORD XOR with "abandon", which is index 0 and the first word of the
    list, the one the cursor finds first.
  - BYTE SWAP and small shifts of a seed with that symmetry (test seeds only).
- **Reproduce**: annex. With the ozone seed of device test OPS-04, a shift of
  128 and an addition of 2048 both show the words that went in: `ozone drill
  grab ... picnic`. The word entry accepts "abandon" as the XOR word (that
  screen was seen; that the mask is then zero follows from `:5053`).
- **Fix**: compare the entropy before and after, and when equal say in red
  "THE WORDS DID NOT CHANGE", whatever the function. One comparison covers all
  of them. The page of the backup tool has the same formulas.

### OP-06 Spaces cannot be seen when a passphrase is checked

- **Where**: `editor_review_passphrase()`, `src/main.c:1646`; the PASSPHRASE
  FROM QR page, `:10428`; `vault_use_passphrase()`, `:11316`.
- **What goes wrong**: these screens exist so that a wrong passphrase is seen
  before it makes a wallet, and they draw a space as nothing. A trailing or a
  double space is given away only by the count.
- **Reproduce**: annex. `correct  horse` (two spaces inside) and
  `correct horse ` (one at the end) both show "PASSPHRASE, 14 CHARS"; the
  second looks exactly like the usual `correct horse` of 13.
- **Consequence**: a paper copy without the space, and a wallet that does not
  open later. A QR made by copying a line, or a phone keyboard that adds a
  space after a word, are normal ways to get one. The same holds for the key
  of a KEF backup, which goes through the same review.
- **Fix**: draw a space as a small mark (a low dot or `_` in dark grey) on
  those screens, and add a yellow "STARTS OR ENDS WITH A SPACE". Do not trim:
  it would change the wallet.

### OP-07 The key and size of an SD seed slot are outside its checksum

- **Where**: `sd_seed_encode()` / `sd_seed_decode()`,
  `src/main.c:4210-4237`; `sd_read_partial()`, `:4114-4142`.
- **What goes wrong**: the checksum is an 8 bit sum of the 32 entropy bytes.
  The XOR key (byte 66) and the size (byte 65) are not in it, and the driver
  discards the CRC16 the card sends with every block. So:
  - one wrong bit in the key byte XORs every entropy byte: another seed, with
    a right checksum word;
  - the size byte from 0 to 1 loads a 24 word seed instead of 12;
  - one corruption in 256 of the entropy passes the sum.
- **Reproduce**: annex, "Slot bytes". Key byte 0x76 to 0x77 in the slot of the
  abandon seed: the list says "12W" and it loads as `absurd amount doctor
  acoustic avoid letter advice cage absurd amount doctor adjust`. No error.
- **Conditions**: a bit error between the card and the MCU, or damage that the
  card's own ECC did not catch. Unlikely, and a second reading would differ.
  The write is safe, since it is read back and decoded. KEF slots, the vault
  and files have their own protection.
- **Known part**: L7 and IND-M13 speak of the slot as obfuscation and of the
  size range. The coverage of the checksum is new.
- **Fix**: check the CRC16 of every block read (it covers all of them, not
  only seeds; a small function). For the format, spare zero bytes of the sector can
  hold a CRC32 over all the fields, as the share ID was added, with zero
  meaning an older slot.

### OP-08 Letters one or two pixels apart

- **Where**: `Font` / `Font2`, `src/TFT.c`.
- **What goes wrong**: the "l" was changed on 2026-12-21 so that it does not
  look like "1". Comparing every pair of the 95 characters gives what is left:

  | Pair | Pixels that differ | Appear together in |
  |---|---|---|
  | c / o | **1** | passphrases, BASE64, BASE85, xpub, 1... and 3... addresses |
  | 8 / S | 2 | the same |
  | l / the bar, l / ! | 2 | passphrases, BASE85 (they were 4 before the change of the "l") |
  | ) / > | 2 | passphrases, BASE85 |
  | D / O, h / n | 2 | the first in BASE64 and passphrases; the second is clear by its height |
  | 0 / O, 1 / I, B / 8, l / I | 3 | BASE64, BASE85, passphrases |

  BIP39 words are safe: no two words of the list differ by any of c/o, h/n,
  e/o, c/e or i/l. Neither do two EFF words by c/o. bech32 has no "o", so
  bc1 addresses and npub are not affected by the first pair.
- **Conditions**: a passphrase or a BIP85 password copied by hand. An address
  compared by eye differs in many characters, not one.
- **Fix**: open the "c" more (without the pixels at its two tips it differs
  from "o" by three). Before editing, measure the whole set: a bench of a few
  lines that fails when two characters are closer than, say, three pixels
  keeps the next change from bringing one closer, as happened with "l" / "!".
  Any change of the font changes the bootloader's hash as well.

### OP-09 "HIGH CHANGE INDEX" for a normal receive address

- **Where**: `src/main.c:7277-7281`.
- **What goes wrong**: every verified output is compared with the highest
  index of our inputs **on the change branch** when there is one, also when
  the output is on the receive branch. Inputs at `/1/3` and `/0/240` with an
  output to our own `/0/250` give "HIGH CHANGE INDEX", though the wallet has
  plainly used receive addresses up to 240. It is a consolidation of any
  wallet that receives more than it spends. The next line then says "CHANGE
  VERIFIED /0/250" of an output that is not change.
- **Conditions**: none hostile. The cost is a warning that teaches the user to
  ignore it. It comes from the fix of F-003 on 2026-12-20.
- **Reproduce**: annex, `b_idx.psbt`.
- **Fix**: keep the highest index of each branch and compare an output with
  its own branch, with all the inputs when that branch has none. On branch 0
  say "OWN ADDRESS VERIFIED". SR-SIG-009 speaks of change only; it should
  state both.

### OP-10 Shares and obfuscated words look like a normal seed

- **Where**: the words screen (`SHOW_SEED`) and `load_wallet_keys()`.
- **What goes wrong**: a Shamir share, an XOR part and obfuscated words are
  valid seeds, by design. The words screen offers WALLET on them as on any
  seed, and the wallet says nothing. A share loaded from its slot, where the
  list did say "ID 1", loses that mark at once: the words have no ID, and the
  wallet gives a receive address.
- **Consequence**: somebody who loads the wrong slot sees an empty wallet and
  may think that the funds are gone, or may receive funds into the wallet of a
  share. Those funds are not lost while the share is kept, but whoever keeps
  that share can spend them.
- **Reproduce**: annex, "A share as a wallet": slot 4 of the card
  `shamir.txt` leaves, RECEIVE ADDRESS `bc1qnm39yqs7f...85lu6k`.
- **Fix**: keep the ID when a slot with one is loaded, and show it on the
  words. On WALLET, when the source is known (a share, an obfuscation made in
  this session), one yellow line: "THIS IS A SHARE, NOT YOUR SEED". Words
  typed by hand cannot be recognised; that is the design.

### OP-11 Receive addresses beyond the gap limit

- **Where**: `src/main.c:15074-15103`, `:2932-2938`.
- **What goes wrong**: DOWN raises the index and repeats while held, up to
  65,535, with the index in cyan like any information. Most wallets look 20
  unused addresses ahead. Funds sent to index 5,000 are the user's, but the
  coordinator shows nothing, and a restored wallet will not find them.
- **Known part**: the gap is treated for change in a PSBT (F-003), where the
  threshold is 100. For the address the user **gives out**, nothing says so.
- **Reproduce**: annex: DOWN held under 7 s reaches index 53, same screen.
- **Fix**: from index 20 the number in yellow, and in the free corner "YOUR
  WALLET MAY NOT SEE IT". The device cannot know what is used, so it should
  not refuse.

### OP-12 A passphrase kept in the vault of its own seed

- **Where**: the vault (`docs/vault.md`; `src/main.c:10596`), NEW ENTRY >
  PASSPHRASE and PASSPHRASE > FROM VAULT.
- **What goes wrong**: the vault is opened by the seed with the passphrase
  loaded at that moment. A passphrase is saved, naturally, before it is
  loaded, so its entry lies in the vault of the **seed alone**, and FROM VAULT
  can only read it from there. From then on, whoever has the words and the
  card has the passphrase too. For many users a passphrase is there precisely
  so that finding the words is not enough.
- **Conditions**: the seed and the card are found together, or the seed is on
  that card in an unencrypted slot. Then the card alone holds everything.
- **By design** in part: it is a comfortable way to keep a long passphrase.
  What is missing is that the user knows what they give up: neither the save
  screen, nor `docs/vault.md`, nor the security analysis mentions it.
- **Fix**: on "SAVE TO VAULT" of a PASSPHRASE, yellow: "THE SEED WORDS + THIS
  CARD OPEN IT". And red when the same card has an unencrypted seed.

### OP-13 "NO SEEDS FOUND ON IT" on a card with a full vault

- **Where**: `draw_seeds_found()`, `src/screens.c:1766-1773`, for INITIALIZE
  CARD and WIPE ALL CARD.
- **What goes wrong**: the count is of seed slots. A card with an empty slot
  list and a vault with passphrases, passwords and multisig descriptors says
  in white "NO SEEDS FOUND ON IT", and OK erases it. The red text above does
  name the vault, but in general terms; the last line, the one about **this**
  card, reassures.
- **Reproduce**: annex, "Vault only".
- **Fix**: the header's map of used records can be read without any key. Say
  "VAULT: n RECORDS IN USE" in red when it is not empty.

### OP-14 The stopwatch screen cannot be left with BACK

- **Where**: state `TMR_INPUT`, `src/main.c:14366-14425`; grid in
  `src/screens.c:813-816`.
- **What goes wrong**: SR-OPR-001 says every flow can be cancelled with BACK.
  On "STOP TIMER TO SET ENTROPY", BACK does nothing and the grid offers only
  STOP. Whoever entered by mistake must press it 16 times (32 for a 24 word
  stopwatch seed), wait for AUTO UNLOAD, or turn the device off. It appears in
  STOPWATCH and in every Shamir split from SD or QR. Nothing is lost: no seed
  is loaded yet.
- **Reproduce**: annex; BACK pressed and held, the screen stays at 000/256.
- **Fix**: BACK deletes nothing and leaves to the previous menu, wiping the
  samples. The checksum details screens of TRIPLE MNEMONIC (OK only) are the
  same case in small.

### OP-15 "EXTERNAL ADDRESS" of an output nobody checked

- **Where**: `psbt_owner_text()`, `src/main.c:5742-5746`.
- **What goes wrong**: an output without key information is called "EXTERNAL
  ADDRESS", in white. What the device knows is that the PSBT gives no key for
  it. A PSBT that pays receive address 0 of the wallet loaded, without its
  path, says "EXTERNAL ADDRESS" too. In REVIEW PSBT, with no seed at all, it
  says the same, where every other line says "NOT CHECKED". It goes against
  rule 4 (verified facts and claims shown differently).
- **Conditions**: the error is on the safe side (it asks for more care, not
  less), hence low.
- **Reproduce**: annex, `c_own_nopath.psbt`; reference screenshot
  `322_review_output`.
- **Fix**: "NO KEY INFO" as for inputs, or "NOT KNOWN AS YOURS"; in REVIEW
  PSBT, "NOT CHECKED" in yellow.

### OP-16 Only one backup says that the passphrase is not included

- **Where**: the KEF notice (`src/main.c:12468`) says "PASSPHRASE NOT
  INCLUDED"; `print_sd_warning()` (`src/screens.c:1718`), the SeedQR warning
  and "TRANSCRIPT VERIFIED" (`src/main.c:11951`) do not.
- **What goes wrong**: with a passphrase loaded the user goes back to the words
  and makes a SeedQR, an SD copy, or checks the paper: "YOUR PAPER COPY IS
  GOOD". It is, for the words. That wallet does not come back from them alone.
- **Fix**: when `bip84_passphrase` is not empty, "PASSPHRASE NOT INCLUDED" in
  yellow in all of them. The string already exists. When there is none, the
  line can go from the KEF notice too.

## 5. Smaller points

| Id | Point | Where |
|---|---|---|
| OP-17 | A 15, 18 or 21 word seed read by QR says "NO SEED OR BAD CHECKSUM": its owner may believe the backup is damaged. The KEF path says it right ("15/18/21 WORDS NOT SUPPORTED") | `main.c:15906`, `:12561` |
| OP-18 | A vault opened with another passphrase says "NO ENTRIES". Not counting the others is on purpose (SR-VLT-005), but a user whose notes "vanished" needs a hint: "FOR THIS SEED AND PASSPHRASE" says nothing about the others | `main.c:10739` |
| OP-19 | "SIGNED 1 INPUT" in green after a multisig signature does not say that signatures are still missing; "1 OF 2 SIGNATURES" would | `main.c:7799` |
| OP-20 | "TRANSCRIPT VERIFIED / YOUR PAPER COPY IS GOOD" follows a quiz of four choices per word, which can be passed from memory. "ALL WORDS MATCH" is what is known. Shares, where a paper error is worst, are not offered the check at the time (an idea already in `pending.md`) | `main.c:11903-11951` |
| OP-21 | "BRUTE FORCE PROTECTION: STRONG" rates the iterations only. With a short key it is false whatever the count; the export notice does say "AS STRONG AS ITS KEY". "KEY STRETCHING" would be exact | `main.c:9202` |
| OP-22 | "ERASE SUCCESS" of a slot and "IT IS OVERWRITTEN ON THE CARD" of a vault entry promise more than an SD card can give; WIPE ALL CARD does say "FLASH MAY KEEP OLD COPIES" (IND-M13). It matters most for the slot, since the seed there is not encrypted | `main.c:13895`, `:11261` |
| OP-23 | CANCEL in the text editor drops a long note without a question; the key is next to SAVE | `full_text_editor()` |
| OP-24 | Four links have no `https://` (backup tool, dice tester, printable word list, obfuscation help). The first request may go without encryption, and some phones take it for plain text. BACKUP TOOL leads a phone **that is online** to the page where shares are typed; the menu could say "USE IT OFFLINE" | `main.c:13075-13079`, `:13217` |
| OP-25 | The review of a multisig descriptor shows fingerprints and receive address 0, never the cosigners' xpubs. Address 0 is compared with the coordinator that sent the descriptor; if that one is hostile, both agree. The residual of R-05 says so. The manual should say to compare address 0 **on another cosigner's device** | `descriptor_check_and_load()` |
| OP-26 | TRIPLE MNEMONIC: the two 12 word seeds are words 1 to 12 and 13 to 24 of the long one, so whoever finds the 24 has all three wallets, and whoever finds both halves too. The screen does not say that they are not independent | CREATE > TRIPLE MNEMONIC |
| OP-27 | In the obfuscation screen and in BIP85 CHILD SEED, LEFT / RIGHT move and UP / DOWN change the value; in WALLET CONFIG and BIP85 PASSWORD it is the other way round | `CHILD_CONFIG`, `OBFUS_CONFIG` |
| OP-28 | The comment in `kef_export_run()` that the same key and ID never give the same AES key is not exact: the delta is random and can repeat. The IV is still unique, so there is no flaw, only the comment | `kef_export_run()` |
| OP-29 | A binding nLockTime given as a height is cyan and dropped when there is no room, also when it is years away. Known and decided (F-002). The device does not know the current height, but one far above that of the release date (say, by two years of blocks) could be yellow | `psbt_confirm_signing()` |

## 6. Documents out of date

None affects the device. An auditor or a buyer checks these first.

| Document | Says | Is |
|---|---|---|
| `README.md:75` / `:166`, `AUDIT.md:45` | 188 / 186 / 188 requirements | 189 |
| `docs/qa/tailoring-matrix.md:613` | 150 of 186 validation methods | of 189, to be counted again |
| `README.md:76`, `:167` | 178 device tests | 179 (and 6 COMP, 17 HOST: 202) |
| `README.md:169`, `security-analysis.md` R-01, `dependability-analysis.md:246`, `CLAUDE.md` | 177 hostile PSBTs | 185 files |
| `README.md:177` | three AI audits | four, with the one of 2026-12-20, and this one |
| `AUDIT.md`, sections 2 and 5 | two earlier audits as the known list | Neon, Carbon and the skill audit are missing, so a reporter could claim a reward for one of their findings |
| `docs/pending.md`, header | last update 2026-12-17, 216,035 B | later entries; 218,447 B |
| `docs/pending.md`, row L4, L9 | a PSBT without its previous tx "can still be signed" | refused since IND-H7, unless the setting is on |
| `docs/release-notes.md`, title | build of 2026-12-18 | the hash is of the build of 2026-12-21 |

The device results on record are of firmware `4637ea4e...` with bootloader
`e19cc1bb...`. **No device test is recorded for the build audited here.**

## 7. Missing requirements and tests

### Requirements

| Area | Requirement I would add |
|---|---|
| SIG | The relative lock shown shall be the longest of all the inputs (OP-01) |
| SIG | HIGH FEE shall also appear above a stated fee rate, and the rate shall be shown for every fee (OP-04) |
| SIG | The index of an own output shall be compared with the inputs of its own branch (OP-09) |
| SSS | A split shall show K, N and the fingerprint of the seed, and say that shares of different splits do not mix (OP-02) |
| OBF | An obfuscation that leaves the entropy unchanged shall be refused, or said in red (OP-05) |
| OPR | A text the user must check shall show its spaces (OP-06) |
| OPR | No two characters of the font shall differ by fewer than n pixels (OP-08) |
| SD | A block read whose CRC16 is wrong shall be refused (OP-07) |
| SD | The erase warnings shall say whether the vault has records (OP-13) |
| BAK | Every backup shall say that the passphrase is not included when one is loaded (OP-16) |
| DEC | SR-DEC-001 shall state what the bootloader shows before the game (OP-03) |
| BL, DEC | SR-BL-006, SR-BL-012 and SR-DEC-001 contradict each other and shall name each other (OP-03) |

### Tests

| Test | Checks |
|---|---|
| `test_malicious.c`: two inputs, sequences 1 and 65,535; one of blocks and one of time; the long one first and last | OP-01 |
| `test_malicious.c`: inputs `/1/3` and `/0/240`, output `/0/250`, no warning; output `/0/400`, warning | OP-09 |
| `test_malicious.c`: a fee of 9 % at a high rate; a fee over 4 BTC | OP-04 |
| `test/opsec/`: every bit of the 68 bytes of a slot flipped, each refused or listed as known | OP-07 |
| `test/opsec/`: the identities of each obfuscation | OP-05 |
| Simulator: shares of two splits merged | OP-02 |
| Simulator: BACK on every screen that waits for a key leaves it, from a list of exceptions | OP-14 |
| `test/ui/`: distance between every pair of characters | OP-08 |
| Device: the decoy seen **from the moment the power goes on**, with official and unofficial firmware | OP-03 |

### How the tests could be wrong

- **They stop at the border of a program.** The simulator starts at `main()`
  of the application and the bootloader has its own benches. What the user
  sees is both, one after the other; OP-03 lives in between. One device test
  that films the first ten seconds in each configuration would cover it.
- **`trace.py` counts names, not checks.** A requirement is covered when a
  test or bench names it, whether or not the test can see it broken. The
  figure "104 of 104 named by a bench" is true and says less than it seems to:
  SR-SIG-009 is named by the bench that lets OP-01 and OP-09 through.
- **Reference screenshots freeze what was accepted.** 714 screens are
  compared pixel by pixel with themselves. A text that misleads passes for
  ever. Most of section 4 was in the references, in plain sight.
- **Vectors written with the fix.** `OWN-relative_lock_*` were written by the
  same hand on the same day as `psbt_relative_lock()`, with the case the code
  handles.

## 8. Tried, and it held

The first five on the simulator, the rest by reading or with the list of words
and the font.

- A PSBT that pays twice to the same address: two pages, two amounts.
- One that sends everything back to the user: "ALL GOES BACK TO YOU", each
  key checked.
- An own address without its path: shown as sent, never as change.
- An own output at `/0/65000`: "HIGH CHANGE INDEX", and its index in cyan.
- Passphrases with double and trailing spaces are kept exactly, with the right
  count.
- An empty KEF key: refused.
- BIP39 words under the closest letters of the font: no pair collides.
- Share IDs: a repeated ID is refused; a slot's ID is used in the merge.
- BBQr and fountain decoders, read again: every offset is checked against the
  buffer before it is written, and a series cannot be changed half way.
- The address parser of SEED RECOVERY: the 40 byte program goes to its own
  buffer (AUD-H1 stays fixed).

## 9. Annex: how to reproduce

Simulator scripts for `test/sim/seedmate_sim.exe SCRIPT FOLDER 1`, after
`build_sim.bat`, from a copy of `test/sim` (they write card images). Only test
seeds are used.

**PSBTs** (OP-01, 04, 09, 15): with the helpers of
`test/psbt/gen_malicious_own.py` (`key`, `p2wpkh`, `funding`, `kv`, `keypath`,
`varint`), one input per (chain, index, amount, sequence) of `m/84'/0'/0'`,
each with its previous tx and path:

| File | Inputs | Outputs |
|---|---|---|
| `a_lock.psbt` | /0/0 500,000 seq 1; /0/1 500,000 seq 65535 | external 500,000; /1/0 499,000 |
| `b_idx.psbt` | /1/3 500,000; /0/240 500,000 | /0/250 999,000 |
| `c_own_nopath.psbt` | /0/0 500,000 | /0/0 499,000, without its path |
| `d_fee5btc.psbt` | /0/0 100 BTC | external 90 BTC; /1/0 5 BTC |
| `g_fee9pct.psbt` | /0/0 1 BTC | external 0.8 BTC; /1/0 0.11 BTC |

Load the abandon seed, then SIGN > FROM SD.

**Two splits** (OP-02): run `shamir.txt`, which leaves shares 1 and 2 in slots
4 and 5 of `out/sd_card_sss.img`. With that card run the same split again with
other pauses between the sixteen stops, go to share 2 and save it to slot 5
(OVER). Then the steps of `shamir_merge.txt`.

**Obfuscation** (OP-05): the steps of `obfus_shift.txt` with `key UP 15560`
(128), and of `obfus_add.txt` with `key UP 245960` (2048).

**Spaces** (OP-06): the steps of `kef_passphrase.txt` up to the passphrase by
QR, with `scan text correct  horse` and `scan hex
636f727265637420686f72736520`.

**Slot bytes** (OP-07): in `out/sd_card.img` change byte 512 + 66 from 0x76 to
0x77, or byte 512 + 65 from 0 to 1, and load slot 2 as `sd_load.txt` does.

**A share as a wallet** (OP-10): `out/sd_card_sss.img`, LOAD SEED WORDS >
FROM SD, slot 4, WALLET, ADDRESSES, RECEIVE ADDRESS.

**Gap** (OP-11): on RECEIVE ADDRESS, `key DOWN 6700`.

**Vault only** (OP-13): `out/sd_card.img` with sector 1 set to zero, SD CARD >
INITIALIZE CARD; stop at the warning.

**Stopwatch** (OP-14): the steps of `shamir.txt` to `293_timer_entropy`, then
`key BACK`, `key LEFT`, `key BACK 2000`.
