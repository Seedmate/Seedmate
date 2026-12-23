# Audit Seedmate Lynx

Seedmate Lynx is an offline device that holds a Bitcoin seed while it is in
use and signs transactions with it. A defect in it could make someone lose
their funds, so before the first unit ships the project wants an
independent review of the firmware, the bootloader and the release signing.
Everything needed is in this repository, and since no device has shipped
yet, every risk and every problem found can be discussed in public.

## Rewards

| What | Reward |
|---|---|
| The first complete audit report (section 4) of the target below, made with Astra 6.3 | 50,000 sats |
| A critical flaw that is not already known (section 5), with its proof | 50,000 sats more |

The first report is the first one received at support@seedmate.net, by the
time of the email. The project owner decides whether a report is complete
and whether a flaw is critical and new, and publishes the reason with the
decision. Payment by Lightning or on chain, to an address the reporter gives.

## 1. Target

- Repository: https://github.com/Seedmate/Seedmate, branch `master`, at the
  tag announced with this campaign (state the commit you audited in the
  report).
- In scope: the application firmware (`SW/src/`), the bootloader
  (`bootloader/src/`), the release signing page
  (`SW/signatures/lms_sign.html`) and the build (`SW/docs/reproducible-build.md`).
- Useful but out of scope for the rewards: the test benches (`SW/test/`),
  the offline tools (`SW/tools/`), the hardware design (`HW/`) and the web
  site. A finding there is welcome and recorded, not rewarded.

## 2. Read first

Give the model these, in this order, before the code:

1. `SECURITY.md`: how to report.
2. `SW/docs/qa/security-analysis.md`: assets, attackers, entry points and
   the 26 risks with their measures and the residual risk the project
   accepted.
3. `SW/docs/qa/dependability-analysis.md`: the failure modes and the
   hardware faults.
4. `SW/docs/qa/software-requirements-specification.md`: what the firmware
   must do (196 requirements) and how each is checked.
5. `SW/docs/security-audit.md` and `SW/docs/security-audit-independent_LLM.md`:
   the earlier audits, with every finding and its decision (sections 17 to 19
   of the first are the AI audits of December 2026).
6. `SW/docs/pending.md`: open work, decisions and known limits.
7. `SW/docs/qa/software-product-assurance-plan.md` and
   `SW/docs/qa/tailoring-matrix.md`: the quality programme (ECSS-E-ST-40C and
   ECSS-Q-ST-80C, criticality B) and what it does not meet.
8. `SW/docs/validation/host_benches.md` and
   `SW/docs/validation/firmware_validation.html`: what is already tested on
   a PC and on the device; `SW/docs/validation/mutation_tests.md` for what
   the tests are known to miss.
9. `SW/CLAUDE.md`: the project rules and a map of every source file.

Then the code, starting where a defect costs the most: the signing decision
(`psbt_plan_signing()` and `psbt_check_owner()` in `SW/src/main.c`),
`SW/src/psbt.c`, `SW/src/psbt_sign.c`, `SW/src/descriptor.c`, the wipes
(`session_wipe()`, `secrets_wipe()`, `stack_wipe()`), `SW/src/vault.c`,
`SW/src/kef.c`, the readers of outside data (`fountain.c`, `bbqr.c`,
`sd_files.c`), and the bootloader (`hex_flash.c`, `boot_lms.c`, `pff.c`).

## 3. What to look for

Above all, look from angles the project has not taken. The documents of
section 2 show how the firmware was reviewed and tested so far, and every
earlier audit followed much the same path; an independent review is worth
most where it does not. Question the assumptions behind the measures, not
only the measures: the threat model and the attackers it leaves out, what
the user is expected to do and may not, the order in which things happen,
what two features do together, what the documents never mention, and how
the tests themselves could be wrong. The list below is where defects
would cost the most, not a limit to what to look at.

- Anything that makes the device sign other than what it shows, call an
  output change when it is not, or show a wrong address.
- A seed, key or passphrase that leaves the device without the user asking
  for it, or that outlives the session: written to an SD card or shown in a
  QR code the user did not choose, sent to the QR scanner, revealed by a
  signature (a weak or repeated nonce), or left in memory after UNLOAD SEED,
  AUTO UNLOAD or a return to the main menu. Someone holding the device while
  a seed is loaded can show it on screen on purpose; that is accepted
  (security analysis R-08) and is not a finding.
- Malformed input (PSBT, descriptor, QR, BBQr, UR, SD card, update file)
  that writes out of bounds, loops, or is accepted when it should not be.
- A seed generated wrongly: one that is not what the user's coins, dice,
  cards or other input give (so another tool would not rebuild it from the
  same input), that loses entropy on the way (bits dropped, repeated or
  biased, a wrong checksum word), or that mixes in data the user did not
  enter.
- A backup that does not restore the seed while the device says it does.
- A firmware update that installs unsigned or modified code as official,
  or leaves the device unrecoverable.
- Places where the documents claim something the code does not do.
- Missing requirements: something the firmware does, or should do to be
  safe, that no requirement of the SRS states (a behaviour, a refusal, a
  limit, a wipe), or a requirement too vague to be tested.
- Missing tests: a requirement, a refusal or a branch of the code that no
  host bench (`SW/docs/validation/host_benches.md`) and no device test
  (`SW/docs/validation/firmware_validation.html`) checks, or a test that
  would pass even if the code were wrong (`SW/test/qa/trace.py` lists which
  test names which requirement; the coverage and mutation records list the
  code no bench reaches or detects).

## 4. A complete report

- The commit audited, the model and its version, and the date.
- What was reviewed: every file or function, and what was not.
- Each finding: severity (critical, high, medium, low), file and line, what
  goes wrong, the conditions, and how to reproduce it.
- The missing requirements and missing tests found (section 3), each with
  the requirement or test you would add; these count for a complete report,
  not as critical flaws.
- A finding of the known lists (section 5) is not a finding: say "known"
  and why the existing measure is or is not enough, if you think so.
- Plain text or Markdown, in English, by email to support@seedmate.net with
  the subject "AUDIT: <your name or handle>".

## 5. Critical and new

**Critical**: under realistic conditions a user could lose funds, or their
seed, key or passphrase could be revealed, or a backup the device reported as
good could not restore the seed.

**New**: not already in any of these:

- the risks and residual risks of `SW/docs/qa/security-analysis.md`
  (section 7) and the failure modes of `SW/docs/qa/dependability-analysis.md`,
  including the risks the project accepted (for example no protection
  against power analysis while a seed is loaded, R-09; no anti-rollback of
  firmware, R-11);
- the findings of `SW/docs/security-audit.md` and
  `SW/docs/security-audit-independent_LLM.md`;
- `SW/docs/pending.md`, `SW/test/psbt/malicious_gaps.txt` and the open
  survivors of `SW/docs/validation/mutation_tests.md`.

**Proof**: a critical flaw needs something that shows it: a PSBT or file
that triggers it, a host bench case (for example in
`SW/test/psbt/test_malicious.c`), a script for the firmware simulator
(`SW/test/sim/`), or exact steps on a device. A flaw that only a person with
the device open and lab equipment could cause is judged by the security
analysis's attacker T-6, whose risks the project accepted.

## 6. What happens with the report

The report is answered within 7 days. With the reporter's permission it is
kept in the repository as delivered, next to the earlier audits, with the
disposition of every finding (fixed, accepted with the reason, or rejected
with the reason), as `SW/docs/qa/qa-documents-review-dispositions.md` does
for the review of the documents. Fixes go into the next release candidate
and the release notes name the finding and, if the reporter agrees, the
reporter.

Never send a real seed, passphrase, xpub, descriptor, address or PSBT of a
wallet that holds funds; use test seeds.
