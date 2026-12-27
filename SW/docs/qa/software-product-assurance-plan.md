# Seedmate firmware - Software Product Assurance Plan (SPAP)

| Document | SM-SPAP |
|---|---|
| Issue | 1.3 (approved) |
| Date | 2026-12-27 |
| Software item | Seedmate Lynx application firmware and bootloader |
| Criticality category | B (section 4) |
| Status | Issue 1.0 approved by the project owner on 2026-11-25, issue 1.1 on 2026-12-17, issue 1.2 on 2026-12-18; issue 1.3 on 2026-12-27; a change raises the issue (1.4, 1.5...; 2.0 for a change of criticality or of the deviations) |

Structure after the DRD of the SPAP, ECSS-Q-ST-80C Rev.2 Annex B. Where this
plan refers to a requirement of a standard it gives its identifier, e.g.
ECSS-E-ST-40_0860135.

## 1. Introduction

Seedmate is an offline hardware device for Bitcoin seeds: it creates and
loads BIP39 seeds, makes and recovers backups (SeedQR, SD card, encrypted
KEF, Shamir, XOR, obfuscation, cards), derives keys (BIP32, BIP85, Nostr),
shows addresses and signs PSBT transactions, single sig and multisig. A
mistake in it can lose its user's funds or give them to someone else.

The purpose of this plan is to make the way the firmware is specified,
verified and validated explicit and checkable by anyone: every requirement
has an identifier, a verification method and a validation method; every
test names the requirements it covers; every release has a report of what
was checked, how, and on which binary. The plan follows the European space
software standards, tailored to a project of this size as section 9 states.
It is not a certification: no independent body has assessed it.

## 2. Applicable and reference documents

| Id | Document |
|---|---|
| AD1 | ECSS-E-ST-40C Rev.1, Space engineering - Software, 30 April 2025 |
| AD2 | ECSS-Q-ST-80C Rev.2, Space product assurance - Software product assurance, 30 April 2025 |
| AD3 | MISRA C:2012, Guidelines for the use of the C language in critical systems (from phase 2) |
| RD1 | ISO/IEC/IEEE 29148, Requirements engineering (how requirements are written) |
| RD2 | NIST SP 800-218 v1.1, Secure Software Development Framework |
| RD3 | BIP32, BIP39, BIP44, BIP48, BIP49, BIP67, BIP84, BIP85, BIP86, BIP143, BIP146, BIP173, BIP174, BIP340, BIP341, BIP350, BIP370, BIP371, BIP380, BIP389; SLIP-0132; RFC 1924, RFC 2104, RFC 6979, RFC 8018, RFC 8554; FIPS 180-4, FIPS 197, NIST SP 800-38D; BCR-2020-005, BCR-2020-006, BCR-2020-007, BCR-2020-010, BCR-2020-012, BCR-2020-015; BBQr; SeedQR; Krux KEF; NIP-06, NIP-19; EFF Short Wordlist 1 |
| RD4 | `SW/CLAUDE.md`, the project rules and the description of every function |
| RD5 | `SW/docs/security-audit.md` and `SW/docs/security-audit-independent_LLM.md`, the security audits; the AI audits of December 2026 as delivered (`SW/docs/security-audit-Neon-2026-12-16.md`, `SW/docs/security-audit_carbon.md`, `SW/docs/security-audit-skill-2026-12-20/`, `SW/docs/security-audit_opus5_6.md`), with their decisions in sections 17 to 19 of the first |

## 3. Terms

| Term | Meaning in this project |
|---|---|
| Verification | Checks of the software on a host computer, with no device: the host benches of `SW/test/` and of `bootloader/test/`, which compile the firmware's own sources (or extract them from `main.c`) and compare their results with independent references; plus reviews, analyses and inspections of documents and code. It answers "is the software built right?" (AD1, 3.2: outputs consistent with their inputs and specifications). |
| Validation | Checks of the final product on the real device in real use: the tests of `SW/docs/validation/firmware_validation.html`, run on a production board with the firmware of the release, recorded in `validation_results.json`. It answers "is it the right product?" (AD1, 3.2: requirements correctly and completely implemented in the final product). |
| T - Test | The requirement is checked by running the software and comparing its results with the expected ones: a host bench (verification) or a device test (validation). |
| A - Analysis | The requirement is checked by reasoning or calculation without running it: worst cases, memory budgets, probabilities, coverage of code that cannot be run. |
| R - Review | The requirement is checked by a recorded review of a document or of the code against it. |
| I - Inspection | The requirement is checked by looking: at the device, the screen, the hardware, a file or a build output. |
| Project owner | The person who owns the product, approves this plan, the requirements and every release, and runs the validation. |
| Developer | Who writes the code, the benches and the documents: today an AI assistant working under the project owner's direction. |
| Independent AI reviewer | An AI model of another provider than the developer's, which did not write the code it reviews and works without access to the developer's sessions. It is technically independent of the developer (another model, another training, another author) but not managerially: the project owner directs it. It reviews; it does not run the device or the benches (section 5.1). |
| NCR | Nonconformance report: a requirement not met, found by any activity (test, review, audit). |
| SPR | Software problem report: a defect reported against a released version. |

## 4. Criticality

The firmware handles the user's seeds and signs transactions that move their
funds. AD2 Table D-1 sets the criticality of software from the severity of
what its failure can cause, with the severity categories of the system
standards it refers to (ECSS-Q-ST-30 and ECSS-Q-ST-40). There, category I,
catastrophic, covers loss of life, life-threatening or permanently disabling
injury, and damage of that scale (loss of a whole system or facility, severe
harm to the environment); category II, critical, is the next level. The worst
outcome of a Seedmate failure, a user's funds lost or stolen, cannot be undone
and is classified as category II, critical.

For a category II function, Table D-1 gives category B when "no compensating
provisions exist". A compensating provision is something outside the software
that stops its failure from causing that outcome, such as an independent
backup system or a hardware interlock. Seedmate has none: the checks a careful
user may make (comparing an address on another device, keeping a backup of
the seed) are not part of the product, and the firmware cannot know whether
they were made, so they are not counted. **The whole firmware, application and
bootloader, is category B.** No component is classified lower: the project
is small enough to treat every part the same way.

Consequences for verification:

- Code coverage, AD1 ECSS-E-ST-40_0860135: 100 % statement and 100 %
  decision coverage; code that no test can reach is covered by analysis,
  inspection or review of design (ECSS-E-ST-40_0860138). MC/DC is not
  required for category B.
- Every requirement has a verification and a validation method
  (AD2 ECSS-Q-ST-80_0720238), and requirements are correct, unambiguous,
  complete, consistent, verifiable and traceable (ECSS-Q-ST-80_0720237).

## 5. Organization and independence

The project has one project owner and one developer (section 3). The project
owner sets the requirements, decides every deviation and design choice,
reviews the changes, runs the validation on the device and approves each
release. The developer writes the code, the documents and the host benches,
and runs the verification.

AD2 asks for reviews at a defined level of independence from the author
(ECSS-Q-ST-80_0720126) and, where the risks
justify the cost, for independent verification and validation by a third
party (ECSS-Q-ST-80_0720131 for verification, ECSS-Q-ST-80_0720204 for
validation). The developer cannot be independent of its own work. Measures:

1. Every change is reviewed and committed by the project owner, not by the
   developer.
2. Independent reviews and security audits are made by independent AI
   reviewers or by people other than the developer (the first on 2026-11-20,
   RD5), following section 5.1; their findings are recorded as NCRs with the
   decision taken.
3. Every verification compares the firmware with a reference written apart
   from it (Python generators, official test vectors, other wallets), never
   with a copy of the code under test.
4. The source, the benches, the requirements and the reports are public, so
   anyone can repeat them.

Full third party ISVV is not done yet: it is a temporary deviation (D1,
section 9), planned to be closed as section 5.2 says.

### 5.1 Independent AI review

A review by an independent AI reviewer counts as a recorded review (method
R) when:

1. **Input**: it names the exact commit reviewed (hash) and its scope (the
   files, or the requirements, it covers). For a blind review the reviewer
   is not given the earlier audits or the developer's notes.
2. **Record**: the report is kept in the repository as delivered, with the
   model and its version, the date, the commit and the scope at its head.
   It is not edited afterwards; the answers go in a separate record.
3. **Findings**: each one is confirmed or rejected by the project owner with
   the developer, with its reason (a model can report problems that do not
   exist, or misread the code). Confirmed findings become NCRs (6.5) with
   the decision taken; a finding closed without a change keeps its reason
   (for example IND-H9, `SW/docs/security-audit.md` section 16).
4. **Limits**: it is a review only. It never replaces a test (T) of the
   verification or the validation, and it does not run the device or the
   benches; a finding it reports on behaviour is reproduced by a test
   before it is fixed, when a test can show it.
5. **Privacy**: nothing personal of the project owner goes to the reviewer
   (project rule 10); the repository is public, so the code itself reveals
   nothing new.

### 5.2 Third party verification and validation (planned)

The aim is independent software verification and validation (ISVV) by a
third party: a contractor engaged by the project owner, or anyone who
chooses to review the project on their own initiative. The project is
public: anyone may review it at any time, without asking. A review counts
towards closing D1 when it meets these points:

1. **Independence**: the third party did not take part in writing the code
   under review, and states any link to the project. A contractor is
   independent technically and financially; a volunteer technically. The
   report says which.
2. **Evidence package**: everything needed is public and named by a release
   tag: this plan, the SRS and the HWRS, the traceability matrices, the host
   benches with their build files, the validation catalogue and its results,
   the reproducible build procedure and the signed release. Nothing else
   should be needed to repeat the verification.
3. **Scope**: stated in the report as a list of requirements, functions or
   files (for a contractor, agreed in writing before the work starts). The
   critical parts are the ones most worth reviewing: PSBT review and
   signing, key derivation, entropy, the bootloader and its signature check.
4. **Activities**: the third party may review the requirements and the code,
   repeat the host benches, write its own tests, and run the device tests on
   a unit of its own.
5. **Report**: kept in the repository as delivered, with the authors (or
   their chosen public name), the date, the tag and commit, the scope and the
   independence of point 1. Its findings are handled as in 5.1, point 3.
6. **Closure**: D1 is closed for the scope reviewed, and listed as closed for
   that release in the verification report (phase 3); what was not in the
   scope stays under D1.

The project owner decides only whether to engage a contractor, and when.
Reviews by others need no permission; their findings are handled like any
other.

## 6. Software process assurance

### 6.1 Life cycle

Development is continuous on the `master` branch. A release goes through:

1. Freeze: version set (`cVersion`), requirements and tests baselined.
2. Verification: every host bench passes; coverage and static analysis
   reports (from phase 2); traceability complete (no requirement without a
   method, no test without a requirement).
3. Test readiness review (the milestone before validation, AD2 Annex B
   "a milestone immediately before the starting of the software
   validation"): the project owner checks that the build is the reproducible
   one, the reports are complete and every open NCR has a decision.
4. Validation: the device tests on the release binary, recorded.
5. Release: verification and validation reports published, the update file
   signed (LMS, `SW/signatures/`).

### 6.2 Documents

| Document | Where | ECSS reference |
|---|---|---|
| Software product assurance plan | this file | AD2 Annex B |
| Software requirements specification | `SW/docs/qa/software-requirements-specification.md` | AD1 Annex D |
| Hardware requirements specification (the hardware-firmware interface in its section 4) | `SW/docs/qa/hardware-requirements-specification.md` | Outside AD1 and AD2; its own references in its section 2 |
| Software verification plan and software validation plan | Section 7 of this plan | AD1 Annex I and Annex J (folded into this plan) |
| Software validation specification: test cases and their procedures (setup, steps, expected result) | `SW/docs/validation/firmware_validation.html` | AD1 Annex L (the SVS holds the test procedures, 8.2 of its DRD) |
| Software unit and integration test plan: test cases and their procedures | `SW/test/` and `bootloader/test/` (the host benches; the procedure of each is its build file and its code), indexed with what each checks, its reference, requirements, command and record in `SW/docs/validation/host_benches.md` | AD1 Annex K (SUITP) |
| Traceability matrices | generated from the SRS, the benches and the device tests by `SW/test/qa/trace.py`, which fails on gaps (SRS 7) | AD1 Annex D <7>, Annex M |
| Software verification report | generated per release (phase 3) | AD1 Annex M |
| Validation results | `SW/docs/validation/validation_results.json` | AD1 Annex M |
| Software security analysis and risk treatment plan | `SW/docs/qa/security-analysis.md` | AD2 6.2.9, AD1 5.11 |
| Software dependability and safety analysis, with the hardware-software interaction analysis | `SW/docs/qa/dependability-analysis.md` | AD2 6.2.2 |
| Nonconformances | `SW/docs/security-audit.md`, `SW/docs/pending.md` (an NCR register from phase 3) | AD2 7.5 |
| Deviations and waivers of the product (requirements a release or a hardware batch does not meet) | `SW/docs/qa/deviations-and-waivers.md` | ECSS-M-ST-40 (requests for deviation and for waiver) |
| Compliance and tailoring matrix (every requirement of AD1 and AD2 for category B) | `SW/docs/qa/tailoring-matrix.md` | AD2 ECSS-Q-ST-80_0720018, AD1 ECSS-E-ST-40_0860051 |
| Release | the signed `UPDATE.HEX`, `SW/signatures/SIGNATURES.md`, `SW/docs/reproducible-build.md` | AD1 Annex G |
| User manual | The web page `lynx_um.html` (https://www.seedmate.net/lynx_um.html; the sources of the site are kept apart from this repository) and the printed quick guide `SW/docs/manual/quick_guide.html` | AD1 Annex H |
| User support and security reports | `SECURITY.md` (repository root); the register `SW/docs/qa/field-security-reports.md` | AD2 5.2.4, AD1 5.9 |
| Call for independent review (before the first release) | `AUDIT.md` (repository root): target, what to read, report format, rewards | Section 5.2 (ISVV, deviation D1) |
| Manufacturing acceptance test of every unit | `SW/docs/qa/manufacturing-acceptance-procedure.md` (HWRS 5.9) | HWRS |
| Third party software | `SW/docs/qa/software-reuse-file.md` (the reuse file), `THIRD_PARTY_NOTICES.md` (licences), `SW/src/crypto/README.md` | AD1 Annex N (reuse file), AD2 6.2.7 |
| Independent reviews of the documents and their dispositions | `SW/docs/qa/qa-documents-review.md`, `SW/docs/qa/qa-documents-review-dispositions.md` | Section 5.1 |

All documents are in English, in the repository, under configuration
control by git. A report of an independent reviewer is kept as delivered
(5.1), in the language it was written in; its dispositions and the NCRs it
leads to are in English.

### 6.3 Security

Security is treated as a transversal activity (AD2 Annex D: security "might be applied independently of software
criticality"). The security requirements are part of the SRS (area SEC) and
carry the same methods; the audits of RD5 are the security reviews; their
decisions and the assumptions they rest on are recorded there. The security
analysis (`security-analysis.md`) brings them together as assets, threats,
risks, measures and residual risks, and is updated at each release and
audit (its section 11).

### 6.4 Configuration management

- Source: git, every change committed by the project owner.
- Build: reproducible (`SW/docs/reproducible-build.md`): the same `.hex`
  from any clone; its SHA-256 identifies the release.
- Delivery: a release is `UPDATE.HEX` and its LMS signature `UPDATE.SIG`
  (RFC 8554); every one time index is recorded in
  `SW/signatures/SIGNATURES.md` before it is used, and one index signs one
  file only (audit IND-H16). The bootloader shows the
  SHA-256 of the file and verifies the signature before installing.

### 6.5 Nonconformance control

A failed test, a finding of a review or audit, or a defect reported by a user
is a nonconformance; a defect reported against a released version (SPR) is
entered and decided the same way, as an NCR. Each gets an identifier, a severity, a decision (fix,
accept with reason, or defer) and the test that closes it. Accepted
nonconformances keep their reason and the assumption it rests on (example:
IND-H9 in RD5, section 16). From phase 3 they are kept in one register. A
nonconformance of a delivered release or batch that is accepted without
being corrected becomes a waiver in `deviations-and-waivers.md`. The open
work, nonconformances included until the register exists, is listed in
`SW/docs/pending.md`, kept current with every change.

### 6.6 Reuse of software

Third party code is used unchanged where possible, and every local change is
marked "Seedmate" in the code and listed. The reused code is: trezor-crypto
(`crypto/README.md`), the Gladman AES and GCM, FatFs, Petit FatFs
(bootloader), tinf, QRCode, the Shamir secret sharing and `memzero` of
`SSS/`, `sha256.c` (crypto-algorithms), `sha512.c` (WjCryptLib), and the code
generated by Microchip MCC / Harmony (`config/`, treated as reused code).
Each is checked against its upstream (identical files, or a list of
differences) and covered by host benches with official vectors; the
upstream release or commit of each, its changes, verification, licence and
advisories are in the reuse file (`software-reuse-file.md`), checked at every
release. Coverage and coding rules apply to them as deviation D3 states.

## 7. Verification and validation

### 7.1 Methods per requirement

Every requirement of the SRS has two methods: one for verification and one
for validation, each T, A, R or I (section 3). A requirement whose only
evidence is on the device has a verification method R or A (the code is
reviewed or analysed against it); a requirement that cannot be observed on
the device (for example, that a buffer is wiped) has a validation method R,
A or I and its verification is a host test where one is possible.

### 7.2 Coverage goals

| Level | Goal |
|---|---|
| Requirements | 100 %: every requirement has its two methods, and every method of type T names at least one test (traceability, `SW/test/qa/trace.py`) |
| Tests | 100 %: every host bench case and every device test names the requirements it checks |
| Code, statements and decisions | 100 % (category B, ECSS-E-ST-40_0860135), measured on the host benches (phase 2); code not run on the host (screens, state machine, drivers) covered by device tests and by analysis or review of design, recorded per function |

### 7.3 Static analysis and coding rules (phase 2)

MISRA C:2012 for the project's own code, as its compliance record
`SW/docs/misra.md` states it (SR-QUA-003): the mandatory rules with no
violation, each required rule followed or covered by a deviation record (one
per rule, with its reason and compensation, for example `setjmp` / `longjmp`
of AUTO UNLOAD), the advisory rules applied or disapplied by name, and in the
critical files every finding of the rules that can hide a defect reviewed
with its reason. Checked with cppcheck's MISRA addon (`SW/test/misra/run_misra.py`,
which fails on a finding of those rules without a reason, HOST-16) on every
change of the critical files and before each release. The application and the
bootloader already build with `-Wall -Werror`, and both builds are
reproducible (`SW/docs/reproducible-build.md`).

### 7.4 Regression

Every host bench runs, and passes, on every change that touches the code it
covers (project rule 9), before the change is reported; the frozen outcomes (for example `malicious_expected.txt`)
make any change of behaviour visible. Device tests run in full for a major
release and for the changed areas otherwise.

## 8. Metrics

Per release: requirements count and coverage by method; tests per
requirement; code coverage; static analysis findings and deviations; open
NCRs by severity; flash and RAM use against the budget (project rule 3).

## 9. Tailoring and deviations

The plan follows AD1 and AD2 for category B, except where this table says
otherwise. The clause by clause matrix (AD2 Annex D, AD1 Annex R, category
B column) is `tailoring-matrix.md`: the status of every requirement of both
standards and where its evidence is.

| Id | Requirement of the standard | Deviation | Reason and compensation |
|---|---|---|---|
| D1 | Independent verification and validation by a third party (AD2, where the risks justify the costs) | Not performed yet: temporary, to be closed by a third party ISVV (5.2) | One owner and one developer today. Until then, partly compensated by the measures of section 5: reviews by independent AI reviewers (5.1, technically independent, not managerially), independent references, public evidence that anyone can repeat. |
| D2 | Reviews at a defined level of independence from the author | Reviews by the project owner, who directs the work, and by independent AI reviewers (5.1) | The owner is not independent of the work the owner directs; an independent AI reviewer is technically independent of the developer. Together they give review independence, but not managerial independence. |
| D3 | 100 % statement and decision coverage | Measured on the host; code that only runs on the device covered by device tests plus analysis or review of design per function; third party code covered by its official vectors, not measured | The firmware cannot run instrumented on the device (no room for coverage counters in 32 KB of RAM). ECSS-E-ST-40_0860138 allows analysis, inspection or review of design for code that tests cannot reach. |
| D4 | Customer / supplier roles, milestone reviews (SRR, PDR, CDR, QR, AR) | One test readiness review and one release review per release | No customer: the project owner holds both roles; the documents of each review are those of 6.1. |
| D5 | Software design document (AD1 Annex F) | Not written as a separate document | The design is described in `SW/CLAUDE.md` (source layout, one entry per module and function) and in the code; every function of the firmware is described there, kept current with every change. |
| D6 | Interface control document (AD1 Annex E) | Interfaces specified in the SRS (area IF) | The external interfaces are few and standard (SD card, QR scanner, display, buttons, file and QR formats of RD3). |

## 10. Phases

| Phase | Content | State |
|---|---|---|
| 1 | This plan; the SRS and the HWRS with methods; the traceability matrices generated and checked by a script; the clause by clause tailoring matrix; the security and the dependability analyses | Done: the v1.0 documentation baseline approved on 2026-12-17 (plan and HWRS issue 1.1, SRS, tailoring matrix, the two analyses, the reuse file and the acceptance procedure issue 1.0); the tailoring matrix keeps D7, D8 and its open rows as proposals to decide |
| 2 | Static analysis (MISRA C:2012) and code coverage of the host benches | Done on 2026-12-14 and 2026-12-15: coverage report (`SW/test/coverage/`), MISRA compliance record (`SW/docs/misra.md`, deviations approved on 2026-12-15) |
| 3 | Verification report and validation report generated per firmware release, and per hardware revision its qualification report and the acceptance records of its units (HWRS 5.9), each listing the deviations and waivers it keeps; NCR register | Started on 2026-12-16: the reuse file (`software-reuse-file.md`), the register of field security reports and the procedure of the acceptance test (`manufacturing-acceptance-procedure.md`, approved on 2026-12-17; its current limits and the fixture to set with the first batch); the reports and the NCR register not started |
| 4 | Third party ISVV (5.2), which closes D1 for its scope | Open: no third party review yet; open to anyone, or to a contractor the project owner engages |

## 11. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 | 2026-11-25 |
| Project owner | Approved, issue 1.1 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.2 (corrections of the documentation review) | 2026-12-18 |
| Project owner | Approved, issue 1.3 (brought up to date) | 2026-12-27 |

## 12. Change record

| Issue | Date | Changes |
|---|---|---|
| 1.0 | 2026-11-25 | First approved issue. |
| 1.1 | 2026-11-28 | After the independent QA review (`qa-documents-review.md`, findings QA-08, QA-10, QA-11, QA-15, QA-16, QA-17): software item named Seedmate Lynx; specifications added to RD3; reviews of the documents in 6.2; reports of independent reviewers kept in their language (6.2); delivery as `UPDATE.HEX` and `UPDATE.SIG`, one index per file (6.4), SPR handled as an NCR and the open work in `SW/docs/pending.md` (6.5); the whole reuse list (6.6); `-Wall -Werror` and the reproducible build stated for the application and the bootloader (7.3); host benches pass before a change is reported (7.4); every function described in `SW/CLAUDE.md` (D5); phase 3 covers hardware revisions. The process rules SR-QUA-001, SR-MNT-001, SR-MNT-002 and SR-CFG-002 moved here from the SRS (6.4, 6.5, 7.4, D5). Deviations unchanged. On 2026-12-15: the security analysis and the dependability analysis added (6.2, 6.3, phase 1), phase 2 recorded as done (10). On 2026-12-16: the reuse file, the user support and security report policy, the register of field security reports and the acceptance procedure added to the records of 6.2, and the user manual named as it is. |
| 1.1 (approved) | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. |
| 1.2 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: the approval table brought up to date; the traceability matrices named as generated by `SW/test/qa/trace.py` (DOC-07). |
| 1.3 | 2026-12-27 | Brought up to date, no rule or deviation changed: the AI audits of December 2026 in RD5; the acceptance procedure no longer a draft (section 10, phase 3). Approved by the project owner on 2026-12-27. |
