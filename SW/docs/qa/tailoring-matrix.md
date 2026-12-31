# Seedmate - ECSS tailoring and compliance matrix

| Document | SM-TAILOR |
|---|---|
| Issue | 1.3 (approved) |
| Date | 2026-12-31 |
| Applies to | `software-product-assurance-plan.md` (SPAP), issue 1.3, section 9 |
| Standards | AD1 ECSS-E-ST-40C Rev.1 and AD2 ECSS-Q-ST-80C Rev.2 (30 April 2025), category B |

## 1. Purpose

This matrix states, requirement by requirement, how the project meets the
two standards for criticality category B: AD2 Annex D (Table D-2) and AD1
Annex R give the category B applicability, this matrix gives the project's
status and where the evidence is. It is the compliance matrix both standards
ask for (ECSS-Q-ST-80_0720018 and 0720019, ECSS-E-ST-40_0860051 and
0860052) and the clause by clause tailoring that SPAP section 9 announces.

Every requirement of both standards is listed once, by its identifier, in
the order of the standard (296 of AD2, 278 of AD1). The subjects are short
descriptions written for this matrix, not the text of the standards: read
the standard for the requirement itself.

## 2. How to read it

- **Cat. B**: what the tailoring annex says for category B. "Y" is
  applicable; "By security level" is the security assurance requirements of
  AD2 6.2.9 and 6.2.10, applied by the project in full since its security is
  the reason it exists; "Y (table of the clause)" is a clause with its own
  table per category (code coverage).
- **Status**:
  - **Applied**: met today; Where says how.
  - **Planned, phase n**: met by a phase of the SPAP (section 10) that is
    not finished; **Planned, HW test spec**: met by the hardware test
    specification still to be written.
  - **Tailored, Dn**: not met as written, covered by the deviation Dn of
    SPAP section 9.
  - **Proposed D7 / D8**: not met, and no deviation of SPAP 1.0 covers it;
    section 3 proposes one. Not in force until the project owner decides.
  - **Open**: not met and not decided: section 4 groups them, with a
    suggestion each.
  - **Not applicable**: the subject does not exist in this project (no
    subcontractor, no ground segment, no scheduler...); Where gives the
    reason.
  - **Deleted**: removed by the standard itself.

## 3. Proposed deviations (for the project owner's decision)

Requirements that no deviation of SPAP 1.0 covers and that the project does
not plan to meet. If accepted, they go to SPAP section 9 in its next issue.

| Id | Requirement of the standard | Proposed deviation | Reason |
|---|---|---|---|
| D7 | Organisational processes required by AD2 and by the standards it calls: training plans and records, process capability assessment (ISO/IEC 33002) and improvement, audits of processes (ECSS-Q-ST-10), nonconformance review boards (ECSS-Q-ST-10-09), project risk management (ECSS-M-ST-80), critical item control (ECSS-Q-ST-10-04), effort and duration metrics, and the organisational independence of the product assurance and security managers | Not run as separate processes | One project owner and one developer: the owner holds every role. Product risks are handled by the audits and the decisions recorded for each finding; competence is shown by results that are reviewed and public. |
| D8 | Plans as separate documents: software development plan (AD1 Annex O), configuration management plan (ECSS-M-ST-40), maintenance plan (AD1 Annex T) | Their content is in the SPAP and in `SW/CLAUDE.md` | The same reason as D5. The SPAP already folds in the verification and validation plans (SPAP 6.2). |

D4 is also used here for every requirement whose actor is the customer
(requirements baseline, project reviews, customer approvals and witnessing,
acceptance by the customer). D4's text in SPAP 1.0 names the customer and
supplier roles and the milestone reviews; a wording that also says "the SRS
is both requirements baseline and technical specification" would make those
rows explicit.

## 4. Open points, grouped

| Group | Requirements | What is missing | Suggestion |
|---|---|---|---|
| Analyses (O-SA) | Q-80 6.1.4b; E-40 5.11.5.6h-i (3 rows left) | Written on 2026-12-15, approved on 2026-12-17: `security-analysis.md` (SSA) and `dependability-analysis.md` (DSA, with the HSIA); 43 rows now point to them. Left: the sanitisation of the media of the signing computer and its records (SSA 9, REC-04). | Add the sanitisation step and its record line to `SW/signatures/SIGNATURES.md` (owner's decision). |
| SPAP wording (O-W) | Q-80 6.3.5.18, 7.1.5, 7.2.3.5; E-40 5.3.5.4, 5.11.5.4b-c | Small additions: a compiler or device pack change reruns every bench and the full validation; code size and complexity in the metrics; the hardware revision of the board in the validation records; the test readiness review names the review of the validation catalogue, the security test results and the test security measures (test seeds only). | Add to the next SPAP issue, and the board revision to the validation page. |
| Other (O) | Q-80 5.5.6, 6.3.3.5-6, 7.5.2a | Export classification of a cryptographic device (dual use rules) not assessed; no design complexity measure; the firmware version is not marked on the device (it can be updated, and is shown on screen). | Assess the export question; add complexity to phase 2; take the marking as a deviation or a waiver. |

## 5. Summary

| Status | ECSS-Q-ST-80C Rev.2 | ECSS-E-ST-40C Rev.1 | Total |
|---|---|---|---|
| Applied | 168 | 158 | 326 |
| Planned, phase 3 | 19 | 2 | 21 |
| Planned, HW test spec | 1 | 0 | 1 |
| Tailored, D1 | 6 | 4 | 10 |
| Tailored, D2 | 2 | 0 | 2 |
| Tailored, D3 | 2 | 2 | 4 |
| Tailored, D4 | 15 | 34 | 49 |
| Tailored, D5 | 0 | 20 | 20 |
| Tailored, D6 | 0 | 1 | 1 |
| Proposed D7 | 23 | 2 | 25 |
| Proposed D8 | 4 | 3 | 7 |
| Open, analyses | 1 | 2 | 3 |
| Open, SPAP wording | 3 | 3 | 6 |
| Open | 5 | 0 | 5 |
| Not applicable | 44 | 47 | 91 |
| Deleted | 3 | 0 | 3 |
| **Total** | **296** | **278** | **574** |

Sections 6 and 7 list every requirement. `SW/test/qa/check_srs.py` checks
that each appears once with a valid status, that each deviation named is in
SPAP section 9 (or proposed in section 3), and that this summary matches the
rows.

## 6. ECSS-Q-ST-80C Rev.2 (AD2), Annex D, category B

#### 5.1 Organisation and responsibility

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.1.1a | 0720001 | Organisation and tasks defined | Y | Applied | SPAP 5 |
| 5.1.2.1a | 0720002 | Responsibility and authority documented | Y | Applied | SPAP 3, 5 |
| 5.1.2.2a | 0720003 | Interfaces of every organisation involved | Y | Applied | SPAP 5, 5.1, 5.2 |
| 5.1.2.3a | 0720004 | Delegation of PA tasks to lower level suppliers | Y | Not applicable | No lower level software supplier |
| 5.1.3.1a | 0720005 | Adequate PA resources | Y | Applied | SPAP 5 |
| 5.1.3.2a | 0720006 | Reviews and audits by people not in the work | Y | Tailored, D2 | SPAP 5, 5.1 |
| 5.1.4.1a | 0720007 | Person responsible for software PA named | Y | Applied | The project owner (SPAP 5) |
| 5.1.4.2a | 0720008 | PA manager reports to project manager, organisational independence | Y | Proposed D7 | One person holds project management and product assurance |
| 5.1.5.1a | 0720009 | Provision of skills and resources (training plan) | Y | Proposed D7 | One project owner and one AI developer (SPAP, section 5); competence shown by reviewed results |
| 5.1.5.2a | 0720010 | Training records | Y | Proposed D7 | As 0720009 |
| 5.1.5.3a | 0720011 | Trained personnel available for each task | Y | Proposed D7 | As 0720009 |
| 5.1.5.4a | 0720012 | Training subjects from tools and methods | Y | Proposed D7 | As 0720009 |
| 5.1.5.4b | 0720314 | Training in security analysis and secure coding | Y | Proposed D7 | As 0720009 |

#### 5.2 Product assurance programme management

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.2.1.1a | 0720013 | SPAP written to its DRD | Y | Applied | SPAP (structure after AD2 Annex B) |
| 5.2.1.1b | 0720014 | SPAP standalone or part of the PA plan | Y | Applied | SPAP, standalone |
| 5.2.1.2a | 0720015 | Internal manuals and procedures part of the SPAP | Y | Applied | Project rules of SW/CLAUDE.md, referred to by the SPAP |
| 5.2.1.3a | 0720016 | SPAP revisited at each milestone | Y | Applied | SPAP issue scheme (11) and release life cycle (6.1) |
| 5.2.1.4a | 0720017 | SPAP supplemented for operations before acceptance | Y | Not applicable | No operations phase run by the project: the users operate the device |
| 5.2.1.5a | 0720018 | Compliance matrix with the SPAP | Y | Applied | This matrix |
| 5.2.1.5b | 0720019 | Compliance matrix points to where each output is | Y | Applied | This matrix, column Where |
| 5.2.2.1a | 0720020 | Regular status report of the PA programme | Y | Applied | SW/docs/pending.md, kept current with every change |
| 5.2.2.2a | 0720021 | Contents of the PA report (quality assessment, metrics, findings) | Y | Planned, phase 3 | Verification and validation reports per release (SPAP 10, phase 3) |
| 5.2.2.3a | 0720022 | PA milestone report at each review | Y | Planned, phase 3 | Report of each release (phase 3) |
| 5.2.3a | 0720023 | Software audits per ECSS-Q-ST-10 | Y | Proposed D7 | Product audits are done (RD5); process audits per ECSS-Q-ST-10 are not |
| 5.2.4a | 0720024 | Software alerts per ECSS-Q-ST-10 | Y | Applied | Advisories of the reused code watched at every release (`software-reuse-file.md`, section 4); events in `field-security-reports.md` |
| 5.2.5.1a | 0720025 | Procedures for logging and correcting software problems | Y | Applied | SPAP 6.5 |
| 5.2.5.2a | 0720026 | Contents of a software problem report | Y | Planned, phase 3 | NCR register (phase 3) |
| 5.2.5.3a | 0720027 | Interface between problem reports and nonconformances | Y | Applied | SPAP 6.5 |
| 5.2.5.4a | 0720028 | Problem reporting applied correctly | Y | Applied | Every change and finding reviewed by the project owner (SPAP 5) |
| 5.2.6.1a | 0720029 | Nonconformances per ECSS-Q-ST-10-09 | Y | Proposed D7 | No nonconformance review board; the project owner decides (SPAP 6.5) |
| 5.2.6.1b | 0720030 | NRB with PA and engineering members | Y | Proposed D7 | As 0720029 |
| 5.2.6.1c | 0720312 | NRB disposition criteria (use as is, rework...) | Y | Applied | SPAP 6.5 (fix, accept with reason, defer); waivers in deviations-and-waivers.md |
| 5.2.6.1d | 0720315 | NRB with a security member for security impact | Y | Proposed D7 | As 0720029 |
| 5.2.6.2a | 0720031 | From when the nonconformance procedure applies | Y | Applied | SPAP 6.5 |
| 5.2.7.1a | 0720032 | Quality model used for the quality requirements | Y | Applied | SRS 5.3 to 5.17 (performance, reliability, maintainability, security, human factors...) |
| 5.2.7.2a | 0720033 | Quality characteristics of the model | Y | Applied | SRS 5.3 to 5.17; reusability not required (the firmware is not developed for reuse) |

#### 5.3 Risk and critical items

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.3.1a | 0720034 | Risk management per ECSS-M-ST-80 | Y | Proposed D7 | Product risks handled by the audits and the NCR decisions; no project risk register |
| 5.3.2.1a | 0720035 | Critical item control per ECSS-Q-ST-10-04 | Y | Proposed D7 | As 0720034 |
| 5.3.2.2a | 0720036 | Software critical items identified | Y | Proposed D7 | As 0720034; the whole firmware is category B (SPAP 4) |

#### 5.4 Supplier selection and control

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.4.1.1a | 0720037 | Supplier selection per ECSS-Q-ST-20 | Y | Not applicable | No software supplier |
| 5.4.1.2a | 0720038 | Selection of existing software follows 6.2.7 | Y | Applied | SPAP 6.6 |
| 5.4.2.1a | 0720039 | PA requirements for next level suppliers | Y | Not applicable | No next level supplier |
| 5.4.2.2a | 0720040 | Those requirements given to the customer | Y | Not applicable | No next level supplier |
| 5.4.3.1a | 0720041 | Monitoring of lower level suppliers | Y | Not applicable | No lower level supplier |
| 5.4.3.2a | 0720042 | Review of lower level suppliers' plans | Y | Not applicable | No lower level supplier |
| 5.4.3.3a | 0720043 | Lower level suppliers' processes | Y | Not applicable | No lower level supplier |
| 5.4.3.4a | 0720044 | Lower level suppliers' SPAP to the customer | Y | Not applicable | No lower level supplier |
| 5.4.4a | 0720045 | Safety and dependability results to lower suppliers | Y | Not applicable | No lower level supplier |
| 5.4.5a | 0720316 | Security analysis results to lower suppliers | Y | Not applicable | No lower level supplier |

#### 5.5 Procurement

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.5.1a | 0720046 | Procurement documents per ECSS-Q-ST-20 | Y | Not applicable | No software is procured for the product |
| 5.5.2a | 0720047 | Choice of procured software reviewed by the customer | Y | Not applicable | No procured software, no customer |
| 5.5.3a | 0720048 | Data for each procured software item | Y | Not applicable | No procured software |
| 5.5.4a | 0720049 | Procured software under configuration management | Y | Applied | Tool versions recorded (SW/docs/reproducible-build.md: XC32, MPLAB X, device pack) |
| 5.5.5a | 0720050 | Receiving inspection of procured software | Y | Not applicable | No procured software |
| 5.5.6a | 0720051 | Export constraints identified | Y | Open | Not assessed; a device with cryptography may fall under dual use export rules |

#### 5.6 Tools and development environment

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.6.1.1a | 0720052 | Methods and tools for every activity documented | Y | Applied | SW/CLAUDE.md (build, benches), SPAP 7 |
| 5.6.1.2a | 0720053 | Choice of methods and tools justified | Y | Applied | Vendor toolchain of the MCU; the reproducible build shows it gives the same result anywhere |
| 5.6.1.3a | 0720054 | Correct use of methods and tools verified | Y | Applied | -Wall -Werror, reproducible build checked at each release (SPAP 6.1) |
| 5.6.2.1a | 0720055 | Development environment selection criteria | Y | Applied | Vendor toolchain, command line build (SW/CLAUDE.md) |
| 5.6.2.2a | 0720056 | Suitability of the environment justified | Y | Applied | SW/docs/reproducible-build.md |
| 5.6.2.3a | 0720057 | Environment available before each phase | Y | Applied | Reproducible build checked at the freeze of each release (SPAP 6.1) |

#### 5.7 Process assessment and improvement

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.7.1a | 0720058 | Process capability monitored | Y | Proposed D7 | One project owner and one AI developer (SPAP, section 5) |
| 5.7.2.1a | 0720059 | Process assessment model documented | Y | Proposed D7 | As 0720058 |
| 5.7.2.2a | 0720060 | Assessments per ISO/IEC 33002 | Y | Proposed D7 | As 0720058 |
| 5.7.2.3a | 0720061 | Assessment set by the customer and verified | Y | Proposed D7 | As 0720058 |
| 5.7.2.4a | 0720062 | Competent assessor | Y | Proposed D7 | As 0720058 |
| 5.7.3.1a | 0720063 | Assessment results used to improve | Y | Proposed D7 | As 0720058 |
| 5.7.3.1b | 0720064 | Previous assessments used | Y | Proposed D7 | As 0720058 |
| 5.7.3.2a | 0720065 | Documented improvement process | Y | Proposed D7 | As 0720058 |
| 5.7.3.3a | 0720066 | Evidence of improvement | Y | Proposed D7 | As 0720058 |

#### 6.1 Software life cycle

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 6.1.1a | 0720067 | Life cycle in the SPAP | Y | Applied | SPAP 6.1 |
| 6.1.1b | 0720068 | Phases, inputs, outputs, milestones of the life cycle | Y | Applied | SPAP 6.1, 10 |
| 6.1.2a | 0720069 | Quality objectives used to define the life cycle | Y | Applied | SPAP 4, 6.1, 7 |
| 6.1.3a | 0720070 | Life cycle reviewed against contractual requirements | Y | Tailored, D4 | No contract |
| 6.1.4a | 0720071 | Life cycle reviewed for suitability and resources | Y | Applied | SPAP approved by the project owner (11) |
| 6.1.4b | 0720317 | Disposal of development resources per security requirements | Y | Open, analyses | SSA 9 (development environment); the sanitisation of media to add to SIGNATURES.md, SSA REC-04 |
| 6.1.5a | 0720072 | Mandatory test readiness review | Y | Applied | SPAP 6.1, step 3 |

#### 6.2 Requirements applicable to all processes

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 6.2.1.1a | 0720073 | Activities covered by plans | Y | Applied | SPAP and SW/CLAUDE.md |
| 6.2.1.2a | 0720074 | Plans finished before the activity | Y | Applied | SPAP approved before phase 2 |
| 6.2.1.3a | 0720075 | Plans updated at each milestone | Y | Applied | SPAP issue scheme |
| 6.2.1.4a | 0720076 | SPAP lists all plans and their relation | Y | Applied | SPAP 6.2 |
| 6.2.1.5a | 0720077 | Each plan reviewed against the contract | Y | Tailored, D4 | No contract |
| 6.2.1.6a | 0720078 | Procedures and standards cover every product type | Y | Applied | Project rules (SW/CLAUDE.md), SRS, HWRS |
| 6.2.1.7a | 0720079 | Procedures finished before the activity | Y | Applied | Project rules in force before each change |
| 6.2.1.8a | 0720080 | Procedures reviewed against plans and contract | Y | Tailored, D4 | No contract; checked against the SPAP by the project owner |
| 6.2.1.9a | 0720081 | Procedures reviewed by those who apply them | Y | Applied | The project owner approves the rules |
| 6.2.2.1a | 0720082 | System level analyses for the criticality | Y | Applied | SPAP 4 |
| 6.2.2.2a | 0720083 | Software dependability and safety analysis | Y | Applied | `dependability-analysis.md` (DSA): functional SFMEA, section 3 |
| 6.2.2.3a | 0720084 | Methods for the dependability and safety analysis | Y | Applied | DSA 2 (method) |
| 6.2.2.3b | 0720085 | Methods agreed with the customer | Y | Tailored, D4 | No customer |
| 6.2.2.4a | 0720086 | Measures to reduce critical components | Y | Applied | DSA 5 (critical components and measures) |
| 6.2.2.5a | 0720087 | Status of the analysis recommendations | Y | Applied | DSA 6 (recommendations and status) |
| 6.2.2.6a | 0720088 | Analysis updated at each milestone | Y | Applied | DSA 7, updated at each release with the SSA |
| 6.2.2.7a | 0720089 | Results given to the system level analysis | Y | Applied | DSA 7: results to the HWRS and the user manual (the system is the device) |
| 6.2.2.8a | 0720090 | Hardware-software interaction analysis | Y | Applied | DSA 4 (HSIA): hardware failures and the software answer, software failures and their hardware effect |
| 6.2.2.9a | 0720091 | V&V of the requirements from that analysis | Y | Applied | DSA 4.3: every HSIA row names its requirement, verified and validated as the SRS / HWRS say |
| 6.2.2.10a | 0720313 | Failure propagation from lower to higher criticality | Y | Not applicable | One criticality category for the whole firmware (SPAP 4) |
| 6.2.3.1a | 0720092 | (deleted in the standard) | - | Deleted |  |
| 6.2.3.1b | 0720093 | (deleted in the standard) | - | Deleted |  |
| 6.2.3.2a | 0720094 | Measures to assure critical software | Y | Applied | SPAP 4, 7 (coverage goals, independent references, hostile PSBT suite, static analysis from phase 2) |
| 6.2.3.3a | 0720095 | Application of those measures verified | Y | Planned, phase 3 | Verification report per release (phase 3) |
| 6.2.3.4a | 0720096 | Regression testing of critical software after changes | Y | Applied | SPAP 7.4, project rule 9 |
| 6.2.3.5a | 0720097 | Need for more V&V analysed after changes | Y | Applied | SPAP 7.4, project rule 9 |
| 6.2.3.6a | 0720098 | Unreachable code removed | Y | Applied | Coverage of the device binary (`SW/test/coverage/`): every line no bench runs is listed, and each one kept is justified in `coverage/justified.txt`; the linker drops unused functions (`--gc-sections`) |
| 6.2.3.7a | 0720099 | Unit and integration tests on non-instrumented code | Y | Applied | The benches and the simulator run normal builds; coverage is measured in builds of its own (`SW/test/coverage/`), and the device binary itself runs on the MPLAB X simulator (`SW/test/mplab/run_binary.py`) |
| 6.2.3.8a | 0720100 | Validation on non-instrumented code | Y | Applied | Device tests on the release binary (SPAP 3) |
| 6.2.4.1a | 0720101 | Configuration management per ECSS-M-ST-40 | Y | Proposed D8 | SPAP 6.4 (git, reproducible build, signed delivery); no separate configuration management plan |
| 6.2.4.2a | 0720102 | Any reference version can be rebuilt | Y | Applied | git and the reproducible build (SW/docs/reproducible-build.md) |
| 6.2.4.3a | 0720103 | Configuration file and release document with each delivery | Y | Planned, phase 3 | Release report (phase 3); today SIGNATURES.md and the release tag |
| 6.2.4.4a | 0720104 | Configuration file current at each milestone | Y | Planned, phase 3 | As 0720103 |
| 6.2.4.5a | 0720105 | Customisable parts of code generation tools under control | Y | Applied | MCC generated setup code and manifests in git (src/config/v2) |
| 6.2.4.5b | 0720106 | Change control for those parts | Y | Applied | Generated files are edited by hand only where marked "Seedmate", each edit listed with its reason in `software-reuse-file.md` and applied again after any regeneration |
| 6.2.4.6a | 0720107 | Authorised changes per the configuration plan | Y | Applied | Every change committed by the project owner (SPAP 6.4) |
| 6.2.4.7a | 0720108 | Documents under control | Y | Applied | git (SPAP 6.2) |
| 6.2.4.8a | 0720109 | Supplied software protected against corruption | Y | Applied | SHA-256 of UPDATE.HEX and LMS signature checked by the bootloader |
| 6.2.4.8b | 0720318 | Protection chosen from the security analysis | Y | Applied | LMS signature (RFC 8554), flash write protection (SR-BL) |
| 6.2.4.8c | 0720319 | Integrity checks as security requirements | Y | Applied | SR-BL requirements |
| 6.2.4.9a | 0720110 | Integrity and authenticity of the product proven | Y | Applied | LMS signature and SHA-256 shown by the bootloader |
| 6.2.4.10a | 0720111 | Integrity value with each delivery | Y | Applied | SHA-256 recorded in SIGNATURES.md |
| 6.2.4.11a | 0720112 | Minimum information with each delivery | Y | Planned, phase 3 | Release report (phase 3) |
| 6.2.4.12a | 0720320 | Branching and merging procedures | Y | Applied | One branch; every change committed by the project owner |
| 6.2.5.1a | 0720113 | Metrics used to manage and assess | Y | Applied | SPAP 8 |
| 6.2.5.2a | 0720114 | Process metrics collected and analysed regularly | Y | Planned, phase 3 | Per release report (phase 3) |
| 6.2.5.3a | 0720115 | Basic process metrics (duration, effort...) | Y | Proposed D7 | Effort and duration are not tracked |
| 6.2.5.4a | 0720116 | Process metrics reported (problems found per phase...) | Y | Planned, phase 3 | Per release report (phase 3) |
| 6.2.5.5a | 0720117 | Metrics in the PA reports | Y | Planned, phase 3 | Per release report (phase 3) |
| 6.2.6.1a | 0720118 | Verification of quality requirements in the verification plan | Y | Applied | SPAP 7 |
| 6.2.6.2a | 0720119 | Outputs verified against criteria | Y | Applied | Host benches, reviews (SPAP 7) |
| 6.2.6.2b | 0720120 | Only verified outputs used further | Y | Applied | Project rule 9; release freeze (SPAP 6.1) |
| 6.2.6.3a | 0720121 | Verification summary in the PA reports | Y | Planned, phase 3 | Verification report (phase 3) |
| 6.2.6.4a | 0720122 | Problem report actions verified and recorded | Y | Applied | SPAP 6.5 (each NCR closed by its test) |
| 6.2.6.5a | 0720123 | Deactivated code cannot be activated | Y | Applied | The build options that add or remove code (`DECOY_SNAKE`, `SETTINGS_ECC_TEST`, `GM861_SETUP_TEST`, `BOOT_ECC_TEST`) are fixed in the release build, which is reproducible (`SW/docs/reproducible-build.md`): the hex of a release is the one its tag builds |
| 6.2.6.6a | 0720124 | Configurable code verified | Y | Applied | Settings covered by the SET device tests and their host benches |
| 6.2.6.7a | 0720125 | Verification adequate for each phase | Y | Applied | SPAP 7 |
| 6.2.6.8a | 0720126 | Reviews with defined criteria and independence | Y | Tailored, D2 | SPAP 5, 5.1 |
| 6.2.6.9a | 0720127 | Each review follows a written plan or procedure | Y | Applied | SPAP 5.1, 5.2; project rule 9 for the owner's review of each change |
| 6.2.6.10a | 0720128 | Contents of a review plan (items, people, schedule) | Y | Planned, phase 3 | Review record template with the release reports (phase 3) |
| 6.2.6.11a | 0720129 | Contents of a review report | Y | Applied | SPAP 5.1 point 2, 5.2 point 5 |
| 6.2.6.12a | 0720130 | Traceability matrices verified at each milestone | Y | Applied | `SW/test/qa/trace.py` builds the matrices from the SRS, the benches and the device tests and fails on gaps (SRS 7); run with every change of a requirement and at each release |
| 6.2.6.13a | 0720131 | Independent verification by a third party | Y | Tailored, D1 | SPAP 5.2 |
| 6.2.6.13b | 0720132 | ISVV by reviews, inspections, analyses... | Y | Tailored, D1 | SPAP 5.2 point 4 |
| 6.2.6.13c | 0720321 | ISVV in addition to the project's verification | Y | Tailored, D1 | SPAP 5.2 |
| 6.2.7.2a | 0720133 | Advantages of reuse analysed | Y | Applied | `software-reuse-file.md`, section 2 |
| 6.2.7.3a | 0720134 | Reused software assessed against the requirements | Y | Applied | `software-reuse-file.md`, section 3 (verification of each component) |
| 6.2.7.3b | 0720322 | Security assessment of reused software | Y | Applied | `software-reuse-file.md`, sections 3 (known issues) and 6; the audits of RD5 |
| 6.2.7.4a | 0720135 | Quality of reused software analysed by criticality | Y | Applied | `software-reuse-file.md`, section 3 (class of each, after SSA section 8) |
| 6.2.7.5a | 0720136 | Results in the reuse file | Y | Applied | `software-reuse-file.md` |
| 6.2.7.6a | 0720137 | Acceptance, licence, support of reused software | Y | Applied | `software-reuse-file.md`, section 5; licences in THIRD_PARTY_NOTICES.md |
| 6.2.7.7a | 0720138 | Corrective actions on reused software recorded | Y | Applied | Local changes marked "Seedmate" and listed (crypto/README.md) |
| 6.2.7.8a | 0720139 | Reverse engineering to reach V&V coverage | Y | Tailored, D3 | Third party code covered by its official vectors, not measured |
| 6.2.7.8b | 0720140 | Reused software without life cycle data | Y | Tailored, D3 | As 0720139 |
| 6.2.7.9a | 0720141 | Reuse file updated at milestones | Y | Applied | `software-reuse-file.md`, section 7 |
| 6.2.7.10a | 0720142 | Reused software under configuration control | Y | Applied | Vendored in git, byte identical or with listed changes |
| 6.2.7.11a | 0720143 | Configuration status of reused software | Y | Applied | Versions and differences in crypto/README.md and THIRD_PARTY_NOTICES.md |
| 6.2.8.1a | 0720144 | Selection of automatic code generation tools | Y | Not applicable | No model based code generation; the MCC peripheral setup code is treated as reused code |
| 6.2.8.2a | 0720145 | Testing of generated code | Y | Not applicable | As 0720144 |
| 6.2.8.3a | 0720146 | V&V of the generation tool | Y | Not applicable | As 0720144 |
| 6.2.8.4a | 0720147 | Modelling standards | Y | Not applicable | As 0720144 |
| 6.2.8.5a | 0720148 | Adherence to modelling standards | Y | Not applicable | As 0720144 |
| 6.2.8.6a | 0720149 | Coding standards for generated code | Y | Not applicable | As 0720144 |
| 6.2.8.7a | 0720150 | Separate V&V of manual and generated code | Y | Not applicable | As 0720144 |
| 6.2.9.1a | 0720323 | Security assurance in the SPAP | By security level | Applied | SPAP 6.3 |
| 6.2.9.2a | 0720324 | Software security analysis | By security level | Applied | `security-analysis.md` (SSA): assets, attackers, entry points, risk register with treatment and residual risk |
| 6.2.9.3a | 0720325 | Methods of the security analysis | By security level | Applied | SSA 1 (method) and 6 (catalogues) |
| 6.2.9.3b | 0720326 | Methods agreed with the customer | By security level | Tailored, D4 | No customer |
| 6.2.9.4a | 0720327 | Measures to reduce security sensitive components | By security level | Applied | SSA 8 (components by security sensitivity and measures) |
| 6.2.9.5a | 0720328 | Status of the security recommendations | By security level | Applied | SW/docs/security-audit.md, pending.md |
| 6.2.9.6a | 0720329 | Security analysis updated at each milestone | By security level | Applied | SSA 11 (updates at each release and audit) |
| 6.2.9.7a | 0720330 | Results to the system level security analysis | By security level | Applied | SSA 4 and 10: the system is the device; residual risks to the user manual |
| 6.2.10.1a | 0720331 | No failure propagation between sensitivity levels | By security level | Not applicable | One criticality and sensitivity level for the whole firmware |
| 6.2.10.1b | 0720332 | Cross effects of malfunction between levels | By security level | Not applicable | As 0720331 |
| 6.2.10.2a | 0720333 | Extra measures for security sensitive software | By security level | Applied | SRS area SEC; hostile PSBT suite; audits |
| 6.2.10.3a | 0720334 | Regression testing of security sensitive software | By security level | Applied | SPAP 7.4 |
| 6.2.10.4a | 0720335 | Need for more V&V of security sensitive software analysed | By security level | Applied | SPAP 7.4 |

#### 6.3 Requirements of the individual processes

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 6.3.1.1a | 0720151 | Requirements baseline per ECSS-E-ST-40 5.2 | Y | Tailored, D4 | No customer: the SRS is both requirements baseline and technical specification |
| 6.3.1.2a | 0720152 | Requirements baseline under control | Y | Applied | SRS in git |
| 6.3.1.3a | 0720153 | Requirements baseline uses the safety analyses | Y | Applied | DSA 7 and SSA 13: every provision is a requirement of the SRS or the HWRS |
| 6.3.1.3b | 0720336 | Requirements baseline uses the security analysis | Y | Applied | SRS sources cite the audit findings |
| 6.3.2.1a | 0720154 | Requirements analysed into the technical specification | Y | Applied | SRS |
| 6.3.2.2a | 0720155 | Technical specification under control | Y | Applied | SRS in git |
| 6.3.2.3a | 0720156 | Technical specification uses the safety analyses and HSIA | Y | Applied | DSA 3 and 4 (SFMEA, HSIA) name the requirements and design provisions |
| 6.3.2.3b | 0720337 | Technical specification uses the security analysis | Y | Applied | SRS area SEC |
| 6.3.2.4a | 0720157 | Non-functional requirements in the technical specification | Y | Applied | SRS 5.3 to 5.17 |
| 6.3.2.5a | 0720158 | Customer and supplier agree requirement rules | Y | Tailored, D4 | No customer |
| 6.3.3.1a | 0720159 | Design definition file under control | Y | Applied | SW/CLAUDE.md and the code in git (D5) |
| 6.3.3.2a | 0720160 | Design standards defined and applied | Y | Applied | Project rules 3, 4, 6, 7 (SW/CLAUDE.md); MISRA C:2012 from phase 2 |
| 6.3.3.3a | 0720161 | Design rules for numerical accuracy | Y | Not applicable | No floating point (project rule 3); amounts are integers in satoshis |
| 6.3.3.4a | 0720162 | Adherence to design standards verified | Y | Applied | Review of each change (project rule 9); static analysis from phase 2 |
| 6.3.3.5a | 0720163 | Means and criteria for design complexity and modularity | Y | Open | No complexity measure defined; it could be added to the phase 2 metrics |
| 6.3.3.5b | 0720164 | Design evaluation in parallel with design | Y | Open | As 0720163 |
| 6.3.3.6a | 0720165 | Complexity results in the PA reports | Y | Open | As 0720163 |
| 6.3.3.7a | 0720166 | Design documentation adequate for maintenance | Y | Applied | SW/CLAUDE.md kept current with every change (D5) |
| 6.3.4.1a | 0720167 | Coding standards specified and observed | Y | Applied | Project rules (SW/CLAUDE.md); MISRA C:2012 from phase 2 (SPAP 7.3) |
| 6.3.4.2a | 0720168 | Coding standards consistent with quality requirements | Y | Applied | SPAP 7.3 |
| 6.3.4.3a | 0720169 | Coding standard tools named in the SPAP before coding | Y | Applied | cppcheck with its MISRA C:2012 addon, `gcc -Wvla` and `gcc -fanalyzer` (`SW/docs/misra.md`, SR-QUA-003), named in phase 2; the code written before was analysed whole then |
| 6.3.4.4a | 0720170 | Coding standards reviewed with the customer | Y | Tailored, D4 | No customer |
| 6.3.4.5a | 0720171 | Low level languages justified | Y | Applied | C only; no assembly beyond the compiler's start-up code |
| 6.3.4.6a | 0720172 | Measures, criteria and tools for code quality and security | Y | Applied | MISRA C:2012 (`SW/test/misra/run_misra.py`, HOST-16), coverage (`SW/test/coverage/`), mutation tests (HOST-17), fuzzing (HOST-10) |
| 6.3.4.6b | 0720173 | Code evaluation in parallel with coding | Y | Applied | `run_misra.py` is run with the benches after a change: a new finding of a risky rule in a critical file without its reason fails it (HOST-16) |
| 6.3.4.7a | 0720174 | Code analysis results in the PA reports | Y | Planned, phase 3 | Per release report (phase 3) |
| 6.3.4.8a | 0720175 | Code under configuration control after unit testing | Y | Applied | git |
| 6.3.5.1a | 0720176 | Test strategy for each level | Y | Applied | SPAP 3, 7: host benches (unit, integration), device tests (validation); HR-MFG (acceptance of units) |
| 6.3.5.2a | 0720177 | Coverage goals for each level | Y | Applied | SPAP 7.2 |
| 6.3.5.3a | 0720178 | Test procedures and data reviewed | Y | Applied | Project rule 8; test readiness review (SPAP 6.1) |
| 6.3.5.4a | 0720179 | Test readiness reviews | Y | Applied | SPAP 6.1, step 3 |
| 6.3.5.5a | 0720180 | Coverage checked against the goals | Y | Applied | `SW/test/coverage/`: 96.8 % of the lines and 86.5 % of the decision outcomes taken or justified, against the goals of the SPAP (100 %); `report.py --outcomes` lists the gap |
| 6.3.5.5b | 0720181 | Coverage results fed back to the developer | Y | Applied | `report.py` by function and file; the outcomes not taken and the mutation survivors become new tests or justified entries (`SW/docs/validation/mutation_tests.md`) |
| 6.3.5.6a | 0720182 | Problems found in tests documented | Y | Applied | SPAP 6.5 |
| 6.3.5.7a | 0720183 | Coverage of configurable code per configuration | Y | Applied | Device tests per setting; the simulator runs each setting (`settings_*.txt`, `seedqr.txt`, `stopwatch.txt`...) and the hostile PSBT test suite each wallet mode (single sig, multisig with and without descriptor, nested, legacy, taproot, testnet) |
| 6.3.5.8a | 0720184 | Problem report actions verified | Y | Applied | SPAP 6.5 |
| 6.3.5.9a | 0720185 | Customer can witness tests | Y | Tailored, D4 | No customer |
| 6.3.5.10a | 0720186 | Independent people can witness tests | Y | Applied | Public procedures; anyone may repeat them (SPAP 5, 5.2) |
| 6.3.5.11a | 0720187 | Tests per approved procedures on an identified configuration | Y | Applied | Validation results record the firmware hash, bootloader and test rev |
| 6.3.5.12a | 0720188 | Tests repeatable | Y | Applied | git, reproducible build, recorded results |
| 6.3.5.13a | 0720189 | Written confirmation that tests passed | Y | Planned, phase 3 | Validation report (phase 3) |
| 6.3.5.14a | 0720190 | Review boards after test phases | Y | Tailored, D4 | One release review per release (D4) |
| 6.3.5.14b | 0720338 | Security review boards after test phases | Y | Tailored, D4 | As 0720190 |
| 6.3.5.15a | 0720191 | Regression testing of modified areas | Y | Applied | SPAP 7.4 |
| 6.3.5.16a | 0720192 | Test documentation updated on re-test | Y | Applied | Project rule 8 (rev raised) |
| 6.3.5.17a | 0720193 | Regression analysed after a hardware change | Y | Applied | SPAP 7.4; HWRS revision scheme |
| 6.3.5.18a | 0720194 | Regression analysed after a tool change | Y | Open, SPAP wording | Not stated in the SPAP; the reproducible build pins the tool versions |
| 6.3.5.19a | 0720195 | Validation by people who did not design or code | Y | Tailored, D1 | The project owner runs the validation and does not write the code, but takes the design decisions; a third party validation closes it (SPAP 5.2) |
| 6.3.5.20a | 0720196 | Validation on the flight model with the delivered version | Y | Applied | Device tests on a production board with the release binary (SPAP 3) |
| 6.3.5.21a | 0720197 | Test documentation organised for maintenance | Y | Applied | Validation catalogue and benches kept current (project rule 8) |
| 6.3.5.22a | 0720198 | Testing as an activity of its own | Y | Applied | SPAP 6.1, steps 2 and 4 |
| 6.3.5.23a | 0720199 | Test resources identified early | Y | Applied | Validation catalogue lists the equipment (example: bench supply of DEV-04) |
| 6.3.5.24a | 0720200 | Test tools planned | Y | Applied | Benches and test pages in the repository (SW/test, SW/tools) |
| 6.3.5.25a | 0720201 | Test procedures reviewed before testing | Y | Applied | Test readiness review (SPAP 6.1) |
| 6.3.5.26a | 0720202 | Validation of the complete product in conditions of use | Y | Applied | Device tests in real use (SPAP 3) |
| 6.3.5.27a | 0720203 | Concerns of testing in the operational environment | Y | Applied | Device tests in real use (SPAP 3) |
| 6.3.5.28a | 0720204 | Independent validation by a third party | Y | Tailored, D1 | SPAP 5.2 |
| 6.3.5.28b | 0720339 | ISVal in addition to the project's validation | Y | Tailored, D1 | SPAP 5.2 |
| 6.3.5.29a | 0720205 | Validation in the possible configurations | Y | Applied | Device tests per script type, network, mode and setting |
| 6.3.5.30a | 0720206 | Deactivated code cannot be activated (validation) | Y | Applied | As 0720123 |
| 6.3.5.31a | 0720207 | Configurable code validated | Y | Applied | SET device tests |
| 6.3.5.32a | 0720208 | Validation of the quality requirements in the specification | Y | Applied | Validation catalogue (SVS); traceability in phase 1 |
| 6.3.5.33a | 0720340 | Validation control information reviewed and available | Y | Applied | SW/docs/validation/validation_results.json, public |
| 6.3.6.1a | 0720341 | Delivery review board with a PA member | Y | Tailored, D4 | Release review by the project owner (D4) |
| 6.3.6.1b | 0720342 | PA reporting to the delivery review board | Y | Planned, phase 3 | Release report (phase 3) |
| 6.3.6.2a | 0720209 | Roles during installation | Y | Applied | User manual (`lynx_um.html` on the web site and the quick guide `SW/docs/manual/quick_guide.html`, SPAP 6.1); the user installs signed updates |
| 6.3.6.3a | 0720343 | Executable regenerated from controlled source | Y | Applied | Anyone can rebuild and compare the hash (SW/docs/reproducible-build.md) |
| 6.3.6.4a | 0720210 | Installation per the procedure | Y | Applied | User manual; the bootloader shows the hash and checks the signature |
| 6.3.7.1a | 0720211 | Customer acceptance test plan | Y | Tailored, D4 | No customer; the validation catalogue and the acceptance test of every unit (HR-MFG-003) |
| 6.3.7.1b | 0720344 | Customer accepts residual security risks | Y | Applied | The project owner decides them (example: IND-H9, SW/docs/security-audit.md section 16) |
| 6.3.7.2a | 0720212 | Acceptance tests per the plan | Y | Tailored, D4 | As 0720211 |
| 6.3.7.3a | 0720213 | Product ready before acceptance | Y | Applied | Release life cycle (SPAP 6.1) |
| 6.3.7.4a | 0720214 | (deleted in the standard) | - | Deleted |  |
| 6.3.7.5a | 0720215 | Problems in acceptance documented as NCRs | Y | Applied | SPAP 6.5 |
| 6.3.7.6a | 0720216 | Signed acceptance test report | Y | Planned, phase 3 | Validation report (phase 3) |
| 6.3.7.7a | 0720217 | Customer certifies conformance | Y | Tailored, D4 | No customer |
| 6.3.8.1a | 0720218 | Quality of mission products during operations | Y | Not applicable | No operations by the project: the users operate the device offline |
| 6.3.8.2a | 0720219 | Demonstration against operational requirements | Y | Not applicable | As 0720218 |
| 6.3.8.3a | 0720220 | PA plan for operations includes software | Y | Not applicable | As 0720218 |
| 6.3.9.1a | 0720221 | Maintenance organisation identified | Y | Applied | The same project owner and developer; every release follows SPAP 6.1 |
| 6.3.9.2a | 0720222 | Assurance activities of maintenance | Y | Applied | Same as development (SPAP 6.1, 7.4) |
| 6.3.9.3a | 0720223 | Maintenance plans verified | Y | Proposed D8 | No separate maintenance plan |
| 6.3.9.4a | 0720224 | Contents of maintenance plans | Y | Proposed D8 | As 0720223 |
| 6.3.9.5a | 0720225 | Rules for maintenance reports | Y | Proposed D8 | As 0720223 |
| 6.3.9.6a | 0720226 | Maintenance activities logged | Y | Applied | git history, pending.md |
| 6.3.9.7a | 0720227 | Maintenance records per product | Y | Applied | git history, pending.md; NCR register from phase 3 |

#### 7.1 Product quality objectives and metrics

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 7.1.1a | 0720228 | Quality requirements derived from the needs | Y | Applied | SRS |
| 7.1.2a | 0720229 | Quality requirements quantified | Y | Applied | SRS (example: SR-PERF, coverage goals, memory budget) |
| 7.1.3a | 0720230 | Assurance activities for the quality requirements | Y | Applied | SPAP 7 |
| 7.1.4a | 0720231 | Metrication programme | Y | Applied | SPAP 8 |
| 7.1.5a | 0720232 | Basic product metrics (size, complexity, fault density, coverage) | Y | Open, SPAP wording | SPAP 8 has coverage and open NCRs; code size and complexity are not listed |
| 7.1.6a | 0720233 | Metrics results in the PA reports | Y | Planned, phase 3 | Per release report (phase 3) |
| 7.1.7a | 0720234 | Numerical accuracy estimated and verified | Y | Not applicable | No floating point; integer arithmetic checked by vectors |
| 7.1.8a | 0720235 | Data for software maturity | Y | Planned, phase 3 | NCR register over releases (phase 3) |

#### 7.2 Product quality requirements

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 7.2.1.1a | 0720236 | Quality requirements in the requirements documents | Y | Applied | SRS |
| 7.2.1.2a | 0720237 | Requirements correct, unambiguous, complete, consistent, verifiable, traceable | Y | Applied | `check_srs.py` checks the form; the SRS was reviewed by the project owner (2026-11-28) and the independent QA review, and approved as issue 1.0 on 2026-12-17 |
| 7.2.1.3a | 0720238 | V&V method for each requirement | Y | Applied | SRS, checked by check_srs.py |
| 7.2.2.1a | 0720239 | Design meets the non-functional requirements | Y | Applied | Review of each change against the SRS and project rules |
| 7.2.2.2a | 0720240 | Designed for testing | Y | Applied | Host benches compile the firmware's own sources or extract them from main.c |
| 7.2.2.3a | 0720241 | Minimum dependency on OS and hardware | Y | Applied | No operating system; drivers apart from the logic where possible |
| 7.2.3.1a | 0720242 | Test documentation consistent with the DJF | Y | Applied | Validation catalogue and benches (SPAP 6.2) |
| 7.2.3.2a | 0720243 | Test environment, tools and people documented | Y | Applied | Bench build files; equipment named in the device tests |
| 7.2.3.3a | 0720244 | Completion criteria of each test | Y | Applied | Expected results of each test |
| 7.2.3.4a | 0720245 | Procedures, data and expected results specified | Y | Applied | Validation catalogue, benches |
| 7.2.3.5a | 0720246 | Hardware and software configuration in the test records | Y | Open, SPAP wording | Firmware hash and bootloader recorded; the hardware revision of the board is not |
| 7.2.3.6a | 0720247 | Verification report for requirements not covered by tests | Y | Planned, phase 3 | Methods R, A, I in the SRS; verification report (phase 3) |

#### 7.3 Software developed for reuse

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 7.3.1a | 0720248 | Software for reuse per ECSS-E-ST-40 | Y | Not applicable | The firmware is not developed for reuse by other projects |
| 7.3.2a | 0720249 | Reuse information kept apart | Y | Not applicable | As 0720248 |
| 7.3.3a | 0720250 | Reuse information in the design documents | Y | Not applicable | As 0720248 |
| 7.3.4a | 0720251 | Reusable components' specification | Y | Not applicable | As 0720248 |
| 7.3.5a | 0720252 | Configuration management of reusable components | Y | Not applicable | As 0720248 |
| 7.3.6a | 0720253 | Testing on every target platform | Y | Not applicable | As 0720248 |
| 7.3.7a | 0720254 | Certificate of tests on all platforms | Y | Not applicable | As 0720248 |

#### 7.4 Ground hardware and services

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 7.4.1a | 0720255 | Procurement of ground hardware | Y | Not applicable | No ground segment |
| 7.4.2a | 0720256 | Support services for operations | Y | Not applicable | No operational services |
| 7.4.3a | 0720257 | Procured hardware and services constraints | Y | Not applicable | No ground segment |
| 7.4.4a | 0720258 | Ground computers and services selection | Y | Not applicable | No ground segment |
| 7.4.5a | 0720259 | Maintainability of ground hardware and services | Y | Not applicable | No ground segment |

#### 7.5 Programmable devices

| Clause | ECSS-Q-ST-80_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 7.5.1a | 0720260 | Procedures for device programming and duplication | Y | Planned, HW test spec | HR-MFG-004; the production procedure goes in the hardware test specification |
| 7.5.2a | 0720261 | Programmed device marked with hardware and software reference | Y | Open | The label (HR-REG-002) has the hardware revision and serial; the firmware can be updated, so its version is shown on screen |
| 7.5.2b | 0720345 | Protective security marking | Y | Not applicable | No classified information |
| 7.5.3a | 0720262 | Programming equipment calibrated | Y | Not applicable | A programmer has nothing to calibrate; each unit's programming is checked by HR-MFG-004 |

## 7. ECSS-E-ST-40C Rev.1 (AD1), Annex R, category B

#### 5.2 Requirements engineering (system level)

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.2.2.1a | 0860001 | System requirements allocated to software | Y | Tailored, D4 | No customer: the project owner states them in the SRS |
| 5.2.2.1b | 0860717 | Security requirements from standards and regulations | Y | Applied | SRS area SEC |
| 5.2.2.1c | 0860718 | Security requirement catalogues considered | Y | Applied | SSA 6 (catalogues considered) |
| 5.2.2.1d | 0860719 | Security traceability matrix | Y | Applied | SSA 13 (security traceability: requirements to risks) and the requirements named in SSA 7 |
| 5.2.2.2a | 0860002 | Observability requirements | Y | Applied | Project rule 4 (progress, step shown, LED); SRS area OPR |
| 5.2.2.3a | 0860003 | HMI requirements | Y | Applied | SRS area HF; project rules 6, 7 |
| 5.2.2.4a | 0860720 | Hardware-software co-engineering | Y | Applied | HWRS section 4.2 |
| 5.2.3.1a | 0860004 | System V&V requirements | Y | Applied | SPAP 7; HWRS 1.1 |
| 5.2.3.1b | 0860721 | System security V&V requirements | Y | Applied | SRS area SEC with methods |
| 5.2.3.2a | 0860005 | Validation requirements | Y | Applied | SPAP 7; validation catalogue |
| 5.2.3.3a | 0860006 | Installation and acceptance requirements | Y | Applied | SRS areas BL, INS; HR-MFG |
| 5.2.3.3b | 0860722 | Secure installation and acceptance criteria | Y | Applied | LMS signature, flash write protection (SR-BL) |
| 5.2.4.1a | 0860007 | Versions and requirements per version | Y | Applied | The change record of the SRS lists the requirements of each issue; `SW/test/qa/trace.py` gives their tests for each release |
| 5.2.4.1b | 0860008 | Content and media of the delivery | Y | Applied | UPDATE.HEX and UPDATE.SIG on an SD card; SIGNATURES.md |
| 5.2.4.2a | 0860009 | Support to system integration | Y | Not applicable | No integration by others |
| 5.2.4.3a | 0860010 | External interfaces | Y | Applied | SRS area IF; HWRS 4.2 (D6) |
| 5.2.4.3b | 0860723 | Security of external interfaces | Y | Applied | SR-IF-001; scanner setting codes locked |
| 5.2.4.4a | 0860011 | System database content | Y | Not applicable | No system database |
| 5.2.4.4b | 0860724 | Security of the system database | Y | Not applicable | No system database |
| 5.2.4.5a | 0860012 | Development and design constraints | Y | Applied | Project rules (SW/CLAUDE.md); SRS areas RES, DES |
| 5.2.4.6a | 0860013 | On-board control procedures | Y | Not applicable | None |
| 5.2.4.7a | 0860014 | Reusability requirements | Y | Not applicable | The firmware is not developed for reuse |
| 5.2.4.8a | 0860015 | Safety and dependability requirements | Y | Applied | SRS areas REL, SEC |
| 5.2.4.9a | 0860016 | Format and medium of exchanged data | Y | Applied | SR-IF-002 (formats of RD3) |
| 5.2.4.9b | 0860725 | Security marking of exchanged data | Y | Not applicable | No classified information |
| 5.2.4.9c | 0860726 | Integrity and authenticity of deliveries | Y | Applied | LMS signature |
| 5.2.4.10a | 0860727 | Security constraints on the development environment | Y | Applied | SSA 9 (development environment constraints) |
| 5.2.4.11a | 0860728 | Secure software delivery | Y | Applied | Signed updates checked by the bootloader |
| 5.2.5a | 0860017 | System requirements review | Y | Tailored, D4 | No customer |

#### 5.3 Software management

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.3.2.1a | 0860018 | Life cycle defined and followed | Y | Applied | SPAP 6.1 |
| 5.3.2.1b | 0860019 | Life cycle chosen from the project's risks | Y | Applied | SPAP 6.1 |
| 5.3.2.1c | 0860020 | Development strategy and standards in the development plan | Y | Proposed D8 | In the SPAP and SW/CLAUDE.md; no separate development plan |
| 5.3.2.1d | 0860021 | Phase outputs in the development plan | Y | Proposed D8 | SPAP 6.1, 10 |
| 5.3.2.2a | 0860022 | Interfaces between development and maintenance | Y | Applied | Same organisation and life cycle |
| 5.3.2.3a | 0860023 | Procurement process | Y | Not applicable | No procured software |
| 5.3.2.4a | 0860024 | Autocode input models reviewed | Y | Not applicable | No model based code generation |
| 5.3.2.4b | 0860025 | Autocoded and manual parts | Y | Not applicable | As 0860024 |
| 5.3.2.4c | 0860026 | Code generation process documented | Y | Not applicable | As 0860024 |
| 5.3.2.4d | 0860027 | V&V strategy for generated code | Y | Not applicable | As 0860024 |
| 5.3.2.4e | 0860028 | Configuration of code generation | Y | Not applicable | As 0860024 |
| 5.3.2.5a | 0860029 | Baseline changes by configuration management | Y | Applied | git, every change committed by the project owner |
| 5.3.3.1a | 0860030 | Joint reviews | Y | Tailored, D4 | No customer |
| 5.3.3.1b | 0860729 | Security of joint reviews | Y | Tailored, D4 | No customer |
| 5.3.3.2a | 0860031 | Project reviews by the customer | Y | Tailored, D4 | No customer |
| 5.3.3.2b | 0860032 | Review process of ECSS-M-ST-10-01 | Y | Tailored, D4 | No customer |
| 5.3.3.3a | 0860033 | Technical reviews | Y | Applied | Owner's review of every change; independent AI reviews (SPAP 5.1) |
| 5.3.3.3b | 0860034 | Technical review process specified | Y | Applied | Project rule 9; SPAP 5.1 |
| 5.3.3.3c | 0860035 | Intermediate reviews | Y | Applied | Review of each change |
| 5.3.4.1a | 0860036 | SRR | Y | Tailored, D4 | No customer; one release review per release |
| 5.3.4.2a | 0860037 | PDR | Y | Tailored, D4 | As 0860036 |
| 5.3.4.2b | 0860038 | PDR on requirements (SWRR) | Y | Tailored, D4 | As 0860036 |
| 5.3.4.3a | 0860039 | CDR | Y | Tailored, D4 | As 0860036 |
| 5.3.4.3b | 0860040 | CDR on detailed design (DDR) | Y | Tailored, D4 | As 0860036 |
| 5.3.4.4a | 0860041 | QR | Y | Tailored, D4 | As 0860036 |
| 5.3.4.5a | 0860042 | AR | Y | Tailored, D4 | As 0860036 |
| 5.3.5.1a | 0860043 | Test readiness reviews | Y | Applied | SPAP 6.1, step 3 |
| 5.3.5.2a | 0860044 | Test review board | Y | Tailored, D4 | Release review (D4) |
| 5.3.5.3a | 0860730 | Delivery review board | Y | Tailored, D4 | Release review (D4) |
| 5.3.5.4a | 0860731 | Validation specification review before the TRR | Y | Open, SPAP wording | The TRR of SPAP 6.1 does not name the review of the validation catalogue |
| 5.3.6.1a | 0860045 | Flight software phasing | Y | Not applicable | Not flight software |
| 5.3.6.1b | 0860046 | Flight software review synchronisation | Y | Not applicable | Not flight software |
| 5.3.6.2a | 0860047 | Ground segment life cycle | Y | Not applicable | Not ground segment software |
| 5.3.7.1a | 0860048 | Interface management | Y | Applied | SRS area IF, HWRS 4.2, changes under git |
| 5.3.8.1a | 0860049 | Budget targets and margins | Y | Applied | Project rule 3 (flash, RAM, stack) |
| 5.3.8.2a | 0860050 | Way to compute processor load | Y | Applied | No load budget needed: one loop and one receive interrupt; response time in SR-PERF |
| 5.3.8.2b | 0860732 | Memory margin as free size over total size | Y | Applied | Project rule 3, memory report of every build |
| 5.3.9.1a | 0860051 | Compliance matrix with the engineering requirements | Y | Applied | This matrix |
| 5.3.9.2a | 0860052 | Compliance points to the documents | Y | Applied | This matrix, column Where |

#### 5.4 Requirements and architecture engineering

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.4.2.1a | 0860053 | Software requirements established | Y | Applied | SRS |
| 5.4.2.2a | 0860054 | Analysis of in flight modification | Y | Applied | The equivalent is the signed firmware update (SR-BL) |
| 5.4.2.3a | 0860055 | Logical model of the functions | Y | Applied | SRS section 8 |
| 5.4.2.3b | 0860056 | Method for the logical model | Y | Applied | State machine (SRS section 8) |
| 5.4.2.3c | 0860057 | Behavioural view | Y | Applied | State machine (SRS section 8; SW/CLAUDE.md) |
| 5.4.2.4a | 0860058 | Software requirements review | Y | Tailored, D4 | No customer |
| 5.4.3.1a | 0860059 | Architecture of the software item | Y | Tailored, D5 | SW/CLAUDE.md, source layout |
| 5.4.3.2a | 0860060 | Static and dynamic architecture | Y | Tailored, D5 | As 0860059 |
| 5.4.3.2b | 0860733 | Residual vulnerability analysis of the architecture | Y | Applied | SSA 7, column Residual, with the owner decision for each |
| 5.4.3.3a | 0860061 | Computational model of the dynamic architecture | Y | Tailored, D5 | One loop and one receive interrupt (SW/CLAUDE.md) |
| 5.4.3.4a | 0860062 | Behaviour in the architecture | Y | Tailored, D5 | As 0860059 |
| 5.4.3.5a | 0860063 | Preliminary design of external interfaces | Y | Tailored, D6 | SRS area IF, HWRS 4.2 |
| 5.4.3.6a | 0860064 | Reuse procedures | Y | Applied | SPAP 6.6 |
| 5.4.3.6b | 0860065 | Reuse potential at PDR and CDR | Y | Not applicable | Not developed for reuse; no PDR or CDR (D4) |
| 5.4.3.6c | 0860066 | Mission and configuration data apart | Y | Applied | Settings page and constants apart from the code (SW/CLAUDE.md) |
| 5.4.3.7a | 0860067 | Reusability of existing components analysed | Y | Applied | `software-reuse-file.md`, section 2 |
| 5.4.3.8a | 0860068 | Integration strategy | Y | Applied | One build; benches that link several modules |
| 5.4.4a | 0860069 | PDR | Y | Tailored, D4 | No customer |

#### 5.5 Design and implementation engineering

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.5.2.1a | 0860070 | Detailed design of each component | Y | Tailored, D5 | SW/CLAUDE.md, one entry per module and function |
| 5.5.2.1b | 0860071 | Components refined into units | Y | Tailored, D5 | As 0860070 |
| 5.5.2.1c | 0860072 | Requirements allocated to units | Y | Tailored, D5 | Traceability to tests (phase 1); not to units |
| 5.5.2.2a | 0860073 | Detailed design of interfaces | Y | Tailored, D5 | As 0860070 |
| 5.5.2.3a | 0860074 | Detailed design model | Y | Tailored, D5 | As 0860070 |
| 5.5.2.4a | 0860075 | Design method | Y | Tailored, D5 | As 0860070 |
| 5.5.2.5a | 0860076 | Dynamic design compatible with the computational model | Y | Tailored, D5 | As 0860061 |
| 5.5.2.5b | 0860077 | Timing and synchronisation documented | Y | Tailored, D5 | SW/CLAUDE.md (scanner frame timing, button repeat) |
| 5.5.2.5c | 0860078 | Mutual exclusion documented | Y | Tailored, D5 | SW/CLAUDE.md (scanner ring buffer, AUTO UNLOAD hold) |
| 5.5.2.5d | 0860079 | Dynamic allocation documented | Y | Applied | No dynamic allocation (project rule 3) |
| 5.5.2.5e | 0860080 | Protection against dynamic allocation problems | Y | Applied | No dynamic allocation |
| 5.5.2.6a | 0860081 | Behavioural design by automata | Y | Tailored, D5 | State machine in main.c |
| 5.5.2.7a | 0860082 | Methods consistent between items | Y | Tailored, D5 | As 0860070 |
| 5.5.2.8a | 0860083 | User manual | Y | Applied | User manual (`lynx_um.html` on the web site and the quick guide `SW/docs/manual/quick_guide.html`, SPAP 6.1) |
| 5.5.2.9a | 0860084 | Unit test plan | Y | Applied | Host benches with their build files (SPAP 6.2) |
| 5.5.2.10a | 0860085 | DDR | Y | Tailored, D4 | No customer |
| 5.5.3.1a | 0860086 | Code and build procedures | Y | Applied | SW/CLAUDE.md, SW/docs/reproducible-build.md |
| 5.5.3.2a | 0860087 | Unit test procedures and data | Y | Applied | Host benches |
| 5.5.3.2b | 0860088 | Unit tests run and results documented | Y | Planned, phase 3 | Benches pass on every change; results recorded in the verification report (phase 3) |
| 5.5.3.2c | 0860089 | Boundaries and paths exercised by unit tests | Y | Applied | Hostile vectors and size limits, measured by coverage (`SW/test/coverage/`) and mutation tests (HOST-17) |
| 5.5.4.1a | 0860090 | Integration test plan | Y | Applied | Benches that link several modules (example: psbt with descriptor) |
| 5.5.4.2a | 0860091 | Integration and test as aggregates grow | Y | Applied | Benches run on every change |

#### 5.6 Validation

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.6.2.1a | 0860092 | Validation process | Y | Applied | SPAP 7 |
| 5.6.2.1b | 0860093 | Validation tasks documented | Y | Applied | SPAP 7 (validation plan folded in) |
| 5.6.2.1c | 0860094 | Validation effort and independence | Y | Applied | SPAP 5, 5.2 |
| 5.6.2.1d | 0860734 | Validation per organisational policies | Y | Applied | SPAP |
| 5.6.2.2a | 0860095 | Independent validation organisation | Y | Tailored, D1 | SPAP 5.2 |
| 5.6.2.2b | 0860096 | Independence of that organisation | Y | Tailored, D1 | SPAP 5.2 |
| 5.6.3.1a | 0860097 | Tests for each requirement of the technical specification | Y | Applied | `SW/test/qa/trace.py` (SRS 7): every requirement of validation method T has its device test |
| 5.6.3.1b | 0860098 | Validation by test | Y | Applied | SRS: 157 of 196 validation methods are T |
| 5.6.3.1c | 0860099 | Other methods justified | Y | Applied | SPAP 7.1 |
| 5.6.3.2a | 0860100 | Validation as specified | Y | Applied | Validation catalogue |
| 5.6.3.3a | 0860101 | User manual updated from validation | Y | Applied | User manual (`lynx_um.html` on the web site and the quick guide `SW/docs/manual/quick_guide.html`, SPAP 6.1) |
| 5.6.3.4a | 0860102 | CDR | Y | Tailored, D4 | No customer |
| 5.6.4.1a | 0860103 | Tests for each requirement of the requirements baseline | Y | Applied | As 0860097 |
| 5.6.4.1b | 0860104 | Validation by test | Y | Applied | As 0860098 |
| 5.6.4.1c | 0860105 | Other methods justified | Y | Applied | SPAP 7.1 |
| 5.6.4.2a | 0860106 | Validation as specified | Y | Applied | Validation catalogue |
| 5.6.4.2b | 0860107 | Black box tests on the final product | Y | Applied | Device tests on the release binary |
| 5.6.4.3a | 0860108 | User manual updated | Y | Applied | User manual (`lynx_um.html` on the web site and the quick guide `SW/docs/manual/quick_guide.html`, SPAP 6.1) |
| 5.6.4.4a | 0860109 | QR | Y | Tailored, D4 | No customer |
| 5.6.5a | 0860735 | Validation control information kept current | Y | Applied | validation_results.json |

#### 5.7 Delivery and acceptance

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.7.2.1a | 0860110 | Product prepared for installation | Y | Applied | UPDATE.HEX and UPDATE.SIG |
| 5.7.2.1b | 0860736 | Secure delivery | Y | Applied | LMS signature |
| 5.7.2.2a | 0860111 | Training and support to the customer | Y | Not applicable | No customer and no training required; the user manual (`lynx_um.html` and the quick guide) supports the user |
| 5.7.2.3a | 0860112 | Installation procedures | Y | Applied | User manual; bootloader screens |
| 5.7.2.3b | 0860737 | Secure installation | Y | Applied | Signature and hash checked by the bootloader |
| 5.7.2.4a | 0860113 | Resources and information to install | Y | Applied | User manual |
| 5.7.2.4b | 0860114 | Assistance to the customer's setup | Y | Not applicable | No customer setup |
| 5.7.2.4c | 0860115 | Software starts and stops as specified | Y | Applied | BOOT device tests |
| 5.7.2.4d | 0860116 | Installation results recorded | Y | Applied | The bootloader records official or unofficial in its state page |
| 5.7.3.1a | 0860117 | Customer acceptance test plan | Y | Tailored, D4 | No customer |
| 5.7.3.2a | 0860118 | Customer performs acceptance tests | Y | Tailored, D4 | No customer |
| 5.7.3.3a | 0860119 | Acceptance rebuilds the executable from controlled source | Y | Applied | Reproducible build |
| 5.7.3.4a | 0860120 | Support to customer acceptance | Y | Tailored, D4 | No customer |
| 5.7.3.4b | 0860121 | Acceptance results documented | Y | Planned, phase 3 | Validation report (phase 3) |
| 5.7.3.5a | 0860122 | Acceptance tests traced to the requirements | Y | Applied | `SW/test/qa/trace.py`: each device test names its requirements |
| 5.7.3.6a | 0860123 | AR | Y | Tailored, D4 | No customer |

#### 5.8 Verification

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.8.2.1a | 0860124 | Verification process | Y | Applied | SPAP 7 |
| 5.8.2.1b | 0860125 | What to verify from scope and criticality | Y | Applied | SPAP 4, 7 |
| 5.8.2.1c | 0860126 | Verification tasks documented | Y | Applied | SPAP 7 (verification plan folded in) |
| 5.8.2.1d | 0860127 | Verification effort, risks and independence | Y | Applied | SPAP 5 |
| 5.8.2.1e | 0860738 | Verification per security policies | Y | Applied | SPAP 6.3 |
| 5.8.2.2a | 0860128 | Independent verification organisation | Y | Tailored, D1 | SPAP 5.2 |
| 5.8.2.2b | 0860129 | Independence of that organisation | Y | Tailored, D1 | SPAP 5.2 |
| 5.8.3.1a | 0860130 | Requirements baseline verified | Y | Applied | Reviewed by the project owner (2026-11-28) and the independent QA review; SRS approved as issue 1.0 on 2026-12-17 |
| 5.8.3.2a | 0860131 | Technical specification verified | Y | Applied | As 0860130 |
| 5.8.3.3a | 0860132 | Architecture and interface design verified | Y | Tailored, D5 | Reviewed with each change; no separate design document |
| 5.8.3.4a | 0860133 | Detailed design verified | Y | Tailored, D5 | As 0860132 |
| 5.8.3.5a | 0860134 | Code verified | Y | Applied | Review of each change, host benches; static analysis from phase 2 |
| 5.8.3.5b | 0860135 | 100 % statement and decision coverage | Y (table of the clause) | Tailored, D3 | Measured on the host from phase 2 (D3) |
| 5.8.3.5c | 0860137 | Coverage measured from test execution | Y | Applied | `SW/test/coverage/coverage.py`, from the execution of the benches and the simulator |
| 5.8.3.5d | 0860138 | Analysis or review where tests cannot reach | Y | Tailored, D3 | SPAP 7.2 (D3) |
| 5.8.3.5e | 0860139 | Object code coverage | Y (table of the clause) | Not applicable | Not required for category B (table of the clause) |
| 5.8.3.5f | 0860141 | Source code robustness | Y | Applied | Hostile PSBT suite, random deflate inputs, overflow tests |
| 5.8.3.6a | 0860142 | Unit test results verified | Y | Applied | Frozen outcomes of the benches (example: malicious_expected.txt) |
| 5.8.3.7a | 0860143 | Integration per the strategy | Y | Applied | Benches |
| 5.8.3.8a | 0860144 | Validation results verified | Y | Applied | Test readiness and release reviews (SPAP 6.1) |
| 5.8.3.8b | 0860145 | Results conform to expectations | Y | Applied | Validation results |
| 5.8.3.9a | 0860146 | Requirements that cannot be tested identified | Y | Applied | SRS methods R, A, I |
| 5.8.3.10a | 0860147 | Documentation verified | Y | Applied | The project owner's review |
| 5.8.3.11a | 0860148 | Schedulability analysis of the design | Y | Not applicable | No tasks, no scheduler, no deadlines: one loop and one receive interrupt |
| 5.8.3.11b | 0860149 | Schedulability refined in detailed design | Y | Not applicable | As 0860148 |
| 5.8.3.11c | 0860150 | Schedulability updated with coding | Y | Not applicable | As 0860148 |
| 5.8.3.11d | 0860739 | Schedulability analysis environment | Y | Not applicable | As 0860148 |
| 5.8.3.12a | 0860151 | Technical budgets estimated | Y | Applied | Project rule 3 |
| 5.8.3.12b | 0860152 | Budgets updated in detailed design | Y | Applied | Memory report of every build |
| 5.8.3.12c | 0860153 | Budgets measured | Y | Applied | Memory report of every build; stack peak on the device |
| 5.8.3.13a | 0860154 | Behaviour verified with the requirements model | Y | Tailored, D5 | No behavioural model beyond the state machine |
| 5.8.3.13b | 0860155 | Behaviour verified with the architecture model | Y | Tailored, D5 | As 0860154 |
| 5.8.3.13c | 0860156 | Behaviour verified with the design model | Y | Tailored, D5 | As 0860154 |

#### 5.9 Operation

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.9.2.1a | 0860157 | Operational procedures of the operations support entity | Y | Not applicable | No operations by the project |
| 5.9.2.2a | 0860158 | Operations plans added to the user manual | Y | Not applicable | As 0860157 |
| 5.9.2.3a | 0860159 | How users report problems | Y | Applied | `SECURITY.md`: by email to support@seedmate.net |
| 5.9.2.3b | 0860740 | Security problem reports protected | Y | Applied | `SECURITY.md`: subject SECURITY, not published before a fix; `field-security-reports.md` lists an unfixed report by id only |
| 5.9.3.1a | 0860160 | Operational testing of each release | Y | Applied | Device tests in real use |
| 5.9.3.2a | 0860161 | Customer checks readiness for operations | Y | Tailored, D4 | No customer |
| 5.9.3.3a | 0860162 | Release for use per procedure | Y | Applied | SPAP 6.1 |
| 5.9.4.1a | 0860163 | Operations support plan executed | Y | Not applicable | No operations by the project |
| 5.9.4.2a | 0860164 | Problems recorded and handled | Y | Applied | SPAP 6.5 |
| 5.9.4.3a | 0860741 | Vulnerabilities and threats monitored during use | Y | Applied | `software-reuse-file.md`, section 4; `field-security-reports.md` |
| 5.9.5.1a | 0860165 | Help to users | Y | Applied | `SECURITY.md`, section How to report a problem |
| 5.9.5.1b | 0860166 | User requests recorded | Y | Applied | `SECURITY.md` and `field-security-reports.md` |
| 5.9.5.2a | 0860167 | User requests passed to maintenance | Y | Applied | `SECURITY.md`, section What happens next |
| 5.9.5.2b | 0860168 | User requests addressed | Y | Applied | `SECURITY.md`, section What happens next |
| 5.9.5.2c | 0860169 | Users told what is done | Y | Applied | `SECURITY.md`, step 4 |
| 5.9.5.3a | 0860170 | Work-arounds told to users | Y | Applied | `SECURITY.md`, step 3 (work-arounds) |
| 5.9.5.3b | 0860171 | Permanent corrections released per procedure | Y | Applied | SPAP 6.1 |

#### 5.10 Maintenance

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.10.2.1a | 0860172 | Maintenance plans and procedures | Y | Proposed D8 | No separate maintenance plan |
| 5.10.2.1b | 0860173 | Maintenance with the same tools and procedures | Y | Applied | Same project rules and toolchain |
| 5.10.2.1c | 0860174 | Configuration management in maintenance | Y | Applied | git |
| 5.10.2.1d | 0860175 | Problem reports and change requests procedure | Y | Applied | SPAP 6.5 |
| 5.10.2.1e | 0860176 | Problems recorded by change control | Y | Applied | SPAP 6.5, pending.md |
| 5.10.2.1f | 0860742 | Maintenance considers security | Y | Applied | Project rule 9; audits |
| 5.10.2.2a | 0860177 | Modifications can be loaded until end of life | Y | Applied | Signed firmware updates through the bootloader |
| 5.10.3.1a | 0860178 | Impact of a change analysed | Y | Applied | Project rule 9 |
| 5.10.3.1b | 0860179 | Problem reproduced | Y | Applied | SPAP 5.1 point 4 |
| 5.10.3.1c | 0860180 | Options developed | Y | Applied | Proposed to the project owner |
| 5.10.3.1d | 0860181 | Problem, analysis and priority documented | Y | Applied | pending.md, security-audit.md |
| 5.10.3.1e | 0860182 | Chosen option approved | Y | Applied | The project owner decides |
| 5.10.4.1a | 0860183 | Affected items found | Y | Applied | Project rule 9 (every user of a changed item) |
| 5.10.4.2a | 0860184 | Changes documented under control | Y | Applied | git |
| 5.10.4.3a | 0860185 | Engineering processes applied to changes | Y | Applied | Same life cycle |
| 5.10.4.3b | 0860186 | Test criteria for modified and unmodified parts | Y | Applied | Project rule 9 (benches of the area) |
| 5.10.4.3c | 0860187 | New requirements fully implemented | Y | Applied | Project rule 8 |
| 5.10.4.3d | 0860188 | Unchanged requirements not affected | Y | Applied | Regression (SPAP 7.4) |
| 5.10.4.3e | 0860189 | Test results documented | Y | Applied | Benches, validation results |
| 5.10.5.1a | 0860190 | Review with whoever authorised the change | Y | Applied | The project owner reviews every diff |
| 5.10.5.2a | 0860191 | Baseline after review | Y | Applied | Commit by the project owner |
| 5.10.6.1a | 0860192 | Migration to a new environment | Y | Not applicable | No migration planned; a new hardware revision is a platform change (Q-80 6.3.5.17) |
| 5.10.6.2a | 0860193 | Migration plan | Y | Not applicable | As 0860192 |
| 5.10.6.3a | 0860194 | Migration justification | Y | Not applicable | As 0860192 |
| 5.10.6.4a | 0860195 | Training for parallel operations | Y | Not applicable | As 0860192 |
| 5.10.6.5a | 0860196 | Notification of migration | Y | Not applicable | As 0860192 |
| 5.10.6.5b | 0860197 | Old environment archived | Y | Not applicable | As 0860192 |
| 5.10.6.6a | 0860198 | Post-operation review | Y | Not applicable | As 0860192 |
| 5.10.6.6b | 0860199 | Review results sent | Y | Not applicable | As 0860192 |
| 5.10.6.7a | 0860200 | Old data accessible | Y | Not applicable | As 0860192 |
| 5.10.7.1a | 0860201 | Retirement plan | Y | Not applicable | No operator or active support to remove: the device works offline without the project |
| 5.10.7.2a | 0860202 | Retirement notified | Y | Not applicable | As 0860201 |
| 5.10.7.3a | 0860203 | Training for parallel products | Y | Not applicable | As 0860201 |
| 5.10.7.4a | 0860204 | Data of retired product accessible | Y | Not applicable | As 0860201 |

#### 5.11 Security

| Clause | ECSS-E-ST-40_ | Subject | Cat. B | Status | Where, or why |
|---|---|---|---|---|---|
| 5.11.2a | 0860743 | Software security management plan | Y | Applied | SSA (objectives 3, method 1, updates 11) with SPAP 5 (organisation) and 6.3 |
| 5.11.2b | 0860744 | Consistent with higher level security plans | Y | Not applicable | No higher level plan |
| 5.11.2c | 0860745 | Security manager appointed | Y | Proposed D7 | The project owner holds the role |
| 5.11.2d | 0860746 | Security constraints on the life cycle assessed | Y | Applied | SSA 9 (life cycle and environment) and 11 |
| 5.11.3a | 0860747 | Security analysis and risk treatment plan | Y | Applied | `security-analysis.md` (SSA) section 7: risk register with its treatment |
| 5.11.3b | 0860748 | Methods of the security analysis | Y | Applied | SSA 1 (method) |
| 5.11.3c | 0860749 | Analysis from objectives and assets | Y | Applied | SSA 3 (assets and objectives), then 5 and 7 |
| 5.11.3d | 0860750 | Based on the next higher level analysis | Y | Not applicable | The device is the system |
| 5.11.3e | 0860751 | Fed back to the higher level | Y | Not applicable | As 0860750 |
| 5.11.3f | 0860752 | Updated after higher level updates | Y | Not applicable | As 0860750 |
| 5.11.3g | 0860753 | Given to lower level suppliers | Y | Not applicable | No lower level supplier |
| 5.11.3h | 0860754 | Updated after lower level updates | Y | Not applicable | No lower level supplier |
| 5.11.3i | 0860755 | Risks mapped to vulnerabilities | Y | Applied | SSA 7: each risk names its audit findings |
| 5.11.3j | 0860756 | Mapping kept consistent | Y | Applied | SSA 11: the register checked at each release and audit |
| 5.11.3k | 0860757 | Analysis reviewed at milestones and changes | Y | Applied | SSA 11 |
| 5.11.3l | 0860758 | Components classified by security sensitivity | Y | Applied | SSA 8 |
| 5.11.4a | 0860759 | Risk treatment measures proposed | Y | Applied | SSA 7, column Measures |
| 5.11.4b | 0860760 | Risks moved to the project risk management | Y | Proposed D7 | No project risk register (as Q-80 0720034) |
| 5.11.4c | 0860761 | Sensitive risk information protected | Y | Applied | As 0860740 |
| 5.11.4d | 0860762 | Requirements from risk treatment traced | Y | Applied | SSA 13 and SSA 7 (each measure names its requirement) |
| 5.11.4e | 0860763 | Analysis, risks and treatments updated together | Y | Applied | SSA 11 |
| 5.11.4f | 0860764 | Treatments implemented and reviewed periodically | Y | Applied | SSA 7 (measures verified by the benches named) and 11 |
| 5.11.5.1a | 0860765 | Customer uses the security analysis for requirements | Y | Tailored, D4 | No customer |
| 5.11.5.1b | 0860766 | Customer sets security assurance requirements | Y | Tailored, D4 | No customer |
| 5.11.5.1c | 0860767 | Security assurance sets the security V&V extent | Y | Applied | SSA 8: the class of a component sets its verification (S1, S2 with independent references and reviews) |
| 5.11.5.1d | 0860768 | Security analysis at SRR | Y | Tailored, D4 | No customer |
| 5.11.5.2a | 0860769 | Security analysis used for the software requirements | Y | Applied | SSA 13: requirements of area SEC and from audits traced to risks |
| 5.11.5.2b | 0860770 | Security analysis extended during architecture | Y | Applied | SSA 5.2 and 8 (entry points and components of the architecture) |
| 5.11.5.2c | 0860771 | Security analysis at PDR | Y | Tailored, D4 | No customer |
| 5.11.5.2d | 0860772 | Architecture reviewed at PDR for security | Y | Tailored, D4 | No customer |
| 5.11.5.3a | 0860773 | Security analysis used in detailed design | Y | Applied | SSA 8 (measures per component) |
| 5.11.5.3b | 0860774 | Residual vulnerabilities evaluated during V&V | Y | Applied | SSA 7, column Residual |
| 5.11.5.3c | 0860775 | Security analysis at CDR | Y | Tailored, D4 | No customer |
| 5.11.5.3d | 0860776 | Detailed design reviewed at CDR for security | Y | Tailored, D4 | No customer |
| 5.11.5.4a | 0860777 | Validation per security policies | Y | Applied | SPAP 6.3 |
| 5.11.5.4b | 0860778 | TRR reviews security test results | Y | Open, SPAP wording | Not named in the TRR of SPAP 6.1 |
| 5.11.5.4c | 0860779 | TRR confirms the security measures of the tests | Y | Open, SPAP wording | Not named in the TRR (example: test seeds only, project rule 5) |
| 5.11.5.4d | 0860780 | Security analysis at QR | Y | Tailored, D4 | No customer |
| 5.11.5.5a | 0860781 | Analysis valid for the operational environment | Y | Applied | SSA 4 (operational environment and assumptions) |
| 5.11.5.5b | 0860782 | Residual risks given to the users | Y | Applied | SSA 10 (residual risks for the users, to the manual: REC-02) |
| 5.11.5.5c | 0860783 | Security analysis at AR | Y | Tailored, D4 | No customer |
| 5.11.5.6a | 0860784 | Analysis reviewed periodically during use | Y | Applied | SSA 11 |
| 5.11.5.6b | 0860785 | Analysis reviewed after incidents or new threats | Y | Applied | SSA 11 |
| 5.11.5.6c | 0860786 | Trends of security events reviewed | Y | Applied | Register of field security reports (`field-security-reports.md`, SSA 11 and REC-03), its trends reviewed at each release |
| 5.11.5.6d | 0860787 | Analysis updated with changes | Y | Applied | SSA 11 |
| 5.11.5.6e | 0860788 | Analysis updated for migration | Y | Not applicable | No migration planned |
| 5.11.5.6f | 0860789 | Analysis updated before retirement | Y | Not applicable | No retirement planned |
| 5.11.5.6g | 0860790 | Data sanitisation of storage media and hardware | Y | Applied | SRS area SEC (wipes); WIPE ALL CARD; no secrets kept in flash |
| 5.11.5.6h | 0860791 | Software, systems and media sanitised | Y | Open, analyses | SSA 9; the procedure to add to SIGNATURES.md, SSA REC-04 |
| 5.11.5.6i | 0860792 | Records of sanitisation | Y | Open, analyses | SSA 9; a record per signing session, SSA REC-04 |

## 8. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.1 (corrections of the documentation review) | 2026-12-18 |
| Project owner | Approved, issue 1.2 (brought up to date) | 2026-12-27 |
| Project owner | Approved, issue 1.3 (the new names of the device tests) | 2026-12-31 |

## 9. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.1 | 2026-11-28 | First issue, every requirement of category B with its status. |
| 0.1 (draft changes) | 2026-12-14 to 2026-12-16 | Phase 2 rows (static analysis, coverage) brought up to date; 43 of the 46 "Open, analyses" rows Applied with the security and dependability analyses (2026-12-15); the 8 "Open, reuse file" and 11 "Open, user support" rows Applied with `software-reuse-file.md`, `SECURITY.md` and `field-security-reports.md` (2026-12-16). |
| 1.0 | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. The rows "Proposed D7" and "Proposed D8" and the rows "Open" are approved as what they say: proposals and open points still to decide, not deviations granted. |
| 1.1 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: the 8 rows "Planned, phase 1" (traceability by `SW/test/qa/trace.py`, the SRS approved) and the 12 rows "Planned, phase 2" (MISRA, coverage) Applied with their evidence, and row 0860786 with the register of field security reports (DOC-07, DOC-18); row 0720106 says how the generated files are edited (DOC-06); row 0860098 150 of 186 validation methods T; the user manual named as SPAP 6.1 names it; approval table added. |
| 1.2 | 2026-12-27 | Brought up to date, no status changed: the SPAP issue it applies to, and the security and dependability analyses, approved and no longer drafts (section 4). Approved by the project owner on 2026-12-27. |
| 1.3 | 2026-12-31 | The device tests named by their names of 2026-12-31 (the tests of the application joined into fewer and longer ones, with one check for each result; the table of old names is in `SW/docs/validation/firmware_validation.html`); no status changed. Approved by the project owner on 2026-12-31. |
