# Seedmate - Field security reports

| | |
|---|---|
| Item | Seedmate Lynx firmware, bootloader and hardware, in use |
| Issue | 0.2 |
| Date | 2026-12-18 |
| Status | Started; no units in the field yet |

## 1. Purpose

The register of security events seen in use (security analysis, section 11
and recommendation REC-03; ECSS-E-ST-40C Rev.1 5.9.4.3a): reports from users
and reviewers, advisories of the reused code (`software-reuse-file.md`,
section 4) and public attacks on similar devices or on the Bitcoin formats
the device reads. Each event is mapped to the risks of the security analysis
(R-nn) and closed with what was done.

Reports arrive as `SECURITY.md` (repository root) says. A report that is not
yet fixed is recorded here only by its id, date and status until the fix is
released, so that this public file does not reveal it early (E-40 5.9.2.3b).

## 2. Register

| Id | Date | Source | Event | Risks touched | Action | Status |
|---|---|---|---|---|---|---|
| — | — | — | No event recorded yet | — | — | — |

Ids are FSR-nnn, numbered from FSR-001 in the order the events are
recorded. Sources: U = a user, R = a reviewer or researcher, A = an advisory of reused
code, P = a public report on another device or on a format.

## 3. Trend

Reviewed at each release (security analysis, section 11): the number of
events since the last release, by source and by risk, and whether a risk of
the register needs a new measure.

| Release | Events | New measures | Reviewed on |
|---|---|---|---|
| — | — | — | — |

## 4. To do

A first version of section 2 from public reports on hardware wallets and
PSBT signers (attacks published, advisories of the libraries of
`software-reuse-file.md`), each checked against the device: in `SW/docs/pending.md`.

## 5. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.1 | 2026-12-16 | Register started (REC-03). |
| 0.2 | 2026-12-18 | Id format FSR-nnn (documentation review DOC-26). |
