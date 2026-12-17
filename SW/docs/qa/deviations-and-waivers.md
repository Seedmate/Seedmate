# Seedmate - Deviations and waivers

| Document | SM-DEV |
|---|---|
| Kind | Register, kept current (no issues: every change is in git) |
| Applies to | The product: the requirements of `software-requirements-specification.md` (SR-) and `hardware-requirements-specification.md` (HR-) |

## 1. Purpose

This register records every case where a release of the firmware, or a
hardware revision or batch, does not meet a requirement and is delivered
anyway, with the project owner's approval. The specifications state only the
requirements; this register states the exceptions to them.

Deviations from the standards in the way the project is run (the process)
are not recorded here: they are in `software-product-assurance-plan.md`,
section 9.

## 2. Kinds

- **Deviation**: known before the units are built or the release is made
  (the requirement will not be met, for a reason accepted in advance).
- **Waiver**: found afterwards, by a test, review or inspection (an NCR),
  when the units or the release are accepted as they are instead of being
  corrected.

A deviation or waiver applies only to the units or releases it names. A new
hardware revision or firmware release does not inherit it: its report
(`software-product-assurance-plan.md`, phase 3) lists the entries it keeps,
each one named again.

## 3. Register

| Id | Kind | Requirement | Units or release | What is not met | Reason | Approved | Closed when | State |
|---|---|---|---|---|---|---|---|---|
| DEV-001 | Deviation | HR-REG-003 (CE, EMC) | First Lynx batch | Not tested against EN 55032 and EN 55035; no CE marking | Sold as a development board | Project owner, 2026-11-25 | A hardware revision passes EN 55032 and EN 55035 and carries the CE marking | Open |
| DEV-002 | Deviation | HR-REG-004 (WEEE and battery markings) | First Lynx batch | No WEEE or battery markings or disposal instructions; no producer registration | Sold as a development board | Project owner, 2026-11-25 | The producer is registered and the device and manual carry the markings and instructions | Open |
| DEV-003 | Deviation | HR-ENV-006 (ESD) | First Lynx batch | Not tested against IEC 61000-4-2 (4 kV contact, 8 kV air) | No ESD test equipment available | Project owner, 2026-11-25 | A hardware revision passes the ESD test of HR-ENV-006 | Open |
