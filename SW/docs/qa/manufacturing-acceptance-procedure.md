# Seedmate Lynx - Manufacturing acceptance procedure

| | |
|---|---|
| Item | Seedmate Lynx, every unit built |
| Issue | 1.3 |
| Date | 2026-12-22 |
| Status | Approved at issue 1.0; issue 1.1 after the documentation review, 1.2 with the firm button presses (owner, 2026-12-19), 1.3 with the start without text (owner, 2026-12-22). The limits of step 3 and the test fixture are to be set with the first batch |

## 1. Purpose

The test every unit passes before it is delivered (HWRS 5.9, HR-MFG-003 to
HR-MFG-006 and HR-MFG-009). It checks that the unit was built right and
works; it is not the qualification of a hardware revision (HR-MFG-008),
which is done once on the first units, nor the validation of a firmware
release (`SW/docs/validation/firmware_validation.html`).

It also covers what the software cannot detect by itself (dependability
analysis, HS-15 to HS-18, recommendation DR-REC-02): a dead or wrong display,
a dead activity LED, a dead power LED and a clock that does not start. Each
of these is seen by the tester and by no test of the firmware.

## 2. What is needed

- The unit, assembled and closed, with new cells. The test fixture reaches
  the test pads (HR-PCB-007) from the bottom of the case, so the unit stays
  closed for the whole test.
- A programmer (PICkit) and the test fixture.
- The release files: the bootloader `.hex` and the signed firmware of the
  release (`UPDATE.HEX` and `UPDATE.SIG` from `SW/signatures/`), their
  SHA-256 published in the release notes.
- A test SD card used only for this test, and a reference QR code (the
  receive address 0 of the test seed, printed).
- The test seed: "abandon abandon abandon abandon abandon abandon abandon
  abandon abandon abandon abandon about" (a public test seed; never a real
  one).
- The record sheet (section 4).

Work with ESD protection (HR-MFG-007).

## 3. Steps

A step fails when its expected result is not seen; the unit then follows
section 5.

| Step | Action | Expected result | Requirement |
|---|---|---|---|
| 1 | With the cells in and the switch off, measure the current drawn | No current measurable: the switch disconnects the cells from every circuit | HR-MFG-003, HR-PWR-004 |
| 2 | Program the bootloader with the programmer; read the configuration words back | Configuration words equal to those recorded for the revision (code protection, debug and programming port) | HR-MFG-004, HR-MFG-009 |
| 3 | Switch on; measure the supply rails on the fixture and the current drawn | Rails and current within the limits of the revision (to set with the first batch) | HR-MFG-003 |
| 4 | At the switch on of step 3, look at the power LED | The power LED lights as soon as the unit is switched on | HR-PWR-008, DSA HS-17 |
| 5 | Look at the display at power on | The display lights and the bootloader screen appears; this also shows that the clock runs (with no clock nothing is drawn) | HR-MFG-003, DSA HS-15, HS-18 |
| 6 | Install the release firmware from the SD card (UPDATE.HEX, UPDATE.SIG) | The hash shown equals the published one; "OFFICIAL FIRMWARE"; after the restart a bar with no text and the start screen, with no warning | HR-MFG-004 |
| 7 | Display pattern: look at the start screen, a menu, and the full screen QR of RESOURCES > USER MANUAL | Colours right (white, grey, orange, green, red, cyan: the red, green and blue of every pixel are used), no missing line, column or dead pixel, the QR whole | HR-MFG-003, DSA HS-15 |
| 8 | Press each of the six buttons on the main menu and in a submenu; then, on the main menu, press each button firmly, much harder than in use, on its centre and on its edge, and hold it about 2 s | Each does what its grid cell says, once per press; the firm presses do not restart the unit (no bootloader or start screen), do not change the display (no line, flicker, colour change or blank screen) and act only as that button | HR-MFG-003, HR-HMI-009 |
| 9 | Load the test seed with the keyboard, open WALLET, and watch the activity LED while the keys are derived | The activity LED blinks while "DERIVING THE KEYS" runs and stops when the wallet menu appears | HR-HMI-006, DSA HS-16 |
| 10 | SD card: SETTINGS > SEED SETTINGS > UNENCRYPTED SD SAVE on; SD CARD > INITIALIZE CARD on the test card, then SEED BACKUP > UNENCRYPTED SD to slot 2 | "CARD INITIALIZED", then "WRITE SUCCESS" (the slot is read back) | HR-MFG-003 |
| 11 | Scanner: TOOLS > QR READER, show the reference QR | The address of the reference QR is shown, labelled as a bitcoin address | HR-MFG-003 |
| 12 | SETTINGS, then SETTINGS > MCU SERIAL NUMBER | SETTINGS shows the firmware and bootloader versions of the release at its bottom left; MCU SERIAL NUMBER shows "FLASH LOCK OK" in green and the battery voltage in white; write the serial number down | HR-MFG-004, HR-MFG-005 |
| 13 | Look at the outside of the closed unit | The label with the hardware revision and the serial number of step 12; no programming connector fitted and the programming port out of reach of a programmer (only the fixture reaches its pads); no product name, logo or reference to Bitcoin in view | HR-REG-002, HR-ARC-005, HR-ARC-009 |
| 14 | Unload the seed; WIPE ALL CARD on the test card (so it is blank for the next unit); turn the setting of step 10 off again; switch off | The unit is back to its factory settings | Delivery state |

## 4. Record

One line per unit, kept with the batch (HR-MFG-005):

| Field | Content |
|---|---|
| MCU serial number | From step 12 |
| Hardware revision | Printed on the PCB |
| Bootloader and firmware | Versions and SHA-256 of the files installed |
| Date and tester | |
| Result of each step | Pass or fail, with the measured values of steps 1 and 3 |
| Final result | Accepted, repaired and tested again, or scrapped |

## 5. A unit that fails

It is repaired and tested again from step 1, or scrapped; the failure is
recorded as a nonconformance (HR-MFG-006, SPAP 6.5).

## 6. Change record

| Issue | Date | Changes |
|---|---|---|
| 0.1 | 2026-12-16 | First draft, with the display, the activity LED, the power LED and the clock of the dependability analysis (DR-REC-02). |
| 1.0 | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. The current limits and the test fixture are still to be set with the first batch (issue 1.1). |
| 1.1 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`, DOC-03, DOC-04, DOC-26; dispositions in `SW/docs/documentation-review-dispositions.md`): the fixture reaches the test pads from the bottom of the closed unit; step 1 expects no current (HR-PWR-004); the power LED looked at during the switch on of step 3; the setting of step 10 turned on in a step; the versions read at the bottom left of SETTINGS; new step 13, the label, no programming connector and nothing in view (HR-REG-002, HR-ARC-005, HR-ARC-009); the test card left blank for the next unit. |
| 1.2 | 2026-12-19 | Step 8: firm presses on every button, which must not restart the unit or disturb the display (new HR-HMI-009, owner, 2026-12-19). |
| 1.3 | 2026-12-22 | Step 6: a healthy start draws a bar and no text (SR-BL-012, SRS 1.6; owner, 2026-12-22). |
