# Seedmate - Hardware Requirements Specification (HWRS)

| Document | SM-HWRS |
|---|---|
| Issue | 1.5 (approved) |
| Date | 2026-12-27 |
| Hardware item | Seedmate Lynx: the device as delivered (electronics, display, QR scanner, case) |
| Criticality category | B (`software-product-assurance-plan.md`, section 4) |

## 1. Introduction

This document states what the Seedmate hardware shall be and do. Each
requirement has an identifier, a verification method and a validation
method, as the SRS does for the firmware. It states requirements only: the
design that meets them, and the design data, come after it and are named in
the verification and validation reports.

The interface between hardware and firmware is stated here (section 4) and
referred to by the SRS.

### 1.1 Verification and validation of hardware

The methods are those of the SPAP: T test, A analysis, R review of design,
I inspection. For hardware:

- **Verification** is done on the design, without hardware: review of the
  design data, analysis (power budget, derating, tolerances, thermal),
  inspection of the design data, and tests that run on the design (ERC,
  DRC, simulation).
- **Validation** is done on physical units: tests on prototypes once per
  hardware revision (qualification: drop, temperature, ESD, autonomy,
  reverse cells), the acceptance test of every unit built (section 5.9),
  and finished units in real use.

## 2. Applicable and reference documents

As `software-product-assurance-plan.md`, section 2, and:

| Id | Document |
|---|---|
| HD1 | ECSS-E-ST-10-03C, Space engineering - Testing (qualification and acceptance concept, tailored) |
| HD2 | ECSS-Q-ST-30-11C Rev.2, Derating - EEE components (guidance for the derating analysis) |
| HD3 | ECSS-Q-ST-70-12C, Design rules for printed circuit boards (guidance; IPC-2221 applies) |
| HD4 | IPC-2221, Generic standard on printed board design |
| HD5 | IPC-6012, Qualification and performance specification for rigid printed boards, class 2 |
| HD6 | IPC-A-610, Acceptability of electronic assemblies, class 2 |
| HD7 | IEC 60068-2-31, Rough handling shocks (free fall) |
| HD8 | IEC 61000-4-2, Electrostatic discharge immunity test |
| HD9 | EN 55032 (emissions, class B) and EN 55035 (immunity), under the EMC Directive 2014/30/EU |
| HD10 | RoHS Directive 2011/65/EU and REACH Regulation (EC) 1907/2006 |
| HD11 | ISO 15184, Pencil hardness test |
| HD12 | WEEE Directive 2012/19/EU and Batteries Regulation (EU) 2023/1542 |
| HD13 | IEC 60068-2-1, Environmental testing - Cold (test A) |
| HD14 | IEC 60068-2-2, Environmental testing - Dry heat (test B) |
| HD15 | General Product Safety Regulation (EU) 2023/988 (manufacturer identification, type or serial number) |
| HD16 | IEC 60529, Degrees of protection provided by enclosures (IP code) |

The space standards are guidance: a consumer device follows the IPC, IEC and
EN standards named, tailored as section 7 says.

## 3. Acronyms

| Acronym | Meaning |
|---|---|
| AOI | Automated optical inspection |
| BOM | Bill of materials |
| CE | Conformité Européenne (EU conformity marking) |
| DRC | Design rule check (of the board layout) |
| EMC | Electromagnetic compatibility |
| ERC | Electrical rule check (of the schematic) |
| ESD | Electrostatic discharge |
| FW | Firmware (the application and the bootloader) |
| HW | Hardware |
| IC | Integrated circuit |
| ICSP | In-circuit serial programming |
| IPC | Association Connecting Electronics Industries (board standards) |
| LED | Light emitting diode |
| MCU | Microcontroller unit |
| PCB | Printed circuit board |
| PMMA | Polymethyl methacrylate (acrylic, "metacrilato") |
| QR | Quick response code |
| REACH | Registration, Evaluation, Authorisation and Restriction of Chemicals |
| RoHS | Restriction of Hazardous Substances |
| SD | Secure Digital (memory card) |
| SPI | Serial peripheral interface |
| SW | Software |
| UART | Universal asynchronous receiver-transmitter |
| USB | Universal serial bus |
| WEEE | Waste electrical and electronic equipment |

## 4. Hardware overview and interfaces

### 4.1 Functions

- An MCU that runs the FW, with its program memory on chip.
- Power from user-replaceable cells, through a power switch, a reverse
  polarity protection and a voltage regulator.
- A colour display, six push buttons, a power LED and an activity LED.
- An SD card slot.
- A QR scanner.
- A case with a transparent cover over the electronics.
- No radio, no antenna, no USB, no external connector.

### 4.2 Hardware-firmware interface

| Function | Interface to the MCU |
|---|---|
| Display | SPI, with reset, command/data and backlight lines |
| SD card | SPI |
| QR scanner | UART, 115200 bps, 3.3 V logic |
| Buttons | Six digital inputs, active low, filtered |
| Activity LED | One digital output |
| Programming | ICSP, reachable only with the case open |
| Supply voltage | No line of its own: the cells reach the MCU only through the regulator, and the MCU measures its own supply against its internal band gap reference, so a low cell is seen once the regulator drops out (HR-PWR-006) |
| Power LED | None: it shows the supply and is not driven by the MCU (HR-PWR-008) |

The pin assignment is part of the design.

## 5. Requirements

Each row gives the identifier, the requirement, the verification method,
the validation method and the reason or source.

### 5.1 Architecture and security (ARC)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-ARC-001 | The device shall contain no radio transmitter or receiver and no antenna, nor any trace or part designed as one. | R | I | Air gap |
| HR-ARC-002 | The device shall have no external connector for data or power. | R | I | Air gap |
| HR-ARC-003 | The SD card, the QR scanner, the buttons and the display shall be the only data paths into and out of the device. | R | I | Air gap, SR-IF-001 |
| HR-ARC-004 | The device shall have no non-volatile memory besides the MCU program memory and the SD card, and no part able to keep data with the power off besides them. | R | I | SR-SEC |
| HR-ARC-005 | No programming connector shall be fitted on delivered units, and with the case closed a programmer shall not reach the programming port: its test pads shall be reachable only with the test fixture of HR-PCB-007 or with the case open. | R | I | Air gap |
| HR-ARC-006 | Every electronic part shall be visible through the closed case without opening it, with no potting, opaque coating, label or shield over it; a part that the display, the scanner or the cell holder hides shall be visible once the case is opened. | R | I | Tamper evidence |
| HR-ARC-007 | High resolution photographs of both sides of the reference board and of the open device shall be published, so a user can compare a unit with them. | R | I | Tamper evidence |
| HR-ARC-008 | The markings of every IC shall be readable through the closed case, or, for an IC hidden as HR-ARC-006 allows, once the case is opened. | R | I | Tamper evidence |
| HR-ARC-009 | The device, its case and its packaging shall show no product name, logo or reference to Bitcoin in view; the legal identification of the manufacturer (name and address required by HR-REG-001, HR-REG-003 and HD15) shall appear only on the label of HR-REG-002 and in the documents. | R | I | Discretion, HD15 |

### 5.2 Power (PWR)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-PWR-001 | The device shall be powered by alkaline cells of a standard size sold in ordinary shops, and by nothing else; the manual shall say that rechargeable cells are not supported. | R | I | Usability, air gap |
| HR-PWR-002 | With three new alkaline AAA cells at 20 C the device shall work at least 15 hours of this use: the display on all the time, the scanner reading for 10 s every 5 minutes, and an SD card read or written for 10 s every 15 minutes; the end is the first SD write refused for a low battery (HR-PWR-006). | A | T | Autonomy |
| HR-PWR-003 | The user shall be able to replace the cells without tools other than an Allen key, in under one minute, with the polarity marked at the holder. | R | T | Usability |
| HR-PWR-004 | A physical power switch shall disconnect the cells from every circuit, so that the device draws no current from them when off. | R | T | Battery life in storage |
| HR-PWR-005 | Cells inserted in any orientation, one or all reversed, shall not damage the device, and the device shall work normally once they are inserted correctly. | A | T | Robustness |
| HR-PWR-006 | The MCU shall be able to measure its own supply voltage within 5 % from 0 C to 45 C, so that the FW can warn of low cells and stop writing the SD card (at 2.95 V measured) before the voltage falls below the 2.7 V minimum of the card. | A | T | Reliability, SR-REL-003 |
| HR-PWR-007 | The voltage regulator shall work below 80 % of each of its limits (input voltage, output current, power dissipation, junction temperature) in the worst case of cells, load and temperature. | A | T | Derating, HD2 |
| HR-PWR-008 | A power LED shall show that the device is on. | R | I | Transparency |

### 5.3 User interface (HMI)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-HMI-001 | The display shall be a colour screen of at least 160 x 128 pixels, enough for every screen of the FW without overlap. | R | T | Usability |
| HR-HMI-002 | The display shall show every QR code of the FW (up to version 11, 61 modules) with each module at least 2 x 2 pixels and a quiet zone of at least one module, and the phones and wallets of the COMP tests shall read them. | A | T | Interoperability |
| HR-HMI-003 | The display shall be readable at 30 cm under indoor light of 300 to 500 lux. | R | T | Usability |
| HR-HMI-004 | The device shall have six push buttons placed as the grid of the FW: BACK, UP, OK on the top row, LEFT, DOWN, RIGHT on the bottom row. | R | I | Usability, SR-HF |
| HR-HMI-005 | The buttons shall be rated for at least 100,000 presses and give a tactile click. | R | R | Reliability |
| HR-HMI-009 | A firm press on any button, well above the force that operates it, on its centre and on its edge, shall not reset the device, disturb the display (lines, flicker, colours, a blank screen) or act as another button. | R | T | Robustness, HR-MFG-003 |
| HR-HMI-006 | An activity LED driven by the MCU shall be visible through the closed case. | R | I | Transparency (project rule 4) |
| HR-HMI-007 | The QR scanner shall read the static and animated QR codes of the formats the FW takes, from a phone screen and from paper. | R | T | Interoperability |
| HR-HMI-008 | The device shall have a slot for full size SD cards (SDSC, SDHC and SDXC), reachable with the case closed. | R | T | Interoperability |

### 5.4 Printed circuit board (PCB)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-PCB-001 | The PCB shall have four copper layers. | I | I | Signal integrity, EMC |
| HR-PCB-002 | The clock and serial lines (oscillator, SPI, UART) shall be routed on one layer, without changing layer, over a continuous reference plane that no other trace or split interrupts under them; any other signal that changes layer shall have a ground via next to each of its vias. | R | I | Signal integrity, EMC |
| HR-PCB-003 | Signals with rise times under 5 ns shall be routed with controlled impedance (50 ohm single ended, within 10 %) in the stack-up of the board maker. | A | T | Signal integrity |
| HR-PCB-004 | Every supply pin of an IC shall have a 100 nF ceramic capacitor next to it, with the shortest path to the reference plane, plus the bulk capacitance its datasheet asks for. | R | I | Signal integrity |
| HR-PCB-005 | The PCB shall be designed to IPC-2221 and built to IPC-6012 class 2. | R | I | HD4, HD5 |
| HR-PCB-006 | The design shall pass ERC and DRC with no error, and every waived warning shall be justified. | T | R | Design quality |
| HR-PCB-007 | The PCB shall have test pads for the programming port, every supply rail and ground, reachable by a test fixture. | R | I | Manufacturing test (5.9) |

### 5.5 Components (EEE)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-EEE-001 | Every part shall be rated for at least the operating and storage ranges of section 5.6, and used within the derating of HD2. | A | T | Reliability, HD2 |
| HR-EEE-002 | Every part shall be RoHS and REACH compliant. | R | I | HD10 |

### 5.6 Environment (ENV)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-ENV-001 | The device shall work from 0 C to 45 C ambient, tested at least 2 hours at each end once the temperature is stable (HD13, HD14). | A | T | Use, HD13, HD14 |
| HR-ENV-002 | The device shall survive storage from -10 C to 55 C without cells, 16 hours at each end (HD13, HD14), and work normally afterwards. | A | T | Use, HD13, HD14 |
| HR-ENV-003 | The device shall work from 10 % to 90 % relative humidity, without condensation. | A | A | Use |
| HR-ENV-004 | The device shall work after free falls of 0.8 m onto a hard floor on each face (HD7), without loss of function and without the cells leaving the holder; marks on the case are accepted. | A | T | Robustness |
| HR-ENV-005 | The cover shall be of a hardness of at least 2H (HD11) and, after the drop tests and ordinary handling, the markings of HR-ARC-008 shall still be readable through it; surface scratches are accepted. | R | T | Tamper evidence, robustness |
| HR-ENV-006 | The device shall withstand ESD of 4 kV contact and 8 kV air (HD8) on its buttons, switch, cover, SD slot and cards, without damage and without loss of data; a reset is accepted. | A | T | Robustness, HD9 |
| HR-ENV-007 | Dust shall not enter the closed device: the case, with its cover, buttons, switch, SD slot and scanner window, shall be dust protected, IP5X (HD16), and the electronics and the inside of the cover shall show no dust after the test. | R | T | Robustness, tamper evidence, HD16 |

### 5.7 Regulatory (REG)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-REG-001 | The device shall meet RoHS and REACH. | R | R | HD10 |
| HR-REG-002 | Every unit shall carry a label with its hardware revision and serial number. | R | I | Traceability |
| HR-REG-003 | The device shall meet EN 55032 class B and EN 55035 for CE marking under the EMC Directive. | A | T | HD9 |
| HR-REG-004 | The device and its manual shall carry the WEEE and battery markings and the instructions for their disposal. | R | I | HD12 |

### 5.8 Design data (DOC)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-DOC-001 | The schematic, BOM, PCB manufacturing files, placement file and case models of every hardware revision shall be in the repository and match what is built. | R | I | Open design, configuration |
| HR-DOC-002 | Every hardware change shall raise the hardware revision, printed on the PCB. | R | I | Configuration |

### 5.9 Manufacturing and acceptance test (MFG)

| Id | Requirement | Ver | Val | Src |
|---|---|---|---|---|
| HR-MFG-001 | Every bare PCB shall pass the electrical test of the board maker (opens and shorts). | R | I | HD5 |
| HR-MFG-002 | Every assembled PCB shall be inspected to IPC-A-610 class 2, by AOI or by eye. | R | I | HD6 |
| HR-MFG-003 | Every unit (100 %) shall pass the acceptance test: current off and on within limits, supply rails, each button, a display pattern, both LEDs, SD write and read back, the scanner reading a reference QR. | R | T | Quality |
| HR-MFG-004 | Every unit shall be programmed with the bootloader and the signed release FW, and shall show the expected versions and the flash locked on the FW's own screen. | R | T | Quality, SR-BL |
| HR-MFG-005 | The result of the acceptance test of every unit shall be recorded with its MCU serial number, FW hash, date and tester, and kept. | R | I | Traceability |
| HR-MFG-006 | A unit that fails a test shall be repaired and tested again in full, or scrapped, and the failure recorded as a nonconformance. | R | I | SPAP 6.5 |
| HR-MFG-007 | Assembly and test shall be done with ESD protection. | R | I | Quality |
| HR-MFG-008 | The first units of every hardware revision shall pass the qualification tests (HR-HMI-001 to HR-HMI-003, HR-HMI-007, HR-HMI-008, HR-PCB-003, HR-PWR-002, HR-PWR-005, HR-ENV-001, HR-ENV-002, HR-ENV-004 to HR-ENV-007) before others are delivered. | R | T | HD1 |
| HR-MFG-009 | The configuration words of every unit (code protection, debug and programming port settings) shall be those recorded in the design data of its hardware revision, and checked in the acceptance test. | R | T | Quality, audit IND-C1 |

## 6. Deviations and waivers

Deviations and waivers against these requirements, for a hardware revision
or a batch, are recorded in `deviations-and-waivers.md`, not here.

## 7. Traceability

Each requirement is checked by the methods named. The hardware test
specification (qualification and acceptance procedures) is to be written;
the acceptance test of every unit has its draft procedure in
`manufacturing-acceptance-procedure.md`. Both are to get test ids that
name these requirements, as the device tests of the FW do. `SW/test/qa/check_srs.py` checks the form of this file.

## 8. Approval

| Role | Decision | Date |
|---|---|---|
| Project owner | Approved, issue 1.0 | 2026-11-25 |
| Project owner | Approved, issue 1.1 (v1.0 documentation baseline) | 2026-12-17 |
| Project owner | Approved, issue 1.2 (corrections of the documentation review) | 2026-12-18 |
| Project owner | Approved, issue 1.3 (HR-ARC-005) | 2026-12-18 |
| Project owner | Approved, issue 1.4 (HR-HMI-009) | 2026-12-19 |
| Project owner | Approved, issue 1.5 (HR-HMI-008) | 2026-12-27 |

A change raises the issue (1.1, 1.2...). The values once open (storage and
humidity ranges, drop height, cover hardness, ESD levels, button life) were
accepted as written.

## 9. Change record

| Issue | Date | Changes |
|---|---|---|
| 1.0 | 2026-11-25 | First approved issue. |
| 1.1 | 2026-11-28 | After the independent QA review (`qa-documents-review.md`, findings QA-04, QA-09, QA-13): hardware item named Seedmate Lynx; parts hidden by the display, scanner or cell holder visible once the case is opened (HR-ARC-006, HR-ARC-008); 5 % accuracy of the supply measurement (HR-PWR-006); rechargeable cells not supported, NiMH removed from the acronyms (HR-PWR-001); supply measurement and power LED in the interface (4.2); light level (HR-HMI-003); the no layer change rule limited to clock and serial lines, other vias with a ground via (HR-PCB-002); rise time and impedance values (HR-PCB-003); decoupling values (HR-PCB-004); temperature test durations and references HD13, HD14 (HR-ENV-001, HR-ENV-002); qualification list completed (HR-MFG-008); configuration words recorded and checked (new HR-MFG-009). After the owner's decision on QA-02 (2026-11-28): no product name, logo or reference to Bitcoin in view, the legal identification of the manufacturer only on the serial label and in the documents (HR-ARC-009), reference HD15 (GPSR). At the owner's request (2026-11-28): no dust inside the closed device, IP5X (new HR-ENV-007, reference HD16, added to the qualification list). The new values (5 %, 300 to 500 lux, 5 ns, 50 ohm, 100 nF, 2 h and 16 h, IP5X) are to be confirmed by the project owner. On 2026-12-16: section 7 names the draft procedure of the acceptance test (`manufacturing-acceptance-procedure.md`). |
| 1.1 (approved) | 2026-12-17 | Approved by the project owner on 2026-12-17 as part of the v1.0 documentation baseline, published ahead of the device tests for the audit campaign of `AUDIT.md`; what the device tests change raises the issue. |
| 1.2 | 2026-12-18 | After the documentation review (`SW/docs/documentation-review-2026-12-17.md`, DOC-19; dispositions in `SW/docs/documentation-review-dispositions.md`), approved by the project owner on 2026-12-18: the use profile of the 15 hours (HR-PWR-002) and the module size and quiet zone of the QR codes (HR-HMI-002); the approval table brought up to date. |
| 1.3 | 2026-12-18 | HR-ARC-005 as the case is (owner, 2026-12-18): the test pads are reached from the bottom of the closed case by the test fixture, where a programmer does not fit; no connector fitted. How the delivered units are sealed is decided before the first delivery (`SW/docs/pending.md`, row "Seal of the delivered units"). |
| 1.4 | 2026-12-19 | New HR-HMI-009 (owner, 2026-12-19): a firm press on a button neither resets the device nor disturbs the display; checked on every unit in step 8 of the acceptance procedure. |
| 1.5 | 2026-12-27 | HR-HMI-008 names SDXC cards (over 32 GB) too, which the device uses once formatted as FAT32 (SR-SD-011). Approved by the project owner on 2026-12-27. |
