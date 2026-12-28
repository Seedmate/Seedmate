# Test files for the lab steps (PICkit only)

**Not firmware to use.** Each file has one fault put in on purpose, in the
bootloader or in the application, to check on the real chip that the device
notices it. Program it whole, with the full erase of the PICkit. After the test, program the normal
`bootloader.production.unified.hex` again: no unit is delivered with one of
these.

| File | Device test | What it changes | SHA-256 |
|---|---|---|---|
| `BOOT-16.unified.hex` | BOOT-16, lab step | Write protects the program flash only below the application (0x1D003000): SETTINGS > MCU SERIAL NUMBER must say red "FLASH NOT LOCKED" | `730682f22fe45c5fcf7323adaa474742d6a4c35db93cbbdca5c54f2153250cd2` |
| `BOOT-22.unified.hex` | BOOT-22, lab step | The normal bootloader, the signed release v2.0rc1 with one letter changed (it calls itself "v2.0rcX") and the record its update leaves (`gen_boot22.py`): every start must say red "APP CHANGED IN FLASH" and never start it | `90983bb57e5ba468522f1f1c18a169dae1a945fafa2331d2c9b135d766255b60` |
| `BOOT-24.unified.hex` | BOOT-24 | Damages up to 128 double-words of its own state page when OK is pressed on the warning, as a power cut can, and reads each at once: red "FLASH READ ERROR", and the next start must erase the page (`BOOT_ECC_TEST` 1 with the damage of `build_lab.sh`) | `22ebe345fe7dc82612e4168a9539d92234ca78957187be54f754e75a4e4c3385` |

Made on 2026-12-27 from bootloader `95ea180e...aa6d4a` and application v2.0rc2
`cdbea0d3...746b4b` (BOOT-22: v2.0rc1 `afbf7d52...949019`), with `bash test/bootfiles/build_lab.sh` from `SW`; made
again, and this table updated, when the bootloader changes.
