# Reproducible build

Anyone can rebuild the firmware from this repository and check that it is
byte for byte the `UPDATE.HEX` that was signed and published: the same
source, tools and command always give the same `.hex`.

## Tools (exact versions)

| Tool | Version | Notes |
|---|---|---|
| MPLAB X IDE | v6.35 | Only its command line parts are used: `make` (gnuBins) and `prjMakefilesGenerator` |
| XC32 compiler | v5.10 | Free mode is enough: the application uses `-O1` and the bootloader `-O2`, both in free mode; the PRO-only options (`-O3`, `-Os`) are never used, so nobody needs a license to check it (free mode ignores them with a warning) |
| Device pack | PIC32MM-GPM-0XX_DFP 1.6.166 | Named in `BIP39_MCC.X/nbproject/configurations.xml`; MPLAB X installs it |

Installed in their default folders (`C:\Program Files\Microchip\...`). Another
version of any of them can give another `.hex`.

## Steps

From a clean clone of the release tag (Git Bash on Windows):

```bash
git clone <repository> seedmate && cd seedmate
git checkout <release tag>
cd SW

# The makefiles are not in git: MPLAB generates them from the project
"/c/Program Files/Microchip/MPLABX/v6.35/mplab_platform/bin/prjMakefilesGenerator.bat" "BIP39_MCC.X@v2"

cd BIP39_MCC.X
export PATH="/c/Program Files/Microchip/MPLABX/v6.35/gnuBins/GnuWin32/bin:/c/Program Files/Microchip/xc32/v5.10/bin:$PATH"
make -B -f nbproject/Makefile-v2.mk SUBPROJECTS= .build-conf

sha256sum dist/v2/production/BIP39_MCC.X.production.hex
```

The hash must be the one published for that release (table below), which is
also the SHA-256 the bootloader shows before it installs `UPDATE.HEX`
(`certutil -hashfile UPDATE.HEX SHA256` gives it on Windows). The signature
`UPDATE.SIG` signs that hash; its LMS index is recorded in `../signatures/SIGNATURES.md`.

## What was checked

On 2026-11-15, commit 1ff84f6 (`v2.0b1`, not a release): two fresh clones, one
of them in a folder whose path has a space, and the working tree, each
built from scratch, gave the same file:

```
e337388ce1072b1b2e7b480b69c287c200bcb7d0fbad881a0c0ac00d561befef  BIP39_MCC.X.production.hex  (622,261 bytes)
```

So the build does not depend on the folder, the clone or the time of the
build: no date, time or file path ends up in the firmware (the code has no
`__DATE__`, `__TIME__` or `__FILE__`; the debug information with the paths
stays in the `.elf`, not in the `.hex`), and every file the build needs is in
git.

Not checked yet: another computer with a clean installation of the same tools.

## Bootloader

The bootloader (`bootloader/`, programmed on every unit at manufacturing)
builds the same way. Its build also writes `bootloader.production.unified.hex`
(the bootloader and the application together, for the programmer), so the
application must be built first:

```bash
cd seedmate
"/c/Program Files/Microchip/MPLABX/v6.35/mplab_platform/bin/prjMakefilesGenerator.bat" "bootloader@default"
# the application first, as above, then:
cd bootloader
make -B -f nbproject/Makefile-default.mk BUILD_SUBPROJECTS= .build-conf
sha256sum dist/default/production/bootloader.production.hex
```

It uses `-O2`, which free mode allows, and `-Wall -Werror` like the
application since 2026-11-28 (one generated file, `plib_evic.c`, adds
`-Wno-array-bounds`: its register arithmetic is a false positive at `-O2`).
`bootloader/Makefile` must be in git: without it a clone cannot build.

Checked on 2026-11-28, commit 11732f9 (not a release): two fresh clones, one
in a folder whose path has a space, and the working tree, built from
scratch, gave the same file (45,183 bytes, SHA-256 f7fc773a...e227), and so
did the unified file. After the change to `-Wall -Werror` the same day (and
the three source changes it needed), the working tree and a copy in another
folder built without the warning options gave the same file, so the warning
options do not change the code:

```
ab9e7d2248110df2b4b00d29b741becfdcb4c19303486a139d194d0f1da350c1  bootloader.production.hex  (44,463 bytes)
```

## Published releases

| Version | Tag | SHA-256 of the `.hex` | LMS index |
|---|---|---|---|
| (none yet) | | | |
