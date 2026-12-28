# Reproducible build

Anyone can rebuild the firmware from this repository and check that it is
byte for byte the `UPDATE.HEX` that was signed and published: the same
source, tools and command always give the same `.hex`.

## Tools (exact versions)

| Tool | Version | Notes |
|---|---|---|
| MPLAB X IDE | v6.35 | Only its command line parts are used: `make` (gnuBins) and `prjMakefilesGenerator` |
| XC32 compiler | v6.00 | No license needed: v6.00 has no license limits. The application uses `-Os` with link time optimization, the bootloader `-O2` (both since 2026-12-09; built with v5.10 before, which ignores `-Os` in free mode and gives other files) |
| Device pack | PIC32MM-GPM-0XX_DFP 1.6.166 | Named in `BIP39_MCC.X/nbproject/configurations.xml`; MPLAB X installs it |

Installed in their default folders (`C:\Program Files\Microchip\...`). Another
version of any of them can give another `.hex`.

## Steps

On a new computer, install MPLAB X and XC32 first, then open the IDE once so
that it finds the compiler (Tools > Options > Embedded > Build Tools, XC32
v6.00 in the list; "Scan for Build Tools" if it is not), and close it.

There are two ways, with the same result: PowerShell, with nothing else to
install, or Git Bash.

### Option A: PowerShell, without Git

1. On the GitHub page of the project, choose the release tag (or the commit to
   check while there is no release), then Code > Download ZIP.
2. Extract it. The extracted folder is often inside another of the same name:
   the one needed holds `SW` and `bootloader`.
3. Open that folder in the File Explorer, type `powershell` in its address bar
   and press Enter. Use that same window for all the steps.
4. Tell it where the tools are:

   ```powershell
   $mplab = "C:\Program Files\Microchip\MPLABX\v6.35"
   $env:PATH = "$mplab\gnuBins\GnuWin32\bin;C:\Program Files\Microchip\xc32\v6.00\bin;$env:PATH"
   ```

5. Make the makefiles of the application, which are not in git. The last line
   must say `v6.00`; if it does not, stop (see "What to expect"):

   ```powershell
   cd SW
   & "$mplab\mplab_platform\bin\prjMakefilesGenerator.bat" "BIP39_MCC.X@v2"
   Select-String "^MP_CC=" BIP39_MCC.X\nbproject\Makefile-local-v2.mk
   ```

6. Build the application and get its hash:

   ```powershell
   cd BIP39_MCC.X
   make -B -f nbproject/Makefile-v2.mk SUBPROJECTS= .build-conf
   Get-FileHash dist\v2\production\BIP39_MCC.X.production.hex
   ```

7. Build the bootloader, always after the application, and get its hashes:

   ```powershell
   cd ..\..
   & "$mplab\mplab_platform\bin\prjMakefilesGenerator.bat" "bootloader@default"
   cd bootloader
   make -B -f nbproject/Makefile-default.mk BUILD_SUBPROJECTS= .build-conf
   Get-FileHash dist\default\production\*.hex
   ```

Checked on 2026-12-26 with a .zip of the repository and no Git in the PATH:
the same three files. `Get-FileHash` writes the hash in capitals; it is the
same one.

### Option B: Git Bash

Git Bash is the terminal that comes with Git for Windows. These commands fail
in PowerShell or CMD. To install it:

1. Download the 64-bit installer from the official page,
   https://git-scm.com/download/win, or run this in PowerShell:
   `winget install --id Git.Git -e --source winget`
2. Run it and keep the options it proposes; the one about line endings does
   not change the result.
3. Open "Git Bash" from the Start menu, or right-click a folder and choose
   "Open Git Bash here" (in Windows 11, under "Show more options"). The
   prompt ends in `$`, and `git --version` answers with the version.

In Git Bash the drive `C:\` is written `/c/`, and text is pasted with
Shift+Insert or the right button, not with Ctrl+V.

From a clean clone, at the release tag, or at the commit
to check while there is no release:

```bash
git clone <repository> seedmate && cd seedmate
git checkout <release tag or commit>
cd SW

# The makefiles are not in git: MPLAB generates them from the project
"/c/Program Files/Microchip/MPLABX/v6.35/mplab_platform/bin/prjMakefilesGenerator.bat" "BIP39_MCC.X@v2"
grep ^MP_CC= BIP39_MCC.X/nbproject/Makefile-local-v2.mk     # must say v6.00

cd BIP39_MCC.X
export PATH="/c/Program Files/Microchip/MPLABX/v6.35/gnuBins/GnuWin32/bin:/c/Program Files/Microchip/xc32/v6.00/bin:$PATH"
make -B -f nbproject/Makefile-v2.mk SUBPROJECTS= .build-conf

sha256sum dist/v2/production/BIP39_MCC.X.production.hex
```

With the source downloaded as a .zip from GitHub instead of cloned, extract
it, leave out the `git` lines and start in its `SW` folder. The extracted
folder is often inside another of the same name; for example, in Downloads:

```bash
cd ~/Downloads/Seedmate-master/Seedmate-master/SW
```

Then the same commands, from `prjMakefilesGenerator` on. The bootloader is
built after the application, with the commands of the section "Bootloader".

### What to expect

The link prints "lto-wrapper.exe: warning: using serial compilation of 6
LTRANS jobs": it only says the link time step runs on one core, and does not
change the result. The makefiles name the compiler of the project
(`configurations.xml`, XC32 6.00), so MPLAB X must know that compiler before
`prjMakefilesGenerator` runs: after installing it, open the IDE once (Tools >
Options > Embedded > Build Tools; it is found on its own or with "Scan for
Build Tools"). A generator that does not know it falls back to another
installed version and writes its folder in `nbproject/Makefile-local-v2.mk`;
check that file names XC32 `v6.00`.

The HEX file ends its lines with CR LF, as XC32 writes it on Windows, and
the hash (the one signed, and the one the bootloader shows) is of those
bytes: a copy whose line ends were changed, by a tool or by a git checkout,
gives another hash. Git keeps the signed files in `SW/signatures/` as they
are (`SW/signatures/.gitattributes`, audit Carbon SM-NEW-02).

The hash must be the one of the release notes of that same commit
(`docs/release-notes.md`, "Build"; the table at the end of this document, for
a release), which is also the SHA-256 the
bootloader shows before it installs `UPDATE.HEX` (`certutil -hashfile
UPDATE.HEX SHA256` gives it on Windows). The signature `UPDATE.SIG` signs
that hash; its LMS index is recorded in `../signatures/SIGNATURES.md`.

The hashes of this document belong to the commits they name. Any change to
the sources gives another `.hex`, so the reference of a release is the one
published with it, checked on its tag; the checks below are the history of
how the method was proven.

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

On 2026-12-26 (`v2.0rc2` as in commit 7a51f42, not signed; a later change of
the sources gives other hashes): the files as git gives them, written
once with CR LF line ends and once with LF (`core.autocrlf` true and false),
the second in a folder whose path has a space, both built with the steps of
this document from the makefile generator on, gave the same three files:

```
8cf41556d2f8dfcf316ae4cd8f4daa3d42dda5dc5ca8d1642e0444cbaa22e913  BIP39_MCC.X.production.hex
b6b70723840b4a13d05094042fd0f721da4be2fcbba035fe772af8191b511aaa  bootloader.production.hex
ba847c7f9586f811e6cd4a0b74645aa8314af427eca793697d439a45426caa9f  bootloader.production.unified.hex
```

So the git settings of the computer do not matter.

The same day the owner of the project built it on another computer, from the
.zip of GitHub and with the tools of the table above: the same three hashes.
So the computer does not matter either.

On 2026-12-28 the owner repeated it on another computer with the state of
commit ee2a492 (`v2.0rc2`, not signed), and it gave again the same files as
the working tree:

```
cdbea0d317a25c0ef11024d2336f865c9e68994b108a0f7fd1aec05364746b4b  BIP39_MCC.X.production.hex
95ea180ec9e5c6a9f325236224c638a7c3106630a41d27446b86d834beaa6d4a  bootloader.production.hex
15d072243918e7dc36973681e45e4f5a3e24932e6cf93665274eae433229f036  bootloader.production.unified.hex
```

On 2026-12-09, after the change to XC32 v6.00 with `-Os` and link time
optimization (working tree, not a release): the project folder, a copy of it
in another folder, and a copy in a folder whose path has a space gave the
same file, and two builds in a row too, so the link time step adds no
randomness.

## Bootloader

The bootloader (`bootloader/`, programmed on every unit at manufacturing)
builds the same way. Its build also writes `bootloader.production.unified.hex`
(the bootloader and the application together, for the programmer), so the
application must be built first, with the steps above. Then, from the root of
the clone (`cd ../..` from `BIP39_MCC.X`):

```bash
export PATH="/c/Program Files/Microchip/MPLABX/v6.35/gnuBins/GnuWin32/bin:/c/Program Files/Microchip/xc32/v6.00/bin:$PATH"
"/c/Program Files/Microchip/MPLABX/v6.35/mplab_platform/bin/prjMakefilesGenerator.bat" "bootloader@default"
cd bootloader
make -B -f nbproject/Makefile-default.mk BUILD_SUBPROJECTS= .build-conf
sha256sum dist/default/production/*.hex
```

It uses `-O2` (not `-Os` or link time optimization: its linker script places code in the boot flash by object file name, which link time optimization removes, and `-O2` keeps the speed of the boot check), and `-Wall -Werror` like the
application since 2026-11-28 (one generated file, `plib_evic.c`, adds
`-Wno-array-bounds`: its register arithmetic is a false positive at `-O2`).
`bootloader/Makefile` must be in git: without it a clone cannot build.

Built on 2026-12-27 after an app changed in the flash was no longer started
(working tree, not a release; a copy in a folder whose path has a space gave
the same file). Before, on 2026-12-26, after the backlight was left off while
the display is set up, b6b70723...511aaa; on 2026-12-22, after the check of a healthy
start was left without text (audit of 2026-12-22, OP-03), d4767e5a...7381d; on
2026-12-21,
after the lower case "l" of the shared font lost its base, 13edc293...6e807;
on 2026-12-17,
after the `pf_mount()` checks of audits Neon AUD-L1 and Carbon SM-NEW-08,
e19cc1bb...fdd7c9, which two copies, one in a folder whose path has a
space, gave alike (2026-12-16, the new release key, 2f08a95d...464e;
2026-12-13, the check of the flash pages read at start, 8fcf168d...4a4d,
and 2026-12-09, the change to XC32 v6.00):

```
95ea180ec9e5c6a9f325236224c638a7c3106630a41d27446b86d834beaa6d4a  bootloader.production.hex  (45,212 bytes)
```

The bootloader and the application of a release come from the same commit
and go together: they share the flash layout (the app area from 0x1D003000,
its reset block at 0x1D003800, the settings page at 0x1D03F800) and the RAM
address of the update flag (0x80007FF8 since 2026-12-05; an application
built before then asks for an update at 0x80007F00, which this bootloader
does not read: such an app can still be replaced with OK + BACK held at
power-on). The unified file of the bootloader build holds both, built from
that commit.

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

## Checking the firmware in a unit

The code protection of the microcontroller is left off on purpose (audit
IND-C1): anyone with a PIC programmer (PICkit 4 or 5, MPLAB IPE) can read the
flash of a unit through its programming pads and compare it with the build
of the release. Nothing secret is read: the device keeps no seed or key.

1. Open the case, connect the programmer to the programming pads (MCLR, 3.3 V,
   GND, PGED1, PGEC1) and, in MPLAB IPE (device PIC32MM0256GPM036), use Read,
   then File > Export > Hex to save what the unit holds. Read never writes.
2. Rebuild the release as above (application, then bootloader).
3. Compare the bytes of each area, an unprogrammed byte being 0xFF on both
   sides:
   - the application, 0x1D003000 to 0x1D03F7FF, with `UPDATE.HEX` of the
     release (or `BIP39_MCC.X.production.hex`);
   - the bootloader, 0x1D000000 to 0x1D0027FF and the boot flash, with
     `bootloader.production.hex`.
   Two areas differ from unit to unit and are left out: the bootloader's
   state page, 0x1D002800 to 0x1D002FFF (the hashes of the last update and
   whether it was official), and the settings page, 0x1D03F800 to 0x1D03FFFF
   (the user's preferences).

The bootloader also checks the application area at every boot against the
hash it recorded when it installed it (the bar at power on, audit IND-C2) and does not start it when it changed, but
a unit that was tampered with could lie about that; reading it with a
programmer does not depend on the unit.

## Published releases

| Version | Tag | SHA-256 of `UPDATE.HEX` | SHA-256 of `bootloader.production.hex` | LMS index |
|---|---|---|---|---|
| (none yet) | | | | |
