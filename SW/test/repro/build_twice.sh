#!/bin/bash
# Requirements (SRS): SR-CFG-001
# Is the build reproducible: the application and the bootloader of this folder
# are built from scratch in two copies, one in a folder whose path has a space,
# and the hex files must be the same ones (docs/reproducible-build.md; the
# makefiles must be there, prjMakefilesGenerator).
#   bash test/repro/build_twice.sh        (Git Bash, about two minutes)
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
MPLAB="/c/Program Files/Microchip/MPLABX/v6.35"
TOOLS="$MPLAB/gnuBins/GnuWin32/bin:/c/Program Files/Microchip/xc32/v6.00/bin:$PATH"
TMP=$(mktemp -d)
for copy in "one" "two with space"; do
    d="$TMP/$copy"
    mkdir -p "$d/SW/BIP39_MCC.X" "$d/bootloader"
    cp -r "$ROOT/SW/src" "$d/SW/"
    cp -r "$ROOT/SW/BIP39_MCC.X/"{nbproject,Makefile,.generated_files} "$d/SW/BIP39_MCC.X/"
    cp -r "$ROOT/bootloader/"{src,nbproject,Makefile,.generated_files} "$d/bootloader/"
    (cd "$d/SW/BIP39_MCC.X" && PATH="$TOOLS" make -B -f nbproject/Makefile-v2.mk SUBPROJECTS= .build-conf) > "$TMP/log" 2>&1 || { tail -5 "$TMP/log"; echo "BUILD FAILED"; exit 1; }
    (cd "$d/bootloader" && PATH="$TOOLS" make -B -f nbproject/Makefile-default.mk BUILD_SUBPROJECTS= .build-conf) > "$TMP/log" 2>&1 || { tail -5 "$TMP/log"; echo "BUILD FAILED"; exit 1; }
done
APP=SW/BIP39_MCC.X/dist/v2/production/BIP39_MCC.X.production.hex
BOOT=bootloader/dist/default/production/bootloader.production.hex
ok=1
for f in $APP $BOOT; do
    sha256sum "$TMP/one/$f" | cut -c1-64
    cmp -s "$TMP/one/$f" "$TMP/two with space/$f" || { echo "DIFFERENT: $f"; ok=0; }
done
# The RAM layout of what was built: no dynamic memory, the whole stack (test/mem)
mem=$(python "$ROOT/SW/test/mem/check_memory.py" "$TMP/one/SW/BIP39_MCC.X/dist/v2/production/BIP39_MCC.X.production.elf") || ok=0
echo "$mem" | grep -v PASSED
rm -rf "$TMP"
[ $ok = 1 ] && echo "ALL TESTS PASSED" || exit 1
