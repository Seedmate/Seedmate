#!/bin/bash
# Requirements (SRS): SR-BL-007 SR-BL-012 SR-BL-013 SR-SEC-006
# The hex files of the lab steps of device tests BOOT-16, BOOT-22 and BOOT-24, for the
# PICkit only. BOOT-16 and BOOT-24 are the bootloader with a change, made in a
# copy (the sources are not touched), joined with the application last built.
#   BOOT-16  locks the program flash only below the application (0x1D003000)
#   BOOT-24  BOOT_ECC_TEST 1, with 128 double-words of its state page damaged
#            instead of one, and read at once, before the app starts
#   BOOT-22  the normal bootloader, a signed release with one letter changed and
#            the record its update leaves (gen_boot22.py)
#   bash test/bootfiles/build_lab.sh      (Git Bash; build the application first)
# Writes lab/BOOT-16, BOOT-22 and BOOT-24.unified.hex. Never leave one of
# them in a unit: program bootloader.production.unified.hex again after the test.
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
APP=SW/BIP39_MCC.X/dist/v2/production
TOOLS="/c/Program Files/Microchip/MPLABX/v6.35/gnuBins/GnuWin32/bin:/c/Program Files/Microchip/xc32/v6.00/bin:$PATH"
TMP=$(mktemp -d)
fail() { echo "FAILED: $1"; exit 1; }
# One double-word programmed twice was not enough: on the chip (2026-12-27) the
# pair of main.c read back as the AND of both with no exception, so its ECC took
# it as right or corrected it. 128 of them with other values each time, read at once.
cat > "$TMP/tear.c" <<'END'
    uint32_t at = BOOT_STATE_PHYS + 0x400u, x = 1;
    do {
        for (int i = 0; i < 2; i++) { x *= 0x9E3779B1u; (void)nvm_write_dw(at, x, x ^ (x >> 15)); }
        nvm_read(at, asciiBuffer, 8);
        at += 8u;
    } while ((at & 0x7FFu) != 0);
END
for t in plain BOOT-16 BOOT-24; do
    d="$TMP/$t"
    mkdir -p "$d/$APP" "$d/bootloader"
    cp -r "$ROOT/SW/src" "$d/SW/"
    cp "$ROOT/$APP/BIP39_MCC.X.production.hex" "$d/$APP/" || fail "build the application first"
    cp -r "$ROOT/bootloader/"{src,nbproject,Makefile,.generated_files} "$d/bootloader/"
    m="$d/bootloader/src/main.c"
    case $t in
    BOOT-16) sed -i '/^void JumpToApp(void)/,/^}/ s/HEXFLASH_APP_PHYS_END/HEXFLASH_APP_PHYS_BASE/' "$m"
             want=3 ;;
    BOOT-24) sed -i -e 's/^#define BOOT_ECC_TEST 0/#define BOOT_ECC_TEST 1/' \
                 -e '/tear_state_page(void) {/ s/\.text\.ui_hash/.text.tear/' \
                 -e "/^    (void)nvm_write_dw(BOOT_STATE_PHYS + 0x7F8u, 0x0F1E2D3Cu/d" \
                 -e "/^    (void)nvm_write_dw(BOOT_STATE_PHYS + 0x7F8u, 0x12345678u/{r $TMP/tear.c
                     d}" "$m"
             sed -i '/^    \*pff\.o(\.text\.pf_read)/a\    *main.o(.text.tear)' "$d/bootloader/src/config/default/p32MM0256GPM036.ld"
             grep -q '^ *\*main\.o(\.text\.tear)' "$d/bootloader/src/config/default/p32MM0256GPM036.ld" || fail "$t: the linker script changed"
             want=8 ;;      # The function goes to boot_hole_mem, where it fits
    *)       want=0 ;;
    esac
    [ "$(diff "$ROOT/bootloader/src/main.c" "$m" | grep -c '^>')" = $want ] || fail "$t: the source changed, look at the sed line"
    (cd "$d/bootloader" && PATH="$TOOLS" make -B -f nbproject/Makefile-default.mk BUILD_SUBPROJECTS= .build-conf) > "$TMP/log" 2>&1 || { tail -5 "$TMP/log"; fail "$t: build"; }
    cp "$d/bootloader/dist/default/production/bootloader.production.unified.hex" "$TMP/$t.hex"
done
# The unchanged copy must be the real one, or the other two prove nothing
cmp -s "$TMP/plain.hex" "$ROOT/bootloader/dist/default/production/bootloader.production.unified.hex" || fail "the copy without changes is not the unified hex of bootloader/dist"
mkdir -p "$HERE/lab"
for t in BOOT-16 BOOT-24; do cp "$TMP/$t.hex" "$HERE/lab/$t.unified.hex"; done
python "$HERE/gen_boot22.py" "$TMP/plain.hex" "$ROOT/SW/signatures/000_2026-12-26_v2.0rc1" "$HERE/lab/BOOT-22.unified.hex" || fail "BOOT-22"
rm -rf "$TMP"
cd "$HERE/lab" && sha256sum BOOT-*.hex
