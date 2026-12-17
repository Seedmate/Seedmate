# Requirements (SRS): SR-BL-004
"""The bootloader as XC32 built it, on the MPLAB X simulator.

  python run_boot.py          (build the application first, then the bootloader)

Calls the binary's own SHA-256 (one block, many blocks, several calls) and
checks with it, and with the public key in the binary, the newest release
signature of ../../signatures (the folder of the highest index of the key in
use; none yet after the key of 2026-12-16 until the first signing) by the
algorithm of boot_lms.c compiled here, and one with a bit changed.

What the simulator cannot judge (found on 2026-12-11):
- boot_lms_verify() as compiled: it copies each chain value with unaligned
  stores (SWL / SWR), and the simulator loses bytes of them (check 6 shows
  it), so it refuses every signature there. On the device it is device test
  BOOT-03.
- the flash writer: the simulator never ends an erase of the program flash
  (hexflash_begin() stays in its first page). On the PC it is test/bootflow.
"""
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SW = os.path.join(HERE, '..', '..')
OUT = os.path.join(HERE, 'out')
MPLAB = 'C:/Program Files/Microchip/MPLABX/v6.35'
XC32 = 'C:/Program Files/Microchip/xc32/v6.00/bin/'
DFP = MPLAB + '/packs/Microchip/PIC32MM-GPM-0XX_DFP/1.6.166'
BOOT = os.path.join(SW, '..', 'bootloader', 'dist', 'default', 'production', 'bootloader.production')
SIGDIR = os.path.join(SW, 'signatures')
_signed = sorted(d for d in os.listdir(SIGDIR) if re.match(r'\d{3}_', d) and
                 os.path.exists(os.path.join(SIGDIR, d, 'UPDATE.SIG')))
if not _signed:
    sys.exit('No signature of the key in use in signatures/ yet: sign a release with it first (HOST-08 waits for it)')
SIGNED = os.path.join(SIGDIR, _signed[-1])
os.makedirs(OUT, exist_ok=True)


def run(args):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit('%s\n%s%s' % (args[0], r.stdout, r.stderr))
    return r.stdout


def read_hex(path):
    mem, base = {}, 0
    for line in open(path):
        b = bytes.fromhex(line.strip()[1:])
        if b[3] == 4:
            base = int.from_bytes(b[4:6], 'big') << 16
        elif b[3] == 0:
            for i in range(b[0]):
                mem[(base + int.from_bytes(b[1:3], 'big') + i) & 0x1FFFFFFF] = b[4 + i]
    return mem


def write_hex(path, mem):
    def record(addr, kind, data):
        b = bytes([len(data), addr >> 8 & 255, addr & 255, kind]) + data
        return ':%s%02X\n' % (b.hex().upper(), -sum(b) & 255)
    with open(path, 'w') as f:
        page, addrs, i = None, sorted(mem), 0
        while i < len(addrs):
            a, n = addrs[i], 1
            while n < 16 and i + n < len(addrs) and addrs[i + n] == a + n and (a + n) & 0xF:
                n += 1
            if a >> 16 != page:
                page = a >> 16
                f.write(record(0, 4, page.to_bytes(2, 'big')))
            f.write(record(a & 0xFFFF, 0, bytes(mem[a + k] for k in range(n))))
            i += n
        f.write(record(0, 1, b''))


def c_bytes(name, data):
    return 'static const uint8_t %s[%d] = {%s};\n' % (name, len(data), ', '.join('0x%02x' % x for x in data))


def symbols(elf):
    out = {}
    for line in run([XC32 + 'xc32-nm', elf]).split('\n'):
        p = line.split()
        if len(p) == 3:
            out[p[2]] = int(p[0], 16)
    return out


sym = symbols(BOOT + '.elf')
with open(os.path.join(OUT, 'boot_addresses.h'), 'w') as f:
    for n in ('boot_sha_init', 'boot_sha_update', 'boot_sha_final', 'boot_lms_public_key'):
        f.write('#define A_%s 0x%xu\n' % (n, sym[n]))
sig = open(os.path.join(SIGNED, 'UPDATE.SIG'), 'rb').read()
with open(os.path.join(OUT, 'boot_cases.h'), 'w') as f:
    f.write(c_bytes('sha256_abc', hashlib.sha256(b'abc').digest()) + c_bytes('sha256_sig', hashlib.sha256(sig).digest()) +
            c_bytes('sha256_86', hashlib.sha256(sig[:86]).digest()) +
            c_bytes('file_hash', hashlib.sha256(open(os.path.join(SIGNED, 'UPDATE.HEX'), 'rb').read()).digest()) +
            c_bytes('signature', sig))

ld = '''OUTPUT_FORMAT("elf32-tradlittlemips")
OUTPUT_ARCH(pic32mx)
ENTRY(harness)
MEMORY { entry (rx) : ORIGIN = 0x%x, LENGTH = 0x20  flash (rx) : ORIGIN = 0x9D010000, LENGTH = 0x2000 }
SECTIONS {
    .patch_main : { KEEP(*(.patch_main)) } > entry
    .text : { *(.text .text.*) *(.rodata .rodata.* .sdata2) *(.data .sdata) } > flash
    /DISCARD/ : { *(.bss .sbss .reginfo .MIPS.abiflags .pdr .comment .gnu.attributes .mdebug*) }
}''' % (sym['main'] & ~1)
open(os.path.join(OUT, 'boot.ld'), 'w').write(ld)
o, e, h = (os.path.join(OUT, 'boot_harness' + x) for x in ('.o', '.elf', '.hex'))
run([XC32 + 'xc32-gcc', '-mprocessor=32MM0256GPM036', '-mdfp=' + DFP, '-mmicromips', '-O1', '-G', '0', '-w', '-I' + OUT,
     '-c', '-o', o, os.path.join(HERE, 'boot_harness.c')])
run([XC32 + 'xc32-ld', '-T', os.path.join(OUT, 'boot.ld'), '-o', e, o])
run([XC32 + 'xc32-objcopy', '-O', 'ihex', e, h])
mem = read_hex(BOOT + '.hex')
mem.update(read_hex(h))
image, script = os.path.join(OUT, 'boot_image.hex'), os.path.join(OUT, 'boot.mdb')
write_hex(image, mem)
with open(script, 'w') as f:
    f.write('device PIC32MM0256GPM036\nhwtool sim\nprogram "%s"\nbreak *0x%x\nrun\nwait 900000\nhalt\nx /trn18xw 0x80006000\nquit\n'
            % (os.path.abspath(image).replace('\\', '/'), symbols(e)['finished'] & ~1))
log = subprocess.run([MPLAB + '/mplab_platform/bin/mdb.bat', script], capture_output=True, text=True, cwd=OUT).stdout
open(os.path.join(OUT, 'boot.log'), 'w').write(log)
w = [int(x, 16) for x in re.findall(r'\b[0-9a-f]{8}\b', log[log.rfind('x /trn'):])]
bad = len(w) < 18
for i, name in enumerate(('SHA-256 of "abc"', 'SHA-256 of 1452 bytes', 'SHA-256 in three calls', 'the release signature accepted',
                          'that signature with a bit changed refused')):
    ok = not bad and w[1 + i] == 1
    bad |= not ok
    print('%-5s %s (%.2f s simulated)' % ('ok' if ok else 'WRONG', name, w[9 + i] / 12e6 if len(w) > 9 + i else 0), flush=True)
if len(w) >= 18:
    print('note  the simulator %s unaligned stores (%d of 32 bytes lost): boot_lms_verify() is judged on the device (BOOT-03)'
          % ('loses bytes of' if w[6] != 1 else 'stores right', w[14]))
print('NOT RIGHT' if bad else 'ALL TESTS PASSED on %s' % hashlib.sha256(open(BOOT + '.hex', 'rb').read()).hexdigest())
sys.exit(bad)
