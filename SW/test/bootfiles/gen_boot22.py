#!/usr/bin/env python3
# Requirements (SRS): SR-BL-012
# The hex of the lab step of device test BOOT-22, for the PICkit only: the
# normal bootloader, a signed release with one letter changed, and the state page
# as the update of that release leaves it (bootloader/src/main.c, state_write()).
# The PICkit erases the whole chip, so nothing has to be preserved: the record
# travels in the file.
#   python gen_boot22.py UNIFIED.HEX RELEASE_FOLDER OUT.HEX      (build_lab.sh)
# The letter is the last one of the version, v2.0rcX for v2.0rc1: if the changed
# application ever started, its start screen would say so.
import hashlib
import re
import struct
import sys

APP, END, STATE = 0x1D003000, 0x1D03F800, 0x1D002800
OFFICIAL, MAGIC = 0x5AA5C33C, 0x54534D53


def read_hex(data):
    mem, high = {}, 0
    for line in data.decode('ascii').split():
        b = bytes.fromhex(line[1:])
        assert line[0] == ':' and sum(b) & 0xFF == 0 and len(b) == b[0] + 5, line
        at = b[1] << 8 | b[2]
        if b[3] == 4:
            high = (b[4] << 8 | b[5]) << 16
        elif b[3] == 0:
            for i in range(b[0]):
                mem[(high + at + i) & 0x1FFFFFFF] = b[4 + i]
    return mem


def write_hex(mem):
    out, high = [], None

    def record(at, kind, data):
        b = bytes([len(data), at >> 8, at & 0xFF, kind]) + data
        out.append(':%s%02X' % (b.hex().upper(), -sum(b) & 0xFF))

    for base in sorted({a & ~15 for a in mem}):
        if base >> 16 != high:
            high = base >> 16
            record(0, 4, struct.pack('>H', high))
        i = 0
        while i < 16:
            j = i
            while j < 16 and base + j in mem:
                j += 1
            if j > i:
                record((base + i) & 0xFFFF, 0, bytes(mem[base + k] for k in range(i, j)))
            i = j + 1
    record(0, 1, b'')
    return '\r\n'.join(out).encode() + b'\r\n'


unified, release, target = sys.argv[1:]
mem = {a: v for a, v in read_hex(open(unified, 'rb').read()).items() if not APP <= a < END}
assert not any(STATE <= a < APP for a in mem), 'the state page is not free'
file = open(release + '/UPDATE.HEX', 'rb').read()
app = read_hex(file)
assert all(APP <= a < END for a in app)
flash = bytes(app.get(a, 0xFF) for a in range(APP, END))

state = hashlib.sha256(file).digest() + struct.pack('<II', OFFICIAL, MAGIC) + hashlib.sha256(flash).digest()
mem.update({STATE + i: v for i, v in enumerate(state)})

versions = [m.end() - 1 for m in re.finditer(rb'\0v\d\.\d(rc\d)?(?=\0)', flash)]
assert len(versions) == 1, versions
app[APP + versions[0]] = ord('X')
mem.update(app)
data = write_hex(mem)
assert read_hex(data) == mem
open(target, 'wb').write(data)
print('%s: %s changed at 0x%08X' % (target, flash[versions[0] - 6:versions[0] + 1].decode(), APP + versions[0]))
