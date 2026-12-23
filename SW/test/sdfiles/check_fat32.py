# Requirements (SRS): SR-SD-011
"""Checks a card formatted by FORMAT FILES CARD against the FAT specification,
without any code of the firmware.

  python check_fat32.py CARD...

CARD: a .card file of test_format.c (the sectors written) or the whole image of
the simulator (.img). Checked: the partition table (one FAT32 partition, inside
the card, nothing else in the first 1 MB), every field of the boot sector, its
copy, FSInfo and its copy, the FAT size enough for the clusters and no more
than one sector over, both FATs the same with the first entries as reserved, a
root directory that starts at cluster 2, and FSInfo's free count against the
FAT when no file was added (--empty).
"""
import struct
import sys


def load(path):
    if path.endswith('.card'):
        d = open(path, 'rb').read()
        total = struct.unpack_from('<I', d)[0]
        s = {struct.unpack_from('<I', d, i)[0]: d[i + 4:i + 516] for i in range(4, len(d), 516)}
        return total, lambda n: s.get(n, b'\xE5' * 512)
    f = open(path, 'rb')
    total = f.seek(0, 2) // 512

    def rd(n):
        f.seek(n * 512)
        return f.read(512)
    return total, rd


def check(path, empty):
    bad = []

    def want(ok, what):
        if not ok:
            bad.append(what)
    total, rd = load(path)
    u8 = lambda s, o: s[o]
    u16 = lambda s, o: struct.unpack_from('<H', s, o)[0]
    u32 = lambda s, o: struct.unpack_from('<I', s, o)[0]
    mbr = rd(0)
    want(mbr[510:] == b'\x55\xAA' and mbr[:446] == bytes(446) and mbr[462:510] == bytes(48), 'partition table')
    want(u8(mbr, 446) in (0, 0x80) and u8(mbr, 450) == 0x0C, 'partition type FAT32 LBA')
    start, size = u32(mbr, 454), u32(mbr, 458)
    want(start >= 2048 and start + size == total, 'the partition takes the rest of the card')
    want(all(rd(n) == bytes(512) for n in range(1, 2048)), 'the first 1 MB is zero')
    b = rd(start)
    want(b[510:] == b'\x55\xAA' and b[0] == 0xEB and b[2] == 0x90, 'boot sector signature and jump')
    spc, rsv, fats, fat = u8(b, 13), u16(b, 14), u8(b, 16), u32(b, 36)
    want(u16(b, 11) == 512 and spc in (1, 2, 4, 8, 16, 32, 64) and fats == 2 and rsv >= 8, 'geometry')
    want(u16(b, 17) == 0 and u16(b, 19) == 0 and u16(b, 22) == 0 and u16(b, 40) == 0 and u16(b, 42) == 0, 'FAT32 fields that must be 0')
    want(b[21] == 0xF8 and u32(b, 28) == start and u32(b, 32) == size, 'media, hidden and total sectors')
    want(u32(b, 44) == 2 and u16(b, 48) == 1 and u16(b, 50) == 6, 'root cluster, FSInfo, backup')
    want(b[52:64] == bytes(12) and b[64] == 0x80 and b[65] == 0 and b[66] == 0x29 and b[71:90] == b'NO NAME    FAT32   ', 'extended fields')
    clusters = (size - rsv - fats * fat) // spc
    want(65525 <= clusters < 0x0FFFFFF5, 'cluster count of a FAT32')
    need = (clusters + 2 + 127) // 128
    want(need <= fat <= need + 1, 'FAT size')
    info = rd(start + 1)
    want(u32(info, 0) == 0x41615252 and u32(info, 484) == 0x61417272 and u32(info, 508) == 0xAA550000, 'FSInfo signatures')
    want(rd(start + 6) == b, 'copy of the boot sector')
    want(u32(rd(start + 7), 0) == 0x41615252, 'copy of FSInfo')
    f1, f2 = start + rsv, start + rsv + fat
    want(all(rd(f1 + i) == rd(f2 + i) for i in range(fat)), 'both FATs the same')
    first = rd(f1)
    want(u32(first, 0) == 0x0FFFFFF8 and u32(first, 4) & 0x03FFFFFF == 0x03FFFFFF, 'reserved FAT entries')
    want(u32(first, 8) & 0x0FFFFFFF >= 0x0FFFFFF8, 'the root directory has one cluster')
    in_use = sum(1 for i in range(fat) if (s := rd(f1 + i)) != bytes(512) for k in range(128) if u32(s, 4 * k) & 0x0FFFFFFF)
    want(u32(info, 488) == clusters + 2 - in_use, 'FSInfo free count')
    want(2 <= u32(info, 492) < clusters + 2, 'FSInfo next free cluster')
    if empty:
        want(in_use == 3 and all(rd(f2 + fat + i) == bytes(512) for i in range(spc)), 'empty root directory')
    print('%s %s: %d clusters of %d KB%s' % ('FAIL' if bad else 'ok  ', path, clusters, spc // 2, ': ' + ', '.join(bad) if bad else ''))
    return not bad


args = [a for a in sys.argv[1:] if a != '--empty']
results = [check(a, '--empty' in sys.argv) for a in args]
print('ALL TESTS PASSED' if results and all(results) else 'FAILED')
sys.exit(not (results and all(results)))
