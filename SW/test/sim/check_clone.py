#!/usr/bin/env python3
"""Compares a copy made by CLONE SEED CARD with its original, sector by sector.

Independent of the firmware: the slots and records in use are found here from
the formats. The copy must hold them byte for byte, the same map and counter
under another vault_id, both headers equal, the marker, and nothing else in
its first 1 MB.

Usage: python check_clone.py ORIGINAL COPY [--seeds-only]
"""
import sys
import zlib

a, b = (open(p, 'rb').read() for p in sys.argv[1:3])
only = '--seeds-only' in sys.argv


def sector(card, n):
    return card[n * 512:(n + 1) * 512]


def head_ok(h):
    return h[:9] == b'SMVAULT\x00\x01' and zlib.crc32(h[:508]).to_bytes(4, 'big') == h[508:]


def is_seed(s):
    if s[:13] == b'SEEDMATE KEF\x01':
        return True
    return s[65] < 2 and (1 + sum(s[:32])) & 255 == s[64] and not any(s[68:]) and not any(s[32:64])


head = next((h for h in (sector(a, 501), sector(a, 500)) if head_ok(h)), bytes(512))
used = {n for n in range(200) if is_seed(sector(a, n))}
seeds = len(used)
if not only:
    used |= {502 + n for n in range(1545) if head[32 + n // 8] >> (n % 8) & 1}
for n in range(2047):
    if n not in (500, 501) and sector(b, n) != (sector(a, n) if n in used else bytes(512)):
        sys.exit('check_clone: sector %d of %s is not right' % (n, sys.argv[2]))
new = sector(b, 501)
if not head_ok(new) or sector(b, 500) != new or new[24:32] == head[24:32]:
    sys.exit('check_clone: the vault header of the copy')
if new[32:226] != (bytes(194) if only else head[32:226]) or (used and not only and len(used) > seeds and new[16:24] != head[16:24]):
    sys.exit('check_clone: the map or the counter of the copy')
if sector(b, 2047)[:9] != b'SEEDMATE\x01':
    sys.exit('check_clone: no marker on the copy')
print('check_clone: %d seeds and %d vault records, equal' % (seeds, len(used) - seeds))
