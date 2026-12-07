#!/usr/bin/env python3
"""Makes the vault of a card image full, without filling it record by record.

Every record sector of the vault (502..2046) is marked as in use in the
bitmap of its header (sector 501) and the CRC-32 of the header is computed
again. The sectors that hold no record of this seed count as records of
other seeds, so the firmware finds no free sector for a new entry.

Usage: python vault_full.py IMAGE OUT
"""
import sys
import zlib

card = bytearray(open(sys.argv[1], 'rb').read())
head = card[501 * 512:502 * 512]
if head[:8] != b'SMVAULT\x00':
    sys.exit('vault_full: no vault header in sector 501 of %s' % sys.argv[1])
for n in range(2046 - 502 + 1):                 # Bit n of the bitmap, LSB first, is sector 502 + n
    head[32 + n // 8] |= 1 << (n % 8)
head[508:512] = zlib.crc32(bytes(head[:508])).to_bytes(4, 'big')
card[501 * 512:502 * 512] = head
open(sys.argv[2], 'wb').write(card)
print('vault_full: every record sector of %s is marked as in use' % sys.argv[2])
