#!/usr/bin/env python3
"""Makes a seed card as the first Seedmate left it, from a card of this firmware.

The first Seedmate wrote seeds and Shamir shares from sector 0 on, with no
card marker, no vault and no share ID in the slot. This takes slots of a card
image the simulator wrote and puts them, in the order given, in sectors 0, 1,
2... of a blank card, with the share ID byte (67) cleared, so the firmware
meets what an old card holds: seeds it must load and shares whose ID it must
ask.

Usage: python legacy_card.py IMAGE OUT SLOT...
"""
import sys

card = open(sys.argv[1], 'rb').read()
out = bytearray(len(card))
for n, slot in enumerate(int(s) for s in sys.argv[3:]):
    sector = bytearray(card[(slot - 1) * 512:slot * 512])
    if sector[:12] == b'SEEDMATE KEF':
        sys.exit('legacy_card: slot %d is encrypted, the first Seedmate had no such slots' % slot)
    if (1 + sum(sector[:32])) & 0xFF != sector[64] or sector[65] > 1:
        sys.exit('legacy_card: slot %d holds no seed' % slot)
    sector[67] = 0
    out[n * 512:(n + 1) * 512] = sector
open(sys.argv[2], 'wb').write(out)
print('legacy_card: %d slots of %s as an old card, no marker, no vault, no share IDs' % (len(sys.argv) - 3, sys.argv[1]))
