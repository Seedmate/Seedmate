#!/usr/bin/env python3
"""Makes a seed card with many seeds and vault entries, to clone.

The first 1 MB of an initialized card, made without the firmware from the
formats: SEEDS seed slots from slot 2 on (the abandon seed; "ozone drill grab
..." with the key byte 0, so ram_flows.py can look for its entropy; the others
entropy counted up, 12 and 24 words in turn) and NOTES notes in the
vault of the abandon seed ("NOTE 001"...), sealed by the reference of
../vault/gen_vault.py. For clone_passes.txt, and to write on a test card for
the device test CARD-02 (every seed on it is a public test seed).

Usage: python clone_card.py OUT SEEDS NOTES
"""
import hashlib
import hmac
import os
import sys
import zlib

out, seeds, notes = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
here = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(here, '..', 'vault', 'gen_vault.py'), encoding='utf-8').read()
ref = {}
exec(source[:source.index('def c_array(')], ref)
seed = hashlib.pbkdf2_hmac('sha512', ('abandon ' * 11 + 'about').encode(), b'mnemonic', 2048)
master = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
key = ref['vault_key'](master[:32], master[32:])

card = bytearray(2048 * 512)
for n in range(seeds):
    size = 0 if n < 2 else n % 2                        # 12 words, 24 words
    entropy = n.to_bytes(16 + 16 * size, 'big')
    mask = (0x5A + 37 * n) & 255
    if n == 1:
        entropy, mask = bytes.fromhex('9e885d952ad362caeb4efe34a8e91bd2'), 0
    slot = bytearray(512)
    slot[:len(entropy)] = bytes(b ^ mask for b in entropy)
    slot[64], slot[65], slot[66] = (1 + sum(slot[:32])) & 255, size, mask
    card[(1 + n) * 512:(2 + n) * 512] = slot
head = bytearray(ref['header'](b'CLONTEST'))
first = 0x0011223344556677
head[16:24] = (first + notes).to_bytes(8, 'big')
for n in range(notes):
    sector = 502 + 3 * n % 1545                         # Spread over the vault
    head[32 + (sector - 502) // 8] |= 1 << ((sector - 502) % 8)
    card[sector * 512:(sector + 1) * 512] = ref['record'](key, sector, first + n, 0x11, 1, b'NOTE %03d' % (n + 1), b'text of note %d' % (n + 1))[0]
head[508:512] = zlib.crc32(bytes(head[:508])).to_bytes(4, 'big')
card[500 * 512:502 * 512] = bytes(head) * 2
marker = b'SEEDMATE\x01'
card[2047 * 512:2047 * 512 + 10] = marker + bytes([~sum(marker) & 255])
open(out, 'wb').write(card)
print('clone_card: %s, %d seeds, %d notes' % (out, seeds, notes))
