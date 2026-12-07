#!/usr/bin/env python3
"""Opens the vault of a card image with the reference code, without the firmware.

The simulator saves entries in the vault of the seed card. This derives the
vault key of the abandon seed (BIP39, BIP32, the BIP85 path of the vault) and
opens every record of the image with the pure Python AES-256-GCM of
../vault/gen_vault.py: each record is decrypted, then sealed again with its
own nonce and compared with the sector, tag included. The titles found (and
the text of the ones given as TITLE=TEXT) must be the ones expected.

Usage: python check_vault.py IMAGE TITLE[=TEXT]...
"""
import hashlib
import hmac
import os
import sys

image, expected = sys.argv[1], sys.argv[2:]

# The functions of the reference, without writing its vectors
here = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(here, '..', 'vault', 'gen_vault.py'), encoding='utf-8').read()
ref = {}
exec(source[:source.index('def c_array(')], ref)

MNEMONIC = 'abandon ' * 11 + 'about'
seed = hashlib.pbkdf2_hmac('sha512', MNEMONIC.encode(), b'mnemonic', 2048)
master = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
key = ref['vault_key'](master[:32], master[32:])

card = open(image, 'rb').read()
head = card[501 * 512:502 * 512]
if head[:8] != b'SMVAULT\x00':
    sys.exit('check_vault: no vault header in sector 501 of %s' % image)
counter_now = int.from_bytes(head[9:17], 'big') if len(head) > 17 else 0

found = {}
for sector in range(502, min(2047, len(card) // 512)):
    rec = card[sector * 512:(sector + 1) * 512]
    if rec[:2] != b'VR':
        continue
    hdr, nonce, sealed = rec[:8], rec[8:20], rec[20:]
    if int.from_bytes(hdr[4:8], 'big') != sector:
        sys.exit('check_vault: the record of sector %d says another sector' % sector)
    plain = ref['aesgcm_encrypt'](key, nonce, sealed[:476], hdr)[:476]      # CTR: the same operation opens it
    if ref['aesgcm_encrypt'](key, nonce, plain, hdr) != sealed:
        continue                                # Not ours (another seed), or damaged: the firmware skips it too
    title = plain[2:2 + plain[1]].decode('ascii')
    body = plain[24:24 + int.from_bytes(plain[22:24], 'big')]
    if hdr[3] >> 4 == 1:                        # The first part of an entry (0x11 alone, 0x12 of two)
        found[title] = body.decode('ascii', 'replace') if hdr[3] == 0x11 else '(two parts)'

want = dict(item.partition('=')[::2] for item in expected)
if sorted(found) != sorted(want):
    sys.exit('check_vault: the vault holds %s, NOT %s' % (sorted(found), sorted(want)))
for title, text in want.items():
    if '=' in ''.join(e for e in expected if e.startswith(title + '=')) and found[title] != text:
        sys.exit('check_vault: entry %s holds %r, NOT %r' % (title, found[title], text))
print('check_vault: %s opens with the reference: %d entries, %s' % (image, len(found), ', '.join(sorted(found))))
