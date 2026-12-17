#!/usr/bin/env python3
"""Opens an encrypted seed slot (KEF) of a card image with the reference code.

The simulator encrypts a seed and saves it to an SD slot; this reads the slot
from the image and decrypts it with the pure Python AES-GCM, PBKDF2 and base43
of ../kef/gen_kef.py (checked there against the Krux vectors), not with the
firmware, and compares the entropy.

Usage: python check_kef.py IMAGE SLOT KEY ENTROPY_HEX
       python check_kef.py --qr SCREENSHOT.png KEY ENTROPY_HEX   (the envelope shown as a QR code)
       ... --id ID    the ID in clear must also be this one (a passphrase loaded
                      must not give its fingerprint: audit Neon AUD-M3)
"""
import hashlib
import os
import sys

want_id = None
if '--id' in sys.argv:
    at = sys.argv.index('--id')
    want_id = sys.argv[at + 1].encode()
    del sys.argv[at:at + 2]
from_qr = sys.argv[1] == '--qr'
image, slot, key, want = sys.argv[2 if from_qr else 1], 0 if from_qr else int(sys.argv[2]), sys.argv[3].encode(), bytes.fromhex(sys.argv[4])

# The functions of the reference, without running its vector generation
here = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(here, '..', 'kef', 'gen_kef.py'), encoding='utf-8').read()
ref = {}
exec(source[:source.index('# --- Krux vectors')], ref)

if from_qr:
    import qr_decode
    text = qr_decode.decode(qr_decode.modules_of(qr_decode.read_png(image)))[2].decode('ascii')
    where = 'the QR of %s' % image
else:
    with open(image, 'rb') as f:
        f.seek((slot - 1) * 512)        # Slot n is sector n - 1
        sector = f.read(512)
    if sector[:12] != b'SEEDMATE KEF' or sector[12] != 1:
        sys.exit('check_kef: slot %d of %s is not an encrypted seed' % (slot, image))
    text = sector[16:16 + int.from_bytes(sector[13:15], 'big')].decode('ascii')
    where = 'slot %d' % slot
kef = ref['b43_decode'](text)
id_len = kef[0]
id_, version = kef[1:1 + id_len], kef[1 + id_len]
field = int.from_bytes(kef[2 + id_len:5 + id_len], 'big')
iterations = field * 10000 if field <= 10000 else field
iv, body = kef[5 + id_len:17 + id_len], kef[17 + id_len:]
if version != 20:
    sys.exit('check_kef: version %d, not 20 (AES-GCM)' % version)
plain, tag = ref['gcm'](hashlib.pbkdf2_hmac('sha256', key, id_, iterations, 32), iv, body[:-4], decrypt=True)
if tag[:4] != body[-4:]:
    sys.exit('check_kef: the tag does NOT match: wrong key or damaged envelope')
if want_id is not None and id_ != want_id:
    sys.exit('check_kef: the ID is %s, not %s' % (id_.decode(), want_id.decode()))
if plain != want:
    sys.exit('check_kef: %s holds %s, not %s' % (where, plain.hex(), want.hex()))
print('check_kef: %s opens with the reference: ID %s, %d iterations, entropy %s' %
      (where, id_.decode(), iterations, plain.hex()))
