# Requirements (SRS): SR-SIG-004, SR-SIG-005, SR-SIG-009
"""PSBTs and files of confirm_pages.txt, review_mix.txt, review_large.txt,
review_long_path.txt, bad_files.txt and no_free_name.txt, made with the builders of ../psbt/gen_malicious_own.py (abandon
test seed): what the review and confirmation screens say of inputs and outputs
the other scripts do not have, and files that must be refused by name.

  python review_psbts.py OUT_FOLDER
  python review_psbts.py --accent IMAGE      the X of "qXqqq name.psbt" made an e acute in a card image
"""
import base64
import contextlib
import io
import os
import struct
import sys

if sys.argv[1] == '--accent':
    card = open(sys.argv[2], 'rb').read()
    name = 'qXqqq'.encode('utf-16le')
    assert card.count(name) == 1
    open(sys.argv[2], 'wb').write(card.replace(name, 'q\u00e9qqq'.encode('utf-16le')))
    sys.exit()

out = os.path.abspath(sys.argv[1])
os.makedirs(out, exist_ok=True)
psbt_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'psbt')
os.chdir(psbt_dir)                                  # The generator reads sign_abandon.py beside it
src = open('gen_malicious_own.py', encoding='utf-8').read()
with contextlib.redirect_stdout(io.StringIO()):
    exec(src[:src.index('VECTORS = {')])

COSIGNER = bytes.fromhex('28645006')                # Of the multisig test wallet
P2WSH_DEST = b'\x00\x20' + sha256(b'review screens')


def pub_at(path):
    return ser_pub(point_mul(derive(seed, path)))


def build(inputs, outputs, globals_=b'', locktime=0):
    """inputs: (script, amount, fields of its map); outputs: (script, amount, fields)"""
    tx_in, maps = b'', b''
    for n, (spk, amount, fields) in enumerate(inputs):
        prev, txid = funding(spk, amount, b'review %d' % n)
        tx_in += txid + struct.pack('<I', 0) + b'\x00' + struct.pack('<I', 0xfffffffd)
        maps += kv(b'\x00', prev) + fields + b'\x00'
    tx = (struct.pack('<I', 2) + varint(len(inputs)) + tx_in + varint(len(outputs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a, _ in outputs) + struct.pack('<I', locktime))
    return (b'psbt\xff' + kv(b'\x00', tx) + globals_ + b'\x00' + maps +
            b''.join(f + b'\x00' for _, _, f in outputs))


def mine(path, field=b'\x06'):
    pub = pub_at(path)
    return kv(field + pub, keypath(FP, *path))


def ms_of_5():
    """A 3 of 5 whose keys are of the seed at account 0 (ours) and at 4 others (made up fingerprints)"""
    ks = sorted((pub_at([48 | H, H, a | H, 2 | H, 0, 0]), a) for a in range(5))
    ws = b'\x53' + b''.join(b'\x21' + k for k, _ in ks) + b'\x55\xae'
    f = kv(b'\x05', ws)
    for k, a in ks:
        f += kv(b'\x06' + k, keypath(FP if a == 0 else bytes([a]) * 4, 48 | H, H, a | H, 2 | H, 0, 0))
    return p2wsh(ws), f


def save(name, data):
    with open(os.path.join(out, name), 'wb') as f:
        f.write(data)


IN0, IN1, CH = ACCOUNT + [0, 0], ACCOUNT + [0, 1], ACCOUNT + [1, 0]
us = (p2wpkh(pub_at(IN0)), 200000, mine(IN0))
change = (p2wpkh(pub_at(CH)), 99000, mine(CH, b'\x02'))

# --- Confirmation screens ---
save('A-ALLBACK.psbt', build([us], [(p2wpkh(pub_at(CH)), 199000, mine(CH, b'\x02'))]))
save('B-P2WSH.psbt', build([us], [(P2WSH_DEST, 199000, b'')]))
save('C1-1234BTC.psbt', build([(us[0], 1235 * 10 ** 8, us[2])], [(EXTERNAL, 123456789012, b''), (p2wpkh(pub_at(CH)), 42200000, mine(CH, b'\x02'))]))
save('C-ONLYDATA.psbt', build([us], [(OP_RETURN, 0, b''), (p2wpkh(pub_at(CH)), 199000, mine(CH, b'\x02'))]))
FAR = ACCOUNT + [1, 500]
signed = (p2wpkh(pub_at(IN1)), 100000, mine(IN1) + kv(b'\x02' + pub_at(IN1), bytes.fromhex('3006020101020101') + b'\x01'))
save('D-WARNINGS.psbt', build([us, signed], [(b'\x51\x87', 100000, b''), (p2wpkh(pub_at(FAR)), 199000, mine(FAR, b'\x02'))]))

# --- One input of ours among inputs that are not, or not under this config ---
pub49, pub5 = pub_at([49 | H, H, H, 0, 0]), pub_at([84 | H, H, 5 | H, 0, 0])
p2sh = b'\xa9\x14' + hash160(p2wpkh(pub49)) + b'\x87'
odd = [7 | H, 0]
ms_path = [48 | H, H, H, 2 | H, 0, 0]
xpub = kv(b'\x01' + bytes(78), keypath(FP, 48 | H, H, H, 2 | H))
inputs = [us,
          (p2wpkh(pub5), 50000, mine([84 | H, H, 5 | H, 0, 0])),
          (p2sh, 50000, kv(b'\x04', p2wpkh(pub49)) + mine([49 | H, H, H, 0, 0])),
          (p2wsh(ms_ws(0, 0)), 50000, kv(b'\x05', ms_ws(0, 0)) + ms_derivations(0, 0, b'\x06')),
          (p2wpkh(pub_at(odd)), 50000, mine(odd) + kv(b'\x03', struct.pack('<I', 0x82))),
          (EXTERNAL, 50000, kv(b'\x08', b'\x02' + b'\x01\x00' + b'\x01\x00')),
          (p2wpkh(pub_at([1])), 50000, kv(b'\x06' + pub_at([1]), keypath(COSIGNER, 84 | H, H, H, 0, 0)))]
outputs = [(EXTERNAL, 100000, b''), (P2WSH_DEST, 100000, b''), (EXTERNAL, 50000, b''), (OP_RETURN, 0, b''),
           (EXTERNAL, 1000, b''), change]
save('E-MIXED.psbt', build(inputs, outputs, xpub, 800000))

# --- REVIEW PSBT (no seed) ---
spk5, f5 = ms_of_5()
save('F-3OF5.psbt', build([(spk5, 2_000 * 10 ** 8, f5)], [(EXTERNAL, 1_999 * 10 ** 8, b'')],
                          kv(b'\x01' + bytes(78), keypath(COSIGNER, 48 | H, H, H, 2 | H))))
save('G-ZERO.psbt', build([(us[0], 0, us[2])], [(OP_RETURN, 0, b'')]))

# --- A multisig change at an index of ten digits: its path takes two lines ---
last = 2147483646
ws_in, ws_ch = ms_ws(0, 0), ms_ws(1, last)
save('H-LONGPATH.psbt', build([(p2wsh(ws_in), 200000, kv(b'\x05', ws_in) + ms_derivations(0, 0, b'\x06'))],
                              [(EXTERNAL, 100000, b''), (p2wsh(ws_ch), 99000, kv(b'\x01', ws_ch) + ms_derivations(1, last, b'\x02'))]))

# --- Files that are refused, or read in spite of what comes first ---
good = open('abandon high r.psbt', 'rb').read()
text = base64.b64encode(good)
save('1BOM.TXT', b'\xef\xbb\xbf \r\n' + text + b'\r\n')
save('2BADB64.TXT', text[:200] + b'!' + text[201:])
save('3EMPTY.PSB', b'')
save('4NOTPSBT.TXT', b'hello, this is not a transaction')
save('5BIGB64.TXT', base64.b64encode(good + bytes(9000)))
save('6TOOBIG.psbt', good + bytes(9000))
save('qXqqq name.psbt', good)                       # Its X made an e acute in the card image
names = os.path.join(out, 'names')
os.makedirs(names, exist_ok=True)
for n in [''] + ['-%d' % i for i in range(2, 10)]:
    with open(os.path.join(names, 'full-signed%s.psbt' % n), 'wb') as f:
        f.write(good)
with open(os.path.join(names, 'full.psbt'), 'wb') as f:
    f.write(good)
save('BIGDESC.TXT', b'wsh(' + b'x' * 9000)
