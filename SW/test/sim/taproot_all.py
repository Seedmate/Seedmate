# Requirements (SRS): SR-SIG-001, SR-SIG-014
"""Taproot inputs that ask for SIGHASH_ALL explicitly (65 byte signatures).

  python taproot_all.py make OUT.psbt            "abandon taproot.psbt" with
                                                 PSBT_IN_SIGHASH_TYPE = 1 on every input
  python taproot_all.py check SIGNED.psbt        every input has a 65 byte TAP_KEY_SIG
                                                 ending in 01 that verifies (BIP340) for the
                                                 BIP341 SIGHASH_ALL hash, computed here with
                                                 the functions of test/psbt/gen_taproot.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.path.join(HERE, '..', 'psbt')
src = open(os.path.join(P, 'gen_taproot.py'), encoding='utf-8').read()
G = {'__name__': 'gen_taproot'}
_here = os.getcwd()
os.chdir(P)                                     # gen_taproot.py runs sign_abandon.py from its folder
_stdout, sys.stdout = sys.stdout, open(os.devnull, 'w')    # It prints its own checks
exec(src[:src.index('if len(sys.argv) != 3:')], G)
sys.stdout = _stdout
os.chdir(_here)


def varint(b, i):
    n = b[i]
    if n < 0xFD:
        return n, i + 1
    w = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(b[i + 1:i + 1 + w], 'little'), i + 1 + w


def maps(b):
    """The global, input and output maps: lists of (key, value) and the unsigned tx."""
    i, out, cur = 5, [], []
    while i < len(b):
        kl, i = varint(b, i)
        if kl == 0:
            out.append(cur)
            cur = []
            continue
        k = b[i:i + kl]
        i += kl
        vl, i = varint(b, i)
        cur.append((k, b[i:i + vl]))
        i += vl
    return out


def enc(n):
    return bytes([n]) if n < 0xFD else b'\xfd' + n.to_bytes(2, 'little')


def build(ms):
    out = b'psbt\xff'
    for m in ms:
        for k, v in m:
            out += enc(len(k)) + k + enc(len(v)) + v
        out += b'\x00'
    return out


ms = maps(open(sys.argv[2] if sys.argv[1] == 'check' else os.path.join(P, 'abandon taproot.psbt'), 'rb').read())
tx = dict(ms[0])[b'\x00']
n_in = len(G['parse_unsigned'](tx)[1])
ins = ms[1:1 + n_in]
if sys.argv[1] == 'make':
    for m in ins:
        m.append((b'\x03', (1).to_bytes(4, 'little')))
    open(sys.argv[2], 'wb').write(build(ms))
    print('taproot_all: %d inputs with SIGHASH_ALL' % len(ins))
    sys.exit(0)
def utxo(v):
    n, i = varint(v, 8)
    return int.from_bytes(v[:8], 'little'), v[i:i + n]


utxos = [utxo(dict(m)[b'\x01']) for m in ins]
bad = 0
for i, m in enumerate(ins):
    sig = dict(m).get(b'\x13')
    script = utxos[i][1]
    ok = sig is not None and len(sig) == 65 and sig[64] == 1 and \
        G['bip340_verify'](script[2:34], G['taproot_sighash'](tx, i, utxos, 1), sig[:64])
    print('%-5s input %d: %s' % ('ok' if ok else 'WRONG', i, 'a 65 byte SIGHASH_ALL signature that verifies' if ok else 'no valid SIGHASH_ALL signature'))
    bad += not ok
sys.exit(bad != 0)
