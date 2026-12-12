# Requirements (SRS): SR-MS-002
"""A 2 of 2 multisig descriptor in which the abandon seed's key is at account 1
(m/48'/0'/1'/2'), for ms_account.txt: the import offers the switch to account
1 when no descriptor is loaded, and refuses with SWITCH TO ACCOUNT 1 when one
is. The other cosigner is the "legal winner" test mnemonic at account 0.

  python ms_account.py OUT_FOLDER       (writes MSACC1.TXT, prints receive 0)
"""
import hashlib
import hmac
import os
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else 'out/msacc'
os.makedirs(OUT, exist_ok=True)
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'recovery', 'gen_recovery.py'), encoding='utf-8').read()
R = {}
exec(src[:src.index('CASES = [')], R)
H, N = R['H'], R['N']


def node(seed, path):
    I = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
    k, c, depth, pfp, child = int.from_bytes(I[:32], 'big'), I[32:], 0, b'\0' * 4, 0
    for i in path:
        pfp = R['hash160'](R['pub33'](k))[:4]
        data = (b'\x00' + k.to_bytes(32, 'big') if i & H else R['pub33'](k)) + i.to_bytes(4, 'big')
        I = hmac.new(c, data, hashlib.sha512).digest()
        k, c, depth, child = (int.from_bytes(I[:32], 'big') + k) % N, I[32:], depth + 1, i
    return k, c, depth, pfp, child


def key(mnemonic, account):
    seed = R['bip39_seed'](mnemonic, '')
    fp = R['hash160'](R['pub33'](node(seed, [])[0]))[:4].hex()
    path = [48 | H, H, account | H, 2 | H]
    k, c, d, p, ch = node(seed, path)
    xpub = R['b58check']((0x0488B21E).to_bytes(4, 'big') + bytes([d]) + p + ch.to_bytes(4, 'big') + c + R['pub33'](k))
    return '[%s/48h/0h/%dh/2h]%s/<0;1>/*' % (fp, account, xpub), seed, path


mine, seed_a, path_a = key(R['ABANDON12'], 1)
other, seed_b, path_b = key(R['LEGAL'], 0)
open(os.path.join(OUT, 'MSACC1.TXT'), 'w', newline='\n').write('wsh(sortedmulti(2,%s,%s))\n' % (mine, other))
pubs = sorted(R['pub33'](node(s, p + [0, 0])[0]) for s, p in ((seed_a, path_a), (seed_b, path_b)))
script = bytes([0x52]) + b''.join(b'\x21' + p for p in pubs) + bytes([0x52, 0xAE])
print('receive 0:', R['segwit_address']('bc', 0, hashlib.sha256(script).digest()))
