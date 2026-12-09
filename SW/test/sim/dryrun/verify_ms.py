# The multisig values the device test catalogue expects, derived again here from the descriptor
# files of test/psbt with public BIP32 derivation in Python (independent of the firmware and of
# the generators that wrote the files): every address of receive and change 0..30 of the native,
# nested and testnet wallets, and the account keys of the abandon seed. Prints the catalogue
# values (multisig shaped: bc1q of 62, 3..., 2..., tb1q of 62, xpub / Ypub) that are not among them.
# Run from test/sim: python dryrun/verify_ms.py
import hashlib
import hmac
import json
import re
import sys

src = open('../recovery/gen_recovery.py', encoding='utf-8').read()
R = {}
exec(src[:src.index('CASES = [')], R)
P, N, H = R['P'], R['N'], R['H']
point_add, point_mul, G = R['point_add'], R['point_mul'], R['G']
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes(82, 'big')
    return raw[-82:][:78]


def decompress(pub):
    x = int.from_bytes(pub[1:], 'big')
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if y % 2 != pub[0] % 2:
        y = P - y
    return (x, y)


def compress(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, 'big')


def ckd_pub(pub, chain, i):
    I = hmac.new(chain, pub + i.to_bytes(4, 'big'), hashlib.sha512).digest()
    return compress(point_add(point_mul(int.from_bytes(I[:32], 'big')), decompress(pub))), I[32:]


def keys_of(path):
    text = open(path).read()
    xpubs = re.findall(r'\][xtYZUV]pub([1-9A-HJ-NP-Za-km-z]+)', text)
    whole = re.findall(r'\]([xtYZUV]pub[1-9A-HJ-NP-Za-km-z]+)', text)
    out = []
    for x in whole[:len(whole)]:
        raw = b58decode(x)
        out.append((raw[13:45], raw[45:78]))
    seen, keys = set(), []
    for k in out:                      # A file may hold the wallet twice (two lines)
        if k[1] not in seen:
            seen.add(k[1]); keys.append(k)
    return keys


def addresses(path, nested, testnet, n=31):
    keys = keys_of(path)
    m = int(re.search(r'sortedmulti\((\d+),', open(path).read()).group(1))
    res = set()
    for chain in (0, 1):
        for idx in range(n):
            pubs = []
            for c, pub in keys:
                p1, c1 = ckd_pub(pub, c, chain)
                pubs.append(ckd_pub(p1, c1, idx)[0])
            pubs.sort()
            script = bytes([0x50 + m]) + b''.join(b'\x21' + p for p in pubs) + bytes([0x50 + len(pubs), 0xAE])
            wsh = hashlib.sha256(script).digest()
            if nested:
                redeem = b'\x00\x20' + wsh
                res.add(R['b58check'](bytes([0xC4 if testnet else 0x05]) + R['hash160'](redeem)))
            else:
                res.add(R['segwit_address']('tb' if testnet else 'bc', 0, wsh))
    return res


known = set()
known |= addresses('../psbt/MSDESC.TXT', False, False)
known |= addresses('../psbt/MSNDESC.TXT', True, False)
known |= addresses('../psbt/MSTDESC.TXT', False, True)
known |= addresses('../psbt/MSTNDESC.TXT', True, True)
# The account keys of the abandon seed at m/48'/0'/0'/2' and /1' (xpub and Ypub)
seed = R['bip39_seed'](R['ABANDON12'], '')
I = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
k, c = int.from_bytes(I[:32], 'big'), I[32:]
for script_index, ver in ((2, 0x0488B21E), (1, 0x0488B21E), (1, 0x0295B43F)):
    kk, cc, pfp, depth = k, c, b'', 0
    for i in (48 | H, H, H, script_index | H):
        pfp = R['hash160'](R['pub33'](kk))[:4]
        I2 = hmac.new(cc, b'\x00' + kk.to_bytes(32, 'big') + i.to_bytes(4, 'big'), hashlib.sha512).digest()
        kk, cc = (int.from_bytes(I2[:32], 'big') + kk) % N, I2[32:]
        depth += 1
    known.add(R['b58check'](ver.to_bytes(4, 'big') + bytes([depth]) + pfp + (script_index | H).to_bytes(4, 'big') + cc + R['pub33'](kk)))

tests = json.load(open(sys.argv[1], encoding='utf-8'))
for t in tests:
    blob = json.dumps(t)
    for v in sorted(set(re.findall(r'\b(?:bc1q|tb1q)[0-9a-z]{58}\b|\b[23][1-9A-HJ-NP-Za-km-z]{32,34}\b|\b(?:xpub6DkF|Ypub)[1-9A-HJ-NP-Za-km-z]{100,}', blob))):
        print('%-8s %-6s %s' % (t['id'], 'ok' if v in known else 'NOT', v[:66]))
print('derived values:', len(known))
