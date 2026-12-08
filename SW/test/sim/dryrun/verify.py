# Independent check of the known values the catalogue expects (single sig, abandon seed)
import hashlib, hmac, json, sys, re, os
src = open('../recovery/gen_recovery.py', encoding='utf-8').read(); R = {}
exec(src[:src.index('CASES = [')], R)
H, N = R['H'], R['N']; pub33, hash160, b58check = R['pub33'], R['hash160'], R['b58check']
def node(seed, path):
    I = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
    k, c = int.from_bytes(I[:32], 'big'), I[32:]; depth = 0; pfp = b'\0' * 4; child = 0
    for i in path:
        pfp = hash160(pub33(k))[:4]
        data = (b'\x00' + k.to_bytes(32, 'big') if i & H else pub33(k)) + i.to_bytes(4, 'big')
        I = hmac.new(c, data, hashlib.sha512).digest()
        k, c = (int.from_bytes(I[:32], 'big') + k) % N, I[32:]; depth += 1; child = i
    return k, c, depth, pfp, child
def xpub(seed, path, ver=0x0488B21E):
    k, c, d, p, ch = node(seed, path)
    return b58check(ver.to_bytes(4, 'big') + bytes([d]) + p + ch.to_bytes(4, 'big') + c + pub33(k))
def fp(seed): return hash160(pub33(node(seed, [])[0]))[:4].hex().upper()
words = open('../words/english.txt').read().split() if os.path.exists('../words/english.txt') else None
A12 = R['ABANDON12']; S = R['bip39_seed']; addr = R['address']
known = set()
def add(*v): known.update(v)
for pp in ('', 'TREZOR'):
    s = S(A12, pp); add('FP ' + fp(s))
    for acc in (0, 1):
        for t, pur in ((0, 44), (1, 49), (2, 84), (3, 86)):
            for net in (False, True):
                for ch in (0, 1):
                    for i in range(0, 41): add(addr(A12, pp, t, net, acc, ch, i))
            p = [pur | H, H, acc | H]
            add(xpub(s, p), xpub(s, p, 0x04B24746), xpub(s, p, 0x049D7CB2))
T = json.load(open(sys.argv[1], encoding='utf-8'))
for t in T:
    txt = json.dumps(t)
    for m in set(re.findall(r'\b(?:bc1|tb1)[0-9a-z]{20,}|\b[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}\b|\b[xyz]pub[1-9A-HJ-NP-Za-km-z]{100,}', txt)):
        if m not in known: print(t['id'], 'NOT DERIVED HERE:', m[:70])
print('known values:', len(known))
