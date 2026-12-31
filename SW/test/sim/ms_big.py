# Requirements (SRS): SR-MS-001, SR-MS-007
# The files of ms_big.txt (device test WALLET-04): a 4 of 7 sortedmulti descriptor and a 2 of 3 unsorted multi() one, from BIP39 test mnemonics,
# with their receive address 0 computed here (independent of the firmware). Run from test/sim: python ms_big.py OUT_FOLDER.
import hashlib, hmac, os, sys
OUT = sys.argv[1] if len(sys.argv) > 1 else 'out/ms12'
os.makedirs(OUT, exist_ok=True)
src = open('../recovery/gen_recovery.py', encoding='utf-8').read(); R = {}
exec(src[:src.index('CASES = [')], R)
H, N = R['H'], R['N']; pub33, hash160, b58check, point_mul, point_add, G = R['pub33'], R['hash160'], R['b58check'], R['point_mul'], R['point_add'], R['G']
def node(seed, path):
    I = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
    k, c = int.from_bytes(I[:32], 'big'), I[32:]; depth = 0; pfp = b'\0' * 4; child = 0
    for i in path:
        pfp = hash160(pub33(k))[:4]
        data = (b'\x00' + k.to_bytes(32, 'big') if i & H else pub33(k)) + i.to_bytes(4, 'big')
        I = hmac.new(c, data, hashlib.sha512).digest()
        k, c = (int.from_bytes(I[:32], 'big') + k) % N, I[32:]; depth += 1; child = i
    return k, c, depth, pfp, child
ACC = [48 | H, H, H, 2 | H]
MN = [R['ABANDON12'], R['LEGAL'], R['LETTER'], R['ZOO'], R['ABANDON24'], 'zoo ' * 23 + 'vote',
      'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title']
keys = []
for m in MN:
    seed = R['bip39_seed'](m.strip(), '')
    fp = hash160(pub33(node(seed, [])[0]))[:4].hex()
    k, c, d, p, ch = node(seed, ACC)
    xpub = b58check((0x0488B21E).to_bytes(4, 'big') + bytes([d]) + p + ch.to_bytes(4, 'big') + c + pub33(k))
    keys.append((fp, xpub, seed))
def child_pub(seed, chain, index):
    return pub33(node(seed, ACC + [chain, index])[0])
def address(m, ks, sort):
    pubs = [child_pub(s, 0, 0) for _, _, s in ks]
    if sort: pubs.sort()
    script = bytes([0x50 + m]) + b''.join(b'\x21' + p for p in pubs) + bytes([0x50 + len(pubs), 0xAE])
    return R['segwit_address']('bc', 0, hashlib.sha256(script).digest())
def desc(kind, m, ks):
    return 'wsh(%s(%d,%s))' % (kind, m, ','.join('[%s/48h/0h/0h/2h]%s/<0;1>/*' % (fp, x) for fp, x, _ in ks))
seven = desc('sortedmulti', 4, keys)
three = [keys[3], keys[0], keys[1]]                      # Not in key order on purpose
unsorted = desc('multi', 2, three)
open(os.path.join(OUT, 'MS7.TXT'), 'w', newline='\n').write(seven + '\n')
open(os.path.join(OUT, 'MSUNSORT.TXT'), 'w', newline='\n').write(unsorted + '\n')
print('4 of 7 sortedmulti receive 0:', address(4, keys, True), 'fingerprints', ' '.join(k[0] for k in keys))
print('2 of 3 multi receive 0:      ', address(2, three, False), '(sorted it would be', address(2, three, True) + ')')
