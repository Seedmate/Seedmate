"""Multisig descriptor test data, independent from descriptor.c.

Writes:
  descriptor_vectors.h  - texts and expected keys/scripts for test_descriptor.c
  MSDESC.TXT            - output descriptor file (Sparrow style) for the device
  MSCOLD.TXT            - the same wallet as a Coldcard multisig setup file
  MSWALLET.PSB          - 2-of-3 PSBT whose input and change belong to that wallet
  MSATTACK.PSB          - the same, but the "change" has a foreign key instead of B
  MSTOSS.PSB            - an input of that wallet whose change goes to this seed's
                          single sig key m/84'/0'/0'/1/0 (audit S3: not change)
  SSTOMS.PSB            - a single sig input whose change goes to that wallet's
                          change 1/3 (audit S3: not change)
  abandon multisig.psbt - 3 inputs, 2 destinations and change of that wallet, with
                          the previous transactions (for the review screens)

Also writes the same wallet as UR crypto-output CBOR (BCR-2020-010), with
the v1 and v2 tag numbers, built by a generic CBOR encoder written from RFC
8949, for desc_parse_cbor().
"""
import hashlib, runpy, struct

g = runpy.run_path('sign_abandon.py')
H, seed_a, master_key, ckd_priv = g['H'], g['seed'], g['master_key'], g['ckd_priv']
point_mul, ser_pub, hash160, sha256 = g['point_mul'], g['ser_pub'], g['hash160'], g['sha256']
b58check, varint, kv, keypath = g['b58check'], g['varint'], g['kv'], g['keypath']
dsha = g['dsha']

# --- BIP380 checksum (reference code from the BIP) ----------------------------
INPUT_CHARSET = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]

def descsum_polymod(symbols):
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = (chk & 0x7ffffffff) << 5 ^ value
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return chk

def descsum_expand(s):
    groups, symbols = [], []
    for c in s:
        v = INPUT_CHARSET.find(c)
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1: symbols.append(groups[0])
    elif len(groups) == 2: symbols.append(groups[0] * 3 + groups[1])
    return symbols

def descsum_create(s):
    c = descsum_polymod(descsum_expand(s) + [0] * 8) ^ 1
    return s + '#' + ''.join(CHECKSUM_CHARSET[(c >> (5 * (7 - i))) & 31] for i in range(8))

assert descsum_create('raw(deadbeef)') == 'raw(deadbeef)#89f8spxm'     # BIP380 example

# --- Cosigners -------------------------------------------------------------------
MS = [48 | H, 0 | H, 0 | H, 2 | H]

class Cosigner:
    def __init__(self, seed):
        k, c = master_key(seed)
        self.fp = hash160(ser_pub(point_mul(k)))[:4]
        parent = None
        for idx in MS:
            parent = hash160(ser_pub(point_mul(k)))[:4]
            k, c = ckd_priv(k, c, idx)
        self.k, self.c, self.pub, self.parent = k, c, ser_pub(point_mul(k)), parent
        payload = bytes.fromhex('0488b21e') + bytes([len(MS)]) + parent + struct.pack('>I', MS[-1]) + c + self.pub
        self.xpub = b58check(payload)
        self.zpub = b58check(bytes.fromhex('02aa7ed3') + payload[4:])
        self.tpub = b58check(bytes.fromhex('043587cf') + payload[4:])

    def child(self, change, index):
        k, c = ckd_priv(self.k, self.c, change)
        k, c = ckd_priv(k, c, index)
        return k, ser_pub(point_mul(k))

A = Cosigner(seed_a)
B = Cosigner(hashlib.sha512(b'seedmate test cosigner B').digest())
C = Cosigner(hashlib.sha512(b'seedmate test cosigner C').digest())
X = Cosigner(hashlib.sha512(b'seedmate test attacker').digest())
cosigners = [A, B, C]

def key_expr(co, xpub=None, suffix='/<0;1>/*'):
    return '[%s/48h/0h/0h/2h]%s%s' % (co.fp.hex(), xpub or co.xpub, suffix)

def descriptor(kind='sortedmulti', m=2, keys=None):
    keys = keys or [key_expr(co) for co in cosigners]
    return descsum_create('wsh(%s(%d,%s))' % (kind, m, ','.join(keys)))

def multisig_script(m, pubs, sort):
    pubs = sorted(pubs) if sort else pubs
    return bytes([0x50 + m]) + b''.join(b'\x21' + p for p in pubs) + bytes([0x50 + len(pubs), 0xAE])

desc_sorted = descriptor()
desc_text = ('# Receive and change descriptor (BIP389):\n' + desc_sorted + '\n\n'
             '# Receive descriptor (Bitcoin Core):\n' +
             descriptor(keys=[key_expr(co, suffix='/0/*') for co in cosigners]) + '\n')
desc_multi = descriptor('multi', 2, [key_expr(co, suffix='/0/*') for co in [C, A, B]])
# The same keys as tpubs: a testnet wallet for the parser (origin 48h/1h)
desc_testnet = descriptor(keys=[key_expr(co, co.tpub).replace('/48h/0h/', '/48h/1h/') for co in cosigners])
cold_text = ('# Coldcard Multisig setup file (test)\n#\nName: Seedmate test\nPolicy: 2 of 3\nFormat: P2WSH\n\n' +
             ''.join("Derivation: m/48'/0'/0'/2'\n%s: %s\n\n" % (co.fp.hex().upper(), co.zpub) for co in cosigners))

CHANGE, INDEX = 1, 3
script_sorted = multisig_script(2, [co.child(CHANGE, INDEX)[1] for co in cosigners], True)
script_multi = multisig_script(2, [co.child(CHANGE, INDEX)[1] for co in [C, A, B]], False)

def bad(text):
    return text
neg = [
    (desc_sorted[:-1] + ('q' if desc_sorted[-1] != 'q' else 'p'), 'DESC_ERR_CHECKSUM'),
    (descriptor(keys=[key_expr(A, A.tpub), key_expr(B), key_expr(C)]), 'DESC_ERR_NETWORK'),     # Mixed networks
    (descsum_create('sh(sortedmulti(2,%s))' % ','.join(key_expr(co) for co in cosigners)), 'DESC_ERR_SCRIPT'),   # Legacy P2SH
    (descsum_create('wpkh(%s)' % key_expr(A)), 'DESC_ERR_SCRIPT'),
    (descriptor(m=4), 'DESC_ERR_THRESHOLD'),
    (descriptor(m=0), 'DESC_ERR_THRESHOLD'),
    (descriptor(keys=[key_expr(A), key_expr(B), key_expr(A)]), 'DESC_ERR_DUPLICATE'),
    (descriptor(keys=[key_expr(co, suffix='/2/*') for co in cosigners]), 'DESC_ERR_PATH'),
    (descriptor(keys=[key_expr(co, co.xpub[:-1] + ('1' if co.xpub[-1] != '1' else '2')) for co in cosigners]), 'DESC_ERR_KEY'),
    (descriptor(m=2, keys=[key_expr(co) for co in [A, B, C, X, A, B, C, X]]), 'DESC_ERR_TOO_MANY'),
    (cold_text.replace('Format: P2WSH\n', ''), 'DESC_ERR_SCRIPT'),
    (cold_text.replace('Policy: 2 of 3', 'Policy: 2 of 4'), 'DESC_ERR_THRESHOLD'),
    ('hello world\n', 'DESC_ERR_FORMAT'),
    ('raw(deadbeef)#89f8spxm', 'DESC_ERR_SCRIPT'),       # Valid BIP380 checksum, not multisig
    ('raw(deadbeef)#89f8spxx', 'DESC_ERR_CHECKSUM'),
]

# --- PSBTs for the device ---------------------------------------------------------
EXTERNAL = bytes.fromhex('0014751e76e8199196d454941c45d1b3a323f1433bd6')
p2wsh = lambda ws: b'\x00\x20' + sha256(ws)
ws_in = multisig_script(2, [co.child(0, 0)[1] for co in cosigners], True)

def funding(spk, amount, tag):
    """A previous transaction paying amount to spk at output 0, and its txid:
    the device signs segwit v0 inputs only with it (audit IND-H7)"""
    prev = (struct.pack('<I', 2) + b'\x01' + sha256(tag) + struct.pack('<I', 0) + b'\x00' +
            struct.pack('<I', 0xffffffff) + b'\x01' +
            struct.pack('<Q', amount) + varint(len(spk)) + spk + struct.pack('<I', 0))
    return prev, dsha(prev)

def ms_psbt(change_cosigners):
    ws_change = multisig_script(2, [co.child(CHANGE, INDEX)[1] for co in change_cosigners], True)
    prev, txid = funding(p2wsh(ws_in), 100000, b'ms wallet')
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + b'\x02' +
          struct.pack('<Q', 50000) + varint(len(EXTERNAL)) + EXTERNAL +
          struct.pack('<Q', 49000) + varint(34) + p2wsh(ws_change) + struct.pack('<I', 0))
    inp = kv(b'\x00', prev)
    inp += kv(b'\x01', struct.pack('<Q', 100000) + varint(34) + p2wsh(ws_in)) + kv(b'\x05', ws_in)
    for co in cosigners:
        inp += kv(b'\x06' + co.child(0, 0)[1], keypath(co.fp, *MS, 0, 0))
    out = kv(b'\x01', ws_change)
    # The attacker keeps B's fingerprint and path, so only the key differs
    for co, real in zip(change_cosigners, cosigners):
        out += kv(b'\x02' + co.child(CHANGE, INDEX)[1], keypath(real.fp, *MS, CHANGE, INDEX))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00' + out + b'\x00'

def ms_review_psbt():
    """Three inputs of the wallet (receive 0 and 1, change 0), each with its
    previous transaction, two destinations (one over and one under 100 000
    sats) and change 1/3: for the review screens (flow, pages, fee rate)."""
    spends = [((0, 0), 800000), ((0, 1), 650000), ((1, 0), 120000)]
    sends = [(EXTERNAL, 1500000), (p2wsh(b'seedmate review destination'), 48000)]
    change_amount = 1570000 - 1500000 - 48000 - 2100           # Fee 2 100 sats
    ws_change = multisig_script(2, [co.child(CHANGE, INDEX)[1] for co in cosigners], True)
    ins, maps = b'', b''
    for n, ((ch, ix), amount) in enumerate(spends):
        ws = multisig_script(2, [co.child(ch, ix)[1] for co in cosigners], True)
        spk = p2wsh(ws)
        prev = (struct.pack('<I', 2) + b'\x01' + sha256(b'ms review funding %d' % n) + struct.pack('<I', 1) +
                b'\x00' + struct.pack('<I', 0xffffffff) + b'\x02' +
                struct.pack('<Q', 31337 + n) + varint(len(EXTERNAL)) + EXTERNAL +
                struct.pack('<Q', amount) + varint(34) + spk + struct.pack('<I', 0))
        ins += dsha(prev) + struct.pack('<I', 1) + b'\x00' + struct.pack('<I', 0xfffffffd)
        m = kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', amount) + varint(34) + spk) + kv(b'\x05', ws)
        for co in cosigners:
            m += kv(b'\x06' + co.child(ch, ix)[1], keypath(co.fp, *MS, ch, ix))
        maps += m + b'\x00'
    outs = sends + [(p2wsh(ws_change), change_amount)]
    tx = (struct.pack('<I', 2) + varint(len(spends)) + ins + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    out_maps = b'\x00\x00'
    out_maps += kv(b'\x00', ws_change)
    for co in cosigners:
        out_maps += kv(b'\x02' + co.child(CHANGE, INDEX)[1], keypath(co.fp, *MS, CHANGE, INDEX))
    out_maps += b'\x00'
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + maps + out_maps

open('abandon multisig.psbt', 'wb').write(ms_review_psbt())
open('MSWALLET.PSB', 'wb').write(ms_psbt([A, B, C]))
open('MSATTACK.PSB', 'wb').write(ms_psbt([A, X, C]))

def other_mode_psbt(ms_input):
    """Our key of the other mode as change (audit S3): the coins stay with
    this seed but leave the wallet being signed, so the device must show the
    output as a send "TO YOUR SINGLE SIG" / "TO YOUR MULTISIG", not change"""
    k, c = master_key(seed_a)
    for idx in [84 | H, 0 | H, 0 | H]:
        k, c = ckd_priv(k, c, idx)
    single = lambda ch: ser_pub(point_mul(ckd_priv(*ckd_priv(k, c, ch), 0)[0]))
    p2wpkh = lambda pub: b'\x00\x14' + hash160(pub)
    if ms_input:
        spk_in, amount_in = p2wsh(ws_in), 100000
        inp = kv(b'\x05', ws_in) + b''.join(kv(b'\x06' + co.child(0, 0)[1], keypath(co.fp, *MS, 0, 0))
                                             for co in cosigners)
        spk_ch = p2wpkh(single(1))
        out = kv(b'\x02' + single(1), keypath(A.fp, 84 | H, 0 | H, 0 | H, 1, 0))
    else:
        spk_in, amount_in = p2wpkh(single(0)), 200000
        inp = kv(b'\x06' + single(0), keypath(A.fp, 84 | H, 0 | H, 0 | H, 0, 0))
        ws_change = multisig_script(2, [co.child(CHANGE, INDEX)[1] for co in cosigners], True)
        spk_ch = p2wsh(ws_change)
        out = kv(b'\x01', ws_change) + b''.join(kv(b'\x02' + co.child(CHANGE, INDEX)[1],
                                                    keypath(co.fp, *MS, CHANGE, INDEX)) for co in cosigners)
    sent = amount_in // 2
    change = amount_in - sent - 1000
    prev, txid = funding(spk_in, amount_in, b'other mode')
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + b'\x02' +
          struct.pack('<Q', sent) + varint(len(EXTERNAL)) + EXTERNAL +
          struct.pack('<Q', change) + varint(len(spk_ch)) + spk_ch + struct.pack('<I', 0))
    inp = kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', amount_in) + varint(len(spk_in)) + spk_in) + inp
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00' + out + b'\x00'

open('MSTOSS.PSB', 'wb').write(other_mode_psbt(True))
open('SSTOMS.PSB', 'wb').write(other_mode_psbt(False))
open('MSDESC.TXT', 'w', newline='\n').write(desc_text)
open('MSCOLD.TXT', 'w', newline='\n').write(cold_text)
# Our fingerprint at account 2147483647 (no checksum, which would not match):
# refused with ACCOUNT OVER 255; the account number overflowed the reason text
# before (audit IND-H5)
big_line = next(l for l in desc_text.split('\n') if l.startswith('wsh(') and '<0;1>' in l)
assert big_line.count('[73c5da0a/48h/0h/0h/2h]') == 1
big_line = big_line.replace('[73c5da0a/48h/0h/0h/2h]', '[73c5da0a/48h/0h/2147483647h/2h]').split('#')[0]
open('MSACCBIG.TXT', 'w', newline='\n').write(big_line + '\n')
# A threshold of 10 digits: it wrapped around 2^32 and was read as 2 (audit
# IND-H6); refused now, nothing loaded
thr_line = big_line.replace('[73c5da0a/48h/0h/2147483647h/2h]', '[73c5da0a/48h/0h/0h/2h]').replace(
    'sortedmulti(2,', 'sortedmulti(4294967298,')
assert 'sortedmulti(4294967298,' in thr_line
open('MSTHRBIG.TXT', 'w', newline='\n').write(thr_line + '\n')

# --- UR crypto-output CBOR -----------------------------------------------------------
class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value

def cbor_head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 0x100: return bytes([major << 5 | 24, n])
    if n < 0x10000: return bytes([major << 5 | 25]) + struct.pack('>H', n)
    return bytes([major << 5 | 26]) + struct.pack('>I', n)

def cbor(v):
    if isinstance(v, bool): return b'\xf5' if v else b'\xf4'
    if isinstance(v, int): return cbor_head(0, v)
    if isinstance(v, bytes): return cbor_head(2, len(v)) + v
    if isinstance(v, str): return cbor_head(3, len(v.encode())) + v.encode()
    if isinstance(v, list): return cbor_head(4, len(v)) + b''.join(cbor(x) for x in v)
    if isinstance(v, dict): return cbor_head(5, len(v)) + b''.join(cbor(k) + cbor(v[k]) for k in sorted(v))
    if isinstance(v, Tag): return cbor_head(6, v.tag) + cbor(v.value)
    raise TypeError(v)

def crypto_output(v2=False, children=None):
    # children: the components of the children keypath (CBOR key 7) of every
    # key, or a list of three (one per key); None leaves key 7 out
    t = 40000 if v2 else 0
    keys = []
    for i, (name, co) in enumerate(zip(['A', 'B', 'C'], cosigners)):
        origin = Tag(304 + t, {1: [48, True, 0, True, 0, True, 2, True], 2: int.from_bytes(co.fp, 'big'), 3: 4})
        m = {2: False, 3: co.pub, 4: co.c, 5: Tag(305 + t, {1: 0, 2: 0}), 6: origin,
             8: int.from_bytes(co.parent, 'big'), 9: 'Cosigner ' + name}
        if children is not None:
            comp = children[i] if isinstance(children, tuple) else children
            m[7] = Tag(304 + t, {1: comp})
        keys.append(Tag(303 + t, m))
    return cbor(Tag(401, Tag(407, {1: 2, 2: keys})))

# Children keypaths (BCR-2020-007): a pair is [index, hardened, index, hardened],
# a wildcard [] and its is-hardened (audit 2026-12-20, F-004). Expected: 0 ok,
# 1 refused as a path
PAIR = [[0, False, 1, False], [], False]
RECV = [0, False, [], False]
children_cases = [
    ('pair', PAIR, 0), ('pair with is-hardened', [[0, False, 1, False], False, [], False], 0),
    ('receive only', RECV, 0), ('empty', [], 0),
    ('mixed pair and receive', (PAIR, RECV, PAIR), 1), ('change only', [1, False, [], False], 1),
    ('pair 0;2', [[0, False, 2, False], [], False], 1), ('pair 1;0', [[1, False, 0, False], [], False], 1),
    ('hardened index', [0, True, [], False], 1), ('hardened wildcard', [0, False, [], True], 1),
    ('range', [[0, 5], False], 1), ('no wildcard', [0, False], 1), ('wildcard only', [[], False], 1),
    ('two indexes', [0, False, 1, False, [], False], 1), ('after the wildcard', [0, False, [], False, 1, False], 1),
]

output_cbor = crypto_output()
output_cbor_v2 = crypto_output(True)

# --- C header -----------------------------------------------------------------------
def c_str(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n') + '"'

def arr(data):
    return '{' + ', '.join('0x%02x' % b for b in data) + '}'

with open('descriptor_vectors.h', 'w', newline='\r\n') as f:
    f.write('// Generated by gen_descriptor.py - public test data only\n')
    f.write('#include <stdint.h>\n\n')
    f.write('static const char desc_text[] = %s;\n' % c_str(desc_text))
    f.write('static const char desc_multi[] = %s;\n' % c_str(desc_multi))
    f.write('static const char desc_testnet[] = %s;\n' % c_str(desc_testnet))
    f.write('static const char cold_text[] = %s;\n\n' % c_str(cold_text))
    f.write('// Keys in descriptor order (A, B, C); desc_multi lists C, A, B\n')
    f.write('static const uint8_t vec_fp[3][4] = {%s};\n' % ', '.join(arr(co.fp) for co in cosigners))
    f.write('static const uint8_t vec_chain[3][32] = {%s};\n' % ', '.join(arr(co.c) for co in cosigners))
    f.write('static const uint8_t vec_pub[3][33] = {%s};\n\n' % ', '.join(arr(co.pub) for co in cosigners))
    f.write('#define VEC_CHANGE %d\n#define VEC_INDEX %d\n' % (CHANGE, INDEX))
    f.write('static const uint8_t vec_script_sorted[%d] = %s;\n' % (len(script_sorted), arr(script_sorted)))
    f.write('static const uint8_t vec_script_multi[%d] = %s;\n\n' % (len(script_multi), arr(script_multi)))
    f.write('// The same wallet as UR crypto-output CBOR, v1 and v2 tags\n')
    f.write('static const uint8_t vec_output_cbor[%d] = %s;\n' % (len(output_cbor), arr(output_cbor)))
    f.write('static const uint8_t vec_output_cbor_v2[%d] = %s;\n\n' % (len(output_cbor_v2), arr(output_cbor_v2)))
    f.write('// Children keypaths of every key (CBOR key 7): name, refused as a path, CBOR\n')
    for i, (name, comp, bad) in enumerate(children_cases):
        data = crypto_output(False, comp)
        f.write('static const uint8_t vec_children_%d[%d] = %s;\n' % (i, len(data), arr(data)))
    f.write('static const struct { const char *name; int refused; const uint8_t *cbor; uint32_t len; } vec_children[] = {\n')
    for i, (name, comp, bad) in enumerate(children_cases):
        f.write('    {%s, %d, vec_children_%d, sizeof(vec_children_%d)},\n' % (c_str(name), bad, i, i))
    f.write('};\n\n')
    f.write('typedef struct { const char *text; desc_result_t expected; } desc_neg_t;\n')
    f.write('static const desc_neg_t desc_neg[] = {\n')
    for text, err in neg:
        f.write('    {%s, %s},\n' % (c_str(text), err))
    f.write('};\n')

print('descriptor', desc_sorted)
print('fingerprints', ' '.join(co.fp.hex() for co in cosigners))
