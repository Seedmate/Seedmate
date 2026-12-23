# Requirements (SRS): SR-ENT-010, SR-ENT-011, SR-ENT-013, SR-OBF-003, SR-CRD-003, SR-CRD-004, SR-SSS-006, SR-BAK-011, SR-VLT-009
"""An implementation of the backup formats written only from SPECIFICATION.md (the
"Build your own" tab of the backup tool page), in another language than the page,
run on seedmate_test_vectors.json: it shows the specification is enough to pass
every vector, as a user's own tool must.

    python check_spec.py [folder build-your-own of the page]
"""
import hashlib
import hmac
import json
import os
import sys
import unicodedata
import zlib

folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), '../../../../HTMLbackup/build-your-own')
V = json.load(open(os.path.join(folder, 'seedmate_test_vectors.json'), encoding='utf-8'))
html = open(os.path.join(folder, '../index.html'), encoding='utf-8').read()
WORDS = json.loads(html.split('var WORDS = ', 1)[1].split(';', 1)[0])
assert hashlib.sha256(('\n'.join(WORDS) + '\n').encode()).hexdigest() == \
    '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda'

# 1. BIP39 -------------------------------------------------------------------
def bits_of(b):
    return ''.join(format(x, '08b') for x in b)

def bytes_of(bits):
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))

def to_words(e):
    bits = bits_of(e) + bits_of(hashlib.sha256(e).digest())[:len(e) * 8 // 32]
    return ' '.join(WORDS[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))

def from_words(text):
    w = text.split()
    assert len(w) in (12, 24)
    bits = ''.join(format(WORDS.index(x), '011b') for x in w)
    n = len(w) * 11 * 32 // 33
    e = bytes_of(bits[:n])
    assert bits[n:] == bits_of(hashlib.sha256(e).digest())[:n // 32], 'checksum'
    return e

# 2. Shamir over GF(2^8), 0x11B ------------------------------------------------
def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r

def ginv(a):
    return next(x for x in range(1, 256) if gmul(a, x) == 1)

def split(secret, k, n, coeffs):
    shares = []
    for x in range(1, n + 1):
        y = bytearray()
        for i, s in enumerate(secret):
            v, p = s, 1
            for c in coeffs:
                p = gmul(p, x)
                v ^= gmul(c[i], p)
            y.append(v)
        shares.append(bytes(y))
    return shares

def merge(shares):
    out = bytearray(len(shares[0][1]))
    for i in range(len(out)):
        s = 0
        for j, (xj, yj) in enumerate(shares):
            t = yj[i]
            for m, (xm, _) in enumerate(shares):
                if m != j:
                    t = gmul(t, gmul(xm, ginv(xj ^ xm)))
            s ^= t
        out[i] = s
    return bytes(out)

# 3. Obfuscation ----------------------------------------------------------------
def obfuscate(e, method, item):
    b = bits_of(e)
    L = len(b)
    if method in ('shift_left', 'shift_right'):
        n = item['bits'] % L
        if method == 'shift_right':
            n = (L - n) % L
        r = ''.join(b[(i + n) % L] for i in range(L))
    elif method == 'not':
        r = ''.join('1' if c == '0' else '0' for c in b)
    elif method in ('add', 'sub'):
        v = item['value'] if method == 'add' else -item['value']
        g = L // 11
        r = ''.join(format((int(b[i * 11:i * 11 + 11], 2) + v) % 2048, '011b') for i in range(g)) + b[g * 11:]
    elif method == 'word_xor':
        w = item['word_index']
        r = ''.join(str(int(b[i]) ^ ((w >> (10 - i % 11)) & 1)) for i in range(L))
    elif method == 'byte_swap':
        x = bytearray(e)
        for i in range(0, len(x) - 1, 2):
            x[i], x[i + 1] = x[i + 1], x[i]
        return bytes(x)
    return bytes_of(r)

UNDO = {'shift_left': 'shift_right', 'shift_right': 'shift_left', 'add': 'sub', 'sub': 'add'}

# 5. Cards ------------------------------------------------------------------------
RANKS, SUITS = 'A23456789TJQK', 'CDHS'

def card(name):
    return SUITS.index(name[1]) * 13 + RANKS.index(name[0])

def card_bits(c):
    return format(c, '05b') if c < 32 else format(c - 32, '04b') if c < 48 else format(c - 48, '02b')

def cards_encode(e):
    b, L = bits_of(e), len(e) * 8
    paths = [(0, (0,) * 52, (), 0, 0)]          # offset, usage, sequence, highest, score
    while any(p[0] != L for p in paths):
        new = []
        def insert(p):
            if len(new) < 8 or p[4] < new[-1][4]:
                pos = len(new)
                while pos > 0 and p[4] < new[pos - 1][4]:
                    pos -= 1
                new.insert(pos, p)
                del new[8:]
        for p in paths:
            off, usage, seq, hi, _ = p
            if off == L:
                insert(p)
                continue
            rem = L - off
            for ln in (5, 4, 2):
                if rem >= ln and rem - ln not in (1, 3):
                    v = int(b[off:off + ln], 2)
                    c = v if ln == 5 else 32 + v if ln == 4 else 48 + v
                    u = list(usage)
                    u[c] += 1
                    h = max(hi, u[c])
                    insert((off + ln, tuple(u), seq + (c,), h, h * 256 + len(seq) + 1))
        paths = new
    return paths[0][2], paths[0][3]

def take(bits, words):
    L = 128 if words == 12 else 256
    assert len(bits) >= L
    return bytes_of(bits[:L])

DICE = {'1': '01', '2': '10', '3': '11', '4': '0', '5': '1', '6': '00'}

# 7. Words, 8. Stopwatch, 9. TRIPLE MNEMONIC ----------------------------------------
def picked(text):
    bits = ''.join(format(WORDS.index(x), '011b') for x in text.split())
    return bytes_of(bits[:128 if len(text.split()) == 12 else 256])

def stopwatch(values, n):
    return hashlib.sha256(b'SEEDMATE STOPWATCH' + b''.join(int(v, 16).to_bytes(2, 'little') for v in values)).digest()[:n]

def triple(e):
    b = bits_of(e)
    b = b[:128] + bits_of(hashlib.sha256(e[:16]).digest())[:4] + b[132:]
    while True:
        c = bits_of(hashlib.sha256(bytes_of(b)).digest())[:8]
        s = bytes_of(b[132:] + c[:4])
        if bits_of(hashlib.sha256(s).digest())[:4] == c[4:]:
            return bytes_of(b), bytes_of(b[:128]), s
        b = b[:132] + format((int(b[132:], 2) + 1) % (1 << 124), '0124b')

# 10. Encrypted seed. AES-256-GCM and CTR are standard: the pure Python ones of ../kef and ../vault
def reference(path, until):
    ns = {}
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), path), encoding='utf-8').read()
    exec(src[:src.index(until)], ns)
    return ns
REF = reference('../kef/gen_kef.py', '# --- Krux vectors')
VREF = reference('../vault/gen_vault.py', 'def c_array(')
B43 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:'

def from_b43(t):
    v = 0
    for c in t:
        v = v * 43 + B43.index(c)
    return bytes(len(t) - len(t.lstrip('0'))) + v.to_bytes((v.bit_length() + 7) // 8, 'big')

def kef(text, key):
    b = from_b43(text)
    n = b[0]
    id_, version, it, iv, body = b[1:1 + n], b[1 + n], int.from_bytes(b[2 + n:5 + n], 'big'), b[5 + n:17 + n], b[17 + n:]
    it = it * 10000 if it <= 10000 else it
    k = hashlib.pbkdf2_hmac('sha256', key.encode(), id_, it, 32)
    if version == 20:
        e, tag = REF['gcm'](k, iv, body[:-4], decrypt=True)
        ok = tag[:4] == body[-4:]
    else:
        p = REF['ctr'](k, iv, body)
        e, ok = p[:-4], hashlib.sha256(p[:-4]).digest()[:4] == p[-4:]
    return id_.decode(), version, it, e if ok else None

# 11. Seed slots
def share_id(b):
    x = b & 15
    return x if 1 <= x <= 9 and b >> 4 == 15 - x else None

def slot(s):
    if s[:12] == b'SEEDMATE KEF' and s[12] == 1:
        return True, share_id(s[15]), s[16:16 + int.from_bytes(s[13:15], 'big')].decode()
    if s[64] != (1 + sum(s[:32])) % 256 or s[65] > 1:
        return None
    n = 16 + 16 * s[65]
    if any(s[i] for i in range(n, 512) if i not in (64, 65, 66, 67)):
        return None
    return False, share_id(s[67]), bytes(x ^ s[66] for x in s[:n])

# 12. Vault
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def h512(k, d):
    return hmac.new(k, d, hashlib.sha512).digest()

def vault_key(words, passphrase):
    nf = lambda t: unicodedata.normalize('NFKD', t).encode()
    i = h512(b'Bitcoin seed', hashlib.pbkdf2_hmac('sha512', nf(words), b'mnemonic' + nf(passphrase), 2048))
    k, c = i[:32], i[32:]
    for step in (83696968, 128169, 32, 8377):
        i = h512(c, b'\0' + k + (step + 2 ** 31).to_bytes(4, 'big'))
        k, c = ((int.from_bytes(i[:32], 'big') + int.from_bytes(k, 'big')) % ORDER).to_bytes(32, 'big'), i[32:]
    return h512(b'bip-entropy-from-k', k)[:32]

def record(card, key, n):
    s = card[n]
    if s[:3] != b'VR\x01' or int.from_bytes(s[4:8], 'big') != n:
        return None
    # GCM encryption is its own inverse but for the tag, checked by sealing again
    p = VREF['aesgcm_encrypt'](key, s[8:20], s[20:496], s[:8])[:476]
    return (s[3], p) if VREF['aesgcm_encrypt'](key, s[8:20], p, s[:8]) == s[20:] else None

B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def b58check(b):
    b += hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4]
    v, t = int.from_bytes(b, 'big'), ''
    while v:
        v, r = divmod(v, 58)
        t = B58[r] + t
    return t

def bip380(s):
    inp = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
    gen = [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]
    symbols, groups = [], []
    for ch in s:
        v = inp.index(ch)
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    c = 1
    for v in symbols + [0] * 8:
        top = c >> 35
        c = (c & 0x7ffffffff) << 5 ^ v
        for i in range(5):
            c ^= gen[i] if (top >> i) & 1 else 0
    c ^= 1
    return ''.join('qpzry9x8gf2tvdw0s3jn54khce6mua7l'[(c >> (5 * (7 - i))) & 31] for i in range(8))

def descriptor(w):
    per = 96 if w[0] == 2 else 86
    m, n, flags = w[1], w[2], w[3]
    assert len(w) == 4 + per * n
    keys = []
    for i in range(n):
        k = w[4 + per * i:4 + per * (i + 1)]
        path = [int.from_bytes(k[5 + 4 * j:9 + 4 * j], 'big') for j in range(k[4])]
        known = k[87:96] if per == 96 and k[86] else bytes([k[4]]) + bytes(4) + (path[-1] if path else 0).to_bytes(4, 'big')
        xpub = b58check(bytes.fromhex('043587cf' if flags & 8 else '0488b21e') + known + k[21:53] + k[53:86])
        keys.append('[' + k[:4].hex() + ''.join('/%d%s' % (p % 2 ** 31, 'h' if p >> 31 else '') for p in path) + ']' + xpub + '/<0;1>/*')
    t = '%s(%d,%s)' % ('sortedmulti' if flags & 1 else 'multi', m, ','.join(keys))
    t = 'sh(wsh(%s))' % t if flags & 4 else 'wsh(%s)' % t
    return t + '#' + bip380(t)

def header_ok(h):
    return h[:9] == b'SMVAULT\0\x01' and zlib.crc32(h[:508]) == int.from_bytes(h[508:], 'big')

def vault(card, key):
    head = card[501] if header_ok(card[501]) else card[500]
    assert header_ok(head)
    names = {1: 'NOTE', 2: 'LOGIN', 3: 'PASSPHRASE', 4: 'CREDIT CARD', 16: 'MULTISIG DESCRIPTOR'}
    found = []
    for n in range(502, 2047):
        if not head[32 + (n - 502) // 8] >> ((n - 502) % 8) & 1:
            continue
        r = record(card, key, n)
        if r is None or r[0] == 0x22:
            continue
        body = lambda p: p[24:24 + int.from_bytes(p[22:24], 'big')]
        p = r[1]
        b = body(p)
        if p[0] == 16:
            more = body(record(card, key, int.from_bytes(b[:2], 'big'))[1]) if r[0] == 0x12 else b''
            text = descriptor(b[2:] + more)
        else:
            text = b.decode('ascii')
        found.append((names[p[0]], p[2:2 + p[1]].decode(), text))
    return sorted(found)

# ------------------------------------------------------------------------------
fails = checks = 0
def eq(got, want, what):
    global fails, checks
    checks += 1
    if got != want:
        fails += 1
        print('FAIL', what, '\n  got ', got, '\n  want', want)

for v in V['bip39']:
    eq(to_words(bytes.fromhex(v['entropy'])), v['mnemonic'], 'bip39')
    eq(from_words(v['mnemonic']).hex(), v['entropy'], 'bip39 back')
for v in V['coins']:
    eq(to_words(bytes_of(v['tosses'])), v['mnemonic'], 'coins')
for v in V['dice']:
    eq(to_words(take(''.join(DICE[f] for f in v['rolls']), v['words'])), v['mnemonic'], 'dice')
for v in V['dice_hash']:
    t = v['rolls'].replace('6', '0') if v['mode'] == '0-5' else v['rolls']
    eq(to_words(hashlib.sha256(t.encode()).digest()[:16 if v['words'] == 12 else 32]), v['mnemonic'], 'dice hash')
for v in V['poker_cards']:
    eq(to_words(take(''.join(card_bits(card(c)) for c in v['cards'].split()), v['words'])), v['mnemonic'], 'poker')
for v in V['word_pick']:
    eq(to_words(picked(v['picked'])), v['mnemonic'], 'word pick')
for v in V['stopwatch']:
    values = v['values'].split()
    n = 16 if v['words'] == 12 else 32
    eq(len(values), n, 'values')
    eq(to_words(stopwatch(values, n)), v['mnemonic'], 'stopwatch')
    want = from_words(v['mnemonic'])
    eq([x for x in range(65536) if stopwatch(values[:-1] + ['%04X' % x], n) == want], [int(values[-1], 16)], 'last value')
for v in V['triple']:
    eq([to_words(x) for x in triple(picked(v['start']))], [v['all'], v['first'], v['second']], 'triple')
    eq(v['first'] + ' ' + v['second'], v['all'], 'the halves of the triple')
for v in V['obfuscation']:
    e = from_words(v['mnemonic'])
    r = obfuscate(e, v['method'], v)
    eq(to_words(r), v['result'], 'obfuscation ' + v['method'])
    eq(to_words(obfuscate(r, UNDO.get(v['method'], v['method']), v)), v['mnemonic'], 'undo ' + v['method'])
    if v['method'] == 'word_xor':
        eq(WORDS[v['word_index']], v['word'], 'word of the XOR')
for v in V['xor']:
    es = [from_words(m) for m in v['inputs']]
    eq(to_words(bytes(a for a in [__import__('functools').reduce(lambda x, y: x ^ y, t) for t in zip(*es)])), v['result'], 'xor')
for v in V['shamir']:
    secret = from_words(v['secret'])
    coeffs = [bytes.fromhex(c) for c in v['coefficients_hex']]
    shares = split(secret, v['k'], v['n'], coeffs)
    eq([to_words(s) for s in shares], [s['mnemonic'] for s in v['shares']], 'Shamir split %d of %d' % (v['k'], v['n']))
    given = [(s['id'], from_words(s['mnemonic'])) for s in v['shares']]
    for start in range(v['n'] - v['k'] + 1):
        eq(to_words(merge(given[start:start + v['k']])), v['secret'], 'Shamir merge')
    eq(to_words(merge(given[-v['k']:][::-1])), v['secret'], 'Shamir merge, shares in another order')
for v in V['cards']:
    e = from_words(v['mnemonic'])
    seq, decks = cards_encode(e)
    eq(' '.join(RANKS[c % 13] + SUITS[c // 13] for c in seq), v['cards'], 'card order')
    eq(decks, v['decks'], 'decks')
    eq(to_words(bytes_of(''.join(card_bits(card(c)) for c in v['cards'].split()))), v['mnemonic'], 'cards back')

for v in V['kef']:
    id_, version, it, e = kef(v['text'], v['key'])
    eq([id_, version, it, e and to_words(e)], [v['id'], v['version'], v['iterations'], v['mnemonic']], 'encrypted seed')
    eq(kef(v['text'], v['key'] + 'x')[3], None, 'encrypted seed, wrong key')
sd = V['sd_card']
card = [bytes.fromhex(sd['sectors'].get(str(n), '')).ljust(512, b'\0') for n in range(2048)]
want = {v['slot']: v for v in sd['seed_slots']}
eq([n + 1 for n in range(500) if slot(card[n])], sorted(want), 'seed slots found')
for n, v in want.items():
    encrypted, share, data = slot(card[n - 1])
    eq([encrypted, share], [v['encrypted'], v['share_id']], 'slot %d' % n)
    eq(to_words(kef(data, v['key'])[3] if encrypted else data), v['mnemonic'], 'seed of slot %d' % n)
for p in sorted({v['passphrase'] for v in sd['vault_entries']}):
    eq(vault(card, vault_key(sd['vault_mnemonic'], p)),
       sorted((v['type'], v['title'], v['text']) for v in sd['vault_entries'] if v['passphrase'] == p), 'vault, passphrase %r' % p)
eq(vault(card, vault_key(sd['vault_mnemonic'], 'other')), [], 'vault, another passphrase')
strip = lambda t: __import__('re').sub('[xt]pub[0-9A-Za-z]+', '', t.split('#')[0])
for v in V['old_descriptors']:
    eq(strip(descriptor(bytes.fromhex(v['wallet_hex']))), strip(v['descriptor']), 'descriptor, format 1')

print('%d checks, %d failed (implementation from the specification)' % (checks, fails))
sys.exit(1 if fails else 0)
