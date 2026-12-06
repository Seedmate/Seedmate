#!/usr/bin/env python3
"""Reference vectors for SEED RECOVERY (../../src/recovery.c).

An independent implementation (hashlib PBKDF2, pure Python secp256k1, BIP32,
bech32 / bech32m, Base58Check, BIP86 tweak) of the addresses a seed gives,
checked here against the published first addresses of the test seed
"abandon x11 about" (BIP44, BIP49, BIP84, BIP86), then written to
recovery_vectors.h for test_recovery.c: mnemonics typed with an error, the
address to recover them with, and what the search must find.

The seeds are public test seeds only (the abandon seeds and mnemonics of the
BIP39 test vectors), never a real wallet.

Usage: python gen_recovery.py
"""
import hashlib
import hmac
import os

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
H = 0x80000000
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (m * m - a[0] - b[0]) % P
    return (x, (m * (a[0] - x) - a[1]) % P)


def point_mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = point_add(r, pt)
        pt = point_add(pt, pt)
        k >>= 1
    return r


def pub33(k):
    x, y = point_mul(k)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')


def sha256(b):
    return hashlib.sha256(b).digest()


def hash160(b):
    return hashlib.new('ripemd160', sha256(b)).digest()


def bip39_seed(mnemonic, passphrase=''):
    return hashlib.pbkdf2_hmac('sha512', mnemonic.encode(), ('mnemonic' + passphrase).encode(), 2048)


def derive(seed, path):
    I = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
    k, c = int.from_bytes(I[:32], 'big'), I[32:]
    for i in path:
        data = (b'\x00' + k.to_bytes(32, 'big') if i & H else pub33(k)) + i.to_bytes(4, 'big')
        I = hmac.new(c, data, hashlib.sha512).digest()
        k, c = (int.from_bytes(I[:32], 'big') + k) % N, I[32:]
    return k


def b58check(payload):
    data = payload + sha256(sha256(payload))[:4]
    n = int.from_bytes(data, 'big')
    s = ''
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return '1' * (len(data) - len(data.lstrip(b'\x00'))) + s


def bech32_polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def segwit_address(hrp, ver, prog):
    data = [ver]
    acc = bits = 0
    for b in prog:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    const = 1 if ver == 0 else 0x2bc830a3
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = bech32_polymod(hrp_exp + data + [0] * 6) ^ const
    return hrp + '1' + ''.join(BECH[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def tagged(tag, data):
    t = sha256(tag.encode())
    return sha256(t + t + data)


def taproot_key(k):
    x, y = point_mul(k)
    if y & 1:
        y = P - y
    t = int.from_bytes(tagged('TapTweak', x.to_bytes(32, 'big')), 'big')
    q = point_add((x, y), point_mul(t))
    return q[0].to_bytes(32, 'big')


PURPOSE = [44, 49, 84, 86]          # REC_P2PKH, REC_P2SH_P2WPKH, REC_P2WPKH, REC_P2TR


def address(mnemonic, passphrase, rtype, testnet, account, chain, index):
    k = derive(bip39_seed(mnemonic, passphrase), [PURPOSE[rtype] | H, (1 if testnet else 0) | H, account | H, chain, index])
    pub = pub33(k)
    if rtype == 0:
        return b58check(bytes([0x6F if testnet else 0x00]) + hash160(pub))
    if rtype == 1:
        return b58check(bytes([0xC4 if testnet else 0x05]) + hash160(b'\x00\x14' + hash160(pub)))
    hrp = 'tb' if testnet else 'bc'
    if rtype == 2:
        return segwit_address(hrp, 0, hash160(pub))
    return segwit_address(hrp, 1, taproot_key(k))


ABANDON12 = 'abandon ' * 11 + 'about'
ABANDON24 = 'abandon ' * 23 + 'art'
LEGAL = 'legal winner thank year wave sausage worth useful legal winner thank yellow'
LETTER = 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'
ZOO = 'zoo ' * 11 + 'wrong'

# The published first receive address of the abandon seed for each purpose
PUBLISHED = [
    (0, '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA'),
    (1, '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf'),
    (2, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'),
    (3, 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'),
]
for rtype, want in PUBLISHED:
    got = address(ABANDON12, '', rtype, False, 0, 0, 0)
    assert got == want, (rtype, got, want)


def replace(m, pos, word):
    w = m.split()
    w[pos] = word
    return ' '.join(w)


def swap(m, a, b):
    w = m.split()
    w[a], w[b] = w[b], w[a]
    return ' '.join(w)


# typed, correct, passphrase, type, testnet, account, chain (-1: receive 0..19
# not known), index of the address, the address index given to the search,
# expected phase (REC_TYPED 0, SWAP 1, SIMILAR 2, ANY 3, -1 not found), pos1, pos2
CASES = [
    # Word 3 typed "zoo": no word of its first letter fits, so the ANY phase
    (replace(ABANDON12, 2, 'zoo'), ABANDON12, '', 2, False, 0, 0, 0, 0, 3, 2, 0),
    # Words 1 and 4 swapped, nested segwit, receive 5 given
    (swap(LEGAL, 0, 3), LEGAL, '', 1, False, 0, 0, 5, 5, 1, 0, 3),
    # Word 12 "above" for "about" (same first letter), legacy, index not known: receive 3
    (replace(ABANDON12, 11, 'above'), ABANDON12, '', 0, False, 0, -1, 3, 0, 2, 11, 0),
    # 24 words, word 24 "zoo" for "art", taproot account 1, change 2
    (replace(ABANDON24, 23, 'zoo'), ABANDON24, '', 3, False, 1, 1, 2, 2, 3, 23, 0),
    # Testnet with a passphrase, word 7 "actor" for "acoustic"
    (replace(LETTER, 6, 'actor'), LETTER, 'SEEDMATE TEST', 2, True, 0, 0, 1, 1, 2, 6, 0),
    # The words were right, the index was not known: receive 7
    (ZOO, ZOO, '', 2, False, 0, -1, 7, 0, 0, 0, 0),
    # 24 words, words 2 and 24 swapped, nested segwit testnet, change 0
    (swap(ABANDON24, 1, 23), ABANDON24, '', 1, True, 0, 1, 0, 0, 1, 1, 23),
    # Two wrong words: not found, every candidate tried
    (replace(replace(ABANDON12, 0, 'zoo'), 5, 'zoo'), ABANDON12, '', 2, False, 0, 0, 0, 0, -1, 0, 0),
    # The right words with the wrong passphrase: not found
    (LEGAL, LEGAL, 'WRONG', 2, False, 0, 0, 0, 0, -1, 0, 0),
    # The cases of the device tests TOOL-08 to TOOL-10 (firmware_validation.html)
    (replace(ABANDON12, 0, 'absent'), ABANDON12, '', 2, False, 0, 0, 4, 4, 2, 0, 0),
    (swap(ABANDON12, 1, 11), ABANDON12, '', 1, False, 0, -1, 0, 0, 1, 1, 11),
    (replace(ABANDON24, 0, 'zoo'), ABANDON24, '', 3, False, 0, 0, 0, 0, 3, 0, 0),
    (replace(ABANDON12, 0, 'absent'), ABANDON12, 'SEEDMATE TEST', 2, True, 0, 0, 0, 0, 2, 0, 0),
]

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'recovery_vectors.h')
with open(out, 'w', newline='\n') as f:
    f.write('// Generated by gen_recovery.py. Do not edit.\n')
    f.write('typedef struct {\n    const char *typed, *correct, *passphrase, *address;\n'
            '    int type, testnet, account, chain, index, given_index, kind, pos1, pos2;\n} rec_case_t;\n\n')
    f.write('static const rec_case_t rec_cases[] = {\n')
    for (typed, correct, pp, rtype, tn, acc, chain, index, given, kind, p1, p2) in CASES:
        # The address of the correct seed (with no passphrase for the WRONG one)
        addr = address(correct, '' if pp == 'WRONG' else pp, rtype, tn, acc, 0 if chain < 0 else chain, index)
        f.write('    {"%s", "%s", "%s", "%s", %d, %d, %d, %d, %d, %d, %d, %d, %d},\n' %
                (typed, correct, pp, addr, rtype, int(tn), acc, chain, index, given, kind, p1, p2))
    f.write('};\n\n')
    # Addresses for the parser: the four types of the abandon seed and testnet
    f.write('static const char *const rec_addr[8] = {\n')
    for tn in (False, True):
        for rtype in range(4):
            f.write('    "%s",\n' % address(ABANDON12, '', rtype, tn, 0, 0, 0))
    f.write('};\n\n')
    # A P2WSH (multisig) and a segwit v2 address: refused
    f.write('static const char rec_p2wsh[] = "%s";\n' % segwit_address('bc', 0, sha256(b'multisig')))
    f.write('static const char rec_v2[] = "%s";\n' % segwit_address('bc', 2, sha256(b'future')))
    # A Base58Check address of another version (0x30, Litecoin)
    f.write('static const char rec_other_b58[] = "%s";\n' % b58check(b'\x30' + hash160(b'other')))
print('ok', out)
