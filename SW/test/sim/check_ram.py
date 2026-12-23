"""Looks for secrets in the variables of the firmware (what the "ram" command
of a script wrote).

  python check_ram.py FILE.bin "WORDS" "PASSPHRASE" [found | clean] [--text TEXT]...

Works out in Python, from the words and the passphrase, what must not stay
after UNLOAD SEED: the entropy (also as a seed slot or an obfuscation would
leave it, XORed with one byte), the words as text, as their indexes and as a
SeedQR, the BIP39 seed, every private key and chain code of the paths the
device uses, the vault key, the passphrase and any TEXT given (a password, an
nsec, one word), each also reversed and as the 29 bit numbers of the curve code. A run
of 8 bytes of any of them is a find, told with the variable it is in.
"found" fails when there is none (is the search working?), "clean" when there
is one; the wallet's public data (extended keys, fingerprint) are told apart.
"""
import hashlib
import hmac
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
scope = {'__name__': 'gen'}
source = open(os.path.join(HERE, '..', 'recovery', 'gen_recovery.py')).read()
exec(source[:source.index("ABANDON12 =")], scope)
N = scope['N']
pub33 = scope['pub33']
RUN = 8


def ckd(k, c, i):
    data = (b'\x00' + k if i >> 31 else pub33(int.from_bytes(k, 'big'))) + i.to_bytes(4, 'big')
    h = hmac.new(c, data, hashlib.sha512).digest()
    return ((int.from_bytes(h[:32], 'big') + int.from_bytes(k, 'big')) % N).to_bytes(32, 'big'), h[32:]


def secrets(words, passphrase):
    listed = subprocess.run([os.path.join(HERE, 'seedqr.exe')] + words.split(), capture_output=True, text=True).stdout.strip()
    idx = [int(listed[i:i + 4]) for i in range(0, len(listed), 4)]
    bits = ''.join(format(i, '011b') for i in idx)
    n = len(bits) * 32 // 33
    entropy = int(bits[:n], 2).to_bytes(n // 8, 'big')
    out = {'words': words.encode(), 'SeedQR': listed.encode(), 'indexes': b''.join(i.to_bytes(2, 'little') for i in idx)}
    if len(set(entropy)) > 4:               # The abandon seed is all zeros: nothing to look for
        out['entropy'] = entropy
        for x in range(1, 256):
            out['entropy ^ %02X' % x] = bytes(b ^ x for b in entropy)
    if passphrase:
        out['passphrase'] = passphrase.encode()
    for label, pw in {'': passphrase, ' (no passphrase)': ''}.items():
        mnemonic = words.encode()
        seed = hashlib.pbkdf2_hmac('sha512', mnemonic, b'mnemonic' + pw.encode(), 2048)
        out['BIP39 seed' + label] = seed
        key = hashlib.sha512(mnemonic).digest() if len(mnemonic) > 128 else mnemonic
        key = key.ljust(128, b'\0')
        out['HMAC ipad' + label] = bytes(b ^ 0x36 for b in key)[:len(mnemonic)]
        out['HMAC opad' + label] = bytes(b ^ 0x5C for b in key)[:len(mnemonic)]
        h = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
        H = 1 << 31
        paths = [[84 + H, H, H, c, i] for c in (0, 1) for i in (0, 1, 2)] + [[p + H, H, H, 0, 0] for p in (44, 49, 86)]
        paths += [[48 + H, H, H, s + H, 0, 0] for s in (1, 2)] + [[44 + H, 1237 + H, H, 0, 0]]
        paths += [[83696968 + H, 128169 + H, 32 + H, 8377 + H], [83696968 + H, 707764 + H, 21 + H, H],
                  [83696968 + H, 39 + H, H, 12 + H, H], [83696968 + H, 39 + H, H, 24 + H, H]]
        for path in paths:
            k, c = h[:32], h[32:]
            name = 'm'
            out['key %s%s' % (name, label)], out['chain %s%s' % (name, label)] = k, c
            for i in path:
                k, c = ckd(k, c, i)
                name += '/%d%s' % (i & (H - 1), "'" if i >> 31 else '')
                out['key %s%s' % (name, label)] = k
                if i >> 31:
                    out['chain %s%s' % (name, label)] = c
            if path[0] == 83696968 + H:
                e = hmac.new(b'bip-entropy-from-k', k, hashlib.sha512).digest()
                out['BIP85 %s%s' % (name, label)] = e
    for name in [n for n in out if n.startswith('key')]:
        v = int.from_bytes(out[name], 'big')
        out[name + ' (limbs)'] = b''.join((v >> 29 * i & (2 ** 29 - 1)).to_bytes(4, 'little') for i in range(9))
    for name in [n for n in out if not n.endswith('(limbs)') and not n.startswith('entropy ^')]:
        if len(out[name]) >= RUN:
            out[name + ' (reversed)'] = out[name][::-1]
    return out


def symbols():
    sim = set(re.findall(r'\b[bBdD] (\S+)', subprocess.run(['nm', os.path.join(HERE, 'sim.o')], capture_output=True, text=True).stdout))
    table, base, end = [], 0, 0
    for line in subprocess.run(['nm', '-n', os.path.join(HERE, 'seedmate_sim.exe')], capture_output=True, text=True).stdout.split('\n'):
        p = line.split()
        if len(p) == 3 and p[2] == '__data_start__':
            base = int(p[0], 16)
        if len(p) == 3 and p[2] == '__bss_end__':
            end = int(p[0], 16)
        if len(p) == 3 and p[1] in 'bBdD':
            table.append((int(p[0], 16), p[2]))
    return base, table, sim, end


def look(data, wanted):
    """Every find as (offset, length, name)."""
    grams = {}
    for name, v in wanted.items():
        for i in range(len(v) - RUN + 1):
            g = v[i:i + RUN]
            if len(set(g)) > 3:             # Not a run of the same byte or two
                grams.setdefault(g, name)
    found, i = [], 0
    while i <= len(data) - RUN:
        name = grams.get(data[i:i + RUN])
        if name:
            j = i
            while grams.get(data[j:j + RUN]):
                j += 1
            found.append((i, j - i + RUN - 1, name))
            i = j
        else:
            i += 1
    return found


if __name__ == '__main__':
    args, extra = [], []
    a = sys.argv[1:]
    while a:
        x = a.pop(0)
        if x == '--text':
            extra.append(a.pop(0))
        else:
            args.append(x)
    wanted = secrets(args[1], args[2])
    for t in extra:
        wanted['text ' + t] = t.encode()
    base, table, sim, end = symbols()
    finds = []
    data = open(args[0], 'rb').read()
    short = [(m.start(), len(t), 'text ' + t) for t in extra if len(t) < RUN for m in re.finditer(re.escape(t.encode()), data)]
    for at, n, name in look(data, wanted) + short:
        if n == RUN and name == 'words' and data[at:at + n] == b'abandon ':
            continue                        # The name of a test file ("abandon taproot.psbt"), not the seed: one word alone
        if at >= end - base:
            finds.append('a variable of main() or of a function running: %d bytes of %s' % (n, name))
            continue
        where = [(x, s) for x, s in table if x <= base + at][-1]
        if where[1] in sim and where[1] != '_splim':
            continue                        # The simulator's own (the script, the card, the scanner)
        finds.append('%s+%d: %d bytes of %s' % (where[1], base + at - where[0], n, name))
    for f in finds:
        print('   ', f)
    expect = args[3] if len(args) > 3 else ''
    bad = (expect == 'clean' and finds) or (expect == 'found' and not finds)
    print('check_ram: %s: %d finds%s' % (args[0], len(finds), ', NOT what was expected (%s)' % expect if bad else ''))
    sys.exit(bool(bad))
