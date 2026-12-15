# Requirements (SRS): SR-QR-004
"""UR encoder written from the specification (BCR-2020-005 and 2020-012, and the
test vectors of the reference library bc-ur), not from the firmware: pure
parts, and the mixed parts of its fountain code for ever. Run by itself it
checks itself against those vectors.
"""
import hashlib
import os
import re
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
table = open(os.path.join(HERE, '..', '..', 'src', 'bytewords.c'), encoding='utf-8').read()
pairs = re.findall(r"\{\s*'(\w)'\s*,\s*'(\w)'\s*\}|\"(\w\w)\"", table[table.index('bytewords_minimal[256][2]'):])
MIN = [(a + b or c).upper() for a, b, c in pairs][:256]
assert len(MIN) == 256
M64 = (1 << 64) - 1


def words(data):
    data += zlib.crc32(data).to_bytes(4, 'big')
    return ''.join(MIN[b] for b in data)


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    size = 1 if n < 256 else 2 if n < 65536 else 4
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26}[size]]) + n.to_bytes(size, 'big')


class Xoshiro:
    """Xoshiro256**, its state the SHA-256 of the seed"""

    def __init__(self, seed):
        d = hashlib.sha256(seed).digest()
        self.s = [int.from_bytes(d[i:i + 8], 'big') for i in range(0, 32, 8)]

    def next(self):
        s = self.s
        rotl = lambda x, k: (x << k | x >> (64 - k)) & M64
        r = rotl(s[1] * 5 & M64, 7) * 9 & M64
        t = s[1] << 17 & M64
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = rotl(s[3], 45)
        return r

    def double(self):
        return self.next() / 2.0 ** 64

    def integer(self, low, high):
        return int(self.double() * (high - low + 1)) + low


def alias(weights):
    """The random sampler of bc-ur (Vose's alias method)"""
    n, total = len(weights), sum(weights)
    p = [w * n / total for w in weights]
    small = [i for i in range(n - 1, -1, -1) if p[i] < 1]
    large = [i for i in range(n - 1, -1, -1) if p[i] >= 1]
    probs, other = [0.0] * n, [0] * n
    while small and large:
        a, g = small.pop(), large.pop()
        probs[a], other[a] = p[a], g
        p[g] += p[a] - 1
        (small if p[g] < 1 else large).append(g)
    for i in large + small:
        probs[i] = 1.0
    return probs, other


def fragments(seq, count, checksum):
    """The fragments XORed in part seq (from 0)"""
    if seq <= count:
        return [seq - 1]
    rng = Xoshiro(seq.to_bytes(4, 'big') + checksum.to_bytes(4, 'big'))
    probs, other = alias([1 / (i + 1) for i in range(count)])
    r1, r2 = rng.double(), rng.double()
    i = int(len(probs) * r1)
    degree = (i if r2 < probs[i] else other[i]) + 1
    left, picked = list(range(count)), []
    while left:                                     # The whole shuffle, then its first ones
        picked.append(left.pop(rng.integer(0, len(left) - 1)))
    return picked[:degree]


class Encoder:
    def __init__(self, kind, cbor, size):
        """size: bytes of each fragment, the last one padded with zeros"""
        self.kind, self.cbor, self.size = kind, cbor, size
        self.count = -(-len(cbor) // size)
        self.crc = zlib.crc32(cbor)
        self.frags = [cbor[i * size:(i + 1) * size].ljust(size, b'\0') for i in range(self.count)]

    def part(self, seq):
        data = 0
        for i in fragments(seq, self.count, self.crc):
            data ^= int.from_bytes(self.frags[i], 'big')
        body = (head(4, 5) + head(0, seq) + head(0, self.count) + head(0, len(self.cbor)) + head(0, self.crc) +
                head(2, self.size) + data.to_bytes(self.size, 'big'))
        return 'UR:%s/%d-%d/%s' % (self.kind, seq, self.count, words(body))


if __name__ == '__main__':
    # Vectors of the tests of bc-ur: the generator seeded with "Wolf", and the fragments chosen
    # for the parts 1 to 30 of a message of 1,024 bytes of it cut in 11
    r = Xoshiro(b'Wolf')
    assert [r.next() % 100 for _ in range(20)] == [42, 81, 85, 8, 82, 84, 76, 73, 70, 88, 2, 74, 40, 48, 77, 54, 88, 7, 5, 88]
    r = Xoshiro(b'Wolf')
    message = bytes(r.integer(0, 255) for _ in range(1024))
    want = [[0], [1], [2], [3], [4], [5], [6], [7], [8], [9], [10], [9], [2, 5, 6, 8, 9, 10], [8], [1, 5], [1], [0, 2, 4, 5, 8, 10],
            [5], [2], [2], [0, 1, 3, 4, 5, 7, 9, 10], [0, 1, 2, 3, 5, 6, 8, 9, 10], [0, 2, 4, 5, 7, 8, 9, 10], [3, 5], [4], [0, 1,
            2, 3, 4, 5, 6, 7, 8, 9, 10], [0, 1, 3, 4, 5, 6, 7, 9, 10], [6], [5, 6], [7]]
    got = [sorted(fragments(seq, 11, zlib.crc32(message))) for seq in range(1, 31)]
    for seq, (g, w) in enumerate(zip(got, want), 1):
        if g != w:
            print('part', seq, g, 'not', w)
    assert got == want
    # And the 20 whole parts of its test of the encoder (256 bytes, parts of 29), by their SHA-256
    r = Xoshiro(b'Wolf')
    e = Encoder('BYTES', head(2, 256) + bytes(r.integer(0, 255) for _ in range(256)), 29)
    assert hashlib.sha256('\n'.join(e.part(i).lower() for i in range(1, 21)).encode()).hexdigest() == \
        '1eb8eeae7c7d075afceb5000c91b62107279b099a63dc0723e724f3c3a063b8a'
    print('ur_lib: the vectors of bc-ur are right')
