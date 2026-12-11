#!/usr/bin/env python3
"""Reads the QR code of a simulator screenshot and compares its content.

An independent decoder written from the QR code standard (ISO/IEC 18004),
not from the firmware's encoder: it finds the code in the PNG, reads the
format information, removes the mask, takes the data codewords out of their
interleaved blocks and parses the numeric, alphanumeric and byte segments.
The screenshot has exact pixels, so no error correction is applied; a wrong
module shows as a wrong content. Versions 1 to 11, the ones the device draws.

Usage: python qr_decode.py IMAGE.png                 print the content
       python qr_decode.py IMAGE.png TEXT            compare with TEXT
       python qr_decode.py IMAGE.png --hex BYTES     compare with bytes
"""
import struct
import sys
import zlib

ALIGNMENT = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
             7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50], 11: [6, 30, 54]}
ECC_PER_BLOCK = {'L': [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20], 'M': [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30],
                 'Q': [13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28], 'H': [17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24]}
BLOCKS = {'L': [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4], 'M': [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5],
          'Q': [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8], 'H': [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11]}
LEVEL = {1: 'L', 0: 'M', 3: 'Q', 2: 'H'}
ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
MASKS = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
         lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
         lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
         lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]


def read_png(path):
    """Rows of (r, g, b) of an 8 bit RGB PNG without filters (as the simulator writes them)."""
    data = open(path, 'rb').read()
    pos, idat, width, height = 8, b'', 0, 0
    while pos < len(data):
        length, kind = struct.unpack('>I4s', data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if kind == b'IHDR':
            width, height = struct.unpack('>II', body[:8])
        elif kind == b'IDAT':
            idat += body
        pos += 12 + length
    raw = zlib.decompress(idat)
    row = 1 + 3 * width
    return [[tuple(raw[y * row + 1 + 3 * x:y * row + 4 + 3 * x]) for x in range(width)] for y in range(height)]


def modules_of(pixels):
    """The module matrix: True for a dark module. The code is found by its three
    finders, whatever else is drawn on the screen (a frame counter, icons)."""
    dark = [[max(p) < 64 for p in line] for line in pixels]
    height, width = len(dark), len(dark[0])

    def found(x0, y0, size):
        half = size // 2

        def module(r, c):
            y, x = y0 + r * size + half, x0 + c * size + half
            return y < height and x < width and dark[y][x]

        def finder(r0, c0):                     # Dark, but for the ring one module inside the edge
            return all(module(r0 + r, c0 + c) == (max(abs(r - 3), abs(c - 3)) != 2)
                       for r in range(7) for c in range(7))

        if not finder(0, 0):
            return None
        for count in range(21, 62, 4):
            if finder(0, count - 7) and finder(count - 7, 0):
                return [[module(r, c) for c in range(count)] for r in range(count)]
        return None

    # A finder starts at a run of dark pixels seven modules long
    for y0 in range(height):
        x = 0
        while x < width:
            if dark[y0][x] and (x == 0 or not dark[y0][x - 1]):
                run = 0
                while x + run < width and dark[y0][x + run]:
                    run += 1
                if run % 7 == 0 and (y0 == 0 or not dark[y0 - 1][x]):
                    m = found(x, y0, run // 7)
                    if m is not None:
                        return m
                x += run
            else:
                x += 1
    sys.exit('qr_decode: no QR code found')


def decode(m):
    n = len(m)
    version = (n - 17) // 4
    # Format information next to the top left finder (x, y as column, row)
    bits = [m[i][8] for i in range(6)] + [m[7][8], m[8][8], m[8][7]] + [m[8][14 - i] for i in range(9, 15)]
    value = sum(1 << i for i, b in enumerate(bits) if b) ^ 0x5412
    level, mask = LEVEL[value >> 13], MASKS[(value >> 10) & 7]

    function = [[False] * n for _ in range(n)]

    def mark(x, y, w, h):
        for yy in range(max(y, 0), min(y + h, n)):
            for xx in range(max(x, 0), min(x + w, n)):
                function[yy][xx] = True

    mark(0, 0, 9, 9)                            # Finders with their separators and the format bits
    mark(n - 8, 0, 8, 9)
    mark(0, n - 8, 9, 8)
    mark(6, 0, 1, n)                            # Timing
    mark(0, 6, n, 1)
    centers = ALIGNMENT[version]
    for cy in centers:
        for cx in centers:
            if not ((cx == 6 and cy == 6) or (cx == 6 and cy == n - 7) or (cx == n - 7 and cy == 6)):
                mark(cx - 2, cy - 2, 5, 5)
    if version >= 7:                            # Version information
        mark(n - 11, 0, 3, 6)
        mark(0, n - 11, 6, 3)

    stream = []                                 # The zigzag from the bottom right corner
    right = n - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(n):
            for j in range(2):
                x = right - j
                y = n - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not function[y][x]:
                    stream.append(m[y][x] != mask(x, y))
        right -= 2

    raw = (16 * version + 128) * version + 64
    if version >= 2:
        aligns = version // 7 + 2
        raw -= (25 * aligns - 10) * aligns - 55
    if version >= 7:
        raw -= 36
    total = raw // 8
    words = [sum(stream[i * 8 + b] << (7 - b) for b in range(8)) for i in range(total)]
    blocks, ecc = BLOCKS[level][version - 1], ECC_PER_BLOCK[level][version - 1]
    short_len, short_count = total // blocks, blocks - total % blocks
    parts = [[] for _ in range(blocks)]
    at = 0
    for i in range(short_len + 1):
        for j in range(blocks):
            if i != short_len - ecc or j >= short_count:
                parts[j].append(words[at])
                at += 1
    data = b''.join(bytes(p[:len(p) - ecc]) for p in parts)

    bitstring = ''.join('{:08b}'.format(b) for b in data)
    pos, out = 0, b''

    def take(count):
        nonlocal pos
        v = int(bitstring[pos:pos + count], 2)
        pos += count
        return v

    while pos + 4 <= len(bitstring):
        mode = take(4)
        if mode == 0:
            break
        if mode == 1:                           # Numeric
            left = take(10 if version <= 9 else 12)
            while left >= 3:
                out += b'%03d' % take(10)
                left -= 3
            if left == 2:
                out += b'%02d' % take(7)
            elif left == 1:
                out += b'%d' % take(4)
        elif mode == 2:                         # Alphanumeric
            left = take(9 if version <= 9 else 11)
            while left >= 2:
                v = take(11)
                out += (ALNUM[v // 45] + ALNUM[v % 45]).encode()
                left -= 2
            if left:
                out += ALNUM[take(6)].encode()
        elif mode == 4:                         # Bytes
            for _ in range(take(8 if version <= 9 else 16)):
                out += bytes([take(8)])
        else:
            sys.exit('qr_decode: mode %d not supported' % mode)
    return version, level, out


if __name__ == '__main__':
    version, level, content = decode(modules_of(read_png(sys.argv[1])))
    shown = content.hex() if any(b < 0x20 or b > 0x7E for b in content) else content.decode()
    if len(sys.argv) == 2:
        print('qr_decode: version %d, level %s: %s' % (version, level, shown))
    else:
        want = (bytes.fromhex(sys.argv[3]) if sys.argv[2] == '--hex' else
                open(sys.argv[3], 'rb').read() if sys.argv[2] == '--file' else sys.argv[2].encode())
        if content != want:
            sys.exit('qr_decode: %s holds %s, NOT what was expected' % (sys.argv[1], shown))
        print('qr_decode: %s is version %d, level %s, %d bytes as expected' % (sys.argv[1], version, level, len(content)))
