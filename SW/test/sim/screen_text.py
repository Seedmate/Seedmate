#!/usr/bin/env python3
"""Reads the text of simulator screenshots, for looking at many screens at once.

Every size 1 character the firmware draws is a 5x7 (some 5x8) glyph of the
font in src/TFT.c in one colour on another. This finds those glyphs at any
position of the 160x128 screen, joins them into lines and prints each line
with its y, x and colour. Text of size 2, bitmaps and QR codes are not read
(a QR code gives a few stray characters).

Usage: python screen_text.py IMAGE.png...
"""
import os
import re
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from qr_decode import read_png  # noqa: E402


def font():
    src = open(os.path.join(here, '..', '..', 'src', 'TFT.c'), encoding='latin-1').read()
    glyphs = {}
    for name, first in (('Font', 32), ('Font2', ord('S'))):
        body = src[src.index('const char %s[] = {' % name):]
        body = body[:body.index('};')]
        values = [int(v, 16) for v in re.findall(r'0x([0-9A-Fa-f]{2})', body)]
        for i in range(len(values) // 5):
            glyphs[chr(first + i)] = tuple(values[i * 5:i * 5 + 5])
    return glyphs


GLYPHS = font()
BY_PATTERN = {}
for ch, cols in GLYPHS.items():
    if ch != ' ' and ord(ch) < 127:
        BY_PATTERN.setdefault(tuple(c & 0x7F for c in cols), []).append(ch)

NAMES = [((255, 255, 255), 'WHITE'), ((255, 0, 0), 'RED'), ((0, 255, 0), 'GREEN'), ((255, 255, 0), 'YELLOW'),
         ((0, 255, 255), 'CYAN'), ((255, 165, 0), 'ORANGE'), ((198, 195, 198), 'LGREY'), ((132, 130, 132), 'DGREY'),
         ((0, 0, 0), 'BLACK'), ((0, 0, 255), 'BLUE'), ((66, 65, 66), 'DDGREY')]


def colour(rgb):
    return min(NAMES, key=lambda n: sum((a - b) ** 2 for a, b in zip(n[0], rgb)))[1]


def read(path):
    px = read_png(path)
    height, width = len(px), len(px[0])
    hits = []
    for y in range(height - 6):
        for x in range(width - 4):
            block = [px[y + j][x:x + 5] for j in range(7)]
            kinds = set(p for row in block for p in row)
            if len(kinds) != 2:
                continue
            for ink in kinds:
                cols = tuple(sum(1 << j for j in range(7) if block[j][i] == ink) for i in range(5))
                for ch in BY_PATTERN.get(cols, ()):
                    tail = GLYPHS[ch]
                    if y + 7 < height and any(((tail[i] >> 7) & 1) != (px[y + 7][x + i] == ink) for i in range(5)) \
                            and any(t & 0x80 for t in tail):
                        continue
                    back = (kinds - {ink}).pop()
                    hits.append((y, x, ch, ink, back))
    lines = []
    while hits:
        count = {}
        for h in hits:
            count[h[0]] = count.get(h[0], 0) + (3 if h[2].isalnum() else 1)
        y = max(count, key=lambda k: (count[k], -k))
        row = sorted(h for h in hits if h[0] == y)
        hits = [h for h in hits if abs(h[0] - y) >= 7]
        chosen, last = [], -6
        for h in row:
            if h[1] >= last + 5:
                chosen.append(h)
                last = h[1]
            elif h[2].isalnum() and not chosen[-1][2].isalnum():
                chosen[-1] = h                  # "[" is "D" one pixel to the left: the letter wins
                last = h[1]
        if (len(chosen) >= 2 or (chosen and chosen[0][2].isalnum())) and not all(h[2] in 'L_|-' for h in chosen):
            lines.append((y, chosen))
    out = []
    for y, row in sorted(lines):
        text, prev, ink = '', None, None
        for h in row:
            if prev is not None:
                gap = (h[1] - prev) // 6 - 1
                text += ' ' * min(max(gap, 0), 3) if gap < 4 else '   |   '
            if h[3] != ink:
                ink = h[3]
                text += '{%s%s}' % (colour(ink), '' if colour(h[4]) == 'BLACK' else '/' + colour(h[4]))
            text += h[2]
            prev = h[1]
        out.append('  %3d,%3d %s' % (y, row[0][1], text))
    return out


for name in sys.argv[1:]:
    print('== %s' % os.path.basename(name))
    print('\n'.join(read(name)))
