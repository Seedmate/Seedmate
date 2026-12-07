#!/usr/bin/env python3
"""The codes of a BBQr series for the simulator's scanner ("scan frames").

Written from the spec (github.com/coinkite/BBQr, BBQr.md), as
../bbqr/gen_bbqr.py: "B$" + encoding (H hex, 2 base32, Z raw deflate with a
1 KB window, then base32) + file type (P a PSBT, U a text) + total and index
in two base 36 digits. Every code but the last holds the same number of bytes.

Usage: python bbqr_frames.py FILE ENCODING TYPE MAX_CHARS OUT.txt
"""
import base64
import sys
import zlib

B36 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'


def b36(n):
    return B36[n // 36] + B36[n % 36]


path, enc, ftype, max_chars, out = sys.argv[1:6]
data = open(path, 'rb').read()
if enc == 'Z':
    c = zlib.compressobj(9, zlib.DEFLATED, -10)
    data = c.compress(data) + c.flush()
room = int(max_chars) - 8
per = room // 2 if enc == 'H' else (room // 8) * 5      # base32: whole groups of 8 characters
parts = [data[i:i + per] for i in range(0, len(data), per)] or [b'']
with open(out, 'w', newline='\n') as f:
    for i, p in enumerate(parts):
        text = p.hex().upper() if enc == 'H' else base64.b32encode(p).decode().rstrip('=')
        f.write('B$' + enc + ftype + b36(len(parts)) + b36(i) + text + '\n')
print('bbqr_frames: %s, %d codes' % (out, len(parts)))
