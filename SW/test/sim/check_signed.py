#!/usr/bin/env python3
"""Compares a file with a byte array of a C header.

The simulator signs a PSBT and saves it to the card image; fat_card takes the
file out, and this checks it is byte for byte the PSBT an independent signer
made (the arrays of test/psbt/*_vectors.h, written by the Python generators).

Usage: python check_signed.py FILE HEADER ARRAY_NAME
"""
import re
import sys

path, header, name = sys.argv[1:4]
text = open(header, encoding='utf-8').read()
m = re.search(r'\b%s\[\d*\]\s*=\s*\{([^}]*)\}' % re.escape(name), text)
if m is None:
    sys.exit('check_signed: no array %s in %s' % (name, header))
want = bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', m.group(1)))
got = open(path, 'rb').read()
if got != want:
    sys.exit('check_signed: %s (%d bytes) DIFFERS from %s (%d bytes)' % (path, len(got), name, len(want)))
print('check_signed: %s is %s, %d bytes' % (path, name, len(got)))
