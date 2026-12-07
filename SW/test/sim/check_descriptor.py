#!/usr/bin/env python3
"""Compares a descriptor file the device exported with the one it imported.

EXPORT DESCRIPTOR writes the wallet back as the descriptor line it came from,
checksum included: the file taken out of the card image must be the line of
the file that was imported (comments and line ends apart).

Usage: python check_descriptor.py EXPORTED.txt IMPORTED.txt
"""
import sys


def line_of(path):
    lines = [l.strip() for l in open(path, encoding='ascii').read().splitlines()]
    lines = [l for l in lines if l and not l.startswith('#')]
    if len(lines) != 1:
        sys.exit('check_descriptor: %s does not hold one descriptor line' % path)
    return lines[0]


got, want = line_of(sys.argv[1]), line_of(sys.argv[2])
if got != want:
    sys.exit('check_descriptor: %s DIFFERS from %s' % (sys.argv[1], sys.argv[2]))
print('check_descriptor: %s is the descriptor of %s, checksum %s' % (sys.argv[1], sys.argv[2], got.rpartition('#')[2]))
