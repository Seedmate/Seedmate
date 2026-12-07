#!/usr/bin/env python3
"""Compares a signed PSBT file with the byte arrays of a C header.

The simulator signs a PSBT and saves it to the card image; fat_card takes the
file out, and this checks it against what an independent signer made (the
arrays of test/psbt/*_vectors.h, written by the Python generators).

  python check_signed.py FILE HEADER SIGNED
      FILE is byte for byte the array SIGNED.

  python check_signed.py FILE HEADER UNSIGNED SIGNED
      For a vector signed in one input only while the device signs them all
      (the multisig one): the signature record the vector adds to UNSIGNED is
      in FILE, at the same place, and FILE is longer than SIGNED only by the
      other signatures.
"""
import re
import sys


def array(text, name, header):
    m = re.search(r'\b%s\[\d*\]\s*=\s*\{([^}]*)\}' % re.escape(name), text)
    if m is None:
        sys.exit('check_signed: no array %s in %s' % (name, header))
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', m.group(1)))


path, header = sys.argv[1:3]
text = open(header, encoding='utf-8').read()
got = open(path, 'rb').read()
if len(sys.argv) == 4:
    want = array(text, sys.argv[3], header)
    if got != want:
        sys.exit('check_signed: %s (%d bytes) DIFFERS from %s (%d bytes)' % (path, len(got), sys.argv[3], len(want)))
    print('check_signed: %s is %s, %d bytes' % (path, sys.argv[3], len(got)))
else:
    unsigned, signed = array(text, sys.argv[3], header), array(text, sys.argv[4], header)
    start = 0
    while unsigned[start] == signed[start]:
        start += 1
    record = signed[start:start + len(signed) - len(unsigned)]
    # The record ends where the unsigned bytes go on: move it back over bytes
    # that are the same on both sides of the insertion
    while signed[:start] + signed[start + len(record):] != unsigned:
        start -= 1
        record = signed[start:start + len(record)]
        if start < 0:
            sys.exit('check_signed: %s is not %s plus one record' % (sys.argv[4], sys.argv[3]))
    if got[:start + len(record)] != signed[:start + len(record)]:
        sys.exit('check_signed: %s does NOT hold the signature of %s' % (path, sys.argv[4]))
    if len(got) <= len(signed):
        sys.exit('check_signed: %s has no more signatures than %s' % (path, sys.argv[4]))
    print('check_signed: %s holds the %d byte signature record of %s, %d bytes' %
          (path, len(record), sys.argv[4], len(got)))
