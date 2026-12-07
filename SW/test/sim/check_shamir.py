#!/usr/bin/env python3
"""Joins Shamir shares saved in SD seed slots, without the firmware.

The simulator splits a seed and saves two shares to slots of a card image.
This decodes the slots (the XOR byte and checksum of the seed slot format),
interpolates them at zero over GF(256) with the AES polynomial (x^8 + x^4 +
x^3 + x + 1), each share at the x of its ID, and compares the secret.

Usage: python check_shamir.py IMAGE SECRET_HEX SLOT:ID SLOT:ID ...
"""
import sys

image, want = sys.argv[1], bytes.fromhex(sys.argv[2])
card = open(image, 'rb').read()


def mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def inverse(a):
    return next(x for x in range(1, 256) if mul(a, x) == 1)


def slot_entropy(n):
    s = card[(n - 1) * 512:n * 512]             # Slot n is sector n - 1
    if (1 + sum(s[:32])) & 0xFF != s[64] or s[65] > 1:
        sys.exit('check_shamir: slot %d holds no seed' % n)
    return bytes(b ^ s[66] for b in s[:16 + 16 * s[65]])


shares = []
for item in sys.argv[3:]:
    slot, share_id = (int(v) for v in item.split(':'))
    shares.append((share_id, slot_entropy(slot)))
secret = bytearray(len(shares[0][1]))
for x, y in shares:
    weight = 1                                  # Lagrange basis at zero
    for other, _ in shares:
        if other != x:
            weight = mul(weight, mul(other, inverse(other ^ x)))
    for i, b in enumerate(y):
        secret[i] ^= mul(b, weight)
if bytes(secret) != want:
    sys.exit('check_shamir: the shares give %s, NOT %s' % (bytes(secret).hex(), want.hex()))
print('check_shamir: %d shares join to the secret %s' % (len(shares), want.hex()))
