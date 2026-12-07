#!/usr/bin/env python3
"""Compares the address QR of a screenshot with an independent derivation.

The address is computed by the Python implementation of test/recovery
(gen_recovery.py: BIP39, BIP32, the four single sig address types, checked
there against the published addresses of the abandon seed), and the QR code
is read by qr_decode.py. Bech32 addresses are shown in upper case in the QR.

Usage: python check_address.py PNG TYPE ACCOUNT INDEX [PASSPHRASE] [--24]
       TYPE is legacy, nested, native or taproot
"""
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
source = open(os.path.join(here, '..', 'recovery', 'gen_recovery.py'), encoding='utf-8').read()
scope = {}
exec(source[:source.index('CASES = [')], scope)     # The functions and their self check, not the vector file

args = [a for a in sys.argv[1:] if a != '--24']
png, rtype, account, index = args[0], ['legacy', 'nested', 'native', 'taproot'].index(args[1]), int(args[2]), int(args[3])
passphrase = args[4] if len(args) > 4 else ''
words = scope['ABANDON24'] if '--24' in sys.argv else scope['ABANDON12']
want = scope['address'](words, passphrase, rtype, False, account, 0, index)
if rtype >= 2:
    want = want.upper()
sys.exit(subprocess.call([sys.executable, os.path.join(here, 'qr_decode.py'), png, want]))
