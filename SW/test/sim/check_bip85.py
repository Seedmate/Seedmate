# Requirements (SRS): SR-B85-001
"""Reads the child words of a BIP85 screenshot (screen_text.py) and checks
that they are the entropy given, worked out in Python here from the abandon
seed: m/83696968'/39'/0'/WORDS'/INDEX', HMAC-SHA512 "bip-entropy-from-k".
The word indexes come from seedqr.exe (the list test/words checks by hash).

  python check_bip85.py SCREENSHOT WORDS INDEX
"""
import hashlib
import hmac
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, '..', 'recovery', 'gen_recovery.py'), encoding='utf-8').read()
R = {}
exec(src[:src.index('CASES = [')], R)
H = 0x80000000
shot, count, index = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
k = R['derive'](R['bip39_seed'](R['ABANDON12'], ''), [83696968 | H, 39 | H, H, count | H, index | H])
k = k[0] if isinstance(k, tuple) else k
want = hmac.new(b'bip-entropy-from-k', k.to_bytes(32, 'big'), hashlib.sha512).digest()[:count * 4 // 3]
text = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), shot], capture_output=True, text=True).stdout
words = [m[1] for m in re.finditer(r'\b\d+ ?(?:\{\w+\})?([a-z]{3,8})\b', text)]
digits = subprocess.run([os.path.join(HERE, 'seedqr.exe')] + words, capture_output=True, text=True).stdout.strip()
bits = ''.join('{:011b}'.format(int(digits[i:i + 4])) for i in range(0, len(digits), 4))
got = int(bits[:count * 32 // 3], 2).to_bytes(len(want), 'big') if len(words) == count else b''
ok = got == want
print('check_bip85: %s %s entropy %s (%s)' % (shot, 'gives the' if ok else 'does NOT give the', want.hex(), ' '.join(words)))
sys.exit(not ok)
