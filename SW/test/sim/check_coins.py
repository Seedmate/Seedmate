# The seed of coins_mixed.txt worked out without the firmware: the tosses of
# the script (LEFT heads 0, RIGHT tails 1) as entropy, the BIP39 checksum, and
# the words of the screenshot turned into their indexes (seedqr.exe, whose
# list test/words checks against the official one).
#   python check_coins.py SCRIPT SCREENSHOT
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
bits = ''.join({'LEFT': '0', 'RIGHT': '1'}[k] for k in re.findall(r'^key (LEFT|RIGHT)', open(sys.argv[1]).read(), re.M))
entropy = int(bits, 2).to_bytes(len(bits) // 8, 'big')
bits += bin(hashlib.sha256(entropy).digest()[0])[2:].zfill(8)[:len(bits) // 32]
want = ''.join('%04d' % int(bits[i:i + 11], 2) for i in range(0, len(bits), 11))
text = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), sys.argv[2]], capture_output=True, text=True).stdout
words = re.findall(r'\b(?:[1-9]|1[0-2]) ?(?:\{\w+\})?([a-z]{3,8})\b', text)
shown = subprocess.run([os.path.join(HERE, 'seedqr.exe')] + words, capture_output=True, text=True).stdout.strip()
if len(bits) != 132 or shown != want:
    sys.exit('check_coins: the screen shows %s (%s), NOT the seed of the tosses (%s)' % (words, shown, want))
print('check_coins: the 12 words are the seed of the %d tosses' % (len(entropy) * 8))
