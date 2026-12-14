# The words of a screenshot of a 12 word seed against the SeedQR digits of the seed
# it must be, worked out in Python (seedqr.exe turns the words into digits; its
# list is the one test/words checks against the official one).
#   python check_words.py SCREENSHOT DIGITS            or DIGITS^DIGITS: their XOR, with its checksum
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def entropy(digits):
    return int(''.join(format(int(digits[i:i + 4]), '011b') for i in range(0, 48, 4))[:128], 2)


value = 0
for d in sys.argv[2].split('^'):
    value ^= entropy(d)
data = value.to_bytes(16, 'big')
bits = format(value, '0128b') + format(hashlib.sha256(data).digest()[0] >> 4, '04b')
want = ''.join('%04d' % int(bits[i:i + 11], 2) for i in range(0, 132, 11))
text = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), sys.argv[1]], capture_output=True, text=True).stdout
words = re.findall(r'\b(?:[1-9]|1[0-2]) ?(?:\{\w+\})?([a-z]{3,8})\b', text)
shown = subprocess.run([os.path.join(HERE, 'seedqr.exe')] + words, capture_output=True, text=True).stdout.strip()
if shown != want:
    sys.exit('check_words: %s shows %s (%s), NOT %s' % (sys.argv[1], words, shown, want))
print('check_words: %s shows the seed %s' % (sys.argv[1], want))
