# The seed of stopwatch.txt worked out without the firmware, as a user does
# with the backup tool page: the values on the screen before the last STOP and
# the words shown. The last value is on no screen (the device leaves it with
# the press), so it is looked for: exactly one of the 65,536 must give the
# words. This also fixes the order of the two bytes of each value.
#   python check_stopwatch.py VALUES.png WORDS.png
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def screen(path):
    out = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), path], capture_output=True, text=True).stdout
    return re.sub(r'\{[^}]*\}', '', out)


digits = ''.join(re.findall(r'^ +\d+, +\d+ ([0-9A-F]{4,})$', screen(sys.argv[1]), re.M))
values = [int(digits[i:i + 4], 16) for i in range(0, len(digits), 4)]
words = re.findall(r'\b(?:[1-9]|1[0-9]|2[0-4]) ?([a-z]{3,8})\b', screen(sys.argv[2]))
shown = subprocess.run([os.path.join(HERE, 'seedqr.exe')] + words, capture_output=True, text=True).stdout.strip()
bits = ''.join(format(int(shown[i:i + 4]), '011b') for i in range(0, len(shown), 4))
size = len(words) * 4 // 3
entropy = int(bits[:size * 8], 2).to_bytes(size, 'big')
data = b'SEEDMATE STOPWATCH' + b''.join(v.to_bytes(2, 'little') for v in values)
last = [v for v in range(65536) if hashlib.sha256(data + v.to_bytes(2, 'little')).digest()[:size] == entropy]
if len(values) != size - 1 or len(last) != 1:
    sys.exit('check_stopwatch: %d values on screen and %d last values give the words, NOT one' % (len(values), len(last)))
print('check_stopwatch: the %d values on screen and %04X as the last one give the %d words' % (len(values), last[0], len(words)))
