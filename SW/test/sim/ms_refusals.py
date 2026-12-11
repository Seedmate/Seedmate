# The descriptor files of ms_refusals.txt, made from the test wallet MSDESC.TXT
# of ../psbt (gen_descriptor.py) with one thing wrong in each, and a PSBT with
# the previous transaction of its input taken out, for warnings.txt.
#   python ms_refusals.py OUT_FOLDER
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PSBT = os.path.join(HERE, '..', 'psbt')
out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def line_of(name):
    return [x for x in open(os.path.join(PSBT, name)).read().split('\n') if x.startswith('wsh(')][0].strip()


def save(name, text):
    with open(os.path.join(out, name), 'w', newline='\n') as f:
        f.write(text + '\n')


good = line_of('MSDESC.TXT')
bare = good.split('#')[0]
tpub = re.search(r'tpub\w+', line_of('MSTDESC.TXT').split('73c5da0a')[0] + line_of('MSTDESC.TXT').split(',')[2]).group(0)
keys = re.findall(r'xpub\w+', bare)
save('A-NOTOURS.TXT', bare.replace('73c5da0a', '73c5da0b'))         # No key with our fingerprint
nested = [x for x in open(os.path.join(PSBT, 'MSNDESC.TXT')).read().split('\n') if x.startswith('sh(')][0]
save('B-NOMATCH.TXT', bare.replace(keys[0], re.search(r'xpub\w+', nested).group(0)))   # Our fingerprint, another key
last = good[-1]
save('C-CHECKSUM.TXT', good[:-1] + ('q' if last != 'q' else 'p'))   # Checksum of another text
save('D-MIXED.TXT', bare.replace(keys[2], tpub))                    # A testnet key among mainnet ones


def varint(b, p):
    n = b[p]
    if n < 0xFD:
        return n, p + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(b[p + 1:p + 1 + size], 'little'), p + 1 + size


# NON_WITNESS_UTXO (type 0x00) out of the first input: the second map
b = open(os.path.join(PSBT, 'malicious', 'OWN-three_warnings.psbt'), 'rb').read()
p, new, part = 5, b[:5], 0
while p < len(b):
    start = p
    n, p = varint(b, p)
    if n == 0:
        new += b'\x00'
        part += 1
        continue
    key = b[p:p + n]
    p += n
    n, p = varint(b, p)
    p += n
    if not (part == 1 and key == b'\x00'):
        new += b[start:p]
with open(os.path.join(out, 'four warnings.psbt'), 'wb') as f:
    f.write(new)
