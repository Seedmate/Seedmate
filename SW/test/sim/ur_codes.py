# Requirements (SRS): SR-QR-004, SR-SIG-001, SR-MS-001
"""The codes of ur_scan.txt, desc_ur.txt and ur_fallback.txt for the simulator's scanner, with
an encoder written from the UR specification (BCR-2020-005, BCR-2020-012):
a PSBT and a descriptor as one single part UR, and series that must be refused
by name while the scan goes on.

  python ur_codes.py OUT_FOLDER
"""
import base64
import os
import re
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
PSBT = os.path.join(HERE, '..', 'psbt')
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
table = open(os.path.join(HERE, '..', '..', 'src', 'bytewords.c'), encoding='utf-8').read()
pairs = re.findall(r"\{\s*'(\w)'\s*,\s*'(\w)'\s*\}|\"(\w\w)\"", table[table.index('bytewords_minimal[256][2]'):])
MIN = [(a + b or c).upper() for a, b, c in pairs][:256]
assert len(MIN) == 256


def words(data):
    data += zlib.crc32(data).to_bytes(4, 'big')
    return ''.join(MIN[b] for b in data)


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    size = 1 if n < 256 else 2 if n < 65536 else 4
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26}[size]]) + n.to_bytes(size, 'big')


def parts(kind, cbor, count, checksum=None, total=None):
    """The pure parts of a message in 'count' fragments of the same length"""
    size = (len(cbor) + count - 1) // count
    crc = zlib.crc32(cbor) if checksum is None else checksum
    lines = []
    for i in range(count):
        frag = cbor[i * size:(i + 1) * size].ljust(size, b'\0')
        body = head(4, 5) + head(0, i + 1) + head(0, total or count) + head(0, len(cbor)) + head(0, crc) + head(2, size) + frag
        lines.append('UR:%s/%d-%d/%s' % (kind, i + 1, total or count, words(body)))
    return lines


def save(name, lines):
    open(os.path.join(out, name + '.txt'), 'w', newline='\n').write('\n'.join(lines) + '\n')


raw = open(os.path.join(PSBT, 'abandon high r.psbt'), 'rb').read()
psbt = head(2, len(raw)) + raw
other = open(os.path.join(PSBT, 'abandon taproot.psbt'), 'rb').read()
other = head(2, len(other)) + other
vectors = open(os.path.join(PSBT, 'ms_nested_vectors.h')).read()
desc = bytes(int(x, 16) for x in re.search(r'msn_output_cbor\[\d+\] = \{([^}]*)\}', vectors)[1].split(','))
bbqr = 'B$2P0200' + base64.b32encode(raw[:100]).decode().rstrip('=')

single = 'UR:CRYPTO-PSBT/' + words(psbt)
bad = single[:100] + ('AD' if single[100:102] != 'AD' else 'AE') + single[102:]
save('psbt_single', [single])
save('psbt_single_bad', [bad])
save('desc_single', ['UR:CRYPTO-OUTPUT/' + words(desc)])
save('desc_single_bad', ['UR:CRYPTO-OUTPUT/' + words(desc)[:-2] + 'AD'])
save('desc_parts', parts('CRYPTO-OUTPUT', desc, 4))
series, second = parts('CRYPTO-PSBT', psbt, 4), parts('CRYPTO-PSBT', other, 4)
save('dense', parts('CRYPTO-PSBT', psbt, 1))                                # A fragment of 367 bytes, over the 250
save('many', parts('CRYPTO-PSBT', psbt, 4, total=60))                       # 60 parts, over the 35
save('checksum', parts('CRYPTO-PSBT', psbt, 4, checksum=0x12345678))        # The parts join, the message is another
save('then_bbqr', [series[0], bbqr])
save('then_ur', [bbqr, series[0]])
save('then_other', [series[0], second[1]])
save('then_single', [series[0], single])
