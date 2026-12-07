#!/usr/bin/env python3
"""Joins the animated UR QR of simulator screenshots and compares the message.

The simulator shows a signed PSBT (UR:CRYPTO-PSBT) or a wallet descriptor
(UR:CRYPTO-OUTPUT) as an animated QR; the script takes a screenshot of each
frame. This reads every frame with qr_decode.py, decodes the parts (minimal
Bytewords with their CRC32, the CBOR of a part: sequence number, part count,
message length, checksum, fragment), joins the fragments and checks the
checksum of the whole message, then compares it with a byte array of a C
header: for a PSBT, the bytes inside the CBOR byte string; for a descriptor,
the same CBOR items (the encoder of the reference also writes three optional
fields the device leaves out, with the values they have by default: "not a
private key", "bitcoin mainnet" and the depth of the key path).

The two letters of each byte come from the table of ../../src/bytewords.c
(the standard Bytewords list: data, not code).

Usage: python ur_read.py TYPE HEADER ARRAY FRAME.png...
       TYPE is CRYPTO-PSBT or CRYPTO-OUTPUT
"""
import os
import re
import sys
import zlib

import qr_decode

ur_type, header, name = sys.argv[1:4]
here = os.path.dirname(os.path.abspath(__file__))
table = open(os.path.join(here, '..', '..', 'src', 'bytewords.c'), encoding='utf-8').read()
table = table[table.index('bytewords_minimal[256][2]'):]
pairs = re.findall(r"\{'([A-Z])','([A-Z])'\}", table)[:256]
BYTE_OF = {a + b: i for i, (a, b) in enumerate(pairs)}


def cbor_uint(data, pos):
    """A CBOR unsigned integer or the length of a byte string: (major type, value, next position)."""
    major, info = data[pos] >> 5, data[pos] & 31
    if info < 24:
        return major, info, pos + 1
    size = {24: 1, 25: 2, 26: 4}[info]
    return major, int.from_bytes(data[pos + 1:pos + 1 + size], 'big'), pos + 1 + size


fragments, count, message_len, checksum = {}, None, None, None
for path in sys.argv[4:]:
    text = qr_decode.decode(qr_decode.modules_of(qr_decode.read_png(path)))[2].decode('ascii').upper()
    prefix = 'UR:%s/' % ur_type
    if not text.startswith(prefix):
        sys.exit('ur_read: %s is not a %s part: %s' % (path, ur_type, text[:30]))
    seq_text, _, words = text[len(prefix):].partition('/')
    if not words:                               # A single part: no "seq-count/" field
        sys.exit('ur_read: single part UR not handled')
    data = bytes(BYTE_OF[words[i:i + 2]] for i in range(0, len(words), 2))
    body, crc = data[:-4], int.from_bytes(data[-4:], 'big')
    if zlib.crc32(body) != crc:
        sys.exit('ur_read: bad CRC32 in the part of %s' % path)
    if body[0] != 0x85:
        sys.exit('ur_read: the part of %s is not a CBOR array of 5' % path)
    pos, fields = 1, []
    for _ in range(4):
        _, value, pos = cbor_uint(body, pos)
        fields.append(value)
    _, length, pos = cbor_uint(body, pos)
    seq, part_count, total, check = fields
    if seq_text != '%d-%d' % (seq, part_count):
        sys.exit('ur_read: %s says %s but its CBOR says %d-%d' % (path, seq_text, seq, part_count))
    if count is None:
        count, message_len, checksum = part_count, total, check
    elif (count, message_len, checksum) != (part_count, total, check):
        sys.exit('ur_read: %s belongs to another message' % path)
    if seq <= count:                            # A pure part; mixed ones are not needed here
        fragments[seq] = body[pos:pos + length]

missing = [i for i in range(1, (count or 0) + 1) if i not in fragments]
if count is None or missing:
    sys.exit('ur_read: parts missing: %s' % missing)
message = b''.join(fragments[i] for i in range(1, count + 1))[:message_len]
if zlib.crc32(message) != checksum:
    sys.exit('ur_read: the joined message does not have the checksum of its parts')
if ur_type == 'CRYPTO-PSBT':                    # The message is a CBOR byte string holding the PSBT
    major, length, pos = cbor_uint(message, 0)
    if major != 2 or pos + length != len(message):
        sys.exit('ur_read: the message is not one CBOR byte string')
    message = message[pos:]

source = open(header, encoding='utf-8').read()
m = re.search(r'\b%s\[\d*\]\s*=\s*\{([^}]*)\}' % re.escape(name), source)
if m is None:
    sys.exit('ur_read: no array %s in %s' % (name, header))
want = bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', m.group(1)))
def cbor(data, pos=0):
    """A CBOR item as Python values: (value, next position). Tags as ('tag', number, item)."""
    major, info = data[pos] >> 5, data[pos] & 31
    if major == 7:
        return {20: False, 21: True}[info], pos + 1
    _, value, pos = cbor_uint(data, pos)
    if major == 0:
        return value, pos
    if major in (2, 3):
        return bytes(data[pos:pos + value]), pos + value
    if major == 4:
        items = []
        for _ in range(value):
            item, pos = cbor(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        pairs = {}
        for _ in range(value):
            key, pos = cbor(data, pos)
            pairs[key], pos = cbor(data, pos)
        return pairs, pos
    item, pos = cbor(data, pos)
    return ('tag', value, item), pos


def plain(item):
    """Without the optional fields that say the default: is-private false and
    use-info mainnet of a key (tag 303), the depth of a key path (tag 304)."""
    if isinstance(item, tuple):
        _, number, inner = item
        inner = plain(inner)
        if number == 303:
            inner = {k: v for k, v in inner.items() if not (k == 2 and v is False) and
                     not (k == 5 and v == ('tag', 305, {1: 0, 2: 0}))}
        if number == 304:
            inner = {k: v for k, v in inner.items() if k != 3}
        return ('tag', number, inner)
    if isinstance(item, list):
        return [plain(v) for v in item]
    if isinstance(item, dict):
        return {k: plain(v) for k, v in item.items()}
    return item


if ur_type == 'CRYPTO-OUTPUT':
    if plain(cbor(message)[0]) != plain(cbor(want)[0]):
        sys.exit('ur_read: the descriptor of the QR DIFFERS from %s' % name)
    print('ur_read: the animated QR, %d parts, holds the descriptor of %s' % (count, name))
    sys.exit(0)
if message != want:
    sys.exit('ur_read: the %s of the QR (%d bytes) DIFFERS from %s (%d bytes)' % (ur_type, len(message), name, len(want)))
print('ur_read: the animated QR, %d parts, is %s, %d bytes' % (count, name, len(message)))
