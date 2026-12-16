"""Signature hashes over scripts of 253 bytes or more, and amounts over 2^32 sats.

Found by the mutation tests of 2026-12-15: no vector had a script long enough
for the three byte length prefix (0xFD) in a signature hash, nor an amount
whose high 32 bits are not zero, so a wrong length prefix or a lost high word
passed every bench. The signature hashes here come from the independent
Python of sign_abandon.py (BIP143), gen_legacy.py (legacy) and gen_taproot.py
(BIP341), taken from those files by name without running them (they write
their output files when run).

Writes long_script_vectors.h for test_sign.c and test_psbt.c: a PSBT whose
unsigned tx has two inputs and two outputs, one of them a non-standard script
of 300 bytes; both inputs have a WITNESS_UTXO, the first with an amount over
2^32 sats; and the signature hashes of input 0 with a script code of 260 bytes
(segwit v0 and legacy) and the BIP341 hashes of both inputs.
"""
import ast, hashlib, struct

def functions(path, names, ns):
    tree = ast.parse(open(path, encoding='utf-8').read())
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert sorted(n.name for n in body) == sorted(names), path
    exec(compile(ast.Module(body=body, type_ignores=[]), path, 'exec'), ns)

ns = {'struct': struct, 'hashlib': hashlib}
functions('sign_abandon.py', ['sha256', 'dsha', 'varint', 'read_varint', 'parse_tx', 'bip143_sighash', 'kv'], ns)
functions('gen_legacy.py', ['legacy_sighash'], ns)
functions('gen_taproot.py', ['tagged', 'parse_unsigned', 'taproot_sighash'], ns)
varint, kv = ns['varint'], ns['kv']

AMOUNT0 = 0x123456789               # 48.9 BTC: the high word of the amount is 1
AMOUNT1 = 70000
OUT0 = 5000
OUT1 = 0x100000000 + 12345          # 42.9 BTC and more
long_out = b'\x6a' + bytes((i * 37 + 11) & 0xFF for i in range(299))      # 300 bytes, no known type
p2wpkh = b'\x00\x14' + bytes(range(1, 21))
spk0 = b'\x51\x20' + bytes(range(32, 64))
spk1 = b'\x51\x20' + bytes(range(64, 96))

tx = struct.pack('<I', 2) + varint(2)
tx += bytes(range(100, 132)) + struct.pack('<I', 1) + b'\x00' + struct.pack('<I', 0xFFFFFFFD)
tx += bytes(range(140, 172)) + struct.pack('<I', 0) + b'\x00' + struct.pack('<I', 0xFFFFFFFE)
tx += varint(2)
tx += struct.pack('<Q', OUT0) + varint(len(long_out)) + long_out
tx += struct.pack('<Q', OUT1) + varint(len(p2wpkh)) + p2wpkh
tx += struct.pack('<I', 0)

def utxo(amount, spk):
    return struct.pack('<Q', amount) + varint(len(spk)) + spk

psbt = (b'psbt\xff' + kv(b'\x00', tx) + b'\x00' +
        kv(b'\x01', utxo(AMOUNT0, spk0)) + b'\x00' +
        kv(b'\x01', utxo(AMOUNT1, spk1)) + b'\x00' +
        b'\x00' + b'\x00')

code = bytes((i * 13 + 5) & 0xFF for i in range(260))                  # A script code of 260 bytes
v0, _ = ns['bip143_sighash'](tx, 0, varint(len(code)) + code, AMOUNT0, 1)
legacy = ns['legacy_sighash'](tx, 0, code, 1)
utxos = [(AMOUNT0, spk0), (AMOUNT1, spk1)]
tap0 = ns['taproot_sighash'](tx, 0, utxos, 0)
tap1 = ns['taproot_sighash'](tx, 1, utxos, 1)

# The exact limit of the one byte length: script codes of 252 and 253 bytes, and
# a second PSBT whose input 1 pays to a script of 253 bytes (BIP341 hashes the
# scriptPubKey of every input)
code252, code253 = code[:252], code[:253]
v0_252, _ = ns['bip143_sighash'](tx, 0, varint(252) + code252, AMOUNT0, 1)
v0_253, _ = ns['bip143_sighash'](tx, 0, varint(253) + code253, AMOUNT0, 1)
legacy_253 = ns['legacy_sighash'](tx, 0, code253, 1)
spk253 = b'\x6a' + bytes((i * 7 + 3) & 0xFF for i in range(252))
psbt2 = (b'psbt\xff' + kv(b'\x00', tx) + b'\x00' +
         kv(b'\x01', utxo(AMOUNT0, spk0)) + b'\x00' +
         kv(b'\x01', utxo(AMOUNT1, spk253)) + b'\x00' +
         b'\x00' + b'\x00')
tap253 = ns['taproot_sighash'](tx, 0, [(AMOUNT0, spk0), (AMOUNT1, spk253)], 0)

# A script of 300 bytes paid by input 1 (the high byte of its length is set in
# the BIP341 hash), and a public child derivation at index 0x7F010203 (every byte
# of a non-hardened index), from key 0 of descriptor_vectors.h with the curve of
# sign_abandon.py
spk300 = b'\x6a' + bytes((i * 11 + 1) & 0xFF for i in range(299))
psbt3 = (b'psbt\xff' + kv(b'\x00', tx) + b'\x00' +
         kv(b'\x01', utxo(AMOUNT0, spk0)) + b'\x00' +
         kv(b'\x01', utxo(AMOUNT1, spk300)) + b'\x00' +
         b'\x00' + b'\x00')
tap300 = ns['taproot_sighash'](tx, 0, [(AMOUNT0, spk0), (AMOUNT1, spk300)], 0)

import contextlib, hmac, io, re, runpy
with contextlib.redirect_stdout(io.StringIO()):
    sg = runpy.run_path('sign_abandon.py')
vh = open('descriptor_vectors.h', encoding='utf-8').read()
def first_row(name):
    m = re.search(r'%s\[[^\]]*\]\[(\d+)\] = \{(.*?)\};' % name, vh, re.S)
    v = [int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', m.group(2))]
    return bytes(v[:int(m.group(1))])
cc0, pub0 = first_row('vec_chain'), first_row('vec_pub')
Pp = sg['P']
xx = int.from_bytes(pub0[1:], 'big')
yy = pow((pow(xx, 3, Pp) + 7) % Pp, (Pp + 1) // 4, Pp)
pt = (xx, yy if yy % 2 == pub0[0] % 2 else Pp - yy)
il = hmac.new(cc0, pub0 + struct.pack('>I', 0x7F010203), hashlib.sha512).digest()
ckd_pub = sg['ser_pub'](sg['point_add'](pt, sg['point_mul'](int.from_bytes(il[:32], 'big'))))
ckd_chain = il[32:]

def c_array(f, name, data):
    f.write('static const uint8_t %s[%d] = {\n' % (name, len(data)))
    for i in range(0, len(data), 16):
        f.write('    ' + ', '.join('0x%02x' % b for b in data[i:i + 16]) + ',\n')
    f.write('};\n\n')

with open('long_script_vectors.h', 'w', newline='\r\n') as f:
    f.write('// Generated by test/psbt/gen_long_scripts.py - test data only, no key.\n')
    f.write('#ifndef LONG_SCRIPT_VECTORS_H\n#define LONG_SCRIPT_VECTORS_H\n\n#include <stdint.h>\n\n')
    f.write('#define LONG_AMOUNT0 0x%xull\n#define LONG_AMOUNT1 %du\n#define LONG_OUT0 %du\n#define LONG_OUT1 0x%xull\n\n'
            % (AMOUNT0, AMOUNT1, OUT0, OUT1))
    c_array(f, 'long_psbt', psbt)
    c_array(f, 'long_code', code)
    c_array(f, 'long_sighash_v0', v0)
    c_array(f, 'long_sighash_legacy', legacy)
    c_array(f, 'long_sighash_tap0', tap0)
    c_array(f, 'long_sighash_tap1', tap1)
    c_array(f, 'long_sighash_v0_252', v0_252)
    c_array(f, 'long_sighash_v0_253', v0_253)
    c_array(f, 'long_sighash_legacy_253', legacy_253)
    c_array(f, 'long_psbt2', psbt2)
    c_array(f, 'long_sighash_tap253', tap253)
    c_array(f, 'long_psbt3', psbt3)
    c_array(f, 'long_sighash_tap300', tap300)
    c_array(f, 'ckd_index_pub', ckd_pub)
    c_array(f, 'ckd_index_chain', ckd_chain)
    f.write('#endif\n')
print('long_script_vectors.h: PSBT of %d bytes, an output script of %d bytes, a script code of %d' %
      (len(psbt), len(long_out), len(code)))
