# Requirements (SRS): SR-SIG-005, SR-SIG-010, SR-SIG-014, SR-WAL-002, SR-VLT-001, SR-BAK-005
"""The application as XC32 built it, on the MPLAB X simulator.

  python run_binary.py            (from any folder; the application must be built)
  python run_binary.py ram        what is left in its RAM after the seed is unloaded, the stack
                                  included, searched with test/sim/check_ram.py

Every other bench of the PC runs the firmware compiled by the compiler of the
PC. This one runs the device's own binary, BIP39_MCC.X.production.elf/.hex, on
the simulator of the microcontroller that MPLAB X brings, to find what the
compiler (XC32, its optimization and link time optimization) could have
broken: SHA-256, HMAC-SHA512, AES-GCM, the keys of the abandon seed, and
transactions of every kind signed and compared, byte for byte, with the
signatures of the independent Python signer.

What is not the application's: harness.c in its free flash, a jump to it in
place of main(), and these functions made to return at once (the simulator has
no screen, buttons or card): the LCD (command, send_data, rectan, drawtext),
delay_ms(), psbt_wait_key() (always OK) and export_choice() (BACK, after
signing). Everything else is the binary that goes into the device.
"""
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SW = os.path.join(HERE, '..', '..')
OUT = os.path.join(HERE, 'out')
MPLAB = 'C:/Program Files/Microchip/MPLABX/v6.35'
XC32 = 'C:/Program Files/Microchip/xc32/v6.00/bin/'
DFP = MPLAB + '/packs/Microchip/PIC32MM-GPM-0XX_DFP/1.6.166'
APP = os.path.join(SW, 'BIP39_MCC.X', 'dist', 'v2', 'production', 'BIP39_MCC.X.production')
LEGACY, NESTED, NATIVE, TAPROOT = range(4)
OZONE = 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic'
OZONE_ENTROPY = '9e885d952ad362caeb4efe34a8e91bd2'
PASSPHRASE = 'Correct-Horse-Battery-77'


def run(args, **kw):
    r = subprocess.run(args, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        sys.exit('%s\n%s%s' % (args[0], r.stdout, r.stderr))
    return r.stdout


def read_hex(path):
    mem, base = {}, 0
    for line in open(path):
        b = bytes.fromhex(line.strip()[1:])
        if b[3] == 4:
            base = int.from_bytes(b[4:6], 'big') << 16
        elif b[3] == 0:
            for i in range(b[0]):
                mem[(base + int.from_bytes(b[1:3], 'big') + i) & 0x1FFFFFFF] = b[4 + i]
    return mem


def write_hex(path, mem):
    def record(addr, kind, data):
        b = bytes([len(data), addr >> 8 & 255, addr & 255, kind]) + data
        return ':%s%02X\n' % (b.hex().upper(), -sum(b) & 255)
    with open(path, 'w') as f:
        page, addrs, i = None, sorted(mem), 0
        while i < len(addrs):
            a = addrs[i]
            n = 1
            while n < 16 and i + n < len(addrs) and addrs[i + n] == a + n and (a + n) & 0xF:
                n += 1
            if a >> 16 != page:
                page = a >> 16
                f.write(record(0, 4, page.to_bytes(2, 'big')))
            f.write(record(a & 0xFFFF, 0, bytes(mem[a + k] for k in range(n))))
            i += n
        f.write(record(0, 1, b''))


def array(header, name):
    text = open(os.path.join(SW, 'test', 'psbt', header)).read()
    body = re.search(r'\b%s\[[^\]]*\] = \{(.*?)\}' % name, text, re.S).group(1)
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', body))


def c_bytes(name, data):
    return 'static const uint8_t %s[%d] = {%s};\n' % (name, len(data), ', '.join('0x%02x' % x for x in data))


os.makedirs(OUT, exist_ok=True)
RAM = 'ram' in sys.argv
symbols = {}
for line in run([XC32 + 'xc32-nm', APP + '.elf']).split('\n'):
    p = line.split()
    if len(p) == 3:
        symbols.setdefault(re.sub(r'\.lto_priv\.\d+$', '', p[2]), int(p[0], 16))
SFR = ['%s%s' % (r, p) for r in ('ANSEL', 'LAT', 'TRIS') for p in 'ABC']      # Their addresses, below
names = ['sha256_init', 'sha256_update', 'sha256_final', 'HmacSha512', 'kef_unwrap', 'kef_open', 'bip84_derive_keys',
         'bip84_master_fingerprint', 'vault_key', 'fountain_scratch_buffer', 'config_apply', 'psbt_review_and_sign',
         '_splim', '_stack'] + (['transition_to_main', 'data_array_256b', 'bip84_passphrase', 'wipe_shares', 'wipe_shares_input',
                                'wipe_sss_result', 'wipe_word', 'wipe_result'] if RAM else [])
missing = [n for n in names + ['main', 'psbt_wait_key', 'export_choice', 'delay_ms', 'command', 'send_data', 'rectan', 'drawtext']
           if n not in symbols]
if missing:
    sys.exit('not in this build of the application (the optimizer took them in): ' + ' '.join(missing))
# The results of the harness live in its own frame, the top of the stack, and their
# address in the word at 0x80007FF0 (harness.c): the top 2 KB of RAM is read
TOP, TOP_WORDS = 0x80007800, 0x7F4 // 4
with open(os.path.join(OUT, 'addresses.h'), 'w') as f:
    f.write(''.join('#define A_%s 0x%xu\n' % (n, symbols[n]) for n in names))

# What each step must give
sys.path.insert(0, os.path.join(SW, 'test', 'kef'))
B43 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:'
text = '51GFLSCA:VCUKT7+T6E.60FDF3+GZOWP7G62+1H7*TT/01ZVXBML+F*:CW/Q/+:K+Y'    # KEF of the abandon seed, key "a" (sim/kef_qr.txt)
v = 0
for ch in text:
    v = v * 43 + B43.index(ch)
envelope = v.to_bytes((v.bit_length() + 7) // 8, 'big')
envelope = envelope if envelope[0] == 8 else b'\x08'.join([b'', envelope])     # The length of the ID, 8
ident = envelope[1:9]
iterations = int.from_bytes(envelope[10:13], 'big')
iterations = iterations * 10000 if iterations <= 10000 else iterations
kef_key = hashlib.pbkdf2_hmac('sha256', b'a', ident, iterations, 32)
scope = {'__name__': 'gen_recovery'}


def hard(k, c, i):              # A hardened BIP32 step
    import hmac
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    h = hmac.new(c, b'\x00' + k + (i | 0x80000000).to_bytes(4, 'big'), hashlib.sha512).digest()
    return ((int.from_bytes(h[:32], 'big') + int.from_bytes(k, 'big')) % n).to_bytes(32, 'big'), h[32:]


def vault_key():                # BIP85 HEX, 32 bytes, index 8377, of the abandon seed
    import hmac
    seed = hashlib.pbkdf2_hmac('sha512', b'abandon ' * 11 + b'about', b'mnemonic', 2048)
    h = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
    k, c = h[:32], h[32:]
    for i in (83696968, 128169, 32, 8377):
        k, c = hard(k, c, i)
    return hmac.new(b'bip-entropy-from-k', k, hashlib.sha512).digest()[:32]


CASES = [('native, low R rule', 'high_r_vectors.h', 'high_r_psbt', 'high_r_signed_psbt', 0, NATIVE),
         ('nested segwit', 'nested_vectors.h', 'nested_psbt', 'nested_signed_psbt', 0, NESTED),
         ('legacy, two inputs', 'legacy_vectors.h', 'legacy_psbt', 'legacy_signed_psbt', 0, LEGACY),
         ('taproot, two inputs', 'taproot_vectors.h', 'taproot_psbt', 'taproot_signed_psbt', 0, TAPROOT),
         # Signed by the same firmware on the PC (test/sim/out, build_sim.bat), its first signature checked there with Python's
         ('multisig nested, two inputs', 'ms_nested_vectors.h', 'msn_psbt', os.path.join(SW, 'test', 'sim', 'out', 'signed_ms.psbt'), 1, NESTED),
         # Not signed: its input has no previous transaction, so the PSBT stays as it was
         ('multisig native, refused', 'ur_test_psbt.h', 'ur_test_ms_psbt', 'ur_test_ms_psbt', 1, NATIVE),
         ('native, again', 'high_r_vectors.h', 'high_r_psbt', 'high_r_signed_psbt', 0, NATIVE)]
with open(os.path.join(OUT, 'cases.h'), 'w') as f:
    f.write(c_bytes('sha256_abc', hashlib.sha256(b'abc').digest()))
    import hmac
    f.write(c_bytes('hmac512_jefe', hmac.new(b'Jefe', b'what do ya want for nothing?', hashlib.sha512).digest()))
    f.write(c_bytes('kef_envelope', envelope) + c_bytes('kef_key', kef_key) + c_bytes('vault_key', vault_key()))
    f.write(c_bytes('ozone_entropy', bytes.fromhex(OZONE_ENTROPY)) + c_bytes('ozone_passphrase', PASSPHRASE.encode() + b'\0'))
    for i, (_, header, psbt, signed, _, _) in enumerate(CASES):
        f.write(c_bytes('psbt_%d' % i, array(header, psbt)) + c_bytes('expect_%d' % i, open(signed, 'rb').read() if os.path.exists(signed) else array(header, signed)))
    f.write('#define CASES %d\n' % len(CASES))
    f.write('static const struct { const uint8_t *psbt, *expect; uint16_t len, expect_len; uint8_t multi, script, testnet; } cases[CASES] = {\n')
    for i, c in enumerate(CASES):
        f.write('    {psbt_%d, expect_%d, sizeof(psbt_%d), sizeof(expect_%d), %d, %d, 0},\n' % (i, i, i, i, c[4], c[5]))
    f.write('};\n')

# The harness, and one image with the application
ld = open(os.path.join(HERE, 'harness.ld')).read().replace('MAIN_AT', '0x%x' % (symbols['main'] & ~1))
open(os.path.join(OUT, 'harness.ld'), 'w').write(ld)
run([XC32 + 'xc32-gcc', '-mprocessor=32MM0256GPM036', '-mdfp=' + DFP, '-mmicromips', '-O1', '-G', '0', '-fno-toplevel-reorder', '-w'] + (['-DRAM_TEST'] if RAM else []) + [
     '-I' + OUT, '-c', '-o', os.path.join(OUT, 'harness.o'), os.path.join(HERE, 'harness.c')])
run([XC32 + 'xc32-ld', '-T', os.path.join(OUT, 'harness.ld'), '-o', os.path.join(OUT, 'harness.elf'), os.path.join(OUT, 'harness.o')] +
    ['--defsym=%s=0x%x' % (n, symbols[n]) for n in SFR])
run([XC32 + 'xc32-objcopy', '-O', 'ihex', os.path.join(OUT, 'harness.elf'), os.path.join(OUT, 'harness.hex')])
own = {}
for line in run([XC32 + 'xc32-nm', os.path.join(OUT, 'harness.elf')]).split('\n'):
    p = line.split()
    if len(p) == 3:
        own[p[2]] = int(p[0], 16)
mem = read_hex(APP + '.hex')
extra = read_hex(os.path.join(OUT, 'harness.hex'))
overlap = [a for a in extra if a in mem and not symbols['main'] & 0x1FFFFFFE <= a < (symbols['main'] & 0x1FFFFFFE) + 0x20]
if overlap:
    sys.exit('the harness is on top of the application at 0x%x' % overlap[0])
mem.update(extra)
# The configuration words of the bootloader (without them the watchdog is on)
boot = read_hex(os.path.join(SW, '..', 'bootloader', 'dist', 'default', 'production', 'bootloader.production.hex'))
mem.update({k: b for k, b in boot.items() if 0x1FC01700 <= k < 0x1FC01800})
RETURN = b'\xBF\x45'            # jrc ra (microMIPS)
for name, code in [('psbt_wait_key', b'\x01\xED' + RETURN), ('export_choice', b'\x7F\xED' + RETURN)] + \
        [(n, RETURN) for n in ('delay_ms', 'command', 'send_data', 'rectan', 'drawtext') + (('main_screen',) if RAM else ())]:
    for i, b in enumerate(code):
        mem[(symbols[name] & 0x1FFFFFFE) + i] = b
write_hex(os.path.join(OUT, 'image.hex'), mem)

if RAM:
    with open(os.path.join(OUT, 'ram.mdb'), 'w') as f:
        f.write('device PIC32MM0256GPM036\nhwtool sim\nprogram "%s"\n' % os.path.abspath(os.path.join(OUT, 'image.hex')).replace('\\', '/'))
        for m in ('mark1', 'mark2', 'mark3'):
            f.write('break *0x%x\n' % (own[m] & ~1))
        f.write('run\n' + 'wait 1500000\nx /trn8188xw 0x80000000\ncontinue\n' * 3 + 'quit\n')
    log = subprocess.run([MPLAB + '/mplab_platform/bin/mdb.bat', os.path.join(OUT, 'ram.mdb')], capture_output=True, text=True, cwd=OUT).stdout
    open(os.path.join(OUT, 'ram.log'), 'w').write(log)
    sys.path.insert(0, os.path.join(SW, 'test', 'sim'))
    import check_ram
    where = sorted((a, n) for n, a in symbols.items() if 0x80000000 <= a < 0x80008000)
    bad = False
    for part, (what, expect) in zip(log.split('x /trn')[1:], [('after two transactions and unloading', 0), ('with a seed and its passphrase loaded', 1), ('after unloading it', 0)]):
        w = [int(x, 16) for x in re.findall(r'\b[0-9a-f]{8}\b', part[12:])][:8188]
        data = b''.join(x.to_bytes(4, 'little') for x in w)
        finds = []
        for words, pw in (('abandon ' * 11 + 'about', ''), (OZONE, PASSPHRASE)):
            for at, n, name in check_ram.look(data, check_ram.secrets(words, pw)):
                a = 0x80000000 + at
                s = [x for x in where if x[0] <= a]
                place = 'the stack, %d bytes below its top' % (symbols['_stack'] - a) if a >= symbols['_splim'] else '%s+%d' % (s[-1][1], a - s[-1][0]) if s else hex(a)
                finds.append('    %s: %d bytes of %s' % (place, n, name))
        wrong = len(w) != 8188 or bool(finds) != bool(expect)
        bad |= wrong
        print('%-5s %s: %d secrets in %d bytes of RAM' % ('WRONG' if wrong else 'ok', what, len(finds), 4 * len(w)))
        print('\n'.join(finds))
    sys.exit(bad)

limit = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
with open(os.path.join(OUT, 'run.mdb'), 'w') as f:
    f.write('device PIC32MM0256GPM036\nhwtool sim\nprogram "%s"\nbreak *0x%x\nrun\nwait %d\nhalt\nx /trn%dxw 0x%x\nquit\n'
            % (os.path.abspath(os.path.join(OUT, 'image.hex')).replace('\\', '/'), own['finished'] & ~1, limit * 1000, TOP_WORDS, TOP))
log = subprocess.run([MPLAB + '/mplab_platform/bin/mdb.bat', os.path.join(OUT, 'run.mdb')], capture_output=True, text=True, cwd=OUT).stdout
open(os.path.join(OUT, 'mdb.log'), 'w').write(log)
tail = log[log.rfind('x /trn'):]
top = [int(x, 16) for x in re.findall(r'\b[0-9a-f]{8}\b', tail)]
at = (top[-1] - TOP) // 4 if len(top) == TOP_WORDS else -1
if not 0 <= at < TOP_WORDS - 52:
    sys.exit('no answer from the simulator: see ' + os.path.join(OUT, 'mdb.log'))
w = top[at:]
steps = ['SHA-256', 'HMAC-SHA512', 'AES-256-GCM (KEF), and a wrong key refused', 'the keys of the abandon seed and its vault key'] + \
    ['transaction: ' + c[0] for c in CASES]
bad = w[0] != 0x600DF00D and w[0] != 0
for i, name in enumerate(steps):
    st, t = w[4 + i], w[28 + i]
    print('%-5s %-50s %8.2f s simulated' % ({1: 'ok', 2: 'WRONG'}.get(st, 'NOT RUN'), name, t / 12e6))
    bad |= st != 1
print('last step %d, fingerprint %08X, stack used %d bytes' % (w[1], w[2], w[3]))
print('NOT RIGHT' if bad else 'ALL TESTS PASSED on %s' % hashlib.sha256(open(APP + '.hex', 'rb').read()).hexdigest())
sys.exit(bad)
