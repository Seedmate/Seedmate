"""Which lines of the firmware no test of the PC runs, and which outcomes of its decisions
(each way out of an if, loop or switch, as gcc counts them) no test takes.

  python coverage.py            (from any folder; the simulator battery run before:
                                it leaves the card images the scripts use)

Builds the simulator and the benches with gcc's coverage counters, runs every
script of test/sim/build_sim.bat, the flows of ram_flows.py, scan_faults.py,
300 runs of monkey_faults.py (always the same seeds) and, with --long,
sd_faults.py (two hours), then the benches that compile src/*.c, and
joins the counters of both: out/coverage.json, and a summary per file, with
the functions that nothing runs and the lines left in each of the others.

The code that a bench copies out of main.c (extract_*.py) is not counted: for
main.c the figures are those of the simulator alone. A line that runs is not
always a line that is checked.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEST = os.path.abspath(os.path.join(HERE, '..'))
SRC = os.path.abspath(os.path.join(HERE, '..', '..', 'src'))
OUT = os.path.join(HERE, 'out')
SIM = os.path.join(TEST, 'sim')
lines, branches, functions = {}, {}, {}


def sh(args, cwd, may_fail=False):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, errors='replace')
    if r.returncode != 0 and not may_fail:
        print('FAILED', ' '.join(args)[:300], '\n', (r.stdout + r.stderr)[-1500:])
    return r.returncode


def collect(folder):
    """Adds the counters of the objects in a folder."""
    for gcda in glob.glob(os.path.join(folder, '*.gcda')):
        r = subprocess.run(['gcov', '--json-format', '--stdout', '-b', gcda], cwd=folder, capture_output=True, text=True, errors='replace')
        for doc in r.stdout.split('\n'):
            if not doc.startswith('{'):
                continue
            for f in json.loads(doc)['files']:
                path = os.path.abspath(os.path.join(folder, f['file'])) if not os.path.isabs(f['file']) else os.path.abspath(f['file'])
                if path.endswith('.inc'):               # Copied out of main.c by an extract_*.py
                    name, moved = 'main.c', moved_lines(path)
                elif path.lower().startswith(SRC.lower()):
                    name, moved = os.path.relpath(path, SRC).replace(os.sep, '/'), None
                else:
                    continue
                for l in f['lines']:
                    at = l['line_number'] if moved is None else moved.get(l['line_number'])
                    if at is None:
                        continue
                    k = (name, at)
                    lines[k] = lines.get(k, 0) + l['count']
                    for i, b in enumerate(l.get('branches', [])):
                        if not b.get('throw'):
                            branches.setdefault(k, {}).setdefault((folder, gcda, i), 0)
                            branches[k][(folder, gcda, i)] += b['count']
                for fn in f['functions'] if moved is None else []:
                    k = (name, fn['name'])
                    old = functions.get(k, (0, fn['start_line'], fn['end_line']))
                    functions[k] = (old[0] + fn['execution_count'], fn['start_line'], fn['end_line'])


_moved = {}


def moved_lines(path):
    """Line of an extracted file -> line of main.c, for the functions copied as they are."""
    if path not in _moved:
        a = open(path, encoding='latin-1').read().split('\n')
        b = open(os.path.join(SRC, 'main.c'), encoding='latin-1').read().split('\n')
        a, b = [x.rstrip() for x in a], [x.rstrip() for x in b]
        where, out = {}, {}
        for i in range(len(b) - 2):
            where.setdefault(tuple(b[i:i + 3]), []).append(i)
        i = 0
        while i < len(a) - 2:
            best = None
            for j in where.get(tuple(a[i:i + 3]), []):
                n = 0
                while i + n < len(a) and j + n < len(b) and a[i + n] == b[j + n]:
                    n += 1
                if best is None or n > best[0]:
                    best = (n, j)
            if best and best[0] >= 5:
                for k in range(best[0]):
                    out[i + k + 1] = best[1] + k + 1
                i += best[0]
            else:
                i += 1
        _moved[path] = out
    return _moved[path]


def simulator():
    d = os.path.join(OUT, 'sim')
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    bat = open(os.path.join(SIM, 'build_sim.bat')).read().replace('^\n', ' ').replace('%S%', SRC.replace('\\', '/'))
    cmd = re.search(r'^(gcc .*firmware_main.*)$', bat, re.M).group(1)
    sources = [s.replace('\\', '/') for s in re.findall(r'(\S+\.c)\b', cmd)]
    inc = ['-I' + SIM, '-I' + SRC, '-I' + SRC + '/SSS', '-I' + SRC + '/crypto']
    sh(['gcc', '-std=gnu99', '-O1', '-c', '-I' + SIM, '-I' + SRC, '-o', d + '/sim.o', SIM + '/sim.c'], SIM)
    objs = []
    for s in sources:
        o = os.path.join(d, re.sub(r'\W', '_', os.path.relpath(s, SRC)) + '.o')
        sh(['gcc', '-std=gnu99', '-O1', '-w', '--coverage', '-fno-inline', '-Dmain=firmware_main', '-DNDEBUG'] + inc + ['-c', '-o', o, s], SIM)
        objs.append(o)
    exe = os.path.join(d, 'sim_cov.exe')
    sh(['gcc', '--coverage', '-Wl,--image-base,0x10000000', '-Wl,--disable-dynamicbase', '-o', exe, d + '/sim.o'] + objs, SIM)
    names = []
    for group in re.findall(r'for %%s in \((.*?)\) do', bat, re.S):
        names += group.split()
    shots = os.path.join(d, 'shots')
    os.makedirs(shots)
    bad = [n for n in names if sh([exe, n + '.txt', shots, '1'], SIM, True) != 0]
    print('simulator: %d scripts, not ended well: %s' % (len(names), ' '.join(bad) or 'none'))
    env = dict(os.environ, SIM_EXE=exe, MONKEY_EXE=exe)
    more = [['ram_flows.py'], ['scan_faults.py'], ['monkey_faults.py', '--runs', '300', '30000']]
    if '--long' in sys.argv:
        more.append(['sd_faults.py'])
    for args in more:
        rc = subprocess.run([sys.executable] + args, cwd=SIM, env=env, capture_output=True).returncode
        print('simulator, %s: %s' % (' '.join(args), 'ok' if rc == 0 else 'exit %d' % rc), flush=True)
    collect(d)


def bench(folder, sources, inc=(), flags=(), args=()):
    d = os.path.join(OUT, folder.replace('/', '_') + '_' + os.path.basename(sources[0])[:-2])
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    objs = []
    for s in sources:
        p = os.path.join(TEST, folder, s) if not s.startswith('@') else os.path.join(SRC, s[1:])
        o = os.path.join(d, re.sub(r'\W', '_', s) + '.o')
        sh(['gcc', '-std=gnu99', '-O1', '-w', '--coverage', '-fno-inline'] + list(flags) + ['-I' + SRC, '-I' + SRC + '/crypto', '-I' + SRC + '/SSS'] +
           ['-I' + os.path.join(SRC, x) for x in inc] + ['-I' + os.path.join(TEST, folder), '-c', '-o', o, p], os.path.join(TEST, folder))
        objs.append(o)
    exe = os.path.join(d, 'bench.exe')
    sh(['gcc', '--coverage', '-o', exe] + objs, d)
    rc = sh([exe] + list(args), os.path.join(TEST, folder), True)
    print('bench %s/%s: %s' % (folder, sources[0], 'ok' if rc == 0 else 'exit %d' % rc))
    collect(d)


def in_device():
    """Leaves only the functions that are in the device's binary (the linker drops what nothing
    calls): those with a line in its line table."""
    elf = os.path.join(SRC, '..', 'BIP39_MCC.X', 'dist', 'v2', 'production', 'BIP39_MCC.X.production.elf')
    text = subprocess.run(['C:/Program Files/Microchip/xc32/v6.00/bin/xc32-objdump', '--dwarf=decodedline', elf], capture_output=True, text=True).stdout
    here, name = {}, None
    for line in text.split('\n'):
        m = re.match(r'(\S*?\.\./src/(\S+)):$', line)
        if m:
            name = m[2]
            continue
        m = re.match(r'(\S+)\s+(\d+)\s+0x', line)
        if m and name and os.path.basename(name) == m[1]:
            here.setdefault(name, set()).add(int(m[2]))
    gone = 0
    for (f, fn), (n, a, b) in list(functions.items()):
        if f in here and not any(a < l <= b for l in here[f]):
            del functions[(f, fn)]
            for l in range(a, b + 1):
                if lines.pop((f, l), None) is not None:
                    gone += 1
    for f in {k[0] for k in lines} - set(here):
        print('not in the device:', f)
        for k in [k for k in lines if k[0] == f]:
            del lines[k]
    print('lines left out, in functions the device does not have: %d' % gone)


AES = ['@crypto/aes/aescrypt.c', '@crypto/aes/aeskey.c', '@crypto/aes/aestab.c', '@crypto/aes/aesgcm.c', '@crypto/aes/gf128mul.c']
EC = ['@crypto/bip32.c', '@crypto/bignum.c', '@crypto/ecdsa.c', '@crypto/secp256k1.c', '@crypto/ripemd160.c', '@crypto/segwit_addr.c']
HASH = ['@kdf.c', '@sha512.c', '@sha256.c', '@SSS/memzero.c']
FOUNTAIN = ['@fountain.c', '@sampler.c', '@prng.c', '@bytewords.c']

if __name__ == '__main__':
    simulator()
    bench('psbt', ['test_psbt.c', '@psbt.c', '@ur_encode.c', '@descriptor.c', '@crypto/segwit_addr.c'] + FOUNTAIN + HASH)
    bench('psbt', ['test_sign.c', '@psbt_sign.c', '@psbt.c'] + EC + HASH)
    bench('psbt', ['test_ur.c', '@ur_encode.c', '@psbt.c', '@descriptor.c', '@crypto/segwit_addr.c'] + FOUNTAIN + HASH)
    bench('psbt', ['test_descriptor.c', '@descriptor.c', '@psbt_sign.c', '@ur_encode.c', '@bytewords.c', '@psbt.c'] + EC + HASH)
    bench('kef', ['test_kef.c', '@kef.c', '@crypto/consteq.c', '@crypto/fault_handler_noop.c'] + HASH + AES)
    bench('vault', ['test_vault.c', '@vault.c', '@bip85.c', '@ur_encode.c', '@bytewords.c', '@crypto/consteq.c', '@crypto/fault_handler_noop.c'] + HASH + AES)
    bench('derive', ['test_derive.c', '@bip85.c', '@nostr.c'] + EC + HASH)
    bench('sdfiles', ['test_sd_files.c', '@sd_files.c', '@fatfs/ff.c', '@ff_ascii.c', '@SSS/memzero.c'], flags=['-DSD_FILES_HOST_TEST', '-DFF_USE_MKFS=1'])
    bench('sdfiles', ['test_format.c', '@sd_files.c', '@fatfs/ff.c', '@ff_ascii.c', '@SSS/memzero.c'], flags=['-DSD_FILES_HOST_TEST', '-DFF_USE_MKFS=1'])
    bench('sdclone', ['test_sdclone.c', '@sd_clone.c', '@vault.c', '@bip85.c', '@ur_encode.c', '@bytewords.c', '@crypto/consteq.c',
                      '@crypto/fault_handler_noop.c'] + HASH + AES, args=['1000', '1'])
    bench('settings', ['test_settings.c'], flags=['-DSETTINGS_HOST_TEST'])
    bench('eff', ['test_eff.c', '@EFF_short.c', '@sha256.c', '@SSS/memzero.c'])
    bench('words', ['test_wordlists.c', '@EFF_short.c', '@sha256.c', '@SSS/memzero.c'])
    bench('qr', ['test_qr.c', '@QRCode-master/src/qrcode.c'], inc=['QRCode-master/src'])
    bench('recovery', ['test_recovery.c', '@recovery.c', '@psbt_sign.c', '@psbt.c', '@EFF_short.c'] + EC + HASH)
    bench('bbqr', ['test_bbqr.c', '@bbqr.c'])
    bench('psbt', ['test_malicious.c', '@psbt.c', '@psbt_sign.c', '@descriptor.c', '@ur_encode.c', '@bytewords.c'] + EC + HASH)
    bench('opsec', ['test_opsec.c', '@sha256.c', '@SSS/memzero.c'])
    bench('entropy', ['test_entropy_check.c'])
    # The fuzz benches (test/fuzz): mutated inputs with their checks, fewer of them
    bench('fuzz', ['fuzz_parsers.c', '@descriptor.c', '@ur_encode.c', '@bytewords.c', '@kef.c', '@bbqr.c', '@psbt.c', '@recovery.c',
                   '@psbt_sign.c', '@crypto/consteq.c', '@crypto/fault_handler_noop.c'] + EC + HASH + AES, args=['30000', '1'])
    bench('psbt', ['test_malicious.c', '@psbt.c', '@psbt_sign.c', '@descriptor.c', '@ur_encode.c', '@bytewords.c'] + EC + HASH,
          flags=['-DFUZZ_GUARD'], args=['--fuzz', '4000', '1'] + sorted(glob.glob(os.path.join(TEST, 'psbt', '*.psbt')) +
                                                                     glob.glob(os.path.join(TEST, 'psbt', '*.PSB')) +
                                                                     glob.glob(os.path.join(TEST, 'psbt', 'malicious', '*.psbt'))))
    in_device()
    files = sorted({k[0] for k in lines})
    total = done = 0
    # Decisions: each outcome of a branch of a line in the device, taken by any build (gcc
    # numbers the outcomes of a line the same way in every build of the same code, -O1)
    outcomes = {}
    for k, per in branches.items():
        if k not in lines:
            continue
        builds = {}
        for (folder, gcda, i), c in per.items():
            builds.setdefault((folder, gcda), {})[i] = c
        n = max(len(b) for b in builds.values())
        taken = {i for b in builds.values() for i, c in b.items() if c > 0}
        outcomes[k] = (n, len(taken))
    # Outcomes no test takes that are justified by analysis (justified.txt: FILE | a piece of the
    # code of the line | why): counted apart, so what is left is what still needs a test
    just = {}
    for row in open(os.path.join(HERE, 'justified.txt'), encoding='utf-8'):
        if row.strip() and not row.startswith('#'):
            f, code, why = (x.strip() for x in row.split('|', 2))
            just.setdefault(f, []).append((code, why))
    sources = {}
    justified = {}
    for (f, l), (n, t) in outcomes.items():
        if t < n and f in just:
            text = sources.setdefault(f, open(os.path.join(SRC, f), encoding='latin-1').read().split('\n'))[l - 1]
            if any(code in text for code, _ in just[f]):
                justified[(f, l)] = n - t
    btotal = bdone = bjust = 0
    print('%-34s %7s %7s %6s %9s %7s %6s %9s %6s' % ('file', 'lines', 'run', '%', 'outcomes', 'taken', '%', 'justified', '%'))
    for f in files:
        n = [v for k, v in lines.items() if k[0] == f]
        r = sum(v > 0 for v in n)
        bn = sum(v[0] for k, v in outcomes.items() if k[0] == f)
        bt = sum(v[1] for k, v in outcomes.items() if k[0] == f)
        bj = sum(v for k, v in justified.items() if k[0] == f)
        if f.endswith('.c') or len(n) > 10:
            print('%-34s %7d %7d %5.1f%% %9d %7d %5.1f%% %9d %5.1f%%' % (f, len(n), r, 100.0 * r / len(n), bn, bt, 100.0 * bt / bn if bn else 100.0,
                                                                     bj, 100.0 * (bt + bj) / bn if bn else 100.0))
        total, done, btotal, bdone, bjust = total + len(n), done + r, btotal + bn, bdone + bt, bjust + bj
    print('%-34s %7d %7d %5.1f%% %9d %7d %5.1f%% %9d %5.1f%%' % ('all', total, done, 100.0 * done / total, btotal, bdone, 100.0 * bdone / btotal,
                                                             bjust, 100.0 * (bdone + bjust) / btotal))
    json.dump({'lines': [[k[0], k[1], v] for k, v in sorted(lines.items())],
               'outcomes': [[k[0], k[1]] + list(v) for k, v in sorted(outcomes.items())],
               'justified': [[k[0], k[1], v] for k, v in sorted(justified.items())],
               'functions': [[k[0], k[1]] + list(v) for k, v in sorted(functions.items())]}, open(os.path.join(OUT, 'coverage.json'), 'w'))
