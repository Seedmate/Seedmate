# Requirements (SRS): SR-QUA-003
"""MISRA C:2012 check of the project's own C code, with cppcheck's misra addon.

  python run_misra.py            (cppcheck 2.x on the PATH, its addons folder found next to it)

The own code is every .c of src/ but the third party files (THIRD_PARTY_NOTICES.md:
sha256.c, sha512.c and the folders crypto/, SSS/, QRCode-master/, fatfs/, tinf/,
config/). A copy of src/ is made in out/, where cppcheck writes its dump files, so
src/ is left as it is. The rule texts are not included (they are licensed); the
findings name the rule number. Writes out/findings.txt (file:line rule) and prints
the count per rule and per file.
"""
import collections
import glob
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', '..', 'src')
OUT = os.path.join(HERE, 'out')
THIRD = {'sha256.c', 'sha512.c', 'sha256.h', 'sha512.h'}
CRITICAL = ['psbt.c', 'psbt_sign.c', 'descriptor.c', 'vault.c', 'kef.c', 'fountain.c', 'sd_clone.c']
RISKY = re.compile(r'misra-c2012-(10\.\d|11\.\d|13\.\d|16\.\d|17\.7|9\.3|12\.2|14\.2|21\.1[456]|2\.2|8\.10)$')
CPPCHECK = shutil.which('cppcheck')
ADDON = os.path.join(os.path.dirname(CPPCHECK), '..', 'share', 'Cppcheck', 'addons', 'misra.py')

shutil.rmtree(os.path.join(OUT, 'src'), ignore_errors=True)
shutil.copytree(SRC, os.path.join(OUT, 'src'))
own = sorted(os.path.basename(f) for f in glob.glob(os.path.join(SRC, '*.c')) if os.path.basename(f) not in THIRD)
found = []
for f in own:
    path = os.path.join(OUT, 'src', f)
    subprocess.run([CPPCHECK, '--dump', '--std=c99', '-Dv2', '-DNDEBUG', '-I' + os.path.join(OUT, 'src'),
                    '-I' + os.path.join(OUT, 'src', 'config', 'v2'), '--quiet', path], capture_output=True)
    r = subprocess.run([sys.executable, ADDON, path + '.dump'], capture_output=True, text=True)
    for line in (r.stdout + r.stderr).splitlines():
        m = re.match(r'\[(.+?):(\d+)\] \(style\) .*\[(misra-c2012-[\d.]+)\]', line)
        # Our own files only (src/, not its third party folders); a header once
        if m and os.path.dirname(os.path.normpath(m.group(1))) == os.path.normpath(os.path.join(OUT, 'src')) and \
                os.path.basename(m.group(1)) not in THIRD:
            found.append((os.path.basename(m.group(1)), int(m.group(2)), m.group(3)))
    print('%-16s done' % f, flush=True)
found = sorted(set(found))
with open(os.path.join(OUT, 'findings.txt'), 'w') as o:
    for f, l, rule in found:
        o.write('%s:%d %s\n' % (f, l, rule))
print('\nper rule:')
for rule, n in collections.Counter(x[2] for x in found).most_common():
    print('  %-20s %6d' % (rule, n))
print('\nper file:')
for f, n in collections.Counter(x[0] for x in found).most_common():
    print('  %-20s %6d' % (f, n))
print('%d findings in %d files' % (len(found), len(own)))

def norm(code):
    # The reason stays with its line when the line only gains braces, a (void) or a U or L suffix
    code = re.sub(r'\(void\)\s*', '', code)
    code = re.sub(r'\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b', r'\1', code)
    return re.sub(r'[\s{}]', '', code)


reviewed = {}
for line in open(os.path.join(HERE, 'reviewed.txt')):
    if line.strip() and not line.startswith('#'):
        f, rule, code, why = line.rstrip('\n').split('\t')
        reviewed[(f, rule, norm(code))] = why
lines = {f: open(os.path.join(SRC, f), encoding='utf-8', errors='replace').read().split('\n') for f in CRITICAL}
new, used = [], set()
for f, n, rule in found:
    if f in CRITICAL and RISKY.search(rule):
        key = (f, rule[12:], norm(lines[f][n - 1].strip()))
        used.add(key)
        if key not in reviewed:
            new.append('%s:%d %s | %s' % (f, n, key[1], key[2]))
print('\nrisky rules in %s: %d findings, %d reviewed' % (', '.join(CRITICAL), len(used), len(used) - len(new)))
for x in new:
    print('  NOT REVIEWED ' + x)
for key in sorted(set(reviewed) - used):
    print('  no longer found (remove from reviewed.txt): %s | %s | %s' % key)
# Rule 18.8 again with gcc -Wvla: cppcheck misses arrays sized by a function call or a
# const variable (docs/misra.md, DR-18). The simulator's definitions.h stands in for xc.h.
GCC = shutil.which('gcc')
if GCC:
    vla = set()
    sim = os.path.join(HERE, '..', 'sim')
    for f in own:
        r = subprocess.run([GCC, '-std=gnu99', '-fsyntax-only', '-Wvla', '-Dmain=firmware_main', '-DNDEBUG',
                            '-I' + sim, '-I' + SRC, '-I' + os.path.join(SRC, 'SSS'), '-I' + os.path.join(SRC, 'crypto'),
                            os.path.join(SRC, f)], capture_output=True, text=True)
        for line in r.stderr.splitlines():
            m = re.match(r'.*?([\w.]+):(\d+):\d+: warning: .*variable length array \'(\w+)\'', line)
            if m:
                vla.add((m.group(1), int(m.group(2)), m.group(3)))
    print('\nrule 18.8 by gcc -Wvla: %d arrays sized at run time (DR-18)' % len(vla))
    for f, n, name in sorted(vla):
        print('  %s:%d %s' % (f, n, name))
sys.exit(1 if new else 0)
