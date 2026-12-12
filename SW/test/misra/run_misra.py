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
