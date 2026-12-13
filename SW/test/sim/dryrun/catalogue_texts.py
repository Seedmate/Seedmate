# Screen texts quoted by the device test catalogue that the firmware does not contain.
# Every upper case text in quotes in docs/validation/firmware_validation.html is split at " / "
# (a line break on screen) and each part, numbers taken out, is looked for in the string
# literals of the app and bootloader sources. What is not found is printed with its test id:
# a test that would fail on wording, or a text built from pieces (to be read by hand).
# A text of several lines (text_lines()) is also looked for with its breaks as spaces,
# and the texts of the signing page are read too (HOST-03).
# python test/sim/dryrun/catalogue_texts.py
import glob
import os
import re

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))      # SW

src = ''
for f in glob.glob('src/**/*.[ch]', recursive=True) + glob.glob('../bootloader/src/*.[ch]'):
    src += open(f, encoding='latin-1').read()
lits = re.findall(r'"((?:[^"\\\n]|\\.)*)"', src)
lits += re.findall(r'"([^"\n]*)"', open('signatures/lms_sign.html', encoding='utf-8').read())
blob = '\n'.join(l.replace('\\n', '\n') for l in lits) + '\n' + '\n'.join(l.replace('\\n', ' ') for l in lits)

page = open('docs/validation/firmware_validation.html', encoding='utf-8').read()
i = page.index('const TESTS')
page = page[i:page.index('\n];', i)]
cur, seen = None, set()
for line in page.split('\n'):
    m = re.search(r"id: '([A-Z0-9]+-\d+)'", line)
    if m:
        cur = m.group(1)
    for q in re.findall(r'"([^"]{3,}?)"', line):
        q = q.replace('\\', '')
        if not re.search(r'[A-Z]{3}', q) or re.search(r'[a-z]{3}', q):
            continue                            # Screen texts are upper case; data is not
        for part in re.split(r'\s+/\s+|\.\.\.', q):
            part = part.strip(' .,()')
            pat = re.sub(r'\b(N|n|M|\d+(\.\d+)?|X+|x+)\b', '#', part)
            pieces = [p.strip(' :') for p in pat.split('#') if len(p.strip(' :')) >= 3]
            if not pieces or all(p in blob for p in pieces):
                continue
            if (cur, part) not in seen:
                seen.add((cur, part))
                print('%-8s %s' % (cur, part))
