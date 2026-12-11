"""What coverage.py found never run: per function, the lines (python report.py [FILE] [MIN])."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(HERE, 'out', 'coverage.json')))
only = sys.argv[1] if len(sys.argv) > 1 else 'main.c'
least = int(sys.argv[2]) if len(sys.argv) > 2 else 1
src = open(os.path.join(HERE, '..', '..', 'src', only), encoding='latin-1').read().split('\n')
missed = [l for f, l, n in d['lines'] if f == only and n == 0]
rows = []
for f, name, count, a, b in d['functions']:
    if f == only:
        m = [l for l in missed if a <= l <= b]
        t = sum(1 for ff, l, n in d['lines'] if ff == only and a <= l <= b)
        if len(m) >= least:
            rows.append((len(m), t, name, count, a, m))
for n, t, name, count, a, m in sorted(rows, reverse=True):
    spans, s = [], None
    for l in m:
        if s is None or l > e + 2:
            if s is not None:
                spans.append((s, e))
            s = l
        e = l
    spans.append((s, e))
    print('%4d of %4d  %s%s  %s' % (n, t, name, '' if count else '  NEVER RUN', ' '.join('%d-%d' % x if x[0] != x[1] else str(x[0]) for x in spans)))
