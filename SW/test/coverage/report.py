"""What coverage.py found never run: per function, the lines (python report.py [FILE] [MIN]),
or with --outcomes, the lines whose decisions have an outcome no test takes
(python report.py --outcomes FILE): line, outcomes taken of all, and the code."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(HERE, 'out', 'coverage.json')))
def justified_lines():
    just = {}
    for row in open(os.path.join(HERE, 'justified.txt'), encoding='utf-8'):
        if row.strip() and not row.startswith('#'):
            f, code, why = (x.strip() for x in row.split('|', 2))
            just.setdefault(f, []).append((code, why))
    return just


if len(sys.argv) > 1 and sys.argv[1] == '--summary':     # Outcomes taken and justified, per file
    just, srcs, tot = justified_lines(), {}, [0, 0, 0]
    files = sorted({r[0] for r in d['outcomes']})
    print('%-30s %8s %7s %9s %6s %6s' % ('file', 'outcomes', 'taken', 'justified', 'open', '%'))
    for f in files:
        rows = [r for r in d['outcomes'] if r[0] == f]
        n = sum(r[2] for r in rows)
        t = sum(r[3] for r in rows)
        src = srcs.setdefault(f, open(os.path.join(HERE, '..', '..', 'src', f), encoding='latin-1').read().split('\n'))
        j = sum(r[2] - r[3] for r in rows if r[3] < r[2] and any(c in src[r[1] - 1] for c, _ in just.get(f, [])))
        tot = [tot[0] + n, tot[1] + t, tot[2] + j]
        if n:
            print('%-30s %8d %7d %9d %6d %5.1f%%' % (f, n, t, j, n - t - j, 100.0 * (t + j) / n))
    print('%-30s %8d %7d %9d %6d %5.1f%%' % ('all', tot[0], tot[1], tot[2], tot[0] - tot[1] - tot[2], 100.0 * (tot[1] + tot[2]) / tot[0]))
    sys.exit(0)
if len(sys.argv) > 2 and sys.argv[1] == '--outcomes':
    f = sys.argv[2]
    src = open(os.path.join(HERE, '..', '..', 'src', f), encoding='latin-1').read().split('\n')
    just = [c for c, _ in justified_lines().get(f, [])]
    rows = [(l, n, t) for ff, l, n, t in d['outcomes'] if ff == f and t < n and not any(c in src[l - 1] for c in just)]
    for l, n, t in rows:
        print('%5d  %d/%d  %s' % (l, t, n, src[l - 1].strip()[:110]))
    print('%s: %d lines with an outcome neither taken nor justified, %d outcomes' % (f, len(rows), sum(n - t for _, n, t in rows)))
    sys.exit(0)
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
