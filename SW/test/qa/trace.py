"""Crosses the requirements of the SRS with the device test catalogue and with
the benches of the PC.

  python test/qa/trace.py          what is wrong or missing
  python test/qa/trace.py --all    every requirement with the tests that name it

A requirement is covered when a test of the catalogue names its identifier
(validation), and when a bench names it (verification): its sources, or a
script of the simulator that build_sim.bat runs, in a line "Requirements (SRS)"
or in the text.
Validation method T must be covered; another method (analysis, review,
inspection) is listed apart, since its evidence is not a device test.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRS = os.path.join(HERE, '..', '..', 'docs', 'qa', 'software-requirements-specification.md')
PAGE = os.path.join(HERE, '..', '..', 'docs', 'validation', 'firmware_validation.html')


def requirements():
    """Identifier -> (text, verification, validation), the deleted ones left out."""
    out = {}
    for line in open(SRS, encoding='utf-8'):
        m = re.match(r'\| (SR-[A-Z0-9]+-\d{3}) \| (.*) \| ([^|]*) \| ([^|]*) \| ([^|]*) \|\s*$', line)
        if m and m[3].strip() != '-':
            out[m[1]] = (m[2], m[3].strip(), m[4].strip())
    return out


def tests():
    """Test id -> its text in the page."""
    page = open(PAGE, encoding='utf-8').read()
    out = {}
    for part in re.split(r"(?=\{ id: ')", page)[1:]:
        out[re.match(r"\{ id: '([^']+)'", part)[1]] = part
    return out


def names(text):
    """The identifiers of a text, "SR-X-003 to SR-X-006" being all four."""
    out = set(re.findall(r'SR-[A-Z0-9]+-\d{3}', text))
    for area, first, last in re.findall(r'(SR-[A-Z0-9]+)-(\d{3}) to \1-(\d{3})', text):
        out.update('%s-%03d' % (area, n) for n in range(int(first), int(last) + 1))
    return out


def benches():
    """Identifier -> the bench files that name it."""
    out, test = {}, os.path.join(HERE, '..')
    battery = open(os.path.join(test, 'sim', 'build_sim.bat'), encoding='utf-8').read()
    for folder in (test, os.path.join(test, '..', '..', 'bootloader', 'test')):
        for root, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if d not in ('qa', 'out', 'ref', 'dryrun')]
            for f in files:
                stem, ext = os.path.splitext(f)
                if ext not in ('.c', '.js', '.py', '.sh', '.txt'):
                    continue
                if ext == '.txt' and (os.path.basename(root) != 'sim' or not re.search(r'\b%s\b' % stem, battery)):
                    continue
                text = open(os.path.join(root, f), encoding='utf-8', errors='ignore').read()
                for rid in names(text):
                    out.setdefault(rid, []).append(os.path.relpath(os.path.join(root, f), test).replace(os.sep, '/'))
    return out


def main():
    reqs, page = requirements(), tests()
    named = {}
    for tid, text in page.items():
        for rid in names(text):
            named.setdefault(rid, []).append(tid)
    run = benches()
    unknown = sorted((set(named) | set(run)) - set(reqs))
    untested = [r for r in reqs if r not in run and 'T' in reqs[r][1]]
    missing = [r for r in reqs if r not in named and 'T' in reqs[r][2]]
    other = [r for r in reqs if r not in named and 'T' not in reqs[r][2]]
    if '--all' in sys.argv:
        for r in reqs:
            print(r, reqs[r][1] + '/' + reqs[r][2], ' '.join(named.get(r, ['-'])), '|', ' '.join(run.get(r, ['-'])))
        return
    for r in unknown:
        print('UNKNOWN OR DELETED', r, 'named by', ' '.join(named.get(r, []) + run.get(r, [])))
    for r in missing:
        print('NO TEST', r, reqs[r][0])
    for r in untested:
        print('NO BENCH', r, reqs[r][0])
    for t in page:
        if not names(page[t]):
            print('test that names no requirement:', t)
    for r in other:
        print('no test, validated by', reqs[r][2], r)
    print('%d requirements, %d named by a test, %d validated by test and not named, %d by another method; %d tests'
          % (len(reqs), len(reqs) - len(missing) - len(other), len(missing), len(other), len(page)))
    print('%d verified by test, %d of them named by a bench' % (sum('T' in q[1] for q in reqs.values()), sum('T' in reqs[r][1] for r in reqs if r in run)))
    sys.exit(1 if unknown or missing or untested else 0)


if __name__ == '__main__':
    main()
