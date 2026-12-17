"""Checks the form of the requirements of SW/docs/qa/software-requirements-specification.md (software, SR-)
and SW/docs/qa/hardware-requirements-specification.md (hardware, HR-) (phase 1 of the quality programme,
software-product-assurance-plan.md): every requirement row has a unique identifier <SR|HR>-<AREA>-<nnn>
of the area of its section, a text with "shall", a verification and a
validation method, each one or more of T, A, R, I separated by commas
(ECSS-Q-ST-80_0720238), and a source. Prints the count per area and per
method. With no argument it checks both files, and then the register
SW/docs/qa/deviations-and-waivers.md: unique ids DEV-<nnn>, kind Deviation
or Waiver, a state Open or Closed, and every requirement it names present in
the specifications.

    python check_srs.py [path of a requirements file ...]
"""
import os
import re
import sys
from collections import Counter

here = os.path.dirname(os.path.abspath(__file__))
paths = sys.argv[1:] or [os.path.join(here, '../../docs/qa/software-requirements-specification.md'),
                         os.path.join(here, '../../docs/qa/hardware-requirements-specification.md')]


all_ids = set()
referenced = []         # (path, lines) of each specification, for the cross references


def check_references():
    """Every SR- / HR- identifier named anywhere in the specifications exists."""
    errors = []
    for path, lines in referenced:
        for n, line in enumerate(lines, 1):
            for r in re.findall(r'\b(?:SR|HR)-[A-Z0-9]+-\d{3}\b', line):
                if r not in all_ids:
                    errors.append('%s:%d: names %s, not in the specifications' % (os.path.basename(path), n, r))
    for e in errors:
        print('ERROR', e)
    return errors


def check(path):
    lines = open(path, encoding='utf-8').read().split('\n')
    prefix = 'HR' if os.path.basename(path).lower().startswith('hardware') else 'SR'
    errors, seen = [], {}
    area_of_section = None
    per_area, ver, val, deleted = Counter(), Counter(), Counter(), Counter()
    for n, line in enumerate(lines, 1):
        h = re.match(r'#{3,4} .*\(([A-Z0-9]+)\)\s*$', line)
        if h:
            area_of_section = h.group(1)
            continue
        if line.startswith('#'):
            area_of_section = None
        if not line.startswith('| %s-' % prefix):
            continue
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) != 5:
            errors.append('%d: %d columns, 5 expected' % (n, len(cells)))
            continue
        rid, text, v, w, src = cells
        m = re.fullmatch(prefix + r'-([A-Z0-9]+)-(\d{3})', rid)
        if not m:
            errors.append('%d: identifier %r not %s-<AREA>-<nnn>' % (n, rid, prefix))
            continue
        if area_of_section is None or m.group(1) != area_of_section:
            errors.append('%d: %s is not in the section of its area (%s)' % (n, rid, area_of_section))
        if rid in seen:
            errors.append('%d: %s already used on line %d' % (n, rid, seen[rid]))
        seen[rid] = n
        if text.startswith('Deleted'):
            # A removed requirement keeps its number: no methods, not counted
            if (v, w) != ('-', '-') or not src:
                errors.append('%d: %s deleted: methods "-" and a source expected' % (n, rid))
            deleted[m.group(1)] += 1
            continue
        if ' shall ' not in ' ' + text + ' ':
            errors.append('%d: %s has no "shall"' % (n, rid))
        for kind, x in (('verification', v), ('validation', w)):
            if not re.fullmatch(r'[TARI](, [TARI])*', x):
                errors.append('%d: %s %s method %r not T, A, R, I or a list of them' % (n, rid, kind, x))
        if not src:
            errors.append('%d: %s has no source' % (n, rid))
        per_area[m.group(1)] += 1
        for k in v.split(', '):
            ver[k] += 1
        for k in w.split(', '):
            val[k] += 1

    # Numbers of each area run 001..N with no gap (a removed one stays, marked deleted)
    nums = {}
    for rid in seen:
        _, area, num = rid.split('-')
        nums.setdefault(area, []).append(int(num))
    for area, ns in nums.items():
        if sorted(ns) != list(range(1, len(ns) + 1)):
            errors.append('%s-%s: numbers %s not 1..%d' % (prefix, area, sorted(ns), len(ns)))
    referenced.append((path, lines))

    print(os.path.basename(path))
    for e in errors:
        print('ERROR', e)
    print('%d requirements in %d areas%s' % (sum(per_area.values()), len(per_area),
          ', %d deleted' % sum(deleted.values()) if deleted else ''))
    print('  ' + ', '.join('%s %d' % kv for kv in sorted(per_area.items())))
    print('verification: ' + ', '.join('%s %d' % (k, ver[k]) for k in 'TARI'))
    print('validation:   ' + ', '.join('%s %d' % (k, val[k]) for k in 'TARI'))
    all_ids.update(seen)
    return errors


def check_register(path):
    errors, seen, open_n = [], set(), 0
    for n, line in enumerate(open(path, encoding='utf-8').read().split('\n'), 1):
        if not line.startswith('| DEV-'):
            continue
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) != 9:
            errors.append('%d: %d columns, 9 expected' % (n, len(cells)))
            continue
        rid, kind, req, state = cells[0], cells[1], cells[2], cells[8]
        if not re.fullmatch(r'DEV-\d{3}', rid) or rid in seen:
            errors.append('%d: identifier %r not DEV-<nnn> or used twice' % (n, rid))
        seen.add(rid)
        if kind not in ('Deviation', 'Waiver'):
            errors.append('%d: %s kind %r not Deviation or Waiver' % (n, rid, kind))
        if state not in ('Open', 'Closed'):
            errors.append('%d: %s state %r not Open or Closed' % (n, rid, state))
        open_n += state == 'Open'
        named = re.findall(r'\b(?:SR|HR)-[A-Z0-9]+-\d{3}\b', req)
        if not named:
            errors.append('%d: %s names no requirement' % (n, rid))
        for r in named:
            if r not in all_ids:
                errors.append('%d: %s names %s, not in the specifications' % (n, rid, r))
    print(os.path.basename(path))
    for e in errors:
        print('ERROR', e)
    print('%d entries, %d open' % (len(seen), open_n))
    return errors


MATRIX_TOTALS = {'Q': 296, 'E': 278}     # requirements of AD2 and AD1 (their annex tables)


def check_matrix(path, spap):
    """tailoring-matrix.md: every requirement once per standard, a known
    status, each deviation named defined (D1..Dn in SPAP section 9, or
    proposed in section 3 of the matrix), the summary equal to the rows."""
    text = open(path, encoding='utf-8').read()
    errors = []
    in_force = set(re.findall(r'^\| (D\d+) \|', open(spap, encoding='utf-8').read(), re.M))
    proposed = set(re.findall(r'^\| (D\d+) \|', text.split('## 4.')[0].split('## 3.')[-1], re.M))
    known = re.compile(r'(Applied|Planned, phase [123]|Planned, HW test spec|Tailored, D\d+|Proposed D\d+|'
                       r'Open(, (analyses|reuse file|user support|SPAP wording))?|Not applicable|Deleted)$')
    std, seen, counts = None, set(), {}
    for n, line in enumerate(text.split('\n'), 1):
        if line.startswith('## 6.'):
            std = 'Q'
        elif line.startswith('## 7.'):
            std = 'E'
        elif line.startswith('## '):
            std = None          # the sections after 7 (change record) hold no requirements
        if std is None or not re.match(r'\| \d', line):
            continue
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) != 6:
            errors.append('%d: %d columns, 6 expected' % (n, len(cells)))
            continue
        rid, status = std + cells[1], cells[4]
        if rid in seen:
            errors.append('%d: %s listed twice' % (n, cells[1]))
        seen.add(rid)
        if not known.match(status):
            errors.append('%d: %s status %r unknown' % (n, cells[1], status))
        m = re.search(r'D(\d+)$', status)
        if m:
            d = 'D' + m.group(1)
            if status.startswith('Tailored') and d not in in_force:
                errors.append('%d: %s names %s, not in SPAP section 9' % (n, cells[1], d))
            if status.startswith('Proposed') and d not in proposed:
                errors.append('%d: %s names %s, not proposed in section 3' % (n, cells[1], d))
        if not cells[5] and status not in ('Deleted',):
            errors.append('%d: %s has no evidence or reason' % (n, cells[1]))
        counts.setdefault(status, [0, 0])[0 if std == 'Q' else 1] += 1
    for k, total in MATRIX_TOTALS.items():
        got = sum(1 for r in seen if r[0] == k)
        if got != total:
            errors.append('%s: %d requirements listed, %d in the standard' % (k, got, total))
    summary = text.split('## 5.')[1].split('## 6.')[0]
    for status, (q, e) in counts.items():
        if '| %s | %d | %d | %d |' % (status, q, e, q + e) not in summary:
            errors.append('summary row for %r does not match the rows (%d, %d)' % (status, q, e))
    # No summary row for a status no requirement has, and the total row right
    rows = [l for l in summary.split('\n') if re.match(r'\| [^|-]', l) and not l.startswith('| Status')]
    totals = [l for l in rows if '**' in l]
    if len(rows) - len(totals) != len(counts):
        errors.append('summary has %d status rows, the matrix %d statuses' % (len(rows) - len(totals), len(counts)))
    q_all, e_all = MATRIX_TOTALS['Q'], MATRIX_TOTALS['E']
    if not any(re.search(r'\| \**%d\** \| \**%d\** \| \**%d\** \|' % (q_all, e_all, q_all + e_all), l) for l in totals):
        errors.append('summary total row is not %d | %d | %d' % (q_all, e_all, q_all + e_all))
    print(os.path.basename(path))
    for e in errors:
        print('ERROR', e)
    print('%d requirements, %d statuses' % (len(seen), len(counts)))
    return errors


failed = False
for p in paths:
    failed = bool(check(p)) or failed
if not sys.argv[1:]:
    failed = bool(check_references()) or failed
    failed = bool(check_register(os.path.join(here, '../../docs/qa/deviations-and-waivers.md'))) or failed
    failed = bool(check_matrix(os.path.join(here, '../../docs/qa/tailoring-matrix.md'),
                               os.path.join(here, '../../docs/qa/software-product-assurance-plan.md'))) or failed
sys.exit(1 if failed else 0)
