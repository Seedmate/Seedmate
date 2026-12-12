# Requirements (SRS): SR-IF-003, SR-OPR-005, SR-HF-001
"""Screen texts that do not fit, found in the sources (rules 6 and 7).

  python text_fit.py            (from anywhere; reads ../../src/*.c)

A text drawn past the right edge is not shown, or drawtext() wraps it to the
start of the next line over another text, and a grid label over 4 characters
is cut by grid_labels() with no warning: the screenshots of the simulator
cannot tell what was lost. Checked, for every call whose position and text
are literals (6 px per character at size 1, the last pixel column empty):
- text_at(x, y, "..."), drawtext(x, y, "...", c, bg, size), slot_row_text(row,
  "...") (x 70): the text ends by x 159; a text at y 98..125 that reaches past
  x 62 is inside the button grid (rule 6; a key note at its left is allowed);
- text_lines(x, y, dy, "A\\nB"): every line, the same way;
- draw_title("..."): 26 characters at most; draw_title_pair("a", c, "b", c):
  a, a space and b, 26 at most;
- grid_labels(), grid_confirm(), grid_pager(), grid_rows_keys(), grid_menu*()
  labels: 4 characters at most;
- help lines (arrays help_*[], draw_help("...")): 26 characters at most;
- fmt(buf, "...") with a literal format drawn by text_at(x, y, buf): %u counted
  as 10 digits, %s not counted (left to the screenshots).
Prints each finding with its file and line; exit 1 if any.
"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', '..', 'src')
W = 160


def literal(arg):
    """The value of an argument made only of string literals, else None."""
    arg = arg.strip()
    if not arg.startswith('"'):
        return None
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', arg)
    if re.sub(r'"((?:[^"\\]|\\.)*)"', '', arg).strip():
        return None
    s = ''.join(parts)
    return bytes(s, 'latin-1').decode('unicode_escape')


def number(arg):
    arg = arg.strip()
    if re.fullmatch(r'\d+', arg):
        return int(arg)
    m = re.fullmatch(r'GRID_X\s*([+-])\s*(\d+)', arg)
    if m:
        return 63 + int(m.group(2)) * (1 if m.group(1) == '+' else -1)
    return None


def calls(text, name):
    """(offset, [args]) of every call of name(...) in text."""
    for m in re.finditer(r'\b%s\s*\(' % re.escape(name), text):
        i, depth, args, cur, s = m.end(), 1, [], '', None
        while i < len(text) and depth:
            c = text[i]
            if s:
                cur += c
                if c == '\\':
                    cur += text[i + 1]
                    i += 1
                elif c == s:
                    s = None
            elif c in '"\'':
                s = c
                cur += c
            elif c == '(':
                depth += 1
                cur += c
            elif c == ')':
                depth -= 1
                if depth:
                    cur += c
            elif c == ',' and depth == 1:
                args.append(cur)
                cur = ''
            else:
                cur += c
            i += 1
        args.append(cur)
        yield m.start(), args


found = []
budgets = []


def report(path, text, at, what):
    line = text.count('\n', 0, at) + 1
    found.append('%s:%d  %s' % (os.path.basename(path), line, what))


def check_span(path, text, at, x, y, s, size=1, label='text'):
    width = 6 * size * len(s) - size              # Its last column of each character is empty: not counted at the end
    if x + width - 1 > W - 1:
        report(path, text, at, '%s "%s" at x %d is %d px wide: ends at x %d, past the edge' % (label, s, x, width, x + width - 1))
    if y is not None and 98 <= y <= 125 and x + width - 1 > 62 and not (x >= 63 and y >= 105):
        report(path, text, at, '%s "%s" at x %d, y %d reaches into the button grid (x 63-153, y 105-125)' % (label, s, x, y))


for path in sorted(glob.glob(os.path.join(SRC, '*.c'))):
    text = open(path, encoding='latin-1').read()
    body = re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group()), text)       # Comments out, offsets kept
    body = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), body, flags=re.S)
    if os.path.basename(path) in ('snake.c',):          # The decoy game is exempt from rules 6 and 7
        continue
    for at, a in calls(body, 'text_at'):
        if len(a) >= 3:
            x, y, s = number(a[0]), number(a[1]), literal(a[2])
            if x is not None and s is not None:
                check_span(path, text, at, x, y, s)
    for at, a in calls(body, 'drawtext'):
        if len(a) >= 6:
            x, y, s, size = number(a[0]), number(a[1]), literal(a[2]), number(a[5])
            if x is not None and s is not None and size:
                check_span(path, text, at, x, y, s, size)
    for at, a in calls(body, 'slot_row_text'):
        if len(a) >= 2 and literal(a[1]) is not None:
            check_span(path, text, at, 70, None, literal(a[1]), label='slot row text')
    for at, a in calls(body, 'text_lines'):
        if len(a) >= 4:
            x, y, dy, s = number(a[0]), number(a[1]), number(a[2]), literal(a[3])
            if x is not None and s is not None:
                for k, part in enumerate(s.split('\n')):
                    check_span(path, text, at, x, None if y is None or dy is None else y + k * dy, part, label='line')
    for at, a in calls(body, 'draw_title'):
        s = literal(a[0]) if a else None
        if s is not None and len(s) > 26:
            report(path, text, at, 'title "%s" has %d characters, 26 fit' % (s, len(s)))
    for at, a in calls(body, 'draw_title_pair'):
        if len(a) >= 3 and literal(a[0]) is not None and literal(a[2]) is not None:
            s = literal(a[0]) + ' ' + literal(a[2])
            if len(s) > 26:
                report(path, text, at, 'title "%s" has %d characters, 26 fit' % (s, len(s)))
    for name in ('grid_labels', 'grid_confirm', 'grid_pager', 'grid_rows_keys', 'grid_menu2', 'grid_menu3', 'grid_page_keys'):
        for at, a in calls(body, name):
            for arg in a:
                s = literal(arg)
                if s is not None and len(s) > 4:
                    report(path, text, at, 'grid label "%s" of %s has %d characters: cut to "%s"' % (s, name, len(s), s[:4]))
    for at, a in calls(body, 'draw_help'):
        s = literal(a[0]) if a else None
        if s is not None and len(s) > 26:
            report(path, text, at, 'help line "%s" has %d characters, 26 fit' % (s, len(s)))
    for m in re.finditer(r'\bhelp_\w+\s*\[\s*\]\s*=\s*\{(.*?)\};', body, re.S):
        for lm in re.finditer(r'"((?:[^"\\]|\\.)*)"', m.group(1)):
            if len(lm.group(1)) > 26:
                report(path, text, m.start(1) + lm.start(), 'help line "%s" has %d characters, 26 fit' % (lm.group(1), len(lm.group(1))))
    # fmt(buf, "...", ...) then text_at(x, y, buf, ...) in the next lines: how many digits the
    # numbers may have together before the text leaves the screen (or reaches the grid);
    # listed for a review against the values they can take (budgets below)
    for at, a in calls(body, 'fmt'):
        if len(a) >= 2 and literal(a[1]) is not None:
            buf = a[0].strip()
            after = body[at:at + 400]
            m = re.search(r'text_at\(\s*(\d+)\s*,\s*(\d+)\s*,\s*%s\s*,' % re.escape(buf), after)
            if m:
                f = literal(a[1])
                n_u, base = f.count('%u'), len(f.replace('%u', '').replace('%s', ''))
                x, y = int(m.group(1)), int(m.group(2))
                right = 62 if 98 <= y <= 125 else W - 1
                digits = (right - x + 2) // 6 - base
                budgets.append((os.path.basename(path), text.count('\n', 0, at) + 1, f, n_u, digits, '%s' in f))
                if digits < n_u:
                    report(path, text, at, 'fmt "%s" at x %d: no room for its numbers' % (f, x))

print('Texts with numbers (fmt): digits the numbers may take together, to compare with their values:')
for f, line, fm, n_u, digits, has_s in budgets:
    print('  %s:%d  "%s"  %d number(s), %d digits%s' % (f, line, fm, n_u, digits, ', plus a %s' if has_s else ''))
print()
for f in found:
    print(f)
print('%d texts that do not fit' % len(found) if found else 'ALL TEXTS FIT')
sys.exit(1 if found else 0)
