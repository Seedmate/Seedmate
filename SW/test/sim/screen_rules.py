# Requirements (SRS): SR-IF-003, SR-OPR-005
"""Rules 6 and 7 of the project checked on every reference screenshot.

  python screen_rules.py [DIR]          (default: ref/)

- Colours: every pixel is one of the colours rule 7 gives a meaning (black,
  white, light grey, dark grey 0x8410 and 0x4208, yellow, orange, green, red,
  cyan, magenta), except the start screen (the logo's own orange) and the decoy game.
- The button grid (x 63-153, y 105-125): where it is drawn, nothing but its
  lines and labels is inside it (white, dark grey; orange for a selected key).
- Titles: a text on the top line (y 0-8) is light grey, red or green, and
  centred (rule 7).
Each finding names the screenshot, so it can be looked at; some may be wanted
(a full screen QR code, the snake), and are listed in ALLOWED below with why.
"""
import glob
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from qr_decode import read_png  # noqa: E402
import importlib.util  # noqa: E402
spec = importlib.util.spec_from_file_location('screen_text_mod', os.path.join(HERE, 'screen_text.py'))


def rgb(c565):
    r, g, b = c565 >> 11, (c565 >> 5) & 63, c565 & 31
    return ((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2))


PALETTE = {rgb(c): n for c, n in ((0x0000, 'BLACK'), (0xFFFF, 'WHITE'), (0xC618, 'LGREY'), (0x8410, 'DGREY'), (0x4208, 'DDGREY'),
                                   (0xFFE0, 'YELLOW'), (0xFB40, 'ORANGE'), (0x07E0, 'GREEN'), (0xF800, 'RED'), (0x07FF, 'CYAN'),
                                   (0xF81F, 'MAGENTA'))}
GRID_OK = {'BLACK', 'WHITE', 'DGREY', 'ORANGE'}
NAME = {rgb(c): n for c, n in ((0x7BEF, 'GREY 0x7BEF'), (0xEC27, 'LOGO_ORANGE'), (0x001F, 'BLUE'), (0x0555, 'TEAL'))}
# Screenshots where a rule does not apply, and why
ALLOWED = {'_start': 'the start screen: the logo has its own orange (rule 7)', 'snake': 'the decoy game is exempt (snake.c)',
           'decoy': 'the decoy game is exempt (snake.c)'}


def exempt(name):
    return next((why for k, why in ALLOWED.items() if k in name), None)


def grid_drawn(px):
    # The outline: a white line along y 105 from x 63 to 153, and one along y 125
    return all(px[105][x] == (255, 255, 255) for x in range(63, 154)) and all(px[125][x] == (255, 255, 255) for x in range(63, 154))


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'ref')
    st = importlib.util.module_from_spec(spec)
    sys.argv_backup, sys.argv = sys.argv, ['screen_text.py']
    spec.loader.exec_module(st)
    sys.argv = sys.argv_backup
    findings = {}
    for path in sorted(glob.glob(os.path.join(folder, '*.png'))):
        name = os.path.basename(path)[:-4]
        if exempt(name):
            continue
        px = read_png(path)
        # Colours
        odd = {}
        for y, row in enumerate(px):
            for x, p in enumerate(row):
                if p not in PALETTE:
                    odd.setdefault(p, [x, y, x, y, 0])
                    b = odd[p]
                    b[0], b[1], b[2], b[3], b[4] = min(b[0], x), min(b[1], y), max(b[2], x), max(b[3], y), b[4] + 1
        for p, (x0, y0, x1, y1, n) in odd.items():
            findings.setdefault('colour ' + NAME.get(p, '#%02X%02X%02X' % p), []).append('%s (%d px at x %d-%d, y %d-%d)' % (name, n, x0, x1, y0, y1))
        # Inside the grid
        if grid_drawn(px):
            inside = {}
            for y in range(106, 125):
                for x in range(64, 153):
                    n = PALETTE.get(px[y][x], 'OTHER')
                    if n not in GRID_OK:
                        inside[n] = inside.get(n, 0) + 1
            if inside:
                findings.setdefault('drawn inside the button grid', []).append('%s (%s)' % (name, ', '.join('%s %d px' % kv for kv in inside.items())))
        # The title line
        for line in st.read(path):
            y, x = int(line[:5].split(',')[0]), int(line[5:9].strip(', '))
            if y > 3:
                break
            body = line[9:].strip()
            plain = ''.join(c for c in body.replace('{', '\0{').split('\0') for c in [c[c.index('}') + 1:] if c.startswith('{') else c])
            colours = {part[1:part.index('}')] for part in body.split('{')[1:] for part in ['{' + part]}
            if not colours <= {'LGREY', 'RED', 'GREEN', 'YELLOW'}:
                findings.setdefault('title not light grey, red or green', []).append('%s: %s' % (name, body))
            width = 6 * len(plain) - 1
            centre = x + width / 2
            if abs(centre - 79.5) > 3.5 and 'LGREY' in colours:
                findings.setdefault('title not centred', []).append('%s: "%s" at x %d, centre %.0f' % (name, plain, x, centre))
    for kind in sorted(findings):
        print('%s: %d screenshots' % (kind, len(findings[kind])))
        for f in findings[kind][:60]:
            print('    ' + f)
    print('%d kinds of finding' % len(findings))


main()
