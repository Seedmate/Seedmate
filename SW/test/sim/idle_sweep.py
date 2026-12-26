# Requirements (SRS): SR-SEC-002, SR-SET-005, SR-SSS-008
"""AUTO UNLOAD at every screen that waits for a key, in every flow of
ram_flows.py.

  python idle_sweep.py [FLOW...]      (after build_sim.bat: it uses its card images)

For each flow, and for each key of it (its includes expanded), the simulator
runs the flow up to that key, then nothing for ten minutes and a second (the
factory AUTO UNLOAD; thirty in the flows of a Shamir split), and writes the variables and the live stack. What must
hold at every one of those points:
- the screen is the AUTO UNLOAD message (title AUTO UNLOAD, "SEED AND KEYS
  WIPED"), or the main menu or the start screen, where it does not run;
- nothing of the seeds of the flow, nor its other secrets, is left in RAM
  (check_ram.py clean), whatever the flow was doing when it fired.
AUTO UNLOAD leaves the flow with longjmp() to the loop of main(), the
riskiest way out for the wipe. Results in out/idle/. Several runs at once, each
with its flows: give each its own folder with IDLE_OUT.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = os.environ.get('IDLE_OUT', 'idle')           # Another folder of out/ for each run at the same time
OUT = os.path.join(HERE, 'out', NAME)
PY = sys.executable
os.makedirs(OUT, exist_ok=True)
src = open(os.path.join(HERE, 'ram_flows.py'), encoding='utf-8').read()
G = {'__file__': os.path.join(HERE, 'ram_flows.py')}
exec(src[:src.index('def run(')], G)
FLOWS = G['FLOWS']


def expand(script):
    """The lines of a script with its includes put in place."""
    out = []
    for line in script.splitlines():
        if line.startswith('include '):
            out += expand(open(os.path.join(HERE, line.split(None, 1)[1].strip())).read())
        elif line.strip() and not line.startswith('#'):
            out.append(line)
    return out


def text(path):
    r = subprocess.run([PY, os.path.join(HERE, 'screen_text.py'), path], capture_output=True, text=True)
    return ' | '.join(re.sub(r'^\s*\d+,\s*\d+ ', '', l) for l in r.stdout.splitlines()[1:])


bad = total = 0
for name, (script, seeds, texts, alone) in FLOWS.items():
    if len(sys.argv) > 1 and name not in sys.argv[1:]:
        continue
    lines = expand(script)
    keys = [i for i, l in enumerate(lines) if l.startswith('key ')]
    problems = []
    wait = 1801000 if name in ('shamir', 'idle, shamir') else 601000      # The shares of a split: 30 minutes (SR-SSS-008)
    for k, at in enumerate(keys):
        # Up to this key, then ten minutes with no key; a "shot" or "snap" of the flow is left out
        body = [l for l in lines[:at + 1] if not re.match(r'(shot|snap) ', l)]
        path = os.path.join(OUT, 'flow.txt')
        open(path, 'w', newline='\n').write('\n'.join(body) + '\nwait %d\nshot idle\nram out/%s/idle.bin\n' % (wait, NAME))
        r = subprocess.run([os.path.join(HERE, 'seedmate_sim.exe'), path, OUT, '1'], cwd=HERE, capture_output=True, text=True, timeout=900)
        total += 1
        screen = text(os.path.join(OUT, 'idle.png'))
        if 'script done' not in r.stdout:
            problems.append('key %d (%s): the simulator did not finish: %s' % (k + 1, lines[at], r.stdout[-120:]))
            continue
        fired = 'AUTO UNLOAD' in screen and 'WIPED' in screen
        home = re.search(r'\{LGREY\}SEEDMATE|S E E D M A T E', screen) is not None
        if not fired and not home:
            problems.append('key %d (%s): no AUTO UNLOAD after %d minutes: %s' % (k + 1, lines[at], wait // 60000, screen[:110]))
            continue
        for words, pw in seeds:
            args = [PY, os.path.join(HERE, 'check_ram.py'), os.path.join(OUT, 'idle.bin'), words, pw, 'clean']
            for t in texts:
                args += ['--text', t]
            c = subprocess.run(args, capture_output=True, text=True)
            if c.returncode != 0:
                found = [l.strip() for l in c.stdout.splitlines() if ' bytes of ' in l]
                problems.append('key %d (%s), %s: %d secrets left: %s' % (k + 1, lines[at], 'fired' if fired else 'home',
                                                                       len(found), '; '.join(found[:3])))
    bad += len(problems)
    print('%-5s %-22s %3d waiting points%s' % ('ok' if not problems else 'BAD', name, len(keys), '' if not problems else ''), flush=True)
    for p in problems:
        print('      ' + p, flush=True)
print('%d points, %s' % (total, 'ALL TESTS PASSED' if bad == 0 else '%d WRONG' % bad))
sys.exit(bad != 0)
