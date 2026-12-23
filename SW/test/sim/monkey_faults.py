# Requirements (SRS): SR-SEC-002, SR-SET-005, SR-REL-003
"""Random keys with the hardware failing at random under them.

  python monkey_faults.py [SECONDS [FIRST_SEED]]      (after build_sim.bat and dryrun/build_ub.sh)
  python monkey_faults.py --runs N [FIRST_SEED]       so many runs, however long they take
  python monkey_faults.py --seed N                    one run again, its script and screens kept

Each run starts from one of the flows of ram_flows.py (a wallet loaded, a
PSBT signed, the vault open, a Shamir merge half done...), so the random keys
begin deep in the firmware, then presses up to 600 random keys (some held,
some two at once, some long waits). Between them, and in the middle of what
the firmware is doing ("later"), the hardware changes: the card is taken out,
put back or changed for another, its reads and writes fail or store a byte
wrong, the scanner is cut off, damages bytes or has a code in front (seeds,
addresses, descriptors, UR and BBQr frames, junk), and the cells go low.
It runs on the undefined behaviour build (sim_ub.exe): an array overrun, a
signed overflow, a bad shift or a broken stack ends the run at once.

Then the hardware works again and nobody touches the device. What must hold:
- the run got to its end: no trap, no screen that stopped asking for a key;
- AUTO UNLOAD fired, or the main menu or the start screen was there: no
  FAULT DETECTED, no STACK OVERFLOW, no flow that never waits again;
- the device answers the next key;
- nothing of the seeds of the starting flow is left in RAM (check_ram.py).
A run that ends in UPDATE FIRMWARE (the keys chose it) is right too.
A failure is written with its seed. Results in out/monkey/.
"""
import concurrent.futures
import os
import random
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out', 'monkey')
PY = sys.executable
src = open(os.path.join(HERE, 'ram_flows.py'), encoding='utf-8').read()
G = {'__file__': os.path.join(HERE, 'ram_flows.py')}
exec(src[:src.index('def run(')], G)
FLOWS = {k: v for k, v in G['FLOWS'].items() if not k.startswith('idle')}
CARDS = [c for c in ('sd_card', 'sd_card_entries', 'sd_card_kef', 'sd_card_ids', 'sd_card_legacy', 'sd_card_ms7', 'sd_card_vault_full',
                     'sd_card_no_vault', 'fat_card', 'fat_hostile', 'fat_many', 'fat_full', 'fat_ms', 'fat_refusals', 'fat_types')
         if os.path.exists(os.path.join(HERE, 'out', c + '.img'))]
KEYS = ['OK'] * 30 + ['DOWN'] * 20 + ['UP'] * 8 + ['RIGHT'] * 14 + ['LEFT'] * 10 + ['BACK'] * 12
B43 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:'
TEXTS = ['126805350810068504330811138517900421057005671313', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'Correct-Horse-Battery-77',
         '51GFLSCA:VCUKT7+T6E.60FDF3+GZOWP7G62+1H7*TT/01ZVXBML+F*:CW/Q/+:K+Y', 'bitcoin:bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu?amount=1',
         'abandon ' * 11 + 'about', 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl', '9999' * 12, 'A' * 900, 'B$ZP0100' + 'A' * 300,
         'UR:CRYPTO-PSBT/1-3/LPADAXCSENCYLKTNFLHDCXHKAOFRFHKGMHHKPFHYMKSAVOWLKG', 'wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub']
FRAMES = [f for f in ('ur_high_r', 'bbqr_taproot') if os.path.exists(os.path.join(HERE, 'out', f + '.txt'))]


def expand(script):
    """The lines of a script with its includes put in place, without its screenshots."""
    out = []
    for line in script.splitlines():
        if line.startswith('include '):
            out += expand(open(os.path.join(HERE, line.split(None, 1)[1].strip())).read())
        elif line.strip() and not line.startswith('#') and not re.match(r'(shot|snap|settings|ram|card save|expect) ', line):
            out.append(line)
    return out


def fault(rnd):
    """One change of the hardware, and whether it may come in the middle of an operation."""
    kind = rnd.randrange(12)
    if kind < 3:
        what = rnd.choice(['read', 'write', 'garble', 'flip', 'addr', 'wflip', 'pull'])
        more = rnd.choice(['', '', ',%d' % rnd.randrange(1, 60)])
        return 'card fail %s,%d%s' % (what, rnd.choice([1, 2, 3, rnd.randrange(1, 40), rnd.randrange(1, 3000)]), more), True
    if kind < 5:
        return rnd.choice(['card back', 'card back', 'card none']), True
    if kind < 7:
        return 'card file out/%s.img' % rnd.choice(CARDS), True
    if kind == 7:
        return 'battery %d' % rnd.choice([3300, 3300, 3300, 3050, 2900, 2960]), True
    if kind == 8:
        return 'scan %s' % rnd.choice(['off', 'on', 'on', 'bad', 'good', 'good', 'none']), True
    if kind == 9 and FRAMES:
        return 'scan frames out/%s.txt %d' % (rnd.choice(FRAMES), rnd.choice([100, 200, 400])), False
    if kind == 10:
        return 'scan hex %s' % ''.join('%02X' % rnd.randrange(256) for _ in range(rnd.choice([16, 32, 1, 50]))), True
    text = rnd.choice(TEXTS) if rnd.random() < 0.8 else ''.join(rnd.choice(B43) for _ in range(rnd.randrange(1, 400)))
    return 'scan text %s' % text, False


def build(seed, folder):
    rnd = random.Random(seed)
    flow = rnd.choice(sorted(FLOWS))
    lines = ['settings out/monkey/%s/settings.txt' % os.path.basename(folder)] + expand(FLOWS[flow][0])
    # Half of the runs with every function turned on and the quickest KEF (SEEDQR, UNENCRYPTED SD,
    # STOPWATCH, SIGN WITHOUT PREV TX; the decoy off and AUTO UNLOAD at its default)
    open(os.path.join(folder, 'settings.txt'), 'w').write('FE00E9\n' if rnd.random() < 0.5 else 'FFFFFF\n')
    start = rnd.randrange(len(lines) // 2, len(lines) + 1)      # Also from the middle of the flow
    lines = lines[:max(start, 1)]
    held, pending = None, 0
    for _ in range(rnd.choice([60, 200, 600])):
        if rnd.random() < 0.10:
            what, anywhere = fault(rnd)
            if anywhere and pending < 2 and rnd.random() < 0.5:
                lines.append('later %s %s' % (rnd.choice(['%d' % rnd.randrange(100, 4000), '%dt' % rnd.randrange(1, 80)]), what))
                pending += 1
            else:
                lines.append(what)
        if rnd.random() < 0.02:                                 # A key in the middle of what comes next
            t = rnd.randrange(1, 60)
            lines += ['later %dt hold BACK' % t, 'later %dt release BACK' % (t + 25)]
            pending += 2
        if held is None and rnd.random() < 0.01:
            held = rnd.choice(KEYS)
            lines.append('hold %s' % held)
        elif held is not None and rnd.random() < 0.25:
            lines.append('release %s' % held)
            held = None
        if rnd.random() < 0.002:
            lines.append('wait 601000')
        ms = ' %d' % rnd.choice([600, 900, 2500]) if rnd.random() < 0.03 else ''
        lines.append('key %s%s' % (rnd.choice(KEYS), ms))
        if pending >= 4:                                        # The simulator keeps eight
            lines += ['wait 5000', 'later none', 'release BACK']
            pending = 0
    lines += ['wait 5000', 'later none'] + ['release %s' % k for k in ('OK', 'BACK', 'UP', 'DOWN', 'LEFT', 'RIGHT')]
    lines += ['scan on', 'scan good', 'scan none', 'battery 3300', 'card none', 'wait 1801000', 'shot end', 'ram out/monkey/%s/end.bin' % os.path.basename(folder),
              'key OK', 'shot next']
    open(os.path.join(folder, 'script.txt'), 'w', newline='\n').write('\n'.join(lines) + '\n')
    return flow


def text(path):
    r = subprocess.run([PY, os.path.join(HERE, 'screen_text.py'), path], capture_output=True, text=True)
    return ' | '.join(re.sub(r'^\s*\d+,\s*\d+ ', '', l) for l in r.stdout.splitlines()[1:])


def run(seed, keep=False):
    folder = os.path.join(OUT, str(seed))
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    flow = build(seed, folder)
    keys = open(os.path.join(folder, 'script.txt')).read().count('\nkey ')
    try:
        r = subprocess.run([os.path.join(HERE, os.environ.get('MONKEY_EXE', 'sim_ub.exe')), os.path.join(folder, 'script.txt'), folder, '1'], cwd=HERE, capture_output=True, text=True,
                           errors='replace', timeout=1800, env=dict(os.environ, SIM_MONKEY='1'))
        out, code = r.stdout, r.returncode
    except subprocess.TimeoutExpired:
        out, code = 'no end in 30 minutes of the PC', -1
    last = out.strip().splitlines()[-1] if out.strip() else ''
    problem, kind = None, 'ok'
    if 'DEVICE RESET' in out and 'UPDATE FIRMWARE asked' in out:
        kind = 'update'
    elif 'script done' not in out:
        problem = 'stopped, exit code %08X: %s' % (code & 0xFFFFFFFF, last)
    else:
        idle = re.sub('[^0-9A-F]', '', open(os.path.join(folder, 'settings.txt')).read())
        # The keys may have turned AUTO UNLOAD off: the byte as settings.h (7 - (option ^ default))
        screen = text(os.path.join(folder, 'end.png'))
        home = re.search(r'\{LGREY\}SEEDMATE|S E E D M A T E', screen) is not None
        fired = 'AUTO UNLOAD' in screen and 'WIPED' in screen
        if not home and not fired:
            if NEVER is not None and int(idle, 16) >> 5 & 7 == NEVER:
                kind = 'never'
            else:
                problem = 'no AUTO UNLOAD: %s' % screen[:140]
        elif open(os.path.join(folder, 'end.png'), 'rb').read() == open(os.path.join(folder, 'next.png'), 'rb').read():
            problem = 'it does not answer a key: %s' % screen[:140]
        if problem is None and kind == 'ok':
            for words, pw in FLOWS[flow][1]:
                c = subprocess.run([PY, os.path.join(HERE, 'check_ram.py'), os.path.join(folder, 'end.bin'), words, pw, 'clean'], capture_output=True, text=True)
                if c.returncode != 0:
                    problem = 'secrets left: %s' % '; '.join([l.strip() for l in c.stdout.splitlines() if ' bytes of ' in l][:3])
    if problem is None and not keep:
        shutil.rmtree(folder, ignore_errors=True)
    return seed, flow, keys, kind, problem


# The AUTO UNLOAD code of NEVER in the flags, read from the firmware (idle_field())
main_c = open(os.path.join(HERE, '..', '..', 'src', 'main.c'), encoding='utf-8').read()
default = int(re.search(r'#define IDLE_DEFAULT_OPTION\s+(\d+)', main_c).group(1))
NEVER = 7 - (0 ^ default)

if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    if len(sys.argv) > 2 and sys.argv[1] == '--seed':
        print(run(int(sys.argv[2]), keep=True))
        sys.exit()
    runs_asked = None
    if len(sys.argv) > 2 and sys.argv[1] == '--runs':
        runs_asked = int(sys.argv[2])
        del sys.argv[1]
    seconds = int(sys.argv[1]) if len(sys.argv) > 1 and runs_asked is None else 600
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    last = None if runs_asked is None else seed + runs_asked
    if last is not None:
        seconds = 1e9
    end, total, kinds, bad = time.time() + seconds, 0, {}, 0
    with concurrent.futures.ThreadPoolExecutor(max(1, (os.cpu_count() or 4) - 4)) as pool:
        waiting = set()
        while waiting or (time.time() < end and seed != last):
            while time.time() < end and seed != last and len(waiting) < (os.cpu_count() or 4):
                waiting.add(pool.submit(run, seed))
                seed += 1
            done, waiting = concurrent.futures.wait(waiting, return_when=concurrent.futures.FIRST_COMPLETED)
            for f in done:
                n, flow, keys, kind, problem = f.result()
                total += keys
                kinds[kind] = kinds.get(kind, 0) + 1
                if problem is not None:
                    bad += 1
                    print('BAD   seed %d (%s, %d keys): %s' % (n, flow, keys, problem), flush=True)
    runs = sum(kinds.values())
    print('%d runs, %d keys, %d ended in UPDATE FIRMWARE, %d with AUTO UNLOAD turned off by the keys; %s' %
          (runs, total, kinds.get('update', 0), kinds.get('never', 0), 'ALL TESTS PASSED' if bad == 0 else '%d WRONG' % bad))
    sys.exit(bad != 0)
