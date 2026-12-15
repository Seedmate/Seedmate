# Requirements (SRS): SR-QR-004, SR-SIG-001
"""Animated QR codes read badly, as a hand held scanner does.

  python lossy_scans.py [CASES [FIRST_SEED]]      (after build_sim.bat and dryrun/build_ub.sh)
  python lossy_scans.py --seed N                  one case again, with what the scanner sent

Each case shows a PSBT as Sparrow does (ur_lib.py: the pure parts, then mixed
parts for ever), from any point of the animation, in fragments and at a pace
taken at random, while the scanner misses up to 60 % of the frames and reads
up to 20 % of them wrong. REVIEW PSBT must end with the same screen as with
every frame read, and nothing else, and with at most one part more than
were enough in theory (the parts as equations, solved whole), as the
firmware's decoder solves them. One
case in five is a BBQr series instead, with frames missed only: its codes
have no checksum, the PSBT review is the check.
"""
import base64
import concurrent.futures
import os
import random
import re
import shutil
import subprocess
import sys
import zlib

from ur_lib import Encoder, fragments, head

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out', 'lossy')
PSBT = os.path.join(HERE, '..', 'psbt')
FILES = ['abandon high r.psbt', 'abandon taproot.psbt', 'abandon legacy.psbt', 'abandon nested multisig.psbt']
REVIEW = 'key OK\n' + 'key DOWN\n' * 4 + 'key OK\n' + 'key DOWN\n' * 3 + 'key OK\n'


def simulate(folder, lines, scan):
    with open(os.path.join(folder, 'frames.txt'), 'w', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')
    path = os.path.join(folder, 'script.txt')
    rel = os.path.relpath(folder, HERE).replace('\\', '/')
    with open(path, 'w', newline='\n') as f:
        f.write(REVIEW + scan.replace('FRAMES', rel + '/frames.txt') + 'key OK\nshot end\n')
    r = subprocess.run([os.path.join(HERE, 'sim_ub.exe'), path, folder, '1'], cwd=HERE, capture_output=True, text=True, timeout=1800,
                       env=dict(os.environ, SIM_TRACE='1'))
    png = os.path.join(folder, 'end.png')
    return r.returncode, r.stdout, open(png, 'rb').read() if os.path.exists(png) else b''


def enough(parts, count, checksum):
    """How many of the parts received, in order, give the message: rank over GF(2)"""
    rows = {}
    for n, seq in enumerate(parts, 1):
        v = sum(1 << i for i in fragments(seq, count, checksum))
        while v:
            top = v.bit_length()
            if top not in rows:
                rows[top] = v
                break
            v ^= rows[top]
        if len(rows) == count:
            return n
    return None


def bbqr(raw, rnd):
    """A BBQr series (as bbqr_frames.py) of 2 to 20 codes, H, 2 or Z"""
    enc = rnd.choice('H2Z')
    if enc == 'Z':
        c = zlib.compressobj(9, zlib.DEFLATED, -10)
        raw = c.compress(raw) + c.flush()
    most = 420 if enc == 'H' else 525                   # Bytes in the 850 characters the device takes
    per = min(most, -(-len(raw) // rnd.randint(2, 20)) // 5 * 5 + 5)
    cut = [raw[i:i + per] for i in range(0, len(raw), per)]
    b36 = lambda n: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'[n // 36] + '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'[n % 36]
    text = lambda p: p.hex().upper() if enc == 'H' else base64.b32encode(p).decode().rstrip('=')
    return enc, ['B$' + enc + 'P' + b36(len(cut)) + b36(i) + text(p) for i, p in enumerate(cut)]


def case(seed, keep=False):
    rnd = random.Random(seed)
    folder = os.path.join(OUT, str(seed))
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    name = rnd.choice(FILES)
    raw = open(os.path.join(PSBT, name), 'rb').read()
    cbor = head(2, len(raw)) + raw
    least = max(20, -(-len(cbor) // 35))
    e = Encoder('CRYPTO-PSBT', cbor, rnd.randint(least, min(250, len(cbor) // 2)))
    start = rnd.choice([1, 1, rnd.randint(1, e.count), rnd.randint(e.count + 1, 5000)])
    missed, damaged, ms = rnd.choice([0, 20, 40, 60]), rnd.choice([0, 5, 20]), rnd.choice([100, 150, 200, 250, 400])
    seqs = list(range(start, start + 600))
    lines = [e.part(s) for s in seqs]
    if seed % 5 == 0:
        enc, lines = bbqr(raw, rnd)
        damaged, at = 0, rnd.randrange(len(lines))
        lines = lines[at:] + lines[:at]
    elif rnd.random() < 0.2:
        lines = [l.lower() for l in lines]
    code, out, png = simulate(folder, lines, 'scan lossy %d,%d,%d\nscan frames FRAMES %d\n' % (missed, damaged, seed, ms))
    what = '%s, %d parts of %d B from %d, %d ms, %d %% missed, %d %% wrong' % (name, e.count, e.size, start, ms, missed, damaged)
    if seed % 5 == 0:
        what = '%s, BBQr %s, %d codes, %d ms, %d %% missed' % (name, enc, len(lines), ms, missed)
    if keep:
        print(out)
    good = open(os.path.join(OUT, 'good %s.png' % name), 'rb').read()
    sent = [int(m) for m in re.findall(r'scan: code (\d+) at', out)]
    if code != 0 or png != good:
        return seed, what, None, None, None, 'exit %d, another screen' % code if code else 'another screen'
    if seed % 5 == 0:
        shutil.rmtree(folder, ignore_errors=True)
        return seed, what, 0, 0, 0, None
    wrong = set(int(m) for m in re.findall(r'scan: code (\d+) damaged', out))
    parts = [seqs[i] for i in dict.fromkeys(sent) if i not in wrong]
    need = enough(parts, e.count, e.crc)
    if need is None:
        return seed, what, None, None, None, 'complete with parts that are not enough'
    # Every independent part is kept since 2026-12-15: at most the part that
    # arrives while the last one is checked
    if len(parts) > need + 1:
        return seed, what, None, None, None, '%d parts read, %d were enough' % (len(parts), need)
    if not keep:
        shutil.rmtree(folder, ignore_errors=True)
    return seed, what, len(parts), need, e.count, None


def reference(name):
    """The screen with every frame read, checked against the PSBT opened from a card by the battery's own scripts"""
    folder = os.path.join(OUT, 'ref')
    os.makedirs(folder, exist_ok=True)
    raw = open(os.path.join(PSBT, name), 'rb').read()
    e = Encoder('CRYPTO-PSBT', head(2, len(raw)) + raw, 200)
    code, out, png = simulate(folder, [e.part(s) for s in range(1, e.count + 1)], 'scan frames FRAMES 300\n')
    assert code == 0 and png, out
    open(os.path.join(OUT, 'good %s.png' % name), 'wb').write(png)


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    for f in FILES:
        reference(f)
    if len(sys.argv) > 2 and sys.argv[1] == '--seed':
        print(case(int(sys.argv[2]), True))
        sys.exit()
    cases = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    first = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    bad, worst, used, least = 0, [], 0, 0
    with concurrent.futures.ThreadPoolExecutor(max(1, (os.cpu_count() or 4) - 4)) as pool:
        for seed, what, n, need, count, problem in pool.map(case, range(first, first + cases)):
            if problem:
                bad += 1
                print('BAD   seed %d (%s): %s' % (seed, what, problem), flush=True)
            else:
                used, least = used + n, least + need
                worst.append((n - need, n, need, seed, what))
    worst.sort(reverse=True)
    for d, n, need, seed, what in worst[:5]:
        print('most  seed %d: %d parts read, %d were enough (%s)' % (seed, n, need, what))
    print('%d cases, %d parts read where %d were enough; %s' % (cases, used, least, 'ALL TESTS PASSED' if bad == 0 else '%d WRONG' % bad))
    sys.exit(bad != 0)
