# Requirements (SRS): SR-QR-004
"""Scanner failures at every screen that reads a QR code.

  python scan_faults.py

Takes each script that scans a code, puts a fault of the scanner in front of
the key that starts the scan: "scan off" (the sensor does not answer) and
"scan bad" (a byte of every code arrives with a parity error), waits, and
checks that the code is not taken (the screen differs from the one the
script shows when it reads the code right), that the device does not hang
and that BACK leaves. Run from test/sim after build_sim.bat. Results in
out/scf/.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out', 'scf')
os.makedirs(OUT, exist_ok=True)
# script, which scan of it (1 = the first "scan text/hex/frames" line)
CASES = [('qr', 1, 'QR READER'), ('qr', 3, 'SCAN ADDRESS'), ('kef_qr', 1, 'KEF FROM QR'), ('derive', 1, 'PASSPHRASE FROM QR'),
         ('desc_qr', 1, 'DESCRIPTOR TEXT QR'), ('sign_qr', 1, 'UR PSBT'), ('bbqr', 1, 'BBQR PSBT'), ('recovery', 1, 'RECOVERY ADDRESS'),
         ('load_words_qr', 1, 'WORDS AS TEXT'), ('text_qr', 1, 'EDITOR INSERT'), ('scan_ms', 1, 'MULTISIG SCAN ADDRESS')]


def text(path):
    r = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), path], capture_output=True, text=True)
    return ' | '.join(re.sub(r'^\s*\d+,\s*\d+ ', '', l) for l in r.stdout.splitlines()[1:])


bad = 0
for script, nth, name in CASES:
    lines = open(os.path.join(HERE, script + '.txt')).read().splitlines()
    scans = [i for i, l in enumerate(lines) if re.match(r'scan (text|hex|frames) ', l)]
    at = scans[nth - 1]
    nxt = at + 1
    while not lines[nxt].startswith('key'):
        nxt += 1
    good = next((l.split()[1] for l in lines[nxt:] if re.match(r'(shot|snap) ', l)), None)
    for fault in ('off', 'bad'):
        tag = '%s_%d_%s' % (script, nth, fault)
        body = lines[:at + 1] + ['scan ' + fault, lines[nxt], 'wait 6000', 'shot %s_end1' % tag, 'key BACK', 'wait 1000',
                                  'shot %s_end2' % tag, 'scan ' + ('on' if fault == 'off' else 'good')]
        path = os.path.join(OUT, tag + '.txt')
        open(path, 'w', newline='\n').write('\n'.join(l for l in body if not re.match(r'(shot|snap) \d', l)) + '\n')
        r = subprocess.run([os.path.join(HERE, os.environ.get('SIM_EXE', 'seedmate_sim.exe')), path, OUT, '1'], capture_output=True, text=True, cwd=HERE, timeout=900)
        e1, e2 = text(os.path.join(OUT, tag + '_end1.png')), text(os.path.join(OUT, tag + '_end2.png'))
        right = text(os.path.join(HERE, 'ref', good + '.png')) if good else ''
        verdict = 'ok'
        if 'script done' not in r.stdout:
            verdict = 'HUNG'
        elif right and e1 == right:
            verdict = 'CODE TAKEN'
        elif e2 == e1 and 'SCANNING' in e1:
            verdict = 'BACK DID NOT LEAVE'
        bad += verdict != 'ok'
        print('%-5s %-22s %-4s %s%s  ->  BACK: %s' % ('ok' if verdict == 'ok' else 'BAD', name, fault, '' if verdict == 'ok' else verdict + ': ',
              e1[:120], e2[:70]), flush=True)
print('ALL TESTS PASSED' if bad == 0 else '%d CASES WRONG' % bad)
sys.exit(bad != 0)
