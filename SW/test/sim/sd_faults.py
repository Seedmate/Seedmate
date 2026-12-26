# Requirements (SRS): SR-SD-012, SR-SD-001, SR-SD-002, SR-SD-008, SR-SD-009, SR-SD-010, SR-REL-001, SR-SD-011
"""SD card failures at every read and write of the operations that use the card.

  python sd_faults.py [OPERATION...]

For each operation the simulator makes the Nth read or write of it go wrong
("card fail KIND,N": read error, write refused, a block stored with its first
byte changed, the card taken out, one bit changed on the way in what is read, in
an address or in what is written), for N = 1, 2... until the operation no
longer reaches an Nth one. What must hold every time:
- the firmware says so on screen, in red, or says it did it after all (a
  write retried, a read again), and never hangs;
- when it says it worked, what is on the card is right (decoded here,
  independently of the firmware); when it says it failed, nothing claims
  otherwise afterwards;
- one wrong bit on the way, once, changes nothing: the CRC finds it, it is sent
  again and the operation ends as without it (audit OP-07).
Run from test/sim after build_sim.bat (it needs out/sd_card.img and the
FAT card images it makes). Results in out/sdf/.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out', 'sdf')
os.makedirs(OUT, exist_ok=True)
KINDS = ('read', 'write', 'garble', 'pull', 'flip', 'addr', 'wflip')
WRONG_BIT = ('flip', 'addr', 'wflip')      # One bit changed on the way: the CRC finds it and it is sent again


def sim(script, name):
    path = os.path.join(OUT, name + '.txt')
    open(path, 'w', newline='\n').write(script)
    r = subprocess.run([os.path.join(HERE, os.environ.get('SIM_EXE', 'seedmate_sim.exe')), path, OUT, '1'], capture_output=True, text=True, cwd=HERE, timeout=600)
    return r.stdout


def text(shot):
    r = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), os.path.join(OUT, shot + '.png')], capture_output=True, text=True)
    return ' | '.join(re.sub(r'^\s*\d+,\s*\d+ ', '', l) for l in r.stdout.splitlines()[1:])


def sector(img, n):
    with open(img, 'rb') as f:
        f.seek(n * 512)
        return f.read(512)


def seed_slot_ok(img, slot_sector):
    s = sector(img, slot_sector)
    key = s[66]
    total = (1 + sum(s[:32])) & 255
    return total == s[64] and s[65] == 0 and all(b ^ key == 0 for b in s[:16])   # The abandon seed: zero entropy


def run_tool(args):
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, cwd=HERE).returncode == 0


def vault_ok(img, done, titles):
    # Done: the vault holds the titles; failed: it still opens, with or without the new entry
    opts = [titles] if done else [titles, titles[:-1]]
    return any(run_tool(['check_vault.py', img] + t) for t in opts)


def signed_ok(img, done):
    files = subprocess.run([os.path.join(HERE, 'fat_card.exe'), 'list', img], capture_output=True, text=True, cwd=HERE)
    if files.returncode != 0:
        return False                                    # The file system must survive
    if 'r-signed.psbt' not in files.stdout:
        return not done
    got = os.path.join(OUT, 'signed.psbt')
    return (subprocess.run([os.path.join(HERE, 'fat_card.exe'), 'get', img, 'abandon high r-signed.psbt', got], cwd=HERE).returncode == 0
            and run_tool(['check_signed.py', got, '../psbt/high_r_vectors.h', 'high_r_signed_psbt']))


def initialized_ok(img, done):
    marker = sector(img, 2047)[:8] == b'SEEDMATE'
    if done or marker:                                  # The marker is written last: with it, all the rest is there
        return marker and run_tool(['check_vault.py', img])
    return True


def wiped_ok(img, done):
    data = open(img, 'rb').read()
    return data == b'\xAA' * len(data) if done else True


def formatted_ok(img, done):
    # Done: a right FAT32 card; failed: the partition table is written last, so with it all the rest is there
    if not done:
        first = sector(img, 0)
        if first[510:] != b'\x55\xAA':
            return True
        if first[0] != 0:               # "garble" on the table itself: a byte nobody reads, and the format says it failed
            with open(img, 'r+b') as f:
                f.write(b'\0')
    return run_tool(['../sdfiles/check_fat32.py', '--empty', img])


def cloned_ok(img, done):
    # Done: equal to the original; failed: not a seed card, the marker is written last
    if done:
        return run_tool(['check_clone.py', 'out/sd_card.img', img])
    return sector(img, 2047)[:8] != b'SEEDMATE'


SLOTS = 'card file out/sd_card.img\nkey OK\ninclude sd_setting_on.txt\ninclude load_abandon.txt\nkey LEFT\nkey OK\nkey OK\nkey DOWN\n'
VAULT = 'card file out/sd_card.img\nkey OK\ninclude load_abandon.txt\nkey OK\nkey DOWN\nkey DOWN\nkey DOWN\n'
SIGN = 'card file out/fat_card.img\nkey OK\ninclude load_abandon.txt\nkey OK\nkey OK\nkey DOWN\n'
SDMENU = 'key OK\nkey UP\nkey UP\nkey UP\nkey OK\nkey DOWN\n'
# name: (set-up lines up to the key that starts it, that key and the shots end1.. end3 after it,
#        words that mean done, check(card image, done), the N to try or None for 1, 2... while it fires)
OPS = {
    'seed slot': ('card file out/sdf/init.img\nkey OK\ninclude sd_setting_on.txt\ninclude load_abandon.txt\nkey LEFT\nkey OK\nkey OK\nkey DOWN\n',
                  'key OK\nshot end1\n', ['WRITE SUCCESS'], lambda img, d: seed_slot_ok(img, 1) if d else True, None),
    # Slot 2 already holds a seed: the question must come before anything is written
    'slot in use': (SLOTS, 'key OK\nshot end1\n', ['SLOT 2 IS IN USE'], lambda img, d: seed_slot_ok(img, 1), None),
    'kef slot': ('card file out/sd_card.img\nkey OK\ninclude load_abandon.txt\nkey LEFT\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\nkey OK\nkey OK\n'
                 'key LEFT\nkey DOWN\nkey OK\nkey OK\nkey OK\nkey OK\nkey BACK\nkey DOWN\nkey OK\nkey DOWN\nkey DOWN\n',
                 'key OK\nshot end1\n', ['WRITE SUCCESS'],
                 lambda img, d: run_tool(['check_kef.py', img, '3', 'a', '00' * 16]) if d else True, None),
    'vault note': (VAULT + 'key OK\nkey DOWN\nkey OK\nkey OK\nkey OK\nkey RIGHT\nkey OK\nkey LEFT\nkey LEFT\nkey DOWN\nkey OK\n',
                   'key OK\nshot end1\n', ['2 ENTRIES'], lambda img, d: vault_ok(img, d, ['ab', 'ab']), None),
    'vault open': (VAULT, 'key OK\nshot end1\n', ['1 ENTRY'], lambda img, d: True, None),
    'slot list': ('card file out/sd_card.img\nkey OK\nkey DOWN\nkey OK\nkey DOWN\n', 'key OK\nshot end1\n', ['12W'], lambda img, d: True, None),
    'slot load': ('card file out/sd_card.img\nkey OK\nkey DOWN\nkey OK\nkey DOWN\nkey OK\nkey DOWN\n', 'key OK\nshot end1\n',
                  ['abandon'], lambda img, d: True, None),
    'psbt list': (SIGN, 'key OK\nshot end1\n', ['abandon high r'], lambda img, d: True, None),
    'psbt load': (SIGN + 'key OK\n', 'key OK\nshot end1\n', ['TRANSACTION'], lambda img, d: True, None),
    'psbt save': (SIGN + 'key OK\nkey OK\nkey OK\nkey OK\nkey OK\nkey DOWN\nkey OK\n', 'key OK\nshot end1\n', ['SAVED TO SD CARD'],
                  signed_ok, None),
    'initialize': ('card blank 8\n' + SDMENU + 'key OK\n', 'key OK\nshot end1\n', ['INITIALIZED', 'CARD READY'], initialized_ok, None),
    'wipe': ('card file out/sd_card.img\n' + SDMENU + 'key DOWN\nkey DOWN\nkey OK\n', 'key OK\nshot end1\n', ['WIPE FINISHED'], wiped_ok,
             (1, 2, 1000, 2047, 2048, 16383, 16384)),
    # 4,118 sectors in all with zeros, then the first ones of the FATs, the boot sectors and, last, the partition table
    'format': ('card blank 512\n' + SDMENU + 'key DOWN\nkey DOWN\nkey DOWN\nkey OK\n', 'key OK\nshot end1\n', ['CARD FORMATTED'], formatted_ok,
               (1, 2, 1000, 2048, 2049, 4100) + tuple(range(4117, 4128))),
    # From the red question: the check of the new card, its marker, the zeros, the two sectors, the two headers, the
    # comparison and the marker (reads 1 to about 4,310, writes 1 to 2,053)
    'clone': ('card file out/sd_card.img\nkey OK\ninclude sd_setting_on.txt\n' + SDMENU[len('key OK\n'):] + 'key DOWN\nkey OK\nkey OK\n'
              'card blank 8\nkey OK\n', 'key OK\nshot end1\n', ['CARD CLONED'], cloned_ok,
              (1, 2, 1000) + tuple(range(2046, 2060)) + (2150, 2255, 2256, 3000, 4000, 4300)),
}

INIT = 'card blank 8\nkey OK\ninclude sd_setting_on.txt\ninclude init_card.txt\ncard save out/sdf/init.img\n'


def run_op(name, more=0):
    setup, act, done_words, check, tries = OPS[name]
    bad = 0
    for kind in KINDS:
        for n in tries or range(1, 60):
            tag = re.sub(r'\W', '_', name) + '_' + kind + str(n) + ('_x%d' % (more + 1) if more else '')
            for k in (1, 2, 3):
                if os.path.exists(os.path.join(OUT, '%s_end%d.png' % (tag, k))):
                    os.remove(os.path.join(OUT, '%s_end%d.png' % (tag, k)))
            out = sim(setup + 'card fail %s,%d,%d\n' % (kind, n, more) + act.replace('shot end', 'shot %s_end' % tag) +
                      'card back\ncard save out/sdf/%s.img\n' % tag, tag)
            fired = '(card fail %s)' % kind in out
            ends = [text('%s_end%d' % (tag, k)) for k in (1, 2, 3) if os.path.exists(os.path.join(OUT, '%s_end%d.png' % (tag, k)))]
            last = ends[-1] if ends else ''
            said_done = any(any(w in e for w in done_words) for e in ends)
            said_fail = any('{RED}' in e for e in ends)
            hung = 'script done' not in out
            img = os.path.join(OUT, tag + '.img')
            right = check(img, said_done) if os.path.exists(img) else False
            if name == 'format' and os.path.exists(img):
                os.remove(img)          # 512 MB each
            verdict = 'ok'
            if hung:
                verdict = 'HUNG'
            elif fired and not right and not any('BAD FILE LEFT ON CARD' in e for e in ends):
                # A file the card could not finish and the firmware could not delete is named as such
                verdict = 'SAID DONE, CARD WRONG' if said_done else 'CARD LEFT DAMAGED'
                if more and said_fail:
                    verdict = 'ok'      # A card that spoils every write: nothing can be saved, and it is said
                if name == 'wipe' and kind == 'garble':
                    verdict = 'ok'      # Known: WIPE ALL CARD does not read back (decision of the user)
            elif fired and kind in WRONG_BIT and not more and not said_done:
                verdict = 'NOT SENT AGAIN'
            elif fired and not said_done and not said_fail:
                verdict = 'SILENT'
            elif name == 'slot in use' and any('WRITE SUCCESS' in e for e in ends):
                verdict = 'WRITTEN WITHOUT THE QUESTION'
            elif not fired and not (said_done and right):
                verdict = 'WRONG WITHOUT A FAULT'
            bad += verdict != 'ok'
            print('%-5s %-12s %-7s %-6s %s%s' % ('ok' if verdict == 'ok' else 'BAD', name, kind, '%d%s' % (n, 'x%d' % (more + 1) if more else ''),
                  '' if verdict == 'ok' else verdict + ': ', ' || '.join(e[:110] for e in ends) if verdict != 'ok' or not fired else
                  ('done, card right' if said_done else 'refused: ' + last[:80])), flush=True)
            if not fired and tries is None:
                break
    return bad


if __name__ == '__main__':
    if not os.path.exists(os.path.join(OUT, 'init.img')):
        sim(INIT, 'init')
    names = sys.argv[1:] or list(OPS)
    bad = sum(run_op(n) for n in names) + sum(run_op(n, 9) for n in names)    # Each fault, then ten in a row
    print('ALL TESTS PASSED' if bad == 0 else '%d CASES WRONG' % bad)
    sys.exit(bad != 0)
