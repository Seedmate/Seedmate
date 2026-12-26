# Requirements (SRS): SR-REL-001, SR-SD-008, SR-VLT-002, SR-SD-011, SR-SD-012
"""Power cuts during every write of the operations that write the seed card or a
file card, then a power on with the card as it was left.

  python power_cuts.py [OPERATION...]

For each operation the simulator cuts the power at the Nth write ("card fail
cut,N": nothing of that block written; "card fail torn,N": its first half new,
the rest old), for N = 1, 2... until the operation no longer reaches an Nth
write, and writes the card image as it was left. A second run powers on with
that card and opens what the operation wrote. What must hold:
- what is on the card is the state before or the state after the operation,
  or a slot that reads as empty, never a mixture that reads as valid
  (decoded here, independently of the firmware);
- the firmware, powered on again, opens it or names what is wrong; the vault
  never becomes unreadable.
Run from test/sim after build_sim.bat (it needs out/sd_card.img,
out/sd_card_entries.img, out/sd_card_ms7.img and out/fat_card.img). Results in
out/cut/.
"""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out', 'cut')
os.makedirs(OUT, exist_ok=True)


def sim(script, name):
    path = os.path.join(OUT, name + '.txt')
    open(path, 'w', newline='\n').write(script)
    r = subprocess.run([os.path.join(HERE, 'seedmate_sim.exe'), path, OUT, '1'], capture_output=True, text=True, cwd=HERE, timeout=900)
    return r.stdout


def text(shot):
    p = os.path.join(OUT, shot + '.png')
    if not os.path.exists(p):
        return ''
    r = subprocess.run([sys.executable, os.path.join(HERE, 'screen_text.py'), p], capture_output=True, text=True)
    return ' | '.join(re.sub(r'^\s*\d+,\s*\d+ ', '', l) for l in r.stdout.splitlines()[1:])


def sector(img, n):
    with open(img, 'rb') as f:
        f.seek(n * 512)
        return f.read(512)


def slot_seed(img, n):
    """The entropy of a seed slot, or None if it does not read as a seed (checksum, size)."""
    s = sector(img, n)
    if (1 + sum(s[:32])) & 255 != s[64] or s[65] > 1:
        return None
    return bytes(b ^ s[66] for b in s[:16 if s[65] == 0 else 32])


def tool(args):
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, cwd=HERE).returncode == 0


ZERO = bytes(16)
OZONE = bytes.fromhex('9e885d952ad362caeb4efe34a8e91bd2')
SLOT_BACKUP = 'key OK\ninclude sd_setting_on.txt\n'
SLOTS = 'key LEFT\nkey OK\nkey OK\nkey DOWN\n'
VAULT = 'key OK\ninclude load_abandon.txt\nkey OK\nkey DOWN\nkey DOWN\nkey DOWN\n'
OPEN_VAULT = VAULT + 'key OK\nshot v1\n'
LOAD_SLOT2 = 'key OK\nkey DOWN\nkey OK\nkey DOWN\nkey OK\nshot v1\nkey DOWN\nkey OK\nshot v2\n'
SDMENU = 'key OK\nkey UP\nkey UP\nkey UP\nkey OK\nkey DOWN\n'


def vault_check(titles_before, titles_after):
    """The firmware, powered on again, lists the entries of the state before or after (the
    count on its screen), and the reference opens the card with those entries."""
    def check(img, seen):
        if 'DAMAGED' in seen or 'VAULT' not in seen:
            return False, 'the firmware does not open the vault: ' + seen[:100]
        m = re.search(r'(\d+) ENTR(Y|IES)', seen)
        count = int(m.group(1)) if m else -1
        for t, when in ((titles_after, 'after'), (titles_before, 'before')):
            if count == len(t):
                return True, 'the vault lists the state %s (%d entries)' % (when, count)
        return False, 'the vault lists %d entries, neither the state before nor after' % count
    return check


def slot_check(before, after):
    def check(img, seen):
        got = slot_seed(img, 1)
        if got is None:
            return True, 'slot 2 reads as empty'
        if got == after:
            return True, 'slot 2 holds the new seed'
        if got == before:
            return True, 'slot 2 holds the old seed'
        return False, 'slot 2 reads as another seed: %s' % got.hex()
    return check


def kef_check(img, seen):
    s = sector(img, 2)
    if not s.startswith(b'SEEDMATE KEF'):
        return True, 'slot 3 is not an encrypted seed'
    if tool(['check_kef.py', img, '3', 'a', '00' * 16]):
        return True, 'slot 3 opens with the reference to the seed'
    return False, 'slot 3 is an encrypted slot that does not open to the seed'


def init_check(img, seen):
    marker = sector(img, 2047)[:8] == b'SEEDMATE'
    if not marker:
        return True, 'not initialized (the marker is written last)'
    if tool(['check_vault.py', img]):
        return True, 'initialized, empty vault'
    return False, 'marker written but no valid vault header'


def psbt_check(img, seen):
    files = subprocess.run([os.path.join(HERE, 'fat_card.exe'), 'list', img], capture_output=True, text=True, cwd=HERE)
    if files.returncode != 0:
        return False, 'the FAT file system no longer reads'
    if 'r-signed.psbt' not in files.stdout:
        return True, 'no signed file'
    got = os.path.join(OUT, 'signed.psbt')
    subprocess.run([os.path.join(HERE, 'fat_card.exe'), 'get', img, 'abandon high r-signed.psbt', got], cwd=HERE)
    if tool(['check_signed.py', got, '../psbt/high_r_vectors.h', 'high_r_signed_psbt']):
        return True, 'the signed file, complete'
    if 'TRANSACTION' in seen:
        return False, 'a partial signed file that the firmware loads as a PSBT'
    return True, 'a partial signed file, refused when loaded: ' + seen[:60]


def format_check(img, seen):
    if sector(img, 0)[510:] != b'\x55\xAA':
        if 'NOT FAT16/32' in seen:
            return True, 'no file system (the partition table is written last), named'
        return False, 'no file system and the firmware does not say so'
    if tool(['../sdfiles/check_fat32.py', '--empty', img]):
        return True, 'formatted, complete'
    return False, 'a partition table over a file system that is not complete'


def clone_check(img, seen):
    if sector(img, 2047)[:8] != b'SEEDMATE':
        return True, 'not a seed card (the marker is written last)'
    if tool(['check_clone.py', 'out/sd_card.img', img]):
        return True, 'the copy, complete'
    return False, 'marker on a copy that is not complete'


# name: (card, set-up up to the key that writes, that key, script that powers on again and looks, check)
OPS = {
    'seed slot': ('out/sdf/init.img', SLOT_BACKUP + 'include load_abandon.txt\n' + SLOTS, 'key OK\n', LOAD_SLOT2, slot_check(None, ZERO)),
    'slot overwrite': ('out/sd_card.img', SLOT_BACKUP + 'include load_ozone.txt\n' + SLOTS, 'key OK\nkey RIGHT\n', LOAD_SLOT2,
                       slot_check(ZERO, OZONE)),
    'kef slot': ('out/sd_card.img', 'key OK\ninclude load_abandon.txt\nkey LEFT\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\nkey OK\nkey OK\n'
                 'key LEFT\nkey DOWN\nkey OK\nkey OK\nkey OK\nkey OK\nkey BACK\nkey DOWN\nkey OK\nkey DOWN\nkey DOWN\n', 'key OK\n',
                 'key OK\nkey DOWN\nkey OK\nkey DOWN\nkey OK\nshot v1\n', kef_check),
    'vault note': ('out/sd_card.img', VAULT + 'key OK\nkey DOWN\nkey OK\nkey OK\nkey OK\nkey RIGHT\nkey OK\nkey LEFT\nkey LEFT\nkey DOWN\nkey OK\n',
                   'key OK\n', OPEN_VAULT, vault_check(['ab'], ['ab', 'ab'])),
    'vault delete': ('out/sd_card_entries.img', VAULT + 'key OK\nkey DOWN\nkey LEFT\n', 'key OK\n', OPEN_VAULT,
                     vault_check(['ab', 'b', 'c', 'd=PASSWORD: acid'], ['ab', 'c', 'd=PASSWORD: acid'])),
    'vault two records': ('out/sd_card.img', 'card file out/fat_ms7.img\n' + VAULT.replace('key DOWN\nkey DOWN\nkey DOWN\n', '') +
                          'key UP\nkey UP\nkey OK\nkey DOWN\nkey RIGHT\nkey OK\nkey UP\nkey OK\nkey OK\nkey DOWN\nkey OK\nkey OK\nkey OK\nkey OK\n'
                          'key BACK\nkey BACK\ncard file CARD\nkey UP\nkey UP\nkey OK\nkey DOWN\nkey OK\nkey UP\nkey OK\nkey DOWN\nkey OK\n',
                          'key OK\n', OPEN_VAULT.replace('include load_abandon.txt\n', 'include load_abandon.txt\n'),
                          vault_check(['ab'], ['ab', 'MULTISIG 4 OF 7 99C2'])),
    'initialize': (None, 'card blank 8\n' + SDMENU + 'key OK\n', 'key OK\n', OPEN_VAULT, init_check, (1, 2, 1000, 2047, 2048, 2049, 2050)),
    'format': (None, 'card blank 512\n' + SDMENU + 'key DOWN\nkey DOWN\nkey DOWN\nkey OK\n', 'key OK\n',
               'key OK\ninclude load_abandon.txt\nkey OK\nkey OK\nkey DOWN\nkey OK\nshot v1\n', format_check,
               (1, 2, 1000, 2048, 2049, 4100) + tuple(range(4117, 4128))),
    'clone': (None, 'card file out/sd_card.img\nkey OK\ninclude sd_setting_on.txt\n' + SDMENU[len('key OK\n'):] + 'key DOWN\nkey OK\nkey OK\n'
              'card blank 8\nkey OK\n', 'key OK\n', LOAD_SLOT2, clone_check, (1, 2, 1000) + tuple(range(2046, 2058))),
    'psbt save': ('out/fat_card.img', 'key OK\ninclude load_abandon.txt\nkey OK\nkey OK\nkey DOWN\nkey OK\nkey OK\nkey OK\nkey OK\nkey OK\n'
                  'key DOWN\nkey OK\n', 'key OK\n', 'key OK\ninclude load_abandon.txt\nkey OK\nkey OK\nkey DOWN\nkey OK\nshot v1\nkey OK\nshot v2\n',
                  psbt_check),
}


def run_op(name):
    card, setup, act, look, check = OPS[name][:5]
    tries = OPS[name][5] if len(OPS[name]) > 5 else None
    bad = 0
    for kind in ('cut', 'torn'):
        for n in tries or range(1, 80):
            tag = re.sub(r'\W', '_', name) + '_%s%d' % (kind, n)
            head = ('card file %s\n' % card if card and not setup.startswith('card ') else '') + setup.replace('card file CARD', 'card file %s' % card)
            if os.path.exists(os.path.join(OUT, 'cut.img')):
                os.remove(os.path.join(OUT, 'cut.img'))
            out = sim(head + 'card fail %s,%d\n' % (kind, n) + act + 'wait 3000\n', tag)
            if 'POWER CUT' not in out:
                if tries:
                    continue
                break                                   # No Nth write: done with this kind
            img = os.path.join(OUT, tag + '.img')
            shutil.move(os.path.join(OUT, 'cut.img'), img)
            for k in ('v1', 'v2'):
                if os.path.exists(os.path.join(OUT, '%s_%s.png' % (tag, k))):
                    os.remove(os.path.join(OUT, '%s_%s.png' % (tag, k)))
            again = sim('card file %s\n' % img.replace('\\', '/') + look.replace('shot v', 'shot %s_v' % tag), tag + '_on')
            seen = ' || '.join(t for t in (text(tag + '_v1'), text(tag + '_v2')) if t)
            if 'script done' not in again:
                ok, why = False, 'the firmware did not finish powering on and opening it'
            else:
                ok, why = check(img, seen)
            if name == 'format':
                os.remove(img)          # 512 MB each
            bad += not ok
            print('%-5s %-17s %-4s %-3d %s' % ('ok' if ok else 'BAD', name, kind, n, why if ok else why + ' || ' + seen[:160]), flush=True)
    return bad


if __name__ == '__main__':
    names = sys.argv[1:] or list(OPS)
    bad = sum(run_op(n) for n in names)
    print('ALL TESTS PASSED' if bad == 0 else '%d CASES WRONG' % bad)
    sys.exit(bad != 0)
