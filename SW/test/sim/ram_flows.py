# Requirements (SRS): SR-SEC-002, SR-SEC-003
"""Secrets left in the variables when a flow is over (check_ram.py).

  python ram_flows.py [NAME]        (after build_sim.bat: it uses its card images)

Each flow below is run by the simulator, then left with BACK, as a user
would, until the main menu, OPSEC or TOOLS (through WIPE when the device asks
to unload the seed), and the variables of the firmware are searched for
everything secret of the seeds it used. "idle" flows are left to AUTO UNLOAD.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out', 'ram')
PY = sys.executable
OZONE = 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic'
ABANDON = 'abandon ' * 11 + 'about'
PW = 'Correct-Horse-Battery-77'
WALLET = 'key OK\ninclude load_ozone.txt\n'
PASS = 'key OK\nkey DOWN\nkey OK\nkey DOWN\nkey OK\nscan text %s\nkey OK\nkey OK\n' % PW
QR = 'scan text 126805350810068504330811138517900421057005671313\n'
OPSEC = 'key OK\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\n'
FROM_QR = 'key DOWN\nkey DOWN\nkey OK\n'
D = 'key DOWN\n'
OK = 'key OK\n'
CLONE = 'card file out/clone_big.img\n' + OK + 'include sd_setting_on.txt\n' + 'key UP\n' * 3 + OK + D + D + OK + OK

def screen_words(shot):
    # The 12 words of a screenshot of build_sim.bat (the shares of shamir_ids.txt change with its timing)
    lines = subprocess.run([PY, os.path.join(HERE, 'screen_text.py'), os.path.join(HERE, 'out', shot)], capture_output=True, text=True).stdout
    return ' '.join(re.sub(r'.*[0-9}]', '', l).strip() for l in lines.splitlines()[1:13])


SHARE = screen_words('1381_back_to_the_share.png')

# name: (script, [(words, passphrase)], extra texts, left by itself)
FLOWS = {
    'words': (WALLET, [(OZONE, '')], [], 0),
    'wallet': (WALLET + 'key OK\n', [(OZONE, '')], [], 0),
    'passphrase': (WALLET + PASS, [(OZONE, PW)], [], 0),
    'password': (WALLET + PASS + D + OK + D + OK + OK, [(OZONE, PW)], ['2uoPneEx42jq+/ri1CrLN'], 0),
    'password QR': (WALLET + PASS + D + OK + D + OK + OK + OK, [(OZONE, PW)], ['2uoPneEx42jq+/ri1CrLN'], 0),
    'nsec': (WALLET + PASS + D + OK + D + D + OK + 'key RIGHT\n' + OK, [(OZONE, PW)],
             ['nsec1qrehywy0vcry37nrgkjklx7zknqn75n2gxjc6mleejzeze70nkhsvy8z5h'], 0),
    'nsec QR': (WALLET + PASS + D + OK + D + D + OK + 'key RIGHT\n' + OK + OK, [(OZONE, PW)],
                ['nsec1qrehywy0vcry37nrgkjklx7zknqn75n2gxjc6mleejzeze70nkhsvy8z5h'], 0),
    'child of the wallet': (WALLET + PASS + D + OK + OK + OK, [(OZONE, PW)], [], 0),
    'address': (WALLET + PASS + D * 4 + OK + OK + OK, [(OZONE, PW)], [], 0),
    'xpub QR': (WALLET + PASS + D * 3 + OK + OK, [(OZONE, PW)], [], 0),
    'vault': ('card file out/sd_card.img\n' + WALLET + PASS + D * 2 + OK, [(OZONE, PW)], [], 0),
    'pbkdf2 cancelled': (WALLET + 'later 30t hold BACK\nlater 60t release BACK\nkey OK\n', [(OZONE, '')], [], 0),
    'transcript': (WALLET + 'key LEFT\n' + D * 4 + OK, [(OZONE, '')], [], 0),
    'KEF': ('card file out/sd_card.img\n' + WALLET + 'key LEFT\n' + D * 3 + OK + OK + OK + 'key LEFT\n' + D + OK + OK + OK, [(OZONE, '')], [], 0),
    'KEF QR': ('card file out/sd_card.img\n' + WALLET + 'key LEFT\n' + D * 3 + OK + OK + OK + 'key LEFT\n' + D + OK + OK + OK + OK, [(OZONE, '')], [], 0),
    'KEF key': ('card file out/sd_card.img\n' + WALLET + 'key LEFT\n' + D * 3 + OK + OK + 'key LEFT\n' + D + D + 'key RIGHT\n' + 'scan text Kef-Key-Of-The-Test-99\n' + OK + OK + OK +
                'key LEFT\nkey UP\n' + OK + OK + OK, [(OZONE, '')], ['Kef-Key-Of-The-Test-99'], 0),
    'KEF loaded': (OK + D + OK + D + D + OK + 'scan text 51GFLSCA:VCUKT7+T6E.60FDF3+GZOWP7G62+1H7*TT/01ZVXBML+F*:CW/Q/+:K+Y\n' + OK + OK + OK + 'key LEFT\n' + D + OK + OK + OK,
                   [(ABANDON, '')], [], 0),
    'stopwatch': ('include stopwatch.txt\n', [(ABANDON, '')], [], 0),
    'triple': ('include triple.txt\n', [(ABANDON, '')], ['gloom'], 0),
    'shamir merged': ('include shamir_merge.txt\n', [(ABANDON, '')], [], 0),
    'obfuscation': (OPSEC + D + D + OK + OK + OK + 'key RIGHT\n' + 'key UP\n' * 4 + OK + FROM_QR + QR + OK,
                    [(OZONE, ''), ('speed frown power regular sheriff push polar web never trouble teach plunge', '')], [], 0),
    'cards': (OPSEC + D * 3 + OK + OK + FROM_QR + QR + OK, [(OZONE, '')], [], 0),
    'XOR': (OPSEC + D + OK + OK + FROM_QR + QR + OK + FROM_QR + 'scan text 204720472047204720472047204720472047204720472037\n' + OK, [(OZONE, '')], [], 0),
    'XOR, one seed': (OPSEC + D + OK + OK + FROM_QR + QR + OK, [(OZONE, '')], [], 0),
    'shamir': (OPSEC + OK + OK + OK + OK + FROM_QR + OK * 16 + QR + OK, [(OZONE, '')], [], 0),
    'coins': ('include coins_mixed.txt\n', [('glass level crazy glare cereal labor dynamic jazz change wedding truth panda', '')], [], 0),
    'dice string': ('include string_hash.txt\n', [('universe intact render tank net oval paddle thought trick movie chimney bullet', '')], ['1234561234561234561234'], 0),
    'typed': (OK + 'include load_abandon.txt\n', [(ABANDON, '')], ['about'], 0),
    'typed, wallet': (OK + 'include load_abandon.txt\n' + OK, [(ABANDON, '')], ['about'], 0),
    'signed': ('include sign_sd.txt\n', [(ABANDON, '')], [], 0),
    'signed taproot': ('include sign_taproot.txt\n', [(ABANDON, '')], [], 0),
    'signed multisig': ('include ms.txt\n', [(ABANDON, '')], [], 0),
    'recovery': ('include recovery.txt\n', [(ABANDON, '')], [], 0),
    'BIP85': ('include bip85.txt\n', [(ABANDON, ''), ('prosper short ramp prepare exchange stove life snack client enough purpose fold', '')], [], 0),
    'QR reader': (OK + D * 4 + OK + OK + 'scan text %s\n' % OZONE + OK, [(OZONE, '')], [], 0),
    # A share read from its slot, at the question of WALLET; a passphrase typed and dropped with CANCEL
    'share, wallet question': ('card file out/sd_card_ids.img\n' + OK + D + OK + D + OK + D * 3 + OK + OK,
                               [(SHARE, '')], [], 0),
    'share, wallet': ('card file out/sd_card_ids.img\n' + OK + D + OK + D + OK + D * 3 + OK + OK + OK,
                      [(SHARE, '')], [], 0),
    # A card of the first Seedmate looked at for files: its sector 0 is a seed slot, which FatFs reads (2026-12-25)
    'files of an old card': (OK.join(['card file out/sd_card_legacy.img\n', D * 4, D * 3, D, '']), [(SHARE, '')], [], 0),
    # CLONE SEED CARD with the seeds of a card in RAM: at the question for the copy, and once it is done
    'clone, new card asked': (CLONE, [(OZONE, '')], [], 0),
    'cloned': (CLONE + 'card blank 8\n' + OK + OK + 'card save out/ram/part.img\ncard file out/clone_big.img\n' + OK + 'card file out/ram/part.img\n' + OK +
               'card save out/ram/part.img\ncard file out/clone_big.img\n' + OK + 'card file out/ram/part.img\n' + OK + OK, [(OZONE, '')], [], 0),
    'passphrase dropped': (WALLET + OK + D + OK + OK + 'key LEFT\n' + D + D + 'key RIGHT\n' + 'scan text %s\n' % PW + OK + OK + OK +
                           'key LEFT\nkey UP\nkey UP\n' + OK + OK, [(OZONE, '')], [PW], 0),
    'idle, nsec': (WALLET + PASS + D + OK + D + D + OK + 'key RIGHT\n' + OK + 'wait 601000\n', [(OZONE, PW)],
                   ['nsec1qrehywy0vcry37nrgkjklx7zknqn75n2gxjc6mleejzeze70nkhsvy8z5h'], 1),
    'idle, KEF': ('card file out/sd_card.img\n' + WALLET + 'key LEFT\n' + D * 3 + OK + OK + OK + 'key LEFT\n' + D + OK + OK + OK + 'wait 601000\n', [(OZONE, '')], [], 1),
    'idle, signed': ('include sign_sd.txt\nwait 601000\n', [(ABANDON, '')], [], 1),
    'idle, typed': (OK + 'include load_abandon.txt\nwait 601000\n', [(ABANDON, '')], ['about'], 1),
    # The shares of a split wait 30 minutes at least (SR-SSS-008)
    'idle, shamir': (OPSEC + OK + OK + OK + OK + FROM_QR + OK * 16 + QR + OK + 'wait 1801000\n', [(OZONE, '')], [], 1),
    'idle, clone': (CLONE + 'wait 601000\n', [(OZONE, '')], [], 1),
    'idle, QR reader': (OK + D * 4 + OK + OK + 'scan text %s\n' % OZONE + OK + 'wait 601000\n', [(OZONE, '')], [], 1),
}


def run(script, dump):
    path = os.path.join(OUT, 'flow.txt')
    with open(path, 'w', newline='\n') as f:
        f.write(script + 'shot end\n' + ('ram out/ram/%s\n' % dump if dump else ''))
    r = subprocess.run([os.path.join(HERE, os.environ.get('SIM_EXE', 'seedmate_sim.exe')), path, OUT, '1'], cwd=HERE, capture_output=True, text=True)
    if r.returncode != 0:
        return 'SIMULATOR: ' + r.stdout[-200:]
    return subprocess.run([PY, os.path.join(HERE, 'screen_text.py'), os.path.join(OUT, 'end.png')], capture_output=True, text=True).stdout


def search(dump, seeds, texts, expect):
    out, bad = '', False
    for words, pw in seeds:
        args = [PY, os.path.join(HERE, 'check_ram.py'), os.path.join(OUT, dump), words, pw, expect]
        for t in texts:
            args += ['--text', t]
        r = subprocess.run(args, capture_output=True, text=True)
        out += r.stdout + r.stderr
        bad |= r.returncode != 0
    return out, bad


os.makedirs(OUT, exist_ok=True)
failed = 0
for name, (script, seeds, texts, alone) in FLOWS.items():
    if len(sys.argv) > 1 and name not in sys.argv[1:]:
        continue
    first = run(script, 'before.bin')
    before, none = ('', False) if alone else search('before.bin', seeds, texts, 'found')
    full, screen, steps = script, first, 0
    title = lambda t: re.sub(r'^[\s\d,]*', '', re.sub(r'\{[^}]*\}', '', (t.split('\n') + ['', ''])[1])).strip()
    while steps < 14:
        if title(screen) not in ('SD CARD', 'SEEDMATE') and 'WIPE IT' not in screen and ('WIPE' in screen or 'UNLOAD THE SEED' in screen or 'UNLOAD SEED?' in screen):
            full += 'key OK\n'
        elif title(screen).endswith('SEEDMATE') or title(screen).endswith('OPSEC') or title(screen).endswith('TOOLS') or 'S E E D M A T E' in screen:
            break
        else:
            full += 'key OK\n' if (alone and 'AUTO UNLOAD' in screen) or 'SAVED TO SD' in screen else 'key BACK\n'
        screen = run(full, 'after.bin')
        steps += 1
    after, bad = search('after.bin', seeds, texts, 'clean')
    left = title(screen).endswith(('SEEDMATE', 'OPSEC', 'TOOLS'))
    n = before.count(' bytes of ')
    print('%-5s %-22s %2d secrets while it ran, %d after (%d keys to leave: %s)' %
          ('ok' if not bad and left else 'LOOK', name, n, after.count(' bytes of '), steps, title(screen)))
    none = none and n == 0 and not alone
    if none:
        print('      (nothing of the seed was in the variables on that screen either)')
    if bad or not left:
        print(after if bad else '      ' + screen.replace('\n', ' | ')[:300])
        failed += 1
print('%d flows to look at' % failed if failed else 'ALL TESTS PASSED')
sys.exit(failed != 0)
