# Junk codes in front of the scanner on every screen that reads a QR: no crash, no hang, a reason on screen.
# Usage (from test/sim, after dryrun/build_ub.sh): python dryrun/scan_fuzz.py [reader loadqr signqr reviewqr scanaddr passqr descqr]
import os, subprocess, sys, random
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))     # test/sim
os.makedirs('out/dry/junk', exist_ok=True)
rnd = random.Random(7)
B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
BW = 'LPADAXCSENCYLKTNFLHDCXHKAOFRFHKGMHHKPFHYMKSAVOWLKG'
pay = {
 'A900': 'A' * 900, 'A851': 'A' * 851, 'A850': 'A' * 850, 'A849': 'A' * 849, 'A4000': 'A' * 4000,
 'dig1000': '0' * 1000, 'dig96x': '0' * 95 + '9', 'dig48_9999': '9999' * 12,
 'words30': ' '.join(['abandon'] * 30), 'words12_long': ' '.join(['abandonabandonabandonabandon'] * 12),
 'ur_bigseq': 'UR:CRYPTO-PSBT/4294967295-4294967295/' + BW * 3,
 'ur_parts_1e6': 'UR:CRYPTO-PSBT/1-1000000/' + BW * 3,
 'ur_seq0': 'UR:CRYPTO-PSBT/0-0/' + BW * 3,
 'ur_neg': 'UR:CRYPTO-PSBT/-1--1/' + BW * 3,
 'ur_long': 'UR:CRYPTO-PSBT/1-3/' + BW * 16,
 'ur_single_junk': 'UR:CRYPTO-PSBT/' + BW * 10,
 'ur_single_long': 'UR:CRYPTO-PSBT/' + BW * 80,
 'ur_out_junk': 'UR:CRYPTO-OUTPUT/' + BW * 10,
 'ur_empty': 'UR:CRYPTO-PSBT/', 'ur_slash': 'UR:CRYPTO-PSBT/1-2/', 'ur_bytes': 'UR:BYTES/1-2/' + BW,
 'bbqr_zz': 'B$ZPZZ00' + ''.join(rnd.choice(B32) for _ in range(700)),
 'bbqr_idx': 'B$2P0109' + ''.join(rnd.choice(B32) for _ in range(300)),
 'bbqr_bad32': 'B$2P0100' + '1890!!' * 30, 'bbqr_hexodd': 'B$HP0100ABC', 'bbqr_short': 'B$', 'bbqr_hdr': 'B$ZP0100',
 'bbqr_z_bomb': 'B$ZP0100' + 'A' * 800,
 'kef_like': ''.join(rnd.choice('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:') for _ in range(70)),
 'kef_long': ''.join(rnd.choice('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$*+-./:') for _ in range(800)),
 'addr_long': 'bc1q' + 'q' * 300, 'addr_bad': 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv', 'uri': 'bitcoin:bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu?amount=1&label=' + 'x' * 400,
 'desc_junk': 'wsh(sortedmulti(2,' + ','.join('[73c5da0a/48h/0h/0h/2h]xpub' + 'A' * 107 for _ in range(9)) + '))',
 'desc_open': 'wsh(sortedmulti(' * 40,
}
for k, v in pay.items():
    open('out/dry/junk/%s.txt' % k, 'w', newline='\n').write(v + '\n')
ctx = {
 'reader': 'key OK\nkey DOWN\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\nkey OK\n',
 'loadqr': 'key OK\nkey DOWN\nkey OK\nkey DOWN\nkey DOWN\nkey OK\n',
 'signqr': 'key OK\ninclude load_abandon.txt\nkey OK\nkey OK\n',
 'reviewqr': 'key OK\nkey DOWN\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\n',
 'scanaddr': 'key OK\ninclude load_abandon.txt\nkey OK\nkey DOWN\nkey DOWN\nkey DOWN\nkey DOWN\nkey DOWN\nkey OK\nkey DOWN\nkey DOWN\nkey OK\n',
 'passqr': 'key OK\ninclude load_abandon.txt\nkey OK\nkey DOWN\nkey OK\nkey DOWN\nkey OK\n',
 'descqr': 'key OK\ninclude load_abandon.txt\nkey OK\ninclude ms_config.txt\nkey UP\nkey OK\nkey OK\n',
}
only = sys.argv[1:]
for c, nav in ctx.items():
    if only and c not in only: continue
    for k in pay:
        s = nav + 'scan frames out/dry/junk/%s.txt 300\nkey OK\nwait 2500\nsnap r 100\nscan none\nkey OK\nkey BACK\nkey BACK\nkey BACK\nkey BACK\nshot end\n' % k
        open('out/dry/junk/run.txt', 'w', newline='\n').write(s)
        env = dict(os.environ, SIM_MONKEY='1')
        try:
            p = subprocess.run(['./sim_ub.exe', 'out/dry/junk/run.txt', 'out/dry/junk', '1'], capture_output=True, text=True, timeout=180, env=env)
            code = p.returncode
        except subprocess.TimeoutExpired:
            code = 'TIMEOUT'
        t = subprocess.run([sys.executable, 'screen_text.py', 'out/dry/junk/r.png'], capture_output=True, text=True).stdout
        lines = [l.split(' ', 1)[-1].strip() for l in t.splitlines()[1:]]
        lines = [l[l.index('{'):] if '{' in l else l for l in lines]
        e = subprocess.run([sys.executable, 'screen_text.py', 'out/dry/junk/end.png'], capture_output=True, text=True).stdout.splitlines()
        body = ' / '.join(l for l in lines[1:4])[:70]
        print('%-8s %-14s %s | %s || %s' % (c, k, code, body, (e[1].strip()[8:] if len(e) > 1 else '?')[:22]), flush=True)
