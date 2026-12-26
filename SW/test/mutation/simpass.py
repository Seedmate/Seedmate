# Requirements (SRS): SR-QUA-002, SR-SIG-013
"""Second pass over the survivors of mutate.py: the simulator scripts that sign,
review PSBTs or use descriptors, the vault and KEF (screens compared with ref/),
and the SEED RECOVERY bench. Works on copies in WORK only.

usage: python simpass.py REPO_SW WORK [--jobs=N] [--files=a.c,b.c] [--scripts=s1,s2]

Run after mutate.py on the same WORK (it reads its results.json) and after
build_sim.bat (it copies the card images of test/sim/out).
"""
import os, re, shutil, subprocess, sys, json, time, threading
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(__file__))
args = [a for a in sys.argv[1:] if not a.startswith('--')]
opts = dict(a[2:].split('=') for a in sys.argv[1:] if a.startswith('--'))
REPO, WORK = os.path.abspath(args[0]), os.path.abspath(args[1])
# The mutants are written only into WORK, never into the repository (SW's parent is its root)
_root = os.path.normcase(os.path.dirname(REPO))
if os.path.normcase(os.path.commonpath([os.path.normcase(WORK), _root])) == _root:
    sys.exit('WORK must be outside the repository')
JOBS = int(opts.get('jobs', 18))
SIMSRC = os.path.join(REPO, 'test', 'sim')
SIMC = os.path.join(WORK, 'simc')
OBJ = os.path.join(WORK, 'simobj')
BASE = os.path.join(WORK, 'base')

SCRIPTS = ('sign_sd sign_taproot sign_qr ms bbqr desc_qr sign_legacy sign_nested hostile signed_qr '
           'export_desc ms_testnet vault_desc vault_desc_load kef kef_load testnet tools ms_attack ms_refusals '
           'warnings ms_big ms_big_load ms_big_del sign_b64 ms_pages review_ms confirm_pages bad_files scan_ms '
           'scan_ms_nested desc_ur ur_scan ur_fallback vault_pick_ms kef_qr kef_15 addresses passphrase scan_types').split()
if 'scripts' in opts:
    SCRIPTS = opts['scripts'].split(',')
FILES = opts.get('files', 'psbt.c,psbt_sign.c,descriptor.c,main.c').split(',')
SIMFILES = ('main.c screens.c TFT.c snake.c EFF_short.c psbt.c psbt_sign.c descriptor.c ur_encode.c recovery.c vault.c '
            'kef.c bip85.c nostr.c kdf.c sha256.c sha512.c fountain.c sampler.c prng.c bytewords.c bbqr.c sd_files.c sd_clone.c '
            'ff_ascii.c fatfs/ff.c QRCode-master/src/qrcode.c SSS/shamir.c SSS/memzero.c crypto/bip32.c crypto/bignum.c '
            'crypto/ecdsa.c crypto/secp256k1.c crypto/ripemd160.c crypto/segwit_addr.c crypto/consteq.c '
            'crypto/aes/aescrypt.c crypto/aes/aeskey.c crypto/aes/aestab.c crypto/aes/aesgcm.c crypto/aes/gf128mul.c').split()
REC = ['recovery.c', 'psbt_sign.c', 'psbt.c', 'EFF_short.c', 'kdf.c', 'sha256.c', 'sha512.c', 'SSS/memzero.c',
       'crypto/bip32.c', 'crypto/bignum.c', 'crypto/ecdsa.c', 'crypto/secp256k1.c', 'crypto/ripemd160.c', 'crypto/segwit_addr.c']
FL = ['-std=gnu99', '-O1', '-w']

def run(cmd, cwd, timeout=300):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, errors='replace')
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 'timeout', ''

def inc(root):
    s = os.path.join(root, 'src')
    return ['-I' + SIMC, '-I' + s, '-I' + os.path.join(s, 'SSS'), '-I' + os.path.join(s, 'crypto')]

def o(name):
    return os.path.join(OBJ, name.replace('/', '_').replace('.c', '.o'))

def setup():
    if not os.path.exists(SIMC):
        shutil.copytree(SIMSRC, SIMC, ignore=shutil.ignore_patterns('out', '*.exe', '*.o'))
        os.makedirs(os.path.join(SIMC, 'out', 'ur'))
        need = set()
        for s in SCRIPTS:
            for f in [s + '.txt'] + re.findall(r'^include (\S+)', open(os.path.join(SIMSRC, s + '.txt')).read(), re.M):
                need |= set(re.findall(r'out/[\w./-]+', open(os.path.join(SIMSRC, f)).read()))
        for f in need:
            src = os.path.join(SIMSRC, f)
            if os.path.exists(src):
                shutil.copy(src, os.path.join(SIMC, f))
    os.makedirs(OBJ, exist_ok=True)
    rc, out = run(['gcc'] + FL + ['-I' + SIMC, '-I' + os.path.join(BASE, 'src'), '-c', os.path.join(SIMC, 'sim.c'), '-o', o('sim.c')], SIMC)
    assert rc == 0, out
    for f in sorted(set(SIMFILES + REC)):
        rc, out = run(['gcc'] + FL + ['-Dmain=firmware_main', '-DNDEBUG'] + inc(BASE) + ['-c', os.path.join(BASE, 'src', f), '-o', o(f)], BASE)
        assert rc == 0, (f, out)

def scripts_for(wdir):
    """Each script with its card saves sent to the worker's folder."""
    out = []
    for s in SCRIPTS:
        t = open(os.path.join(SIMSRC, s + '.txt'), newline='').read()
        t = re.sub(r'^card save out/', 'card save ' + wdir.replace('\\', '/') + '/', t, flags=re.M)
        p = os.path.join(wdir, s + '.txt')
        open(p, 'w', newline='').write(t)
        out.append((s, p))
    return out

def check(wdir, mobj, fname):
    exe = os.path.join(wdir, 'sim.exe')
    objs = [mobj.get(f, o(f)) for f in SIMFILES]
    rc, out = run(['gcc', '-Wl,--image-base,0x10000000', '-Wl,--disable-dynamicbase', '-o', exe, o('sim.c')] + objs, wdir)
    if rc != 0:
        return 'invalid', 'link ' + out[-200:]
    shots = os.path.join(wdir, 'shots')
    for s, p in scripts_for(wdir):
        if os.path.exists(shots):
            shutil.rmtree(shots)
        os.makedirs(shots)
        rc, out = run([exe, p, shots, '1', 'ref'], SIMC, timeout=120)
        if rc != 0:
            return 'killed', 'sim ' + s + (' timeout' if rc == 'timeout' else '')
    if fname in REC:
        rexe = os.path.join(wdir, 'rec.exe')
        rc, out = run(['gcc'] + FL + inc(BASE) + [os.path.join(BASE, 'test', 'recovery', 'test_recovery.c')] +
                      [mobj.get(f, o(f)) for f in REC] + ['-o', rexe], os.path.join(BASE, 'test', 'recovery'))
        if rc != 0:
            return 'invalid', 'rec link'
        rc, out = run([rexe], os.path.join(BASE, 'test', 'recovery'), timeout=300)
        if rc != 0:
            return 'killed', 'test_recovery'
    return 'survived', ''

def main():
    t0 = time.time()
    if not os.path.exists(os.path.join(BASE, 'test', 'recovery')):
        shutil.copytree(os.path.join(REPO, 'test', 'recovery'), os.path.join(BASE, 'test', 'recovery'),
                        ignore=shutil.ignore_patterns('*.exe'))
    setup()
    w0 = os.path.join(WORK, 'sw00'); os.makedirs(w0, exist_ok=True)
    st, why = check(w0, {}, '')
    print('baseline:', st, why, round(time.time() - t0), 's', flush=True)
    assert st == 'survived', why
    res = json.load(open(os.path.join(WORK, 'results.json')))
    todo = [x for x in res if x['status'] == 'survived' and x['file'] in FILES]
    texts = {f: open(os.path.join(BASE, 'src', f), encoding='latin-1', newline='').read() for f in FILES}
    import mutate
    mutate.REPO, mutate.WORK, mutate.BASE = REPO, WORK, BASE
    allsites = {}
    for f, t in texts.items():
        allowed = mutate.regions_main(t) if f == 'main.c' else [(0, len(t))]
        allsites[f] = mutate.sites(t, allowed)
    free = list(range(1, JOBS + 1)); lock = threading.Lock()
    def job(x):
        f = x['file']
        cand = [s for s in allsites[f] if t_line(texts[f], s[0]) == x['line'] and s[3] == x['kind']]
        idx = x.setdefault('_k', 0)
        with lock:
            k = free.pop()
        try:
            wdir = os.path.join(WORK, 'sw%02d' % k); os.makedirs(wdir, exist_ok=True)
            results = []
            for site in cand:          # every site with this line and kind (usually one)
                i, l, new, kind = site
                mt = texts[f][:i] + new + texts[f][i + l:]
                mp = os.path.join(wdir, f)
                open(mp, 'w', encoding='latin-1', newline='').write(mt)
                mo = os.path.join(wdir, f.replace('.c', '.mut.o'))
                rc, out = run(['gcc'] + FL + ['-Dmain=firmware_main', '-DNDEBUG'] + inc(BASE) + ['-iquote', os.path.join(BASE, 'src'), '-c', mp, '-o', mo], wdir)
                if rc != 0:
                    results.append(('invalid', 'compile')); continue
                results.append(check(wdir, {f: mo}, f))
            killed = [r for r in results if r[0] == 'killed']
            x['sim'] = 'killed' if killed and len(killed) == len(results) else ('partly' if killed else 'survived')
            x['sim_why'] = killed[0][1] if killed else ''
        finally:
            with lock:
                free.append(k)
        return x
    with ThreadPoolExecutor(JOBS) as ex:
        done = list(ex.map(job, todo))
    json.dump(res, open(os.path.join(WORK, 'results_sim.json'), 'w'), indent=1)
    import collections
    print(collections.Counter((x['file'], x['sim']) for x in done))
    print('done in %d s' % (time.time() - t0))

def t_line(text, i):
    return text.count('\n', 0, i) + 1

if __name__ == '__main__':
    main()
