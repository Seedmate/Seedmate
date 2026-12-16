# Requirements (SRS): SR-QUA-002, SR-SIG-013, SR-SEC-008
"""Mutation testing of the signing decision and the parsers, on a copy.

Copies SW/src and the benches it needs into WORK (never touches the repository),
makes one small change at a time in a copy of a source file, rebuilds the benches
that link it and runs them. A mutant that every bench passes "survives": a test
is missing, or the change does not alter behaviour (equivalent mutant).

usage: python mutate.py REPO_SW WORK [FILE ...] [--jobs=N] [--limit=N] [--ub=1] [--from=RESULTS.json]

WORK must be outside the repository (the script refuses it otherwise).
"""
import os, re, shutil, subprocess, sys, time, json
from concurrent.futures import ThreadPoolExecutor

args = [a for a in sys.argv[1:] if not a.startswith('--')]
opts = dict(a[2:].split('=') for a in sys.argv[1:] if a.startswith('--'))
REPO, WORK = os.path.abspath(args[0]), os.path.abspath(args[1])
# The mutants are written only into WORK, never into the repository (SW's parent is its root)
_root = os.path.normcase(os.path.dirname(REPO))
if os.path.normcase(os.path.commonpath([os.path.normcase(WORK), _root])) == _root:
    sys.exit('WORK must be outside the repository')
FILES = args[2:] or ['psbt.c', 'psbt_sign.c', 'descriptor.c', 'main.c', 'vault.c', 'kef.c']
JOBS = int(opts.get('jobs', 18))
LIMIT = int(opts.get('limit', 0))

CR = ['crypto/bignum.c', 'crypto/ecdsa.c', 'crypto/secp256k1.c', 'crypto/ripemd160.c', 'crypto/segwit_addr.c']
AES = ['crypto/consteq.c', 'crypto/fault_handler_noop.c', 'crypto/aes/aescrypt.c', 'crypto/aes/aeskey.c',
       'crypto/aes/aestab.c', 'crypto/aes/aesgcm.c', 'crypto/aes/gf128mul.c']
# bench: (folder, test file, sources of src/)
BENCH = {
    'test_psbt': ('psbt', 'test_psbt.c', ['psbt.c', 'crypto/segwit_addr.c', 'fountain.c', 'sampler.c', 'prng.c', 'sha256.c']),
    'test_ur': ('psbt', 'test_ur.c', ['ur_encode.c', 'bytewords.c', 'psbt.c', 'crypto/segwit_addr.c', 'fountain.c', 'sampler.c', 'prng.c', 'sha256.c']),
    'test_sign': ('psbt', 'test_sign.c', ['psbt_sign.c', 'psbt.c', 'sha256.c', 'sha512.c', 'kdf.c', 'SSS/memzero.c'] + CR),
    'test_descriptor': ('psbt', 'test_descriptor.c', ['descriptor.c', 'ur_encode.c', 'bytewords.c', 'psbt_sign.c', 'psbt.c', 'sha256.c', 'sha512.c', 'kdf.c', 'SSS/memzero.c'] + CR),
    'test_malicious': ('psbt', 'test_malicious.c', ['psbt.c', 'psbt_sign.c', 'descriptor.c', 'ur_encode.c', 'bytewords.c', 'sha256.c', 'sha512.c', 'kdf.c', 'SSS/memzero.c', 'crypto/bip32.c'] + CR),
    'test_vault': ('vault', 'test_vault.c', ['vault.c', 'bip85.c', 'kdf.c', 'sha512.c', 'sha256.c', 'SSS/memzero.c', 'ur_encode.c', 'bytewords.c'] + AES),
    'test_kef': ('kef', 'test_kef.c', ['kef.c', 'kdf.c', 'sha512.c', 'sha256.c', 'SSS/memzero.c'] + AES),
}
ORDER = ['test_psbt', 'test_ur', 'test_kef', 'test_sign', 'test_descriptor', 'test_vault', 'test_malicious']
FLAGS = ['-std=gnu99', '-O1', '-w', '-Wno-error']
# --ub: an index past an array traps and locals start as a pattern, not zero, so a mutant
# that only reads or writes one byte too far, or reads a byte it never set, is seen too
if 'ub' in opts:
    FLAGS += ['-fsanitize=bounds', '-fsanitize-trap=all', '-ftrivial-auto-var-init=pattern']

def incs(root):
    s = os.path.join(root, 'src')
    return ['-I' + s, '-I' + os.path.join(s, 'crypto'), '-I' + os.path.join(s, 'SSS')]

def benches_of(f):
    if f == 'main.c':
        return ['test_malicious']          # through plan_extract.inc
    return [b for b in ORDER if f in BENCH[b][2]]

# ---------- set-up: a pristine copy and its objects ----------
def copy_tree(dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(os.path.join(REPO, 'src'), os.path.join(dst, 'src'))
    for d in ('psbt', 'vault', 'kef'):
        shutil.copytree(os.path.join(REPO, 'test', d), os.path.join(dst, 'test', d),
                        ignore=shutil.ignore_patterns('*.exe', '*.o'))

def run(cmd, cwd, timeout=120):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, errors='replace')
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 'timeout', ''

BASE = os.path.join(WORK, 'base')
OBJ = os.path.join(WORK, 'obj')

def obj_of(src):
    return os.path.join(OBJ, src.replace('/', '_').replace('.c', '.o'))

def setup():
    copy_tree(BASE)
    os.makedirs(OBJ, exist_ok=True)
    rc, out = run(['python', 'extract_plan.py'], os.path.join(BASE, 'test', 'psbt'))
    assert rc == 0, out
    srcs = sorted({s for b in BENCH.values() for s in b[2]})
    for s in srcs:
        rc, out = run(['gcc'] + FLAGS + incs(BASE) + ['-c', os.path.join(BASE, 'src', s), '-o', obj_of(s)], BASE)
        assert rc == 0, (s, out)
    times = {}
    for b in ORDER:
        rc, out, t = build_and_run(BASE, b, {})
        assert rc == 0, (b, out[-2000:])
        times[b] = t
    return times

def build_and_run(root, bench, mutated_objs, timeout=None):
    folder, test, srcs = BENCH[bench]
    cwd = os.path.join(root, 'test', folder)
    exe = os.path.join(cwd, bench + '.exe')
    objs = [mutated_objs.get(s, obj_of(s)) for s in srcs]
    rc, out = run(['gcc'] + FLAGS + incs(root) + [os.path.join(cwd, test)] + objs + ['-o', exe], cwd)
    if rc != 0:
        return 'build', out, 0
    t = time.time()
    rc, out = run([exe], cwd, timeout or 120)
    return rc, out, time.time() - t

# ---------- mutation sites ----------
def code_mask(text):
    """True for characters of code (not comments, strings, chars, preprocessor lines)."""
    m = [True] * len(text)
    i, n = 0, len(text)
    line_start = True
    while i < n:
        c = text[i]
        if line_start and c in ' \t':
            i += 1; continue
        if line_start and c == '#':
            j = i
            while j < n and text[j] != '\n':
                if text[j] == '\\' and j + 1 < n and text[j + 1] in '\r\n':
                    j += 2 if text[j + 1] == '\r' else 1
                j += 1
            for k in range(i, j): m[k] = False
            i = j; continue
        line_start = False
        if text.startswith('//', i):
            j = text.find('\n', i); j = n if j < 0 else j
            for k in range(i, j): m[k] = False
            i = j; continue
        if text.startswith('/*', i):
            j = text.find('*/', i + 2); j = n if j < 0 else j + 2
            for k in range(i, j): m[k] = False
            i = j; continue
        if c in '"\'':
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == '\\' else 1
            for k in range(i, j + 1): m[k] = False
            i = j + 1; continue
        if c == '\n':
            line_start = True
        i += 1
    return m

def regions_main(text):
    """Character ranges of main.c that extract_plan.py copies."""
    sys.path.insert(0, os.path.join(BASE, 'test', 'psbt'))
    import importlib.util
    spec = importlib.util.spec_from_file_location('ep', os.path.join(BASE, 'test', 'psbt', 'extract_plan.py'))
    src = open(os.path.join(BASE, 'test', 'psbt', 'extract_plan.py'), encoding='utf-8').read()
    regs = eval(re.search(r'REGIONS = (\[.*?\])\n', src, re.S).group(1))
    out = []
    for a, b in regs:
        i = text.index(a); j = text.index(b, i)
        out.append((i, j))
    return out

REL = [('<=', '<'), ('>=', '>'), ('==', '!='), ('!=', '=='), ('&&', '||'), ('||', '&&')]

def sites(text, allowed):
    m = code_mask(text)
    ok = lambda i, l: all(m[i:i + l]) and any(a <= i < b for a, b in allowed)
    out = []
    for a, b in REL:
        for mo in re.finditer(re.escape(a), text):
            i = mo.start()
            if ok(i, len(a)):
                out.append((i, len(a), b, a + '->' + b))
    for mo in re.finditer(r'(?<![<>=!-])<(?![<=])', text):
        if ok(mo.start(), 1): out.append((mo.start(), 1, '<=', '<-><='))
    for mo in re.finditer(r'(?<![<>=!-])>(?![>=])', text):
        if ok(mo.start(), 1) and text[mo.start() - 1] != '-': out.append((mo.start(), 1, '>=', '>->>='))
    for mo in re.finditer(r'\breturn (true|false)\b', text):
        if ok(mo.start(), 6):
            nv = 'false' if mo.group(1) == 'true' else 'true'
            out.append((mo.start(1), len(mo.group(1)), nv, 'return ' + mo.group(1) + '->' + nv))
    for mo in re.finditer(r'(?<=[ (,\[=<>+*/-])(\d+)(?=[ ),;\]\]+*/-])', text):
        i = mo.start(1)
        if ok(i, len(mo.group(1))) and not text[i - 2:i] == '0x':
            v = int(mo.group(1))
            out.append((i, len(mo.group(1)), str(v + 1), 'const %d->%d' % (v, v + 1)))
    for mo in re.finditer(r' ([+-]) (?=[\w(])', text):
        i = mo.start(1)
        if ok(i, 1):
            out.append((i, 1, '-' if mo.group(1) == '+' else '+', 'arith ' + mo.group(1)))
    for mo in re.finditer(r'\bif \(', text):
        i = mo.end() - 1
        if not ok(mo.start(), 2): continue
        depth, j = 0, i
        while j < len(text):
            if text[j] == '(': depth += 1
            elif text[j] == ')':
                depth -= 1
                if depth == 0: break
            j += 1
        out.append((i + 1, j - i - 1, '0', 'if->false'))
        out.append((i + 1, j - i - 1, '1', 'if->true'))
    out.sort()
    return out

# ---------- one mutant ----------
def worker_root(k):
    r = os.path.join(WORK, 'w%02d' % k)
    if not os.path.exists(r):
        copy_tree(r)
    return r

def test_mutant(k, fname, text, site, times):
    i, l, new, kind = site
    root = worker_root(k)
    mtext = text[:i] + new + text[i + l:]
    path = os.path.join(root, 'src', fname)
    open(path, 'w', encoding='latin-1', newline='').write(mtext)
    try:
        mobj = {}
        if fname == 'main.c':
            rc, out = run(['python', 'extract_plan.py'], os.path.join(root, 'test', 'psbt'))
            if rc != 0:
                return 'invalid', 'extract'
        else:
            o = os.path.join(root, fname.replace('.c', '.mut.o'))
            rc, out = run(['gcc'] + FLAGS + incs(root) + ['-c', path, '-o', o], root)
            if rc != 0:
                return 'invalid', out[-300:]
            mobj[fname] = o
        for b in benches_of(fname):
            rc, out, _ = build_and_run(root, b, mobj, timeout=max(20, 10 * times[b]))
            if rc == 'build':
                return 'invalid', out[-300:]
            if rc != 0:
                return 'killed', b + (' timeout' if rc == 'timeout' else '')
        return 'survived', ''
    finally:
        open(path, 'w', encoding='latin-1', newline='').write(text)
        if fname == 'main.c':
            run(['python', 'extract_plan.py'], os.path.join(root, 'test', 'psbt'))

def main():
    t0 = time.time()
    times = setup()
    print('baseline passes:', {k: round(v, 2) for k, v in times.items()}, flush=True)
    results = []
    for fname in FILES:
        text = open(os.path.join(BASE, 'src', fname), encoding='latin-1', newline='').read()
        allowed = regions_main(text) if fname == 'main.c' else [(0, len(text))]
        ss = sites(text, allowed)
        if LIMIT: ss = ss[:LIMIT]
        if 'from' in opts:             # Only the survivors of an earlier pass (same line and kind)
            prev = {(x['line'], x['kind']) for x in json.load(open(opts['from'])) if x['file'] == fname and x['status'] == 'survived'}
            ss = [x for x in ss if (text.count('\n', 0, x[0]) + 1, x[3]) in prev]
        print('%s: %d mutants' % (fname, len(ss)), flush=True)
        free = list(range(JOBS))
        import threading
        lock = threading.Lock()
        def job(site):
            with lock:
                k = free.pop()
            try:
                st, why = test_mutant(k, fname, text, site, times)
            finally:
                with lock:
                    free.append(k)
            line = text.count('\n', 0, site[0]) + 1
            col = site[0] - (text.rfind('\n', 0, site[0]) + 1) + 1
            return dict(file=fname, line=line, col=col, kind=site[3], status=st, why=why,
                        code=text.splitlines()[line - 1].strip()[:160])
        with ThreadPoolExecutor(JOBS) as ex:
            rs = list(ex.map(job, ss))
        results += rs
        c = {s: sum(1 for r in rs if r['status'] == s) for s in ('killed', 'survived', 'invalid')}
        print('  ', c, flush=True)
        json.dump(results, open(os.path.join(WORK, 'results.json'), 'w'), indent=1)
    print('done in %d s' % (time.time() - t0))

if __name__ == '__main__':
    main()
