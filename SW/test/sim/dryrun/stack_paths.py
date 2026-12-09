# Deepest stack paths of the firmware from the call graph XC32 writes with -fcallgraph-info=su
# (one .ci file per source, frame size of every function). Calls through function pointers (the
# progress callbacks, the UART read callback) are not in the graph: they are added by hand below
# where the code makes them. Prints the deepest chains from main() and their sum.
# Usage: python stack_paths.py DIR_OF_CI_FILES [N]
import glob
import re
import sys

nodes, edges = {}, {}
for f in glob.glob(sys.argv[1] + '/*.ci'):
    text = open(f, encoding='latin-1').read()
    for m in re.finditer(r'node: \{ title: "([^"]+)" label: "([^"]*)"', text):
        name, label = m.group(1), m.group(2)
        size = re.search(r'(\d+) bytes', label)
        if size or name not in nodes:
            nodes[name] = int(size.group(1)) if size else nodes.get(name, 0)
    for m in re.finditer(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', text):
        edges.setdefault(m.group(1), set()).add(m.group(2))

# Indirect calls the graph cannot see: the PBKDF2 progress callbacks, the key progress, the
# vault progress, the scanner callback (an interrupt: its own frames on the same stack)
indirect = {
    'PBKDF2_HMAC_SHA512': ['pbkdf2_progress_cancellable', 'pbkdf2_progress_bar'],
    'bip85_entropy': ['key_progress_step'],
    'recovery_test': ['rec_progress'],
    'vault_scan': ['vault_progress'],
}
for a, bs in indirect.items():
    for b in bs:
        if b in nodes:
            edges.setdefault(a, set()).add(b)

memo, best = {}, {}
sys.setrecursionlimit(10000)


def depth(n, stack=()):
    if n in memo:
        return memo[n]
    if n in stack:                      # Recursion would show here
        print('RECURSION', ' > '.join(stack + (n,)))
        return 0
    d, nxt = 0, None
    for c in edges.get(n, ()):
        v = depth(c, stack + (n,))
        if v > d:
            d, nxt = v, c
    memo[n] = nodes.get(n, 0) + d
    best[n] = nxt
    return memo[n]


root = 'main'
total = depth(root)
print('deepest path from main: %d bytes' % total)
n = root
while n:
    print('  %5d  %s' % (nodes.get(n, 0), n))
    n = best[n]
# The deepest path through each heavy function, to see the other flows
want = int(sys.argv[2]) if len(sys.argv) > 2 else 12
heavy = sorted((f for f in nodes if f in edges.get('main', ()) or True), key=lambda f: -memo.get(f, 0))
print('\ndeepest paths below the first functions called from main:')
for c in sorted(edges.get('main', ()), key=lambda c: -memo.get(c, 0))[:want]:
    chain, n = [], c
    while n:
        chain.append(n)
        n = best[n]
    print('  %5d  %s' % (nodes['main'] + memo[c], ' > '.join(chain[:8]) + (' ...' if len(chain) > 8 else '')))
