# Requirements (SRS): SR-RES-002, SR-RES-003
"""The RAM layout of the device's binary, as built.

  python check_memory.py [ELF]      (default: the production build of BIP39_MCC.X)

- No dynamic memory: none of malloc, calloc, realloc, free, sbrk (or their
  reentrant forms) is linked in, and the heap is empty (_heap == _eheap,
  heap-size 0 in the project since 2026-12-12). A C library function could
  bring one in without any call in our sources; this finds it.
- The stack, from _splim to _stack, is at least 8,176 bytes (SR-RES-002).
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ELF = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', '..', 'BIP39_MCC.X', 'dist', 'v2', 'production',
                                                           'BIP39_MCC.X.production.elf')
NM = 'C:/Program Files/Microchip/xc32/v6.00/bin/xc32-nm'
STACK_MIN = 8176

sym = {}
for line in subprocess.run([NM, ELF], capture_output=True, text=True, check=True).stdout.splitlines():
    p = line.split()
    if len(p) == 3:
        sym[p[2]] = int(p[0], 16)
bad = 0
alloc = sorted(n for n in sym if re.fullmatch(r'_?(malloc|calloc|realloc|free|sbrk|_sbrk|memalign|aligned_alloc|posix_memalign)(_r)?', n))
if alloc:
    print('WRONG dynamic memory linked in: %s' % ', '.join(alloc))
    bad += 1
else:
    print('ok    no malloc, calloc, realloc, free or sbrk in the binary')
heap = sym.get('_eheap', 0) - sym.get('_heap', 0)
print('%-5s heap %d bytes (_heap 0x%08X, _eheap 0x%08X)' % ('ok' if heap == 0 else 'WRONG', heap, sym.get('_heap', 0), sym.get('_eheap', 0)))
bad += heap != 0
stack = sym['_stack'] - ((sym['_splim'] + 3) & ~3)
print('%-5s stack %d bytes (_splim 0x%08X, _stack 0x%08X), at least %d' % ('ok' if stack >= STACK_MIN else 'WRONG', stack, sym['_splim'], sym['_stack'], STACK_MIN))
bad += stack < STACK_MIN
print('NOT RIGHT' if bad else 'ALL TESTS PASSED')
sys.exit(bad != 0)
