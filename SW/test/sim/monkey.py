#!/usr/bin/env python3
"""Writes a script of random keys for the simulator: a monkey test.

The firmware must survive any sequence of keys: no crash, no screen that
never waits for a key again, no FAULT DETECTED or STACK OVERFLOW. A seed of 100 or more also
holds one key down under the others now and then. The same
seed gives the same script, so a failure can be run again and cut down.

Usage: python monkey.py SEED COUNT OUT.txt [PREFIX.txt]
       PREFIX.txt: script lines that come first (a card, a code in front of
       the scanner, a seed loaded)
"""
import random
import sys

seed, count, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
rnd = random.Random(seed)
keys = ['OK'] * 30 + ['DOWN'] * 20 + ['UP'] * 8 + ['RIGHT'] * 14 + ['LEFT'] * 10 + ['BACK'] * 12
lines = []
if len(sys.argv) > 4:
    lines += open(sys.argv[4]).read().splitlines()
held = None
for n in range(count):
    key = rnd.choice(keys)
    if seed >= 100:                             # Two keys at once: one stays down under the next presses
        if held is None and rnd.random() < 0.02:
            held = rnd.choice(['OK', 'DOWN', 'UP', 'RIGHT', 'LEFT', 'BACK'])
            lines.append('hold %s' % held)
        elif held is not None and rnd.random() < 0.25:
            lines.append('release %s' % held)
            held = None
    if rnd.random() < 0.03:
        lines.append('key %s %d' % (key, rnd.choice([600, 900, 2500])))      # Held: repeat, DEL, long BACK
    else:
        lines.append('key %s' % key)
    if n % 500 == 499:
        lines.append('shot monkey_%d_%d' % (seed, n + 1))
if held is not None:
    lines.append('release %s' % held)
lines.append('shot monkey_%d_end' % seed)
open(out, 'w', newline='\n').write('\n'.join(lines) + '\n')
