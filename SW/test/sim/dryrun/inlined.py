"""Functions the compiler took into another one of the device's binary, with the arrays and
structures they keep on the stack: in main(), which never returns, those are not cleared by
stack_wipe(), so each must wipe its own secrets.

  xc32-readelf --debug-dump=info BIP39_MCC.X.production.elf > info.txt
  python inlined.py info.txt [FUNCTION]        (main by default)
"""
import re
import sys

target = sys.argv[2] if len(sys.argv) > 2 else 'main'
die, order = {}, []
for line in open(sys.argv[1], errors='ignore'):
    m = re.match(r'\s*<(\w+)><(\w+)>: Abbrev Number: \d+ \((DW_TAG_\w+)\)', line)
    if m:
        d = {'depth': int(m[1], 16), 'at': m[2], 'tag': m[3]}
        die[m[2]] = d
        order.append(d)
        continue
    m = re.match(r'\s*<\w+>\s+(DW_AT_\w+)\s*: (.*)', line)
    if m and order:
        order[-1][m[1]] = m[2].strip()


def ref(d, k):
    m = re.search(r'<0x(\w+)>', d.get(k, ''))
    return die.get(m[1]) if m else None


def name(d, n=0):
    if d is None or n > 6:
        return '?'
    if 'DW_AT_name' in d:
        return re.sub(r'^\(.*\): ', '', d['DW_AT_name'])
    return name(ref(d, 'DW_AT_abstract_origin') or ref(d, 'DW_AT_specification'), n + 1)


children = {}
stack = []
for d in order:
    while stack and stack[-1]['depth'] >= d['depth']:
        stack.pop()
    if stack:
        children.setdefault(stack[-1]['at'], []).append(d)
    stack.append(d)


def size(t, n=0):
    if t is None or n > 8:
        return 0
    if t['tag'] == 'DW_TAG_array_type':
        total = size(ref(t, 'DW_AT_type'), n + 1)
        for c in children.get(t['at'], []):
            if c['tag'] == 'DW_TAG_subrange_type':
                b = re.match(r'(\d+|0x\w+)', c.get('DW_AT_upper_bound', ''))
                total *= int(b[1], 0) + 1 if b else 0
        return total
    if 'DW_AT_byte_size' in t:
        return int(re.match(r'(\w+)', t['DW_AT_byte_size'])[1], 0)
    return size(ref(t, 'DW_AT_type'), n + 1)


def local(d, path, out):
    for c in children.get(d['at'], []):
        if c['tag'] == 'DW_TAG_inlined_subroutine':
            local(c, path + [name(c)], out)
        elif c['tag'] in ('DW_TAG_lexical_block', 'DW_TAG_GNU_call_site_never'):
            local(c, path, out)
        elif c['tag'] in ('DW_TAG_variable', 'DW_TAG_formal_parameter'):
            o = ref(c, 'DW_AT_abstract_origin') or c
            t = ref(c, 'DW_AT_type') or ref(o, 'DW_AT_type')
            n = size(t)
            if n > 4 and 'DW_AT_location' in c and 'DW_OP_addr' not in c['DW_AT_location']:
                out.append((' > '.join(path), name(c), n))
        elif c['tag'] != 'DW_TAG_subprogram':
            pass


for d in order:
    if d['tag'] == 'DW_TAG_subprogram' and name(d) == target and ('DW_AT_low_pc' in d or 'DW_AT_ranges' in d):
        out = []
        local(d, [target], out)
        for p, v, n in sorted(set(out), key=lambda x: (x[0], -x[2])):
            print('%5d  %-22s %s' % (n, v, p))
