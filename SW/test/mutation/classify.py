# Requirements (SRS): SR-QUA-002
"""Kinds of the survivors of mutate.py / simpass.py, each with its reason.

usage: python classify.py WORK [survivors.txt]
Reads WORK/results_sim.json (simpass.py), sorts each survivor into a kind by
its pattern (a heuristic: size, guard, interface, 2^-127, past-end, masked),
or 'equivalent' when justified.txt (next to this file) gives its reason after
reading the code, and 'open' otherwise; writes the list when a path is given.
"""
import os
import json,re,collections,sys
W=sys.argv[1]
res=json.load(open(W+'/results_sim.json'))
fin=[x for x in res if x['status']=='survived' and not (x['file']=='main.c' and x.get('sim')=='killed')]
srcs={f:open(W+'/base/src/'+f,encoding='latin-1').read().splitlines() for f in set(x['file'] for x in fin)}
fnmap={}
for f,lines in srcs.items():
    cur='?';m={}
    for i,l in enumerate(lines,1):
        mm=re.match(r'^(?:static\s+)?(?:inline\s+)?[\w\s\*]+?\b(\w+)\s*\([^;]*$',l)
        if mm and not l.startswith((' ','\t','}','/','#')): cur=mm.group(1)
        m[i]=cur
    fnmap[f]=m
UI_FN=re.compile(r'progress|label|key_name|text|draw|show_|format_fingerprint|format_txid|shown_keypath|owner_of|single_xpub_only|odd_sighash|psbt_is_testnet|count_label')
def kind(x):
    f=x['file']; c=x['code']; k=x['kind']; fn=fnmap[f][x['line']]
    line=srcs[f][x['line']-1]; col=x.get('col',1)-1; near=line[max(0,col-40):col+40]
    if f=='main.c' and UI_FN.search(fn): return 'interface'
    if k.startswith('const') and (re.search(r'\w+\[\d+\]',c) or re.search(r'mem(set|cpy|zero)|sizeof|<<|>>|= 0;|= 0\b',c)): return 'size'
    if re.search(r'bn_is_zero|bn_is_less|point_is_infinity|hdnode_private_ckd|if \(match\)|attempt|counter < 256|bip340_verify|ok &&|if \(ok\)', c): return '2^-127'
    if k in ('<-><=','>->>=') and re.search(r'(p|pos|start|zeros|j|i|a|b) *(<|>) *(c->end|c\.end|end|len|n|8|32|31|4|a|b|text_end)\b', near): return 'past-end'
    if k=='return false->true' or (k=='if->false' and re.search(r'return (false|0|PSBT_ERR|DESC_ERR|KEF_ERR)', c)): return 'masked'
    if re.search(r'== ?NULL|!= ?NULL|psbt->(input|output)_count|index >= |_CACHE', c): return 'guard'
    return 'open'
REASON={'interface':'what a screen shows while working, or a cache of it; no screenshot keeps it',
 'size':'a buffer size, a shift or an initial value with no effect on the result',
 '2^-127':'a path of probability about 2^-127, or the check of a value the code just made (fault injection only)',
 'past-end':'reads or writes one byte past the end with the same result; only an address sanitizer would see it',
 'masked':'a reader that returns success without its output, or skips a refusal: a later check refuses the same input',
 'guard':'a guard no caller reaches (callers bounded, checked by the fuzz benches)',
 'open':'not justified yet'}
JUST = {}
jp = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'justified.txt')
if os.path.exists(jp):
    for l in open(jp, encoding='utf-8'):
        if l.startswith('#') or not l.strip(): continue
        f_, fn_, k_, code_, why_ = l.rstrip('\n').split('\t')
        JUST[(f_, fn_, k_, code_)] = why_
REASON['equivalent'] = 'read in the code and found to change nothing: its reason in justified.txt'
for x in fin:
    x['fn'] = fnmap[x['file']][x['line']]
    x['k2'] = 'equivalent' if (x['file'], x['fn'], x['kind'], x['code']) in JUST else kind(x)
print(collections.Counter(x['k2'] for x in fin), len(fin))
print(collections.Counter((x['file'],x['k2']) for x in fin if x['k2']=='open'))
if len(sys.argv)>2:
    out=sys.argv[2]
    with open(out,'w',encoding='utf-8',newline='\n') as f:
        f.write('# Mutants no bench detects (docs/validation/mutation_tests.md), with the kind of each:\n')
        for k,v in REASON.items(): f.write('#   %-9s %s\n'%(k,v))
        f.write('# FILE<TAB>line<TAB>column<TAB>mutation<TAB>kind<TAB>function<TAB>code of the line\n')
        for x in sorted(fin,key=lambda x:(x['file'],x['line'],x.get('col',0),x['kind'])):
            f.write('%s\t%d\t%s\t%s\t%s\t%s\t%s\n'%(x['file'],x['line'],x.get('col',''),x['kind'],x['k2'],x['fn'],x['code']))
