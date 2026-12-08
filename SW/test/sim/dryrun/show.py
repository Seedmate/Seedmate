import json,sys
T=json.load(open(sys.argv[1],encoding='utf-8'))
for t in T:
    if t['id'] in sys.argv[2:] or t['sec'] in sys.argv[2:]:
        print('##',t['id'],'rev',t['rev'],'-',t['title'])
        for i,s in enumerate(t.get('steps',[])): print('  %d.'%(i+1),s)
        e=t.get('expect') or t.get('expected')
        if isinstance(e,list):
            for x in e: print('  =>',x)
        else: print('  =>',e)
