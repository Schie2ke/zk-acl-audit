"""Regenerate the MoJ tables from the individual step logs. Python 3.10+, standard library only.
Run from the extracted archive with: python paper_tables.py
The calculations read the logs directly, not the summaries in results/.
"""
from pathlib import Path
import math, statistics, collections, json, csv, io
root=Path(__file__).resolve().parent
def calculate(read):
    med=statistics.median
    def records(name):return [json.loads(x) for x in read(name).splitlines() if x.strip()]
    def fmt(n):return f'{n:,.1f}'.replace('-', '−')
    def summary(values):
        pos=sum(v>0 for v in values)
        return f'{fmt(med(values))} ({pos}/{len(values)})'
    M=['Freeze','Freeze-Replace','Lock','Hybrid-FL']
    norm=records('evidence/raw.jsonl')
    raw=records('fullpipe/raw.jsonl')
    assert (len(norm),len(raw),len(records('fullpipe/failure.jsonl')))==(2844,216,12)
    cc={x['id']:x for x in json.loads(read('data/cases.json'))['cases']}
    groups=collections.defaultdict(list)
    for r in norm:groups[r['case'],r['trial'],r['method']].append(r)
    for key,rr in groups.items():
        assert len(rr)==len(cc[key[0]]['stages'])
    assert len(groups)==58*3*4
    def cost(i,t,m,ops=None):
        return sum(x['total_ms'] for x in groups[i,t,M[m]] if ops is None or x['op'] in ops)
    def delta(i,a,b,ops=None):
        return [cost(i,t,a,ops)-cost(i,t,b,ops) for t in range(1,4)]
    def paired(ids,a,b,ops=None):
        return [med(delta(i,a,b,ops)) for i in ids]
    def totals(ids,m):
        return med(med(cost(i,t,m) for t in range(1,4)) for i in ids)
    incident=[i for i,c in cc.items() if c['tag']=='incident']
    control=[i for i in incident if cc[i]['group']=='protected']
    active=[i for i in incident if i not in control]
    def clean(k,l=None):
        return [i for i,c in cc.items() if c['tag']=='cleanup' and c['count']==4 and c['batch']==k and (l==None or c['late']==l)]
    assert len(active)==9 and len(control)==3
    h=[i for i in cc if cc[i]['tag']=='history']
    samples=[('Archived updates',h),('One temporary block',active)]+[(f'Four removals, {k} per release',clean(k)) for k in [1,2,4]]
    T11=[['Workload','F − R','F − L','F − H','L − H']]
    for name,ids in samples:
        T11.append([name]+[summary(paired(ids,a,b)) for a,b in [(0,1),(0,2),(0,3),(2,3)]])
    T10=[['Case','Template','F − L, lift','F − L, total','F − H, total','L − H, first two','L − H, total']]
    for i in active+control:
        T10.append([str(i),cc[i]['group']]+[fmt(med(delta(i,a,b,ops))) for a,b,ops in [(0,2,['release']),(0,2,None),(0,3,None),(2,3,['block','routine']),(2,3,None)]])
    T11s=[['Eligible rules','Freeze','Freeze-Replace','Lock','Hybrid-FL','R − L, paired']]
    for l in range(5):
        ids=clean(1,l)
        T11s.append([f'{l} of 4']+[fmt(totals(ids,m)) for m in range(4)]+[fmt(med(paired(ids,1,2)))])
    T12s=[['Circuit','Steps','Constraints','FFT domain','Kernel (ms)','Full step (ms)']]
    circuits=['pure','ckpt','freeze','lock','replace']
    names=['FULL-PURE','FULL-CKPT','FREEZE-LIGHT','LOCK-LIGHT','REPLACE-1']
    sizes=list(csv.DictReader(io.StringIO(read('results/size_diagnostic.csv'))))
    for name,code in zip(names,circuits):
        sub=[r for r in norm if r['type']==code]
        sz=next(s for s in sizes if s['circuit']==code and s['kmax'] in ['NA','4'])
        assert all(str(r['constraints'])==sz['constraints'] for r in sub)
        T12s.append([name,str(len(sub)),f"{int(sz['constraints']):,}",f"{int(sz['domain']):,}"]+[fmt(med(r[k] for r in sub)) for k in ['proof_ms','total_ms']])
    T13s=[['Method','Initial p50','Update p50','Update p95','Rebuild p50','Resume p50','Update bytes']]
    for m in M:
        rows=[dict(r,op='resume') if r['case']==59 and r['ver']==3 else r for r in raw if r['method']==m]
        def v(op,k='total_ms',p95=False):
            a=sorted(r[k] for r in rows if r['op']==op)
            assert len(a)==dict(init=15,update=33,recover=3,resume=3)[op]
            if op=='init':a=sorted(r[k] for r in rows if r['op']==op and r['case'] in h)
            if k=='bytes':return f'{int(med(a)):,}'
            return fmt(a[math.ceil(.95*len(a))-1] if p95 else med(a))
        T13s.append([m,v('init'),v('update'),v('update',p95=True),v('recover'),v('resume'),v('update','bytes')])
    E=[]
    for a,b,ops in [(0,2,['release']),(0,3,['release']),(0,2,None),(0,3,None),(2,3,['block','routine']),(2,3,['release']),(2,3,None)]:
        E.append([M[a],M[b],str(ops),summary(paired(active,a,b,ops)),str(sum(min(delta(i,a,b,ops))>0 for i in active))])
    for k in [1,2,4]:
        ids=clean(k)
        for m in [0,1,2,3]:
            routes=[sum(r['type'] in ['pure','ckpt'] and r['ver']>0 for r in groups[i,t,M[m]]) for i in ids for t in range(1,4)]
            if m!=1: assert set(routes)==({4//k} if m==0 else {0})
    assert all([r['type'] for r in groups[i,t,M[3]]]==['ckpt','freeze','freeze','lock'] for i in active for t in range(1,4))
    return {'11':T11,'S10':T10,'S11':T11s,'S12':T12s,'S13':T13s,'Additional paired checks':[['A','B','Steps','A minus B (positive cases)','All three positive']]+E}
if __name__=='__main__':
    tables=calculate(lambda n:(root/n).read_text(encoding='utf-8-sig'))
    for title,a in tables.items():
        print(title)
        for r in a:print(' | '.join(r).replace('−','-'))
        print()
