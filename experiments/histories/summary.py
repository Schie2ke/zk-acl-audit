"""Compute matched totals, retain per-repeat results and bound the effect of target placement."""
import csv,json,sys,statistics as st,math,collections,itertools,hashlib
from pathlib import Path
root=Path(__file__).resolve().parent
out=root/'results'
out.mkdir(exist_ok=True)
sizes=[256,512,1024,2048]
methods=['Freeze','Lock','Hybrid']
rates=[0,1,2,5,10,20]
parts=['prep','envelope','witness','prove','verify']
med=st.median
def read(f):return json.loads((root/f).read_text(encoding='utf-8-sig'))
def write(name,rows):
    with (out/name).open('w',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def load(n):
    plan=read(f'inputs/{n}/manifest.json')
    events={e['id']:e for e in plan['events']}
    assert len(events)==141 and plan['rates']==rates
    env=collections.defaultdict(list)
    with (out/f'envelope_{n}.csv').open(encoding='utf8') as f:
        checks=list(csv.DictReader(f))
    assert len(checks)==5454
    for x in checks:
        i=x['id'];a=x['method'];r=int(x['trial'])
        assert int(x['N'])==n and events[i]['routes'][a]['type']==x['type']
        assert plan['traces'][x['rate']][int(x['ver'])]==i
        env[i,a,r].append(float(x['envelope_ms']))
    assert len(env)==141*3*3
    proof={}
    for i,e in events.items():
        for k,digest in e['digests'].items():
            assert hashlib.sha256((root/f'inputs/{n}/{k}_{i}.json').read_bytes()).hexdigest()==digest
            for r in range(1,4):
                p=read(f'proofs/{k}_{n}/step_{i}_{r}.json')
                assert p['trial']==r and p['digest']==digest and p['id']==i and p['k']==k and p['N']==n
                assert abs(sum(p[x+'_ms'] for x in parts[2:])-p['crypto_ms'])<1e-5
                proof[i,k,r]=p
    assert len(proof)==846
    costs={}
    for (i,a,r),v in env.items():
        route=events[i]['routes'][a];k=route['type'];p=proof[i,k,r]
        # The same transition and method may be checked in multiple scenarios.
        # Each trial uses its own prep run, cryptographic run, and median envelope check for that edge.
        row=dict(prep=route['three'][r-1]/1000,envelope=med(v)/1000)
        for h in parts[2:]:row[h]=p[h+'_ms']/1000
        assert all(z>0 and math.isfinite(z) for z in row.values())
        row['sum']=sum(row.values())
        row['crypto']=sum(row[c] for c in parts[2:])
        costs[i,a,r]=row
    return plan,events,costs
def run(which):
    assert __debug__
    trial_rows=[];summary=[];edges=[];bounds=[];thresholds=[];steps=[];trials={}
    for n in which:
        plan,ev,cost=load(n)
        for (i,a,r),v in sorted(cost.items()):
            edges.append(dict(N=n,id=i,slot=ev[i]['slot'],kind=ev[i]['kind'],trial=r,method=a,route=ev[i]['routes'][a]['type'],**{h+'_s':t for h,t in v.items()}))
        for k in rates:
            ids=plan['traces'][str(k)]
            assert len(ids)==101 and ids[0]=='init' and sum(ev[i]['kind']=='weaken' for i in ids)==k
            for a in methods:
                ct=collections.Counter(ev[i]['routes'][a]['type'] for i in ids[1:])
                assert ct['pure']==(k if a=='Freeze' else 0) and ct['ckpt']==0
                assert ct['lock']==({'Freeze':0,'Lock':100,'Hybrid':k}[a])
                assert ct['freeze']+ct['lock']+ct['pure']==100
                base=dict(N=n,active=plan['active'],rate=k,method=a,full_updates=ct['pure'],freeze_light=ct['freeze'],lock_light=ct['lock'])
                for r in range(1,4):
                    rows=[cost[i,a,r] for i in ids]
                    init=rows[0]['sum'];updates=sum(x['sum'] for x in rows[1:])
                    rec={**base,'trial':r,'init_s':init,'updates_s':updates,'total_s':init+updates,'crypto_s':sum(x['crypto'] for x in rows)}
                    for h in parts:rec[h+'_s']=sum(x[h] for x in rows)
                    assert abs(sum(rec[h+'_s'] for h in parts)-rec['total_s'])<1e-6
                    if a=='Freeze':ref=rec
                    else:ref=trials[n,k,'Freeze',r]
                    rec['speedup_updates']=ref['updates_s']/updates
                    rec['speedup_total']=ref['total_s']/rec['total_s']
                    rec['saved_total_s']=ref['total_s']-rec['total_s']
                    trials[n,k,a,r]=rec;trial_rows.append(rec)
                    for idx,i in enumerate(ids):
                        steps.append(dict(N=n,rate=k,method=a,trial=r,ver=idx,id=i,route=ev[i]['routes'][a]['type'],seconds=rows[idx]['sum']))
                three=trial_rows[-3:]
                stats={h:med(x[h] for x in three) for h in rec if h not in base and h!='trial'}
                for h in ('total_s','updates_s','speedup_total','saved_total_s'):
                    stats[h+'_min']=min(x[h] for x in three);stats[h+'_max']=max(x[h] for x in three)
                summary.append({**base,**stats})
        for a in ('Lock','Hybrid'):
            for metric in ('total_s','updates_s','crypto_s'):
                delta=[]
                for r in range(1,4):
                    key='crypto' if metric=='crypto_s' else 'sum'
                    def saving(i):return cost[i,'Freeze',r][key]-cost[i,a,r][key]
                    base=trials[n,0,'Freeze',r][metric]-trials[n,0,a,r][metric]
                    effects=[]
                    for b in range(20):
                        effect=sum(saving(f'v{j:03d}B')-saving(f'v{j:03d}A') for j in (b*5+4,b*5+5))
                        effects.append(effect)
                    for k in rates:
                        ids=plan['traces'][str(k)]
                        value=base+sum(effects[b] for b in range(20) if ids[5*b+4].endswith('B'))
                        assert abs(value-(trials[n,k,'Freeze',r][metric]-trials[n,k,a,r][metric]))<1e-6
                    delta.append((base,sorted(effects)))
                rows=[]
                for k in range(21):
                    lo=[base+sum(eff[:k]) for base,eff in delta]
                    hi=[base+sum(eff[20-k:]) for base,eff in delta]
                    mean=[base+sum(eff)*k/20 for base,eff in delta]
                    rows.append(dict(N=n,method=a,metric=metric,rate=k,subsets=math.comb(20,k),min_saved_s=min(lo),max_saved_s=max(hi),median_of_means_s=med(mean)))
                bounds.extend(rows)
                minwin=next((b['rate'] for b in rows if b['max_saved_s']>0),None)
                allwin=next((j for j in range(21) if min(x['min_saved_s'] for x in rows[j:])>0),None)
                firstgrid=next((k for k in rates if med(trials[n,k,'Freeze',r][metric]-trials[n,k,a,r][metric] for r in range(1,4))>0),None)
                robustgrid=next((k for k in rates if all(trials[n,l,'Freeze',r][metric]>trials[n,l,a,r][metric] for r in range(1,4) for l in rates if l>=k)),None)
                thresholds.append(dict(N=n,method=a,metric=metric,first_paired_median_win=firstgrid,first_all_trials_from_grid=robustgrid,first_possible_any_subset=minwin,first_all_subsets_and_trials=allwin))
    return {'summary.csv':summary,'trials.csv':trial_rows,'edges.csv':edges,'steps.csv':steps,'bounds.csv':bounds,'thresholds.csv':thresholds}
if __name__=='__main__':
    which=list(map(int,sys.argv[1:])) if len(sys.argv)>1 else sizes
    result=run(which)
    if which==sizes:
        for name,records in result.items():write(name,records)
    for x in result['summary.csv']:
        if x['rate'] in (0,1,2,5,20):
            print(x['N'],x['rate'],x['method'],round(x['init_s'],3),round(x['total_s'],3),round(x['speedup_total'],3))
    for x in result['thresholds.csv']:
        if x['metric']=='total_s':print(x)

