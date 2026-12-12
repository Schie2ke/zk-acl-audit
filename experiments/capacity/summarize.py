"""Check paired trials against their original public inputs and emit CSVs. Standard library only."""
import csv, json, math, statistics as st, sys
from pathlib import Path

root = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit("Please run Python without -O.")
def get(p):
    return json.loads(p.read_text(encoding="utf-8-sig"))

def save(name, rows):
    out = root/"results"
    out.mkdir(exist_ok=True)
    with (out/name).open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
def stats(record,key,values):
    record[key+'_median']=st.median(values)
    record[key+'_min']=min(values)
    record[key+'_max']=max(values)

def summarize():
    samples, summary, paired, ratios=[],[],[],[]
    plain={p['N']:p for p in get(root/'plaintext.json')}
    for n in (256,512,1024,2048):
        inp=root/'input'/str(n)
        plan=get(inp/'plan.json')
        assert plan['active']==7*n//16==plain[n]['active']
        assert plan['risks']==16 and plan['locks']==27 and len(plan['steps'])==6
        assert plain[n]['initial_ok'] and len(plain[n]['steps'])==6
        assert all(s['safe'] and s['same_roots'] for s in plain[n]['steps'])
        by={}
        for kind in ('pure','freeze','lock'):
            job=f'{kind}_{n}'+('_28' if kind!='pure' else '')
            folder=root/'run'/job
            m=get(folder/'meta.json')
            assert m['mode']=='run' and m['memory_key'] and m['workers']==4
            assert m['job']==job and m['N']==n and all(m[k]==plan[k] for k in ('active','risks','locks'))
            assert 1<<m['power']==1<<(m['constraints']+m['public']).bit_length()
            assert get(folder/'vk.json')['nPublic']==m['public']
            steps=get(folder/'done.json')
            assert len(steps)==4
            base=dict(N=n,active=plan['active'],job=job)
            for i,time in enumerate(steps):
                step=get(folder/f'step{i}.json')
                check=get(folder/f'check{i}.json')
                assert check['checked']==f"witness passed {m['constraints']} constraints"
                assert i>0 or check['wrong_scope_rejected'] is True
                assert time==step['time'] and time['job']==job
                assert time['step']==i and time['warmup']==(i==0)
                measured=sum(time[k+'_ms'] for k in ('witness','prove','verify'))
                assert abs(time['total_ms']-measured)<1e-5
                assert all(v>0 and math.isfinite(v) for k,v in time.items() if k.endswith(('_ms','MiB')))
                config=plan['steps'][i]
                assert config['slot']==64+i and config['edits']==1
                prev=plan['initial'] if i==0 else plan['steps'][i-1]['root']
                expected=[plan['scopeId']]
                if kind=='pure':
                    expected.append(i+1)
                else:
                    expected.extend([i,i+1,prev])
                    if kind=='lock':
                        expected.append(plan['aux'])
                expected.extend([config['root'],config['policy']])
                assert step['publicSignals']==list(map(str,expected))
                samples.append({**base,'slot':config['slot'],**time})
            by[kind]=steps[1:]
            row={**base,'constraints':m['constraints'],'wires':m['wires'],'domain_power':m['power'],
                 'key_bytes':m['key_bytes'],'n_timed':3,'peak_rss_MiB':max(t['peak_rss_MiB'] for t in steps)}
            for k in ('witness_ms','prove_ms','verify_ms','total_ms'):
                stats(row,k,[t[k] for t in by[kind]])
            summary.append(row)
        for method in ('freeze','lock'):
            row=dict(N=n,active=plan['active'],method=method)
            for i,(full,light) in enumerate(zip(by['pure'],by[method]),1):
                assert full['step']==light['step']==i
                paired.append({**row,'step':i,'slot':plan['steps'][i]['slot'],
                    'prove_x':full['prove_ms']/light['prove_ms'],'total_x':full['total_ms']/light['total_ms']})
            for k in ('prove_x','total_x'):
                stats(row,k,[p[k] for p in paired[-3:]])
            ratios.append(row)
    assert len(samples)==48 and len(summary)==12 and len(paired)==24 and len(ratios)==8
    assert len(list((root/'run').glob('*/step*.json')))==48
    save('samples.csv',samples)
    save('summary.csv',summary)
    save('paired.csv',paired)
    save('speedup.csv',ratios)
    print("12 configurations, 12 warm-ups, 36 measured, 24 paired comparisons checked.")
    return summary,ratios
if __name__=='__main__':
    summarize()
