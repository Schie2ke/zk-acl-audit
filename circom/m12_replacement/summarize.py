"""Derive the two paper tables and the paired subgroup totals from version-level observations."""
import csv
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

FIELDS=['prep_ms','envelope_ms','witness_ms','prove_ms','verify_ms','total_ms']
GROUPS=['init','unlocked_risky_deny_weaken','locked_deny_break','routine','update','total']

def read(file):
    return json.loads(file.read_bytes())

def write_csv(file,rows):
    with file.open('w',encoding='utf-8',newline='') as out:
        writer=csv.DictWriter(out,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

def describe(values):
    return {'median':statistics.median(values),'min':min(values),'max':max(values),'values':values}

def main(root):
    verified=read(root/'independent-verification.json')
    assert verified['checked']==594
    geom=read(root/'geometry.json')
    m=read(root/'manifest.json')
    micro=read(root/'micro.json')
    assert len(micro)==15
    micro_table=[]
    for mode in ['light_freeze','replace','strong']:
        trials=[x for x in micro if x['mode']==mode]
        assert len(trials)==5
        micro_table.append({'mode':mode,'constraints':m['circuits'][mode]['constraints'],'domain':m['circuits'][mode]['domain'],
                            **{k:statistics.median(z[k] for z in trials) for k in FIELDS[2:5]}})
    write_csv(root/'micro-summary.csv',micro_table)
    runs={}
    groups=[]
    paper=[]
    paired=[]
    long=[]
    for work in ['nonoverlap','overlap']:
        assert geom[work]['sha256']==m['hashes'][work]
        for arch in ['freeze','replacement','lock']:
            totals={g:[] for g in GROUPS}
            counts=[]
            for r in [1,2,3]:
                fname=f'{work}_r{r}_{arch}'
                arr=read(root/'runs'/f'{fname}.json')['rows']
                assert len(arr)==33
                if arch=='replacement':
                    for row,pred in zip(arr[1:],geom[work]['steps']):
                        assert row['mode']==pred['replacement_prediction']
                mode_counts=dict(Counter(x['mode'] for x in arr[1:]))
                assert verified['counts'][fname]==mode_counts
                counts.append(mode_counts)
                for x in arr:
                    long.append({'work':work,'arch':arch,'round':r,'ver':x['ver'],'group':x['group'],'mode':x['mode'],
                                 **{k:x[k] for k in FIELDS}})
                for g in GROUPS:
                    sub=arr if g=='total' else arr[1:] if g=='update' else [x for x in arr if x['group']==g]
                    assert len(sub)=={'init':1,'unlocked_risky_deny_weaken':12,'locked_deny_break':2,'routine':18,'update':32,'total':33}[g]
                    row={'work':work,'arch':arch,'round':r,'group':g,'steps':len(sub),**{k:sum(x[k] for x in sub) for k in FIELDS}}
                    groups.append(row)
                    totals[g].append(row['total_ms']/1000)
                    runs[work,arch,r,g]=row
            assert counts[0]==counts[1]==counts[2]
            c=counts[0]
            paper.append({'work':work,'arch':arch,'light':c.get('light_freeze',0)+c.get('strong',0),'replace':c.get('replace',0),
                          'cert':c.get('cert',0)+c.get('cert_freeze',0),'full':c.get('pure_lookup',0)+c.get('ckpt_lookup',0),
                          **{g:describe(totals[g]) for g in GROUPS}})
        for r in [1,2,3]:
            for g in GROUPS:
                for num,den in [('replacement','lock'),('freeze','replacement'),('freeze','lock')]:
                    a,b=runs[work,num,r,g],runs[work,den,r,g]
                    paired.append({'work':work,'round':r,'group':g,'numerator':num,'denominator':den,
                                   'ratio':a['total_ms']/b['total_ms'],'difference_s':(a['total_ms']-b['total_ms'])/1000})
    write_csv(root/'version-timings.csv',long)
    write_csv(root/'grouped-timings.csv',groups)
    write_csv(root/'paired-comparisons.csv',paired)
    (root/'summary.json').write_text(json.dumps({'micro':micro_table,'workloads':paper},indent=2)+'\n',encoding='utf-8')
    for row in paper:
        print(row['work'],row['arch'],row['full'],round(row['update']['median'],2),round(row['total']['median'],2))

if __name__=='__main__': main(Path(sys.argv[1]))
