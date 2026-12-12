"""Replay all synthetic states with the repository's independent exact set subtraction oracle."""
import json,os,sys
from pathlib import Path
root=Path(__file__).resolve().parent
sys.path.insert(0,str(Path(os.environ['ZKFW_SOURCE']).parent))
from models import Box5D, Policy, Rule
from exact_oracle import exact_safe_box_subtract
def get(p):return json.loads((root/p).read_text(encoding='utf8'))
def box(b):return Box5D(*b[:8],b[8]+2*b[9])
def rule(r):
    assert r['action']==['DUMMY','DENY','ALLOW'][r['actionCode']]
    return Rule(r['prio'],r['action'],box(r['box10']))
def test(n):
    a=get(f'inputs/{n}/manifest.json')
    by={e['id']:e for e in a['events']}
    base=list(map(rule,get(f'seed/{n}.json')))
    p=Policy('two',tuple(box(b) for b in a['policyBoxes10']))
    overlaps=set()
    visited=set()
    assert len(base)==n and sum(r.action!='DUMMY' for r in base)==n*7//16
    def risks(r):return sum(not r.box.intersect(q).is_empty() for q in p.forbidden_boxes) if r.action=='ALLOW' else 0
    assert sum(map(risks,base))==16
    first=None
    for k in a['rates']:
        ids=a['traces'][str(k)]
        x=base.copy()
        prev=None
        weakened=[]
        assert len(ids)==101
        for i,key in enumerate(ids):
            e=by[key]
            visited.add(key)
            assert e['prev']==prev and e['ver']==i
            prev=e['snapshot']['cfg']
            if i:
                j=e['slot'];r=rule(e['edit']);old=x[j]
                assert r!=old and r.action==old.action and r.prio==old.prio and risks(r)==risks(old)
                if e['kind']=='weaken':
                    assert old.action=='DENY' and old.box.contains(r.box) and a['locks'][j]==0
                    assert any(old.box.intersect(q)!=r.box.intersect(q) and not old.box.intersect(q).is_empty() for q in p.forbidden_boxes)
                    if any(not old.box.intersect(q).intersect(allow.box).is_empty() for allow in x if allow.action=='ALLOW' for q in p.forbidden_boxes):
                        overlaps.add(j)
                    weakened.append(j)
                elif r.action=='ALLOW':
                    assert e['kind']=='tighten' and old.box.contains(r.box)
                else:
                    assert r.action=='DENY' and r.box.contains(old.box)
                x[j]=r
            assert exact_safe_box_subtract(x,p)[0],(n,k,i)
        if first is None:first=(prev,x)
        assert first==(prev,x)
        assert len(weakened)==len(set(weakened))==k
    assert visited==set(by)
    return dict(N=n,active=a['active'],risk_count=16,safe_snapshots=606,unique_edges=len(visited)-1,distinct_targets=len(a['targets']),overlap_slots=sorted(overlaps),same_final=True)
if __name__=='__main__':
    assert __debug__
    out=[]
    for n in [256,512,1024,2048]:
        out.append(test(n));print(out[-1],flush=True)
    (root/'plaintext.json').write_text(json.dumps(out,indent=2)+'\n',encoding='utf8')
