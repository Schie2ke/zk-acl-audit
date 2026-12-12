"""Check the boundary samples with the plaintext policy oracle."""
import sys,os,json,csv
from pathlib import Path
if not __debug__:
    raise SystemExit("Use Python without -O.")
root=Path(__file__).resolve().parent
sys.path.insert(0,str(Path(os.environ['ZKFW_SOURCE']).parent))
from models import Policy, Rule, Box5D
from exact_oracle import exact_safe_box_subtract

def get(f): return json.loads((root/f).read_text(encoding='utf8'))
def box(b): return Box5D(*b[:8],b[8]+2*b[9])

rows=get('capacity/checks.json')
assert [(x['N'],x['intersections']) for x in rows]==[(n,k) for n in (256,512,1024,2048) for k in (28,29)]
for t in rows:
    n,k=t['N'],t['intersections']
    p=get(f'input/{n}/plan.json')
    policy=Policy('two',tuple(box(b) for b in p['policyBoxes10']))
    data=get(f'capacity/{n}_{k}_rules.json')
    rules=[Rule(r['prio'],r['action'],box(r['box10'])) for r in data]
    assert len(rules)==n and sum(r.action!='DUMMY' for r in rules)==p['active']==t['active']
    assert sum(not r.box.intersect(q).is_empty() for r in rules if r.action=='ALLOW' for q in policy.forbidden_boxes)==k
    assert exact_safe_box_subtract(rules,policy)[0]
    t['plaintext_safe']=True
    if k==28:
        x=get(f'capacity/{n}_{k}_input.json')
        assert x['rules_box']==[list(map(str,r['box10'])) for r in data]
        assert x['rules_action']==[str(r['actionCode']) for r in data]
        assert x['rules_prio']==[str(r['prio']) for r in data]
        assert x['policy_boxes']==[list(map(str,b)) for b in p['policyBoxes10']]
        m=get(f'run/pure_{n}/meta.json')
        assert t['checked']==f"witness passed {m['constraints']} constraints"
    else:
        assert t['generator']=='K_COV_EXCEEDED' and t['relaxed_generator']=='OK' and t['checked'] is None
(root/'results').mkdir(exist_ok=True)
with (root/'results'/'capacity.csv').open('w',newline='',encoding='utf8') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
print('8 safe boundary cases. 4 checked K=28 witnesses and 4 generator refusals for 29 intersections. K=29 input preparation succeeded.')

