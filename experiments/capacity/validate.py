"""Independent plaintext checks of the generated versions and their semantic changes."""
import json, os, sys, hashlib
from pathlib import Path
root = Path(__file__).resolve().parent
sys.path.insert(0,str(Path(os.environ["ZKFW_SOURCE"]).parent))
from models import Policy, Rule, Box5D
from exact_oracle import exact_safe_box_subtract

def box(raw):
    x=list(map(int,raw))
    return Box5D(*x[:8],x[8]+2*x[9])

results=[]
for n in [256,512,1024,2048]:
    src=root/'input'/str(n)
    obj=lambda name: json.loads((src/name).read_text('utf8'))
    plan=obj('plan.json')
    rules=[Rule(r['prio'],r['action'],box(r['box10'])) for r in obj('start.json')]
    policy=Policy('two',tuple(box(q) for q in plan['policyBoxes10']))
    def validate(rules):
        assert len(rules)==n and sum(r.action!='DUMMY' for r in rules)==n*7//16
        assert exact_safe_box_subtract(rules,policy)[0]
        risks=sum(not r.box.intersect(q).is_empty() for r in rules if r.action=='ALLOW' for q in policy.forbidden_boxes)
        assert risks==plan['risks']==16
    validate(rules)
    row={'N':n,'active':plan['active'],'initial_ok':True,'risks':plan['risks'],'steps':[]}
    for i,t in enumerate(plan['steps']):
        a=obj(f'pure_{i}.json')
        current=[Rule(int(p),['DUMMY','DENY','ALLOW'][int(v)],box(b)) for p,v,b in zip(a['rules_prio'],a['rules_action'],a['rules_box'])]
        validate(current)
        changes=[j for j in range(n) if rules[j]!=current[j]]
        assert changes==[t['slot']]
        j=changes[0]
        assert current[j].action==rules[j].action=='ALLOW' and rules[j].box.contains(current[j].box)
        assert current[j].prio==rules[j].prio
        assert a['cfg_root']==t['root']
        for kind in ['lock','freeze']:
            light=obj(f'{kind}_{i}.json')
            assert light['new_cfg_root']==t['root']
            assert light['prev_cfg_root']==(plan['initial'] if i==0 else plan['steps'][i-1]['root'])
            assert light['policy_hash']==a['policy_hash']
            assert int(light['edit_slot'][0])==j
        rules=current
        row['steps'].append({'j':i,'slot':j,'safe':True,'same_roots':True})
    results.append(row)
print(len(results), 'sizes,', sum(1+len(r['steps']) for r in results), 'safe snapshots')
(root/'plaintext.json').write_text(json.dumps(results,indent=2)+'\n',encoding='utf8')

