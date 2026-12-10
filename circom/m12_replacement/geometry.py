"""Preflight the two original traces using the repository's first-match oracle."""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from exact_oracle import exact_safe_box_subtract
from models import Box5D, Policy, Rule


def parse(rows):
    return [Rule(prio=x['prio'], action=x['action'], box=Box5D(*x['box'])) for x in rows]


def inspect(file):
    raw = json.loads(file.read_bytes())
    boxes = tuple(Box5D(*f) for f in raw['forbidden_boxes'])
    policy = Policy(name=raw['policy_name'], forbidden_boxes=boxes)
    prior = parse(raw['init_rules'])
    assert exact_safe_box_subtract(prior, policy)[0]
    active = [sum(x.action != 'DUMMY' for x in prior)]
    steps = []
    for step in raw['steps']:
        current = parse(step['rules'])
        safe, _ = exact_safe_box_subtract(current, policy)
        assert safe
        edited = [i for i, pair in enumerate(zip(prior,current)) if pair[0] != pair[1]]
        active.append(sum(x.action != 'DUMMY' for x in current))
        intersections = []
        new_allow = False
        for i in edited:
            a,b = prior[i],current[i]
            if b.action == 'ALLOW' and any(not b.box.intersect(f).is_empty() for f in boxes):
                new_allow |= not (a.action=='ALLOW' and a.prio<=b.prio and a.box.contains(b.box))
            if a.action != 'DENY' or (b.action=='DENY' and b.prio<=a.prio and b.box.contains(a.box)):
                continue
            for q, f in enumerate(boxes):
                y = a.box.intersect(f)
                if y.is_empty():
                    continue
                earlier = [j for j,r in enumerate(current) if i!=j and r.action=='DENY'
                           and (r.prio,j)<(a.prio,i) and r.box.contains(y)]
                overlap = any(r.action=='ALLOW' and not r.box.intersect(y).is_empty() for r in current)
                intersections.append(dict(slot=i, policy_box=q, earlier=earlier, allow_overlap=overlap))
        if intersections:
            prediction = 'replace' if all(x['earlier'] for x in intersections) and not new_allow else 'pure_lookup'
        else:
            prediction = 'cert_freeze' if new_allow else 'light_freeze'
        steps.append(dict(ver=step['step'],category=step['category'],edits=edited,
                          semantic_safe=safe,intersections=intersections,new_allow_certificate=new_allow,
                          replacement_prediction=prediction))
        prior = current
    return dict(sha256=hashlib.sha256(file.read_bytes()).hexdigest(), safe_versions=1+len(steps),
                active_range=[min(active),max(active)],counts=dict(Counter(s['replacement_prediction'] for s in steps)),
                steps=steps)


if __name__ == '__main__':
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    res = {k:inspect(ROOT / f) for k,f in {
        'nonoverlap':'trace_N128_high_deny_churn.json',
        'overlap':'circom/m11_overlap/trace_N128_overlap_redundant_deny.json'}.items()}
    (out/'geometry.json').write_text(json.dumps(res,indent=2)+'\n', encoding='utf-8')
    for k,v in res.items():
        print(k, v['safe_versions'], v['counts'])
