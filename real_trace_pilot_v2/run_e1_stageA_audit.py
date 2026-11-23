"""Batch V Stage A on reviewed, pinned, normalized static ACL histories.

The source adapter must account for every native term for each commit; missing
external inputs or a non-preserving projection are recorded as unsupported.
This runner never substitutes another revision or uses deployed endpoints.
"""
from collections import Counter
from hashlib import sha256
import sys

from register_e1 import OUT, ROOT, lock_json, read, write

sys.path.insert(0,str(ROOT))
from certificate import CertLeaf, find_cover_cert
from exact_oracle import exact_box_diff, exact_safe_box_subtract
from models import Box5D, DUMMY_RULE, Policy, Rule, rule_precedes

CATEGORIES = ("parse_or_unsupported","no_semantic_change","unsafe_rejected",
              "initial_safe_ckpt","subsequent_safe_updates")
ROUTES = ("Light","Cert","Full")
ARCHITECTURES = ("pure_full","freeze","lock")


def provision(record, prior, n):
    native = record["rules"]
    assert len(native) <= n
    keys = [r["slot_key"] for r in native]
    assert len(set(keys)) == len(keys)
    assert len(record["native_term_ledger"]) == record["raw_term_count"]
    assert all(x["status"] in {"projected","out_of_domain","unsupported","not_applicable"}
               for x in record["native_term_ledger"])
    assert not any(x["status"] == "unsupported" for x in record["native_term_ledger"])
    positions = {key:i for i,key in enumerate(prior) if key is not None and key in keys}
    items = [DUMMY_RULE]*n
    slots = [None]*n
    unused = iter(i for i in range(n) if i not in positions.values())
    for item in native:
        key=item["slot_key"]
        i=positions[key] if key in positions else next(unused)
        slots[i]=key
        assert item["action"] in {"DENY","ALLOW"}
        items[i]=Rule(item["prio"],item["action"],Box5D(*item["box"])).canonical()
        assert not items[i].box.is_empty()
    for a,i in ((r,i) for i,r in enumerate(items) if r.action=="ALLOW"):
        for b in items:
            assert b.action!="DENY" or a.prio!=b.prio or a.box.intersect(b.box).is_empty(), (
                "Normalize intersecting cross-action ties into native tie-break order", i)
    return slots,items


def touches(rule,policy):
    return any(not rule.box.intersect(box).is_empty() for box in policy.forbidden_boxes)


def risks(items, policy, edited=None):
    for i in range(len(items)) if edited is None else edited:
        rule=items[i]
        if rule.action!="ALLOW":
            continue
        for q,f in enumerate(policy.forbidden_boxes):
            inter=rule.box.intersect(f)
            if not inter.is_empty():
                yield i,q,inter


def certify(items, risk, locks, depth, strategy, budget):
    i,_,box=risk
    status,cert,stats=find_cover_cert(box,i,items[i].prio,items,locks,depth,
                                     strategy=strategy,node_budget=budget)
    if cert is not None:
        assert status=="CERTIFIED"
        rest = [box]
        nodes = [cert.root]
        while nodes:
            node = nodes.pop()
            if isinstance(node, CertLeaf):
                if not node.box.is_empty():
                    index = node.cite_slot
                    deny = items[index]
                    assert deny.action == "DENY" and rule_precedes(deny.prio,index,items[i].prio,i)
                    assert deny.box.contains(node.box)
                    rest = [piece for residual in rest for piece in exact_box_diff(residual,node.box)]
            else:
                nodes.extend((node.left,node.right))
        assert not rest
        return status,set(cert.cited_slots())
    return status,set()


def survey_depth(items, entries, model):
    exact = []
    unresolved = []
    for risk in entries:
        depth = None
        statuses=[]
        for b in range(model["max_minimum_depth_test"] + 1):
            status,_=certify(items,risk,[0]*len(items),b,"greedy_first",model["solver_node_budget"])
            statuses.append(status)
            if status=="CERTIFIED":
                if all(s=="PROVEN_NO_CERT_AT_DEPTH_B" for s in statuses[:-1]):
                    depth=b
                break
        if depth is None:
            unresolved.append({"slot":risk[0],"policy_box":risk[1],"depth_statuses":statuses})
        else:
            exact.append(depth)
    return {"minimum_b": None if unresolved else max(exact,default=0),
            "unresolved_instances":unresolved,
            "budget_exhausted":sum(any("BUDGET" in s for s in x["depth_statuses"]) for x in unresolved)}


def weakened(prev,next_rule):
    return (next_rule.action!="DENY" or next_rule.prio>prev.prio or
            not next_rule.box.contains(prev.box))


def inherited(prev,next_rule):
    return prev.action=="ALLOW" and next_rule.prio>=prev.prio and prev.box.contains(next_rule.box)


def choose_arch(arch, prev, items, policy, changed, locks, model):
    protect=[i for i in changed if prev[i].action=="DENY" and weakened(prev[i],items[i])
             and (touches(prev[i],policy) if arch=="freeze" else locks[i])]
    entries=list(risks(items,policy,changed))
    hits=sorted({i for i,_,_ in entries if inherited(prev[i],items[i])})
    unhandled=[r for r in entries if r[0] not in hits]
    if not protect and len(changed)<=model["k_light"] and not unhandled:
        return "Light",locks,"local_guard",hits,[]
    if not protect and len(changed)<=model["k_cert"]:
        # Cert certifies all edited risk intersections against the final rules.
        cited=set()
        strategy="greedy_first" if arch=="freeze" else model["lock_strategy"]
        for entry in entries:
            status,citations=certify(items,entry,locks,model["b_cert"],strategy,model["solver_node_budget"])
            if status!="CERTIFIED":
                return "Full",locks,status,[],[]
            cited.update(citations)
        if arch=="lock" and sum(not locks[i] for i in cited)>model["m_lock"]:
            return "Full",locks,"AUX_UPDATE_CAPACITY",[],[]
        next_locks=[int(locks[i] or i in cited) for i in range(len(items))]
        new_or_expanded=sorted({i for i,_,_ in unhandled if prev[i].action!="ALLOW" or not prev[i].box.contains(items[i].box)})
        return "Cert",next_locks,"bounded_cover",[],new_or_expanded
    return "Full",locks,"protected_deny_edit" if protect else "edit_capacity",[],[]


def checkpoint_locks(items, entries, model):
    empty=[0]*len(items)
    cited=set()
    for i in entries:
        status,slots=certify(items,i,empty,model["b_cert"],model["lock_strategy"],model["solver_node_budget"])
        if status!="CERTIFIED":
            return None,status
        cited.update(slots)
    return [int(i in cited) for i in range(len(items))],"CERTIFIED"


def audit_table(table, commits, policy, model):
    revisions=table["revisions"]
    assert [r["sha"] for r in revisions]==commits
    rows=[]
    fits=Counter()
    sizes=Counter()
    edits=Counter()
    route_counts={m:Counter() for m in ARCHITECTURES}
    maximum=max([len(x.get("rules",[])) for x in revisions if len(x.get("rules",[]))<=256],default=1)
    n=max(16,1<<(max(1,maximum)-1).bit_length())
    assert n<=256
    prior_keys=[None]*n
    prior_rules=None
    locks=None
    accepted_any=False
    seen_static=0
    shadowed=0
    peak_risk=0
    for rev in revisions:
        row={"sha":rev["sha"]}
        if rev["status"]!="resolved" or len(rev.get("rules",[]))>256:
            reason=rev["reason"] if rev["status"]!="resolved" else "EFFECTIVE_TABLE_OVER_CAPACITY_256"
            assert reason
            row.update(category="parse_or_unsupported",reason=reason,native_term_ledger=rev["native_term_ledger"])
            prior_rules,locks=None,None
            rows.append(row)
            continue
        slots,rules=provision(rev,prior_keys,n)
        effective=sum(r.action!="DUMMY" for r in rules)
        fit=max(16,1<<(max(1,effective)-1).bit_length())
        sizes[effective]+=1
        fits[fit]+=1
        entries=list(risks(rules,policy))
        peak_risk=max(peak_risk,len(entries))
        safe,_=exact_safe_box_subtract(rules,policy)
        seen_static+=1
        shadowed+=int(safe and bool(entries))
        row.update(effective_rules=effective,N_fit=fit,risk_instances=len(entries),safe=safe)
        if not safe:
            row["category"]="unsafe_rejected"
            prior_rules,locks=None,None
        elif prior_rules is not None and (slots,rules)==(prior_keys,prior_rules):
            row["category"]="no_semantic_change"
        else:
            row["coverage"]=survey_depth(rules,entries,model)
            if not accepted_any or prior_rules is None or locks is None:
                recovery=accepted_any
                row.update(category="subsequent_safe_updates" if recovery else "initial_safe_ckpt",
                           update_type="recovery_checkpoints" if recovery else None,
                           routes={a:"Full" for a in ARCHITECTURES})
                locks,status=checkpoint_locks(rules,entries,model)
                row["full_certificate_status"]=status
            else:
                changed=[i for i,(before,after) in enumerate(zip(prior_rules,rules,strict=True)) if before!=after]
                edits[len(changed)]+=1
                f,_,f_reason,f_hits,f_cert=choose_arch("freeze",prior_rules,rules,policy,changed,locks,model)
                l,new_locks,l_reason,l_hits,l_cert=choose_arch("lock",prior_rules,rules,policy,changed,locks,model)
                uncited=[i for i in changed if prior_rules[i].action=="DENY" and not locks[i]
                         and touches(prior_rules[i],policy) and weakened(prior_rules[i],rules[i])]
                row.update(category="subsequent_safe_updates",update_type="normal_updates",changed_slots=len(changed),
                           routes={"pure_full":"Full","freeze":f,"lock":l},
                           freeze_reason=f_reason,lock_reason=l_reason,
                           inheritance_slots={"freeze":f_hits,"lock":l_hits},
                           new_or_expanded_risky_allow_cert_slots={"freeze":f_cert,"lock":l_cert},
                           freeze_full_lock_light_unlocked_deny=(f=="Full" and l=="Light" and bool(uncited)))
                if l=="Full":
                    locks,status=checkpoint_locks(rules,entries,model)
                    row["lock_full_certificate_status"]=status
                else:
                    locks=new_locks
                if f=="Full" and "lock_full_certificate_status" not in row:
                    _,status=checkpoint_locks(rules,entries,model)
                    row["freeze_full_certificate_status"]=status
            for arch,route in row["routes"].items():
                route_counts[arch][route]+=1
            accepted_any=True
            prior_keys,prior_rules=slots,rules
        rows.append(row)
    c=Counter(r["category"] for r in rows)
    assert sum(c[k] for k in CATEGORIES)==len(commits)
    upcoming=Counter(r.get("update_type") for r in rows if r["category"]=="subsequent_safe_updates")
    assert upcoming["normal_updates"]+upcoming["recovery_checkpoints"]==c["subsequent_safe_updates"]
    return {"table":table["id"],"direction":"ingress","total_commits":len(commits),
            "commit_funnel":{k:c[k] for k in CATEGORIES},"safe_update_types":dict(upcoming),
            "fitting_capacity_fixed_for_slots":n,"N_fit_histogram":dict(fits),
            "effective_rule_count_histogram":dict(sizes),"maximum_risk_instances":peak_risk,
            "shadowed_safe_snapshots":shadowed,"resolved_snapshots":seen_static,
            "edit_count_histogram":dict(edits),
            "route_counts":{a:{k:v[k] for k in ROUTES} for a,v in route_counts.items()},"rows":rows}


def main():
    protocol_path=OUT/"preregistered_protocol.json"
    protocol=read(protocol_path)
    digest=lock_json(protocol_path,protocol)
    ledger=read(OUT/"screening_ledger.json")
    assert ledger["preregistered_protocol_sha256"]==digest
    pins_file=OUT/"source_pins_confirmed.json"
    if not pins_file.exists():
        pins_file=OUT/"source_pins.json"
    pins=read(pins_file)
    assert (OUT/pins_file.with_suffix(".sha256").name).read_text(encoding="ascii").split()[0]==sha256(pins_file.read_bytes()).hexdigest()
    assert pins["protocol_sha256"]==digest
    if not ledger["complete"] and not all(x["status"] in ("pending_semantic_screen","excluded")
                                          for x in ledger["candidates"]):
        write(OUT/"stageA_routing_audit.json",{
            "complete":False,"status":"blocked_source_acquisition","preregistered_protocol_sha256":digest,
            "screening_ledger_sha256":sha256((OUT/"screening_ledger.json").read_bytes()).hexdigest(),
            "routing_statistics_computed":False,"selected_repositories":[],"tables":[],
            "stageB_gate":"not_assessable","reason":"No candidate has sufficient pinned history to complete screening.",
            "unresolved_candidates":[{"id":r["id"],"reason":r["reason"],"pinned_commit_sha":r["pinned_commit_sha"]}
                                     for r in ledger["candidates"] if r["status"] not in ("excluded",)],
        })
        print("E1 Stage A blocked: source acquisition and eligibility are unresolved")
        return
    policy=Policy(protocol["policy"]["id"],tuple(Box5D(*row) for row in protocol["policy"]["forbidden_boxes"]))
    assert all(p["sha"] is not None for p in pins["candidates"])
    plans=[]
    selected=[]
    for entry in ledger["candidates"]:
        if entry["status"]=="excluded":
            continue
        file=OUT/"normalized"/(entry["id"]+".json")
        if not file.is_file():
            write(OUT/"stageA_routing_audit.json",{"complete":False,"status":"blocked_normalization",
                  "selected_repositories":[],"tables":[],"routing_statistics_computed":False,
                  "candidate":entry["id"],"reason":"Verified native-to-static normalization is unavailable."})
            return
        dataset=read(file)
        assert dataset["pinned_commit_sha"]==entry["pinned_commit_sha"]
        assert dataset["commit_sequence"]==entry["commit_sequence"]
        assert dataset["projection_reviewed"] is True
        target=[]
        for table in dataset["tables"]:
            pinned=table["pinned"]
            if pinned["status"]!="resolved" or not 24<=len(pinned["rules"])<=256:
                continue
            if {r["action"] for r in pinned["rules"]}!={"ALLOW","DENY"}:
                continue
            target.append(table)
        entry["qualified_tables"]=[t["id"] for t in target]
        entry["status"]="qualified" if target else "excluded"
        if not target:
            entry["reason"]="NO_PINNED_TABLE_MEETS_STATIC_ACTION_AND_SIZE_GATES"
            continue
        if len(selected)>=2:
            entry["status"]="eligible_after_selection_limit"
            continue
        selected.append(entry["id"])
        for t in target:
            plans.append((entry,t))
    write(OUT/"screening_ledger.json",{**ledger,"selected":selected,"complete":True,
                                      "routing_statistics_computed":False})
    screening_sha=sha256((OUT/"screening_ledger.json").read_bytes()).hexdigest()
    tables=[
        {"candidate":entry["id"],**audit_table(table,entry["commit_sequence"],policy,protocol["model"])}
        for entry,table in plans
    ]
    write(OUT/"stageA_routing_audit.json",{
        "complete":True,"status":"completed","preregistered_protocol_sha256":digest,
        "selected_repositories":selected,"tables":tables,"routing_statistics_computed":bool(tables),
        "screening_ledger_sha256":screening_sha,
        "stageB_gate":"requires_exact_compiled_parameter_match" if tables else "not_applicable_no_qualifiers",
    })
    print("E1 Stage A complete",len(selected),"qualified repositories",len(tables),"tables")


if __name__ == "__main__":
    main()
