"""Reproduce the descriptive checks in the Computer Networks submission review.
Python 3.12, Git. Supply two local clones. Only reads the pinned public files.
The output is not an experiment in deployed traffic or proof generation.
"""
from pathlib import Path
from collections import Counter
import argparse, functools, json, subprocess, sys

a = argparse.ArgumentParser(description=__doc__)
a.add_argument("--audit", type=Path, required=True)
a.add_argument("--moj", type=Path, required=True)
args = a.parse_args()
audit = args.audit.resolve()
moj = args.moj.resolve()
pin = "59879b884039bdb88bdec31fa6e75817ca01e121"
ref = "59ef9fccefa072c5d6eb0fef3f1ea56188e600af"
if not __debug__:
    sys.exit("Do not use -O. This program includes assertions.")

def git(repo, *cmd):
    return subprocess.check_output(["git", "-C",str(repo),*cmd]).decode("utf-8")

for path in ["models.py","exact_oracle.py","certificate.py",
             "moj_pilot/run_stageA_moj_audit.py","moj_pilot/moj_stageB_traces.json",
             "circom/m7_adoption_validation/selection_boundary.json",
             "circom/m9_protocol_v2/exp_b_multi_policy_retroactive.json",
             "circom/run_m9_protocol_v2.cjs"]:
    assert git(audit,"show",pin+":"+path).replace("\r\n","\n") == (audit/path).read_text("utf8"),path
sys.path.insert(0,str(audit/"moj_pilot"))
import run_stageA_moj_audit as parser
import models
from exact_oracle import exact_safe_box_subtract

@functools.lru_cache(None)
def source(*cmd):
    assert cmd[0]=="show" and cmd[1].startswith(ref+":")
    return git(moj,*cmd)
parser.git=source
files=git(moj,"ls-tree","--name-only","-r",ref,"--","environments-networks/").splitlines()
env={Path(f).stem:json.loads(source("show",ref+":"+f)) for f in files
     if f.endswith(".json") and f.count("/")==1}
assert len(env)==38
cidrs={n:v["cidr"]["subnet_sets"]["general"]["cidr"] for n,v in env.items()}
def load(f):
    return json.loads((audit/f).read_text("utf8"))
traces=load("moj_pilot/moj_stageB_traces.json")["traces"]
boxes=next(iter(traces.values()))["forbidden_boxes"]
policy=models.Policy("rdp",tuple(models.Box5D(*b) for b in boxes))

def profile(rules):
    assert exact_safe_box_subtract(rules,policy)[0]
    assert len({r.prio for r in rules})==len(rules)
    def hits(r):
        return [b for b in policy.forbidden_boxes if not r.box.intersect(b).is_empty()]
    denies=[r for r in rules if r.action=="DENY" and hits(r)]
    risks=[(r,r.box.intersect(b)) for r in rules if r.action=="ALLOW" for b in hits(r)]
    # Check directly that any nonempty risk set in these samples is covered
    # by the single relevant earlier deny. No proof or lock selection is assumed.
    if risks:
        assert len(denies)==1
        assert all(denies[0].prio<r.prio and denies[0].box.contains(b) for r,b in risks)
    return len(risks),len(denies)

profiles=Counter()
for name,v in sorted(env.items()):
    ops=v["options"]
    status,err,tables,_=parser.evaluate_commit_for_vpc(ref,name,cidrs[name],
                ops["additional_vpcs"],ops["additional_cidrs"],cidrs)
    assert status=="ok",str(err)
    for (sub,d),entries in tables.items():
        if d!="ingress":
            continue
        rules=[]
        u=0
        for _,obj in entries:
            cat,r=parser.normalize_rule_to_5d(obj,cidrs[name],d)
            assert isinstance(r,models.Rule)
            u+=int(cat=="resolved_all_proto_projected" and r.action=="ALLOW")
            rules.append(r)
        profiles[(u,*profile(rules))]+=1
replay=Counter()
for tr in traces.values():
    assert tr["forbidden_boxes"]==boxes
    for step in [tr["init_snapshot"],*tr["steps"]]:
        rules=[models.Rule(r["prio"],r["action"],models.Box5D(*r["box"]))
               for r in step["rules"] if r["action"]!="DUMMY"]
        replay[profile(rules)]+=1
print("Pinned inbound snapshot (all-protocol ALLOW, risk instances, intersecting DENY): counts")
print(sorted(profiles.items()))
print("Four archived histories, including initialization (risk instances, intersecting DENY): counts")
print(sorted(replay.items()))

data=load("circom/m7_adoption_validation/selection_boundary.json")["workloads"]
def thresholds(name):
    pars=data[name]["parameters"]
    res={}
    for cell in data[name]["cells"]:
        t,cc,ff=cell["T"],cell["CC_steps"],cell["FF_steps"]
        i=t-cc-ff
        def gap(n):
            return (pars["delta_initial_s"]+cc*pars["d_C_s"]+ff*pars["d_F_s"]+
                    (i-n)*pars["d_L_s"]-n*pars["g_s"])
        n=next((n for n in range(i+1) if gap(n)<0),None)
        assert n==cell.get("required_FL_steps")
        res[t,cell["c"],cell["f"]]=n
    return res
a,b=map(thresholds,["synth_256","synth_256_high_deny_churn"])
assert a.keys()==b.keys()
print("Threshold differences among",len(a),"cells, by T")
print(sorted(Counter(i[0] for i in a if a[i]!=b[i]).items()))
print("T=100 c=0.3 f=0, required FL steps",a[100,0.3,0],b[100,0.3,0])
def other_before(k):
    # Recreate the uniform insertion positions from run_m9_protocol_v2.cjs
    n=12//k
    return [((j+1)*(20+n))//(n+1)-j for j in range(n) for _ in range(k)]
print("Target vs other edit pairs changing order relative to k=1")
print([(k,sum(abs(x-y) for x,y in zip(other_before(1),other_before(k)))) for k in (2,4,6)])
mp=load("circom/m9_protocol_v2/exp_b_multi_policy_retroactive.json")
print("Sum over four policy records (one retrospective), per version in ms")
for v in range(3):
    rec=[p["steps"][v] for p in mp["policies"]]
    assert len(rec)==4 and all(r["ver"]==v for r in rec)
    print(v,{k:round(sum(r[k] for r in rec),4)
             for k in ("env_ms","prove_ms","verify_ms","total_ms")})
print("Three snapshots, combined exporter field (ms)",round(mp["exporter_total_commit_and_sign_ms"],4))

