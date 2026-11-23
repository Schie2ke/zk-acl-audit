"""Freeze Batch V E1 policy and candidate order before inspecting any routing outcome."""

from hashlib import sha256
from pathlib import Path
from datetime import datetime, timezone
import json
import os
import re
import subprocess

OUT = Path(__file__).resolve().parent
ROOT = OUT.parent
REPOSITORIES = [
    {"id":"kubernetes-k8s-io","repo":"https://github.com/kubernetes/k8s.io.git",
     "path":"infra/gcp/terraform", "provider":"gcp-vpc", "direction":"ingress"},
    {"id":"ona-gcp-runner","repo":"https://github.com/gitpod-io/terraform-google-ona-runner.git",
     "path":"firewall.tf", "provider":"gcp-vpc", "direction":"ingress"},
    {"id":"arch-infrastructure","repo":"https://github.com/archlinux/infrastructure.git",
     "path":"roles", "provider":"nftables-or-iptables", "direction":"ingress"},
    {"id":"wikimedia-puppet","repo":"https://github.com/wikimedia/operations-puppet.git",
     "path":"modules/ferm", "provider":"ferm-iptables", "direction":"ingress"},
]


def write(path, value):
    part = path.with_suffix(path.suffix + ".tmp")
    part.write_bytes((json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    part.replace(path)


def read(path):
    return json.loads(path.read_bytes())


def lock_json(path, value):
    digest = path.with_suffix(".sha256")
    if path.exists():
        assert read(path) == value
    else:
        write(path, value)
    ref = sha256(path.read_bytes()).hexdigest()
    line = f"{ref}  {path.name}\n"
    if digest.exists():
        assert digest.read_text(encoding="ascii") == line
    else:
        digest.write_text(line, encoding="ascii", newline="\n")
    return ref


def register():
    p = OUT / "preregistered_protocol.json"
    if p.exists():
        return lock_json(p, read(p))
    policy_file = ROOT / "moj_pilot/preregistered_policy.json"
    boxes = read(policy_file)["policies"]["P_admin_rdp"]["forbidden_boxes"]
    assert len(boxes) == 4 and all(row[6:] == [3389,3389,1] for row in boxes)
    return lock_json(p,{
        "schema":1,"batch":"V","created_utc":datetime.now(timezone.utc).isoformat(),
        "status":"eligibility_and_policy_frozen_before_routing",
        "candidate_order":REPOSITORIES,
        "pinning":"Resolve origin HEAD with git ls-remote, record its full SHA and path. Hash the completed source pins independently before normalization and routing. An inaccessible pin is an acquisition blocker, not a negative eligibility result.",
        "use":"First two qualifying repositories in fixed order; retain every exclusion and any unresolved prior candidate. Stop making selection claims if an earlier candidate cannot be screened.",
        "inclusion":{"minimum_path_commits":30,"minimum_effective_rules_at_pinned_snapshot":24,
                     "allows_and_denies_required":True,"supported_fitting_capacities":[32,64,128,256],
                     "operational_repository_required":True},
        "policy":{"id":"P_admin_rdp","Q":4,"scope":"IPv4 TCP/UDP ingress; only TCP 3389 forbidden",
                  "box_order":["src_low","src_high","dst_low","dst_high","sport_low","sport_high","dport_low","dport_high","proto_mask"],
                  "forbidden_boxes":boxes,"sealed_source":"moj_pilot/preregistered_policy.json",
                  "sealed_source_sha256":sha256(policy_file.read_bytes()).hexdigest(),"secondary":[]},
        "projection":{
            "gcp_vpc":"Only a declared network and ingress endpoint scope. Resolve network/project, target tags, source tags, service accounts and external variables independently for the revision; unresolved scopes are unsupported. Smaller integer priorities precede larger ones, DENY wins native ties. Ingress implicit DENY is the default; if a policy tier or effective inherited rule is unknown, exclude that scope.",
            "host_filter":"Only explicit ordered accept/deny in a single declared ingress chain or a reviewed order-preserving expansion. Reject unresolved jumps, returns, dynamic sets, interface/address identity, rules in other hooks/tables that change the result, and default permit unless faithfully modeled.",
            "calico":"Native tier, selector, endpoint and default action must be statically resolved; Pass, rule transfers and unknown inherited tiers are unsupported unless their full first-match expansion is verified.",
            "state":"Explicitly separate the new-flow static projection from established/related state. Never interpret the projection as total deployed reachability.",
            "protocols":"IPv4 TCP and UDP only. Record every pure out-of-domain term, every exact All-protocol projection, and every unresolved semantic feature in the revision ledger.",
        },
        "history":"Pinned default-branch first-parent path walk, oldest first. Include each considered commit even when unchanged or rejected; support re-admission by a fresh checkpoint after gaps.",
        "model":{"k_light":4,"k_cert":2,"b_cert":2,"m_lock":8,"solver_node_budget":2000,
                 "max_minimum_depth_test":4,"lock_strategy":"lock_reuse_first"},
        "reporting":"No route metrics or circuit samples before source pinning and screening. No endpoint or packet-counterexample publication.",
    })


def git(*args, timeout=25):
    return subprocess.run(["git",*args],capture_output=True,text=True,encoding="utf-8",errors="replace",
                          env={**os.environ,"GIT_TERMINAL_PROMPT":"0"},timeout=timeout)


def acquire(protocol_sha):
    repo_home=OUT / "sources"
    repo_home.mkdir(exist_ok=True)
    rows=[]
    for cand in REPOSITORIES:
        row={**cand,"pinned_commit_sha":None,"path_commits":None,"effective_rules":None,
             "observed_actions":None,"status":"blocked","attempts":[]}
        try:
            current=git("ls-remote","--symref",cand["repo"],"HEAD")
            row["attempts"].append({"action":"git ls-remote --symref origin HEAD","exit_code":current.returncode,
                                    "diagnostic":current.stderr.strip() or None})
            if current.returncode:
                row["reason"]="GIT_REMOTE_UNAVAILABLE"
                rows.append(row)
                continue
            sha=re.search(r"^([0-9a-f]{40})\s+HEAD$",current.stdout,re.M)
            branch=re.search(r"^ref: refs/heads/(\S+)\s+HEAD$",current.stdout,re.M)
            assert sha and branch
            row["pinned_commit_sha"]=sha.group(1)
            clone=repo_home/cand["id"]
            if not clone.exists():
                c=git("clone","--filter=blob:none","--no-checkout","--single-branch","--branch",branch.group(1),
                      cand["repo"],str(clone),timeout=180)
                row["attempts"].append({"action":"git clone full commit ancestry","exit_code":c.returncode,
                                        "diagnostic":c.stderr.strip() or None})
                if c.returncode:
                    row["reason"]="GIT_HISTORY_UNAVAILABLE"
                    rows.append(row)
                    continue
            shallow=git("-C",str(clone),"rev-parse","--is-shallow-repository")
            if shallow.returncode or shallow.stdout.strip()!="false":
                row["reason"]="FULL_ANCESTRY_UNAVAILABLE"
                rows.append(row)
                continue
            hist=git("-C",str(clone),"rev-list","--first-parent","--reverse",sha.group(1),"--",cand["path"])
            if hist.returncode:
                row["reason"]="MODULE_PATH_HISTORY_UNAVAILABLE"
                rows.append(row)
                continue
            commits=hist.stdout.splitlines()
            row["path_commits"]=len(commits)
            row["commit_sequence"]=commits
            row["repo_relative_path"]=f"sources/{cand['id']}"
            if len(commits)<30:
                row["reason"]="PATH_HISTORY_BELOW_30"
                row["status"]="excluded"
            else:
                row["reason"]="NORMALIZED_PROVIDER_LEDGER_REQUIRED"
                row["status"]="pending_semantic_screen"
        except subprocess.TimeoutExpired:
            row["reason"]="SOURCE_ACQUISITION_TIMEOUT"
        rows.append(row)
    result={"schema":1,"batch":"V","preregistered_protocol_sha256":protocol_sha,
            "policy":"P_admin_rdp","selected":[],"complete":all(r["status"]=="excluded" for r in rows),
            "candidates":rows,"routing_statistics_computed":False,
            "scope":"Pending or blocked candidates are not negative eligibility findings."}
    write(OUT/"screening_ledger.json",result)
    pins=[{"candidate":r["id"],"url":r["repo"],"path":r["path"],"sha":r["pinned_commit_sha"],
           "path_commit_sequence":r.get("commit_sequence")} for r in rows]
    target="source_pins.json" if any(x["sha"] is None for x in pins) else "source_pins_confirmed.json"
    if target=="source_pins.json":
        # This is acquisition evidence. Do not present unresolved pins as a locked evaluation set.
        write(OUT/target,{"protocol_sha256":protocol_sha,"candidates":pins})
        (OUT/"source_pins.sha256").write_text(
            sha256((OUT/target).read_bytes()).hexdigest()+"  "+target+"\n",encoding="ascii",newline="\n")
    else:
        lock_json(OUT/target,{"protocol_sha256":protocol_sha,"candidates":pins})
    return result


if __name__ == "__main__":
    digest=register()
    result=acquire(digest)
    for r in result["candidates"]:
        print(r["id"],r["status"],r["reason"])
