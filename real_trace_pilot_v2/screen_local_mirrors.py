"""Pin and screen the four preregistered E1 mirrors without a network fetch."""

from hashlib import sha256
from pathlib import Path
import os
import re
import subprocess

from register_e1 import OUT, ROOT, REPOSITORIES, lock_json, read, register, write

PINS = {
    "kubernetes-k8s-io": ("main", "5c7fa8e9f093df085f62a3627d656204f8188d24", 806),
    "ona-gcp-runner": ("main", "063cc9dbf8ce3c51f37176af322c4b129bef2a36", 7),
    "arch-infrastructure": ("main", "1edff5660acb2efd3c8c96926ad2f94b61073aed", 3081),
    "wikimedia-puppet": ("production", "3272a8248b365d2831fadd5e3f68df7c9ca95b65", 117),
}
ENV = {**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_OPTIONAL_LOCKS":"0","GIT_TERMINAL_PROMPT":"0"}


def git(repo,*args,allow_missing_config=False,allow_no_match=False):
    result = subprocess.run(["git","--no-optional-locks","-C",str(repo),*args],
        capture_output=True,env=ENV,timeout=180)
    if result.returncode == 1 and (allow_missing_config or allow_no_match):
        return b""
    if result.returncode:
        raise RuntimeError({"repo":repo.name,"command":args,"stderr":result.stderr.decode(errors="replace")})
    return result.stdout


def source_file(repo, commit, name):
    blob=git(repo,"show",f"{commit}:{name}")
    oid=git(repo,"rev-parse",f"{commit}:{name}").decode().strip()
    return blob.decode("utf-8"),{"path":name,"git_blob_oid":oid,"sha256":sha256(blob).hexdigest()}


def grep(repo, commit, scope, pattern, files_only=True):
    mode="-l" if files_only else "-n"
    return git(repo,"grep",mode,"-E","-e",pattern,commit,"--",scope,allow_no_match=True).decode("utf-8").splitlines()


def pin_sources():
    result=[]
    for candidate in REPOSITORIES:
        ident=candidate["id"]
        branch,sha,path_count=PINS[ident]
        repo=OUT/"sources"/ident
        head=git(repo,"rev-parse","HEAD").decode().strip()
        assert head==sha, (ident, "HEAD",head)
        ref=git(repo,"symbolic-ref","--short","HEAD").decode().strip()
        assert ref==branch, (ident,ref)
        origin=git(repo,"config","--get","remote.origin.url").decode().strip()
        assert origin.removesuffix(".git").rstrip("/").lower()==candidate["repo"].removesuffix(".git").lower(),origin
        assert git(repo,"rev-parse","--is-shallow-repository").decode().strip()=="false"
        assert git(repo,"config","--get","remote.origin.promisor",allow_missing_config=True).decode().strip().lower() in ("","false")
        commits=git(repo,"rev-list","--first-parent","--reverse",sha,"--",candidate["path"]).decode().splitlines()
        assert len(commits)==path_count,(ident,len(commits))
        reachable=git(repo,"rev-list","--objects","--no-object-names","--missing=print",sha).splitlines()
        missing=[line.decode("ascii") for line in reachable if line.startswith(b"?")]
        assert reachable and not missing,(ident,missing[:5])
        result.append({"candidate":ident,"url":candidate["repo"],"path":candidate["path"],
                       "sha":sha,"branch":branch,"mirror":f"sources/{ident}",
                       "path_commit_sequence":commits,"path_commits":len(commits),
                       "reachable_git_objects":len(reachable),"missing_git_objects":0,
                       "shallow":False,"promisor":False})
        print(ident,head,len(commits),"path commits;",len(reachable),"objects",flush=True)
    return result


def screen_gcp(repo, pin):
    commit,scope=pin["sha"],pin["path"]
    pattern=r"google_compute_(firewall|network_firewall_policy(_rule)?|firewall_policy(_rule)?)|ComputeFirewall"
    hits=grep(repo,commit,scope,pattern)
    files=[source_file(repo,commit,match[len(commit)+1:]) for match in hits]
    names=[]
    allows=denies=0
    for text,_ in files:
        # All direct VPC firewall declarations in this pinned scope are in one
        # literal module. Counts classify source declarations, not evaluated boxes.
        names.extend(re.findall(r'\bresource\s+"google_compute_firewall"\s+"([^"]+)"\s*\{',text))
        allows+=len(re.findall(r'(?m)^\s*allow\s*\{',text))
        denies+=len(re.findall(r'(?m)^\s*deny\s*\{',text))
    assert len(files)==1 and len(names)==2 and allows==5 and denies==0,(hits,names,allows,denies)
    return {
        "status":"excluded","reason":"NO_EXPLICIT_DENY_IN_SCOPED_VPC_FIREWALL_DECLARATIONS",
        "native_firewall_resources":len(names),"native_action_blocks":{"ALLOW":allows,"DENY":denies},
        "declaration_labels":names,"evidence_blobs":[meta for _,meta in files],
        "observations":[
            "The pinned directory contains two direct GCP VPC firewall resources in the maintenance network module.",
            "The five explicit action blocks are ALLOW. Default ingress denial does not count as an explicit DENY rule.",
            "Cloud Armor and VMware policy constructs are distinct from the declared GCP VPC first-match table.",
            "External, managed or effective live rules are outside the pinned source and are not inferred."
        ],
        "effective_rules":None,"qualified_tables":0,
    }


def screen_firewalld(repo,pin):
    commit=pin["sha"]
    task,task_blob=source_file(repo,commit,"roles/firewalld/tasks/main.yml")
    conf,conf_blob=source_file(repo,commit,"roles/firewalld/templates/firewalld.conf.j2")
    common,common_blob=source_file(repo,commit,"group_vars/all/common.yml")
    module_hits=grep(repo,commit,"roles",r"^[[:space:]-]+(ansible\.posix\.)?firewalld:[[:space:]]*$",False)
    helper_hits=grep(repo,commit,"roles",r"rich_rule:|firewall-cmd|iptables-restore|ct state")
    assert "name: firewalld" in task and "state: present" in task
    assert "DefaultZone=public" in conf
    assert "configure_firewall: true" in common
    assert module_hits and helper_hits
    return {
        "status":"excluded","reason":"FIREWALLD_ZONE_AND_RUNTIME_RULE_GRAPH_NOT_STATICALLY_RESOLVED",
        "native_firewalld_module_calls":len(module_hits),"other_firewall_related_blob_paths":helper_hits,
        "evidence_blobs":[task_blob,conf_blob,common_blob],
        "observations":[
            "The declared roles install the distribution package and select a default zone. The firewalld version and shipped zone/chain definitions are not pinned by the role.",
            "Other roles add host-dependent service and rich rules, and fail2ban can apply runtime mutations. These are configuration instructions rather than a full flat ordered INPUT table.",
            "The role paths do not supply a complete per-interface effective ingress rule graph with materialized zone sources, hook order and default actions. Even a static new-flow projection cannot assume these inputs.",
            "Module call counts are not counts of effective rules in a single table."
        ],
        "effective_rules":None,"qualified_tables":0,
    }


def screen_ferm(repo,pin):
    commit=pin["sha"]
    paths=["modules/ferm/files/ferm.conf","modules/ferm/files/functions.conf","modules/ferm/manifests/init.pp",
           "modules/ferm/manifests/conf.pp","modules/ferm/manifests/rule.pp","modules/ferm/manifests/service.pp",
           "modules/ferm/templates/rule.erb","modules/ferm/templates/service.erb"]
    inspected=[source_file(repo,commit,name) for name in paths]
    data=[text for text,_ in inspected]
    outside=git(repo,"grep","-l","-E","-e",r"ferm::(rule|conf|service)",commit,"--","manifests","modules/profile",
                allow_no_match=True).decode("utf-8").splitlines()
    assert "conf.d/" in data[0]
    assert "File <| tag == 'ferm' |>" in data[2]
    assert "@file" in data[3] and "content" in data[3]
    assert "@rule" in data[6] and outside
    return {
        "status":"excluded","reason":"HOST_FERM_CATALOG_AND_INCLUDE_GRAPH_NOT_FULLY_RESOLVED",
        "downstream_profile_or_manifest_files":len(outside),"evidence_blobs":[meta for _,meta in inspected],
        "observations":[
            "The registered module supplies includes, macros and virtual fragments, rather than a complete per-host ruleset.",
            "Actual fragment order depends on materialized per-host resources, and the generic template renders a dynamic chain and rule body.",
            "The registered scope alone does not resolve host-specific profile parameters, address sets, include contents or all chain transfers and defaults. A pinned compiled catalog was not present in the declared scope.",
            "Downstream declarations do not establish the number of rules in any single table."
        ],
        "effective_rules":None,"qualified_tables":0,
    }


def main():
    digest=register()
    previous=OUT/"screening_ledger.json"
    archived=OUT/"screening_ledger_remote_attempt.json"
    if previous.is_file() and not archived.is_file():
        write(archived,read(previous))
    pins=pin_sources()
    frozen={"protocol_sha256":digest,"acquisition":"pinned full offline mirrors verified","candidates":pins}
    pin_sha=lock_json(OUT/"source_pins_confirmed.json",frozen)
    write(OUT/"source_pins.json",frozen)
    (OUT/"source_pins.sha256").write_text(sha256((OUT/"source_pins.json").read_bytes()).hexdigest()+
        "  source_pins.json\n",encoding="ascii",newline="\n")
    rows=[]
    for config,pin in zip(REPOSITORIES,pins,strict=True):
        if pin["path_commits"]<30:
            result={"status":"excluded","reason":"PATH_HISTORY_BELOW_30","effective_rules":None,
                    "qualified_tables":0,"observations":["History-depth gate applied before table inspection."]}
        else:
            fn={"kubernetes-k8s-io":screen_gcp,"arch-infrastructure":screen_firewalld,
                "wikimedia-puppet":screen_ferm}[config["id"]]
            result=fn(OUT/pin["mirror"],pin)
        rows.append({**config,"pinned_commit_sha":pin["sha"],"path_commits":pin["path_commits"],**result})
    write(previous,{"schema":2,"batch":"V","complete":True,"policy":"P_admin_rdp","selected":[],
                    "preregistered_protocol_sha256":digest,"confirmed_pins_sha256":pin_sha,
                    "candidates":rows,"routing_statistics_computed":False,
                    "interpretation":"No pinned candidate met all source, history, ordered-static-projection and action/size gates. This is a screening result with no qualifying routing sample."})
    print("Offline screening outcome:",[(r["id"],r["reason"]) for r in rows],flush=True)


if __name__=="__main__":
    main()
