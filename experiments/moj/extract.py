"""Exploratory, read-only analysis of a fixed public IaC history, not a deployment log.
Usage: python pilot.py --moj PATH_TO_MODERNISATION_PLATFORM --audit PATH_TO_ZK_ACL_AUDIT --out results
The only files written are the new analysis outputs. Requires unmodified audit Python sources.
"""

from pathlib import Path
import argparse, json, re, sys, subprocess, io, functools, csv

if not __debug__:
    raise SystemExit("Run without -O to enable source checks.")
argp = argparse.ArgumentParser(description=__doc__)
argp.add_argument("--moj", type=Path, required=True)
argp.add_argument("--audit", type=Path, required=True)
argp.add_argument("--out", type=Path, default=Path("results"))
params = argp.parse_args()
base = params.audit.resolve()
repo = params.moj.resolve()
out = params.out.resolve()
out.mkdir(exist_ok=True, parents=True)
audit_pin = "59879b884039bdb88bdec31fa6e75817ca01e121"
sources = [
    "moj_pilot/moj_stageB_traces.json",
    "moj_pilot/run_stageA_moj_audit.py",
    "models.py",
    "certificate.py",
    "exact_oracle.py",
]
for p in sources:
    source = subprocess.check_output(
        ["git", "-C", str(base), "show", audit_pin + ":" + p]
    )
    assert source.replace(b"\r\n", b"\n") == (base / p).read_bytes().replace(
        b"\r\n", b"\n"
    ), p
pinned = "59ef9fccefa072c5d6eb0fef3f1ea56188e600af"
init = "208dc7edbe54eb61c61772d2be6503318b9b1512"


def git(*args):
    return subprocess.check_output(["git", "-C", str(repo), *args], encoding="utf8")


mod = "terraform/modules/vpc-nacls"
traces = json.loads(
    (base / "moj_pilot/moj_stageB_traces.json").read_text(encoding="utf8")
)["traces"]
from collections import Counter

caller = "terraform/environments/core-vpc/vpc.tf"
envdir = "environments-networks/"
paths = [mod + "/", ":(glob)environments-networks/*.json", caller]


def inventory(ver):
    tree = {}
    for l in git("ls-tree", "-r", ver, "--", mod + "/", envdir, caller).splitlines():
        a, p = l.split("\t")
        if not p.startswith(envdir) or re.fullmatch(
            "environments-networks/[^/]+[.]json", p
        ):
            tree[p] = a.split()[2]
    return tree


def load_history():
    files = inventory(init)
    records = [(init, git("show", "-s", "--format=%as", init).strip(), files.copy())]
    raw = git(
        "log",
        "--first-parent",
        "--diff-merges=first-parent",
        "--no-abbrev",
        "--reverse",
        "--pretty=format:%n@@%H %as",
        "--no-renames",
        "--raw",
        init + ".." + pinned,
        "--",
        *paths,
    )
    for part in raw.split("@@")[1:]:
        h, *edits = part.strip().splitlines()
        for l in edits:
            if not l.strip():
                continue
            meta, path = l.split("\t")
            _, _, old, new, k = meta.split()
            assert old == files.get(path, "0" * 40), (h, path, old)
            if k == "D":
                del files[path]
            else:
                files[path] = new
        records.append((*h.split(), files.copy()))
    assert files == inventory(pinned)
    ids = sorted(set(i for _, _, f in records for i in f.values()))
    b = io.BytesIO(
        subprocess.check_output(
            ["git", "-C", str(repo), "cat-file", "--batch"],
            input="".join(x + "\n" for x in ids).encode(),
        )
    )
    blobs = {}
    for i in ids:
        obj, typ, n = b.readline().decode().split()
        assert obj == i and typ == "blob"
        blobs[i] = b.read(int(n)).decode("utf8")
        assert b.read(1) == b"\n"
    return records, blobs


import os,dataclasses
f=inventory(pinned)
blobs={i:git("show",pinned+":"+p) for p,i in f.items()}
sys.path.insert(0, str(base / "moj_pilot"))
import run_stageA_moj_audit as parser
import models
from exact_oracle import exact_safe_box_subtract

raw_policy = next(iter(traces.values()))["forbidden_boxes"]
policy = models.Policy("P_admin_rdp", tuple(models.Box5D(*x) for x in raw_policy))


def ctx(f):
    call = blobs[f[caller]]
    call_body = call.split('module "vpc_nacls"')[1].split("}")[0]
    assert "additional_vpcs  = each.value.options.additional_vpcs" in call_body
    assert "additional_cidrs = each.value.options.additional_cidrs" in call_body
    assert "for_each         = local.vpcs[terraform.workspace]" in call_body
    assert 'source           = "../../modules/vpc-nacls"' in call_body
    suffixes = re.findall(
        r'fileset\("\.\./\.\./\.\./environments-networks", "\*([^"]+)\.json"\)', call
    )
    assert suffixes
    env = {}
    for p, blobid in f.items():
        if not p.startswith(envdir):
            continue
        name = Path(p).stem
        if not name.endswith(tuple(suffixes)):
            continue
        c = json.loads(blobs[blobid])
        opt = c["options"]
        assert not opt["additional_vpcs"] and not opt["additional_cidrs"]
        env[name] = c["cidr"]["subnet_sets"]["general"]["cidr"]
    return env


def module_key(f):
    return tuple(f.get(mod + "/" + k + ".tf") for k in ("data", "main", "locals"))


@functools.lru_cache(None)
def tables_for(modkey, name, primary):
    data = dict(zip(("data", "main", "locals"), modkey))

    def read_blob(cmd, spec):
        assert cmd == "show"
        return blobs.get(data[Path(spec).stem], "")

    parser.git = read_blob
    status, err, tabs, _ = parser.evaluate_commit_for_vpc(
        "version", name, primary, [], [], {name: primary}
    )
    if status != "ok":
        return status, {}
    out = {}
    for (sub, d), records in tabs.items():
        if d != "ingress":
            continue
        table = {}
        for key, obj in records:
            cat, r = parser.normalize_rule_to_5d(obj, primary, d)
            if not isinstance(r, models.Rule):
                return cat, {}
            assert r.prio not in table, (name, sub, r.prio)
            table[r.prio] = r
        out[name + "/" + sub + "/" + d] = table
    return "ok", out


def snapshot(f):
    result = {}
    for name, cidr in ctx(f).items():
        status, sub = tables_for(module_key(f), name, cidr)
        if status != "ok":
            return status, {}
        result.update(sub)
    return "ok", result



status,tabs=snapshot(f)
assert len(tabs)==152
def raw(t):
 return [[r.prio,r.action,list(dataclasses.astuple(r.box))] for r in sorted(t.values(),key=lambda rule:rule.prio)]
tables={k:raw(v) for k,v in sorted(tabs.items())}
(out/'tables.json').write_text(json.dumps(dict(tables=tables,policy=raw_policy,source=pinned)),'utf8')
for t in list(tables)[:4]:print(t,[(r[0],r[1],r[2][:2],r[2][-3:]) for r in tables[t]])
