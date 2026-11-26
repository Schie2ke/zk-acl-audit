import copy, json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = pathlib.Path(__file__).resolve().parent
OUT_DIR.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT))
import models
from exact_oracle import exact_safe_box_subtract

def to_model_rules(raw):
    return [models.Rule(prio=r["prio"], action=r["action"], box=models.Box5D(*r["box"])) for r in raw]

def count_risky(raw, fboxes):
    c = 0
    for r in raw:
        if r["action"] == "ALLOW":
            b = models.Box5D(*r["box"])
            for fb in fboxes:
                if not b.intersect(fb).is_empty():
                    c += 1
    return c

base = json.loads((ROOT / "trace_N128_high_deny_churn.json").read_text(encoding="utf-8"))
fboxes = [models.Box5D(*fb) for fb in base["forbidden_boxes"]]
pol = models.Policy(name=base["policy_name"], forbidden_boxes=tuple(fboxes))

# Verify unused dummy slots 109..116 are DUMMY in init AND in every step of base trace
for sl in [109, 110, 115, 116]:
    assert base["init_rules"][sl]["action"] == "DUMMY"
    for stp in base["steps"]:
        assert stp["rules"][sl]["action"] == "DUMMY"

# Two broad load-bearing DENYs (slots 109, 110; prio 50, 51) covering all 3 subnets 12..14 (169085952..169086719)
# for q=0 and q=1, and two lower-priority overlapping risky ALLOWs (slots 115, 116; prio 2200, 2201)
# spanning subnets 12..14 so EVERY redundant per-subnet DENY (slots 48..59) genuinely overlaps an active
# risky ALLOW in F(P) while being strictly shadowed by locked load-bearing DENYs 109..110!
DL_ALL, DU_ALL = 169085952, 169086719
fb0, fb1 = base["forbidden_boxes"][0], base["forbidden_boxes"][1]

load_bearing_denys = {
    109: {"prio": 50, "action": "DENY", "box": [fb0[0], fb0[1], DL_ALL, DU_ALL, 0, 65535, 3300, 3399, 3]},
    110: {"prio": 51, "action": "DENY", "box": [fb1[0], fb1[1], DL_ALL, DU_ALL, 0, 65535, 3300, 3399, 3]},
}
overlapping_allows = {
    115: {"prio": 2200, "action": "ALLOW", "box": [fb0[0], fb0[1], DL_ALL, DU_ALL, 0, 65535, 3250, 3450, 3]},
    116: {"prio": 2201, "action": "ALLOW", "box": [fb1[0], fb1[1], DL_ALL, DU_ALL, 0, 65535, 3250, 3450, 3]},
}

def inject(rules):
    r = copy.deepcopy(rules)
    for sl, obj in load_bearing_denys.items():
        r[sl] = copy.deepcopy(obj)
    for sl, obj in overlapping_allows.items():
        r[sl] = copy.deepcopy(obj)
    return r

init_rules = inject(base["init_rules"])
ok0, cex0 = exact_safe_box_subtract(to_model_rules(init_rules), pol)
assert ok0, f"init unsafe: {cex0}"
rk0 = count_risky(init_rules, fboxes)

# Verify EVERY ONE of the 12 redundant DENY slots 48..59 truly overlaps a lower-priority risky ALLOW in F(P)!
overlap_verified = 0
for sl in range(48, 60):
    d_rule = init_rules[sl]
    d_box = models.Box5D(*d_rule["box"])
    found = False
    for asl, a_rule in overlapping_allows.items():
        a_box = models.Box5D(*a_rule["box"])
        assert d_rule["prio"] < a_rule["prio"]
        for fb in fboxes:
            if not d_box.intersect(a_box).intersect(fb).is_empty():
                found = True
    assert found, f"Redundant DENY slot {sl} did not overlap any risky ALLOW in F(P)!"
    overlap_verified += 1
assert overlap_verified == 12

steps = []
max_rk = rk0
for stp in base["steps"]:
    nr = inject(stp["rules"])
    ok, cex = exact_safe_box_subtract(to_model_rules(nr), pol)
    assert ok, f"Step {stp['step']} unsafe: {cex}"
    rk = count_risky(nr, fboxes)
    assert rk <= 28, f"Step {stp['step']} risky_count={rk} > 28"
    max_rk = max(max_rk, rk)
    steps.append({
        "step": stp["step"],
        "op_name": stp["op_name"],
        "category": stp["category"],
        "risky_count": rk,
        "rules": nr,
    })

# Negative Counterexample: delete load-bearing locked DENY slot 109 after step 4
neg_base_rules = copy.deepcopy(steps[3]["rules"])
assert exact_safe_box_subtract(to_model_rules(neg_base_rules), pol)[0] is True
neg_unsafe_rules = copy.deepcopy(neg_base_rules)
neg_unsafe_rules[109] = {"prio": 0, "action": "DUMMY", "box": [0, 0, 0, 0, 0, 0, 0, 0, 0]}
neg_ok, neg_cex = exact_safe_box_subtract(to_model_rules(neg_unsafe_rules), pol)
assert neg_ok is False, "Expected deleting load-bearing DENY 109 after step 4 to violate policy!"

out = {
    "N_tier": 128,
    "Q": 2,
    "policy_name": base["policy_name"],
    "forbidden_boxes": base["forbidden_boxes"],
    "purpose": "Overlapping-ALLOW redundant-DENY high-churn workload (N=128, Q=2, K_cov=28, 32 steps) matching Section 4.4 running example + load-bearing locked-DENY deletion counterexample.",
    "load_bearing_deny_slots": [109, 110],
    "overlapping_allow_slots": [115, 116],
    "redundant_deny_slots": list(range(48, 60)),
    "init_risky_count": rk0,
    "max_risky_count": max_rk,
    "init_rules": init_rules,
    "steps": steps,
    "negative_counterexample": {
        "after_step": 4,
        "deleted_load_bearing_slot": 109,
        "exposed_allow_slot": 115,
        "exact_oracle_safe": neg_ok,
        "exact_oracle_counterexample": str(neg_cex),
        "unsafe_rules": neg_unsafe_rules,
    },
}
out_path = OUT_DIR / "trace_N128_overlap_redundant_deny.json"
out_path.write_text(json.dumps(out), encoding="utf-8")
print(f"SUCCESS: wrote {out_path}")
print(f"  init_risky={rk0}, max_risky={max_rk} (<=28), overlap_verified={overlap_verified}/12")
print(f"  negative counterexample (delete locked DENY 109 after step 4): safe={neg_ok}, cex={neg_cex}")
