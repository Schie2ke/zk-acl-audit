"""Build a 32-step N=256, Q=2 high unlocked-risky-DENY churn workload
(trace_N256_high_deny_churn.json) for directly measuring the Groth16 crossover
between DELTA-Freeze (stateless risk-DENY freeze) and DELTA-Lock (selective R_aux).

Every step is independently verified safe by exact_oracle.exact_safe_box_subtract
and keeps risky_count <= 28 (fitting the exact compiled N=256, K_cov=28 circuits).
"""

import copy
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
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


def main():
    base = json.loads((ROOT / "trace_N256_Q2.json").read_text(encoding="utf-8"))
    fboxes = [models.Box5D(*fb) for fb in base["forbidden_boxes"]]
    pol = models.Policy(name=base["policy_name"], forbidden_boxes=tuple(fboxes))
    init_rules = copy.deepcopy(base["init_rules"])
    assert exact_safe_box_subtract(to_model_rules(init_rules), pol)[0]

    cur = copy.deepcopy(init_rules)
    dummies = [i for i, r in enumerate(cur) if r["action"] == "DUMMY"]
    d_ptr = 0

    def next_dummy():
        nonlocal d_ptr
        s = dummies[d_ptr]
        d_ptr += 1
        return s

    # Identify initial risky ALLOW slots for inheritance steps
    risky_allow_slots = [
        i for i, r in enumerate(cur)
        if r["action"] == "ALLOW" and any(not models.Box5D(*r["box"]).intersect(fb).is_empty() for fb in fboxes)
    ]

    steps = []

    def push(op_name, category):
        ok, cex = exact_safe_box_subtract(to_model_rules(cur), pol)
        assert ok, f"Step {len(steps)+1} ({op_name}) UNSAFE: {cex}"
        rk = count_risky(cur, fboxes)
        assert rk <= 28, f"Step {len(steps)+1} risky_count={rk} > 28"
        steps.append({
            "step": len(steps) + 1,
            "op_name": op_name,
            "category": category,
            "risky_count": rk,
            "rules": copy.deepcopy(cur),
        })

    # Interleave realistic operations over 32 steps:
    # - 12 unlocked risky-DENY weakenings (slots 48..59 on decommissioned/unused subnets 12..15)
    #   -> DELTA-Lock handles via Light; DELTA-Freeze MUST fall back to FULL-Pure!
    # - 9 harmless updates (harmless HTTPS ALLOW / non-risky port-22 DENY add & delete)
    #   -> Both handle via Light!
    # - 4 monotonic ALLOW inheritances (narrow/demote existing risky ALLOWs while keeping non-empty F hit)
    #   -> Both handle via Strong-Light!
    # - 5 new shadowed risky ALLOWs on subnets 8..10 (covered by DENYs 32..43, keeping risky_count <= 28)
    #   -> Both handle via Cert2!
    # - 2 locked risky-DENY weakenings (slots 7 & 9, backed up by redundant DENYs 6 & 8)
    #   -> Both MUST fall back to FULL!

    unlocked_targets = list(range(48, 60))  # 12 unlocked risk-region DENYs (subnets 12..14)
    u_idx = 0
    nonrisky_deny_slot = None

    def do_unlocked_deny_weaken(kind):
        nonlocal u_idx
        sl = unlocked_targets[u_idx]
        u_idx += 1
        if kind == "delete":
            cur[sl] = {"prio": 0, "action": "DUMMY", "box": [0, 0, 0, 0, 0, 0, 0, 0, 0]}
        elif kind == "narrow":
            cur[sl]["box"][6] = cur[sl]["box"][6] + 10
            cur[sl]["box"][7] = cur[sl]["box"][7] - 10
        elif kind == "demote":
            cur[sl]["prio"] = cur[sl]["prio"] + 40
        push(f"weaken_unlocked_risky_deny_{kind}_{sl}", "unlocked_risky_deny_weaken")

    def do_harmless_allow(port):
        s = next_dummy()
        cur[s] = {"prio": 3500 + s, "action": "ALLOW", "box": [0, 4294967295, 169082880, 169083135, 0, 65535, port, port, 1]}
        push(f"add_harmless_allow_p{port}", "harmless")

    def do_nonrisky_deny_add():
        nonlocal nonrisky_deny_slot
        s = next_dummy()
        nonrisky_deny_slot = s
        cur[s] = {"prio": 400, "action": "DENY", "box": [0, 4294967295, 169082880, 169083135, 0, 65535, 22, 22, 1]}
        push("add_nonrisky_deny_p22", "harmless")

    def do_nonrisky_deny_delete():
        # Both Lock AND policy-scoped Freeze allow deleting a DENY disjoint from F!
        cur[nonrisky_deny_slot] = {"prio": 0, "action": "DUMMY", "box": [0, 0, 0, 0, 0, 0, 0, 0, 0]}
        push("delete_nonrisky_deny_p22", "harmless_nonrisky_deny_delete")

    def do_new_risky_allow(subnet_idx, q_idx):
        s = next_dummy()
        fb = base["forbidden_boxes"][q_idx]
        dst_l = 169082880 + subnet_idx * 256
        dst_u = dst_l + 255
        cur[s] = {"prio": 2600 + s, "action": "ALLOW", "box": [fb[0], fb[1], dst_l, dst_u, 0, 65535, 3260, 3440, 3]}
        push(f"add_shadowed_risky_allow_sub{subnet_idx}_q{q_idx}", "cert2_new_risky")

    def do_inherit_allow(idx_in_list, mode):
        sl = risky_allow_slots[idx_in_list]
        if mode == "narrow_dp":
            cur[sl]["box"][6] = 3280
            cur[sl]["box"][7] = 3360
        elif mode == "demote":
            cur[sl]["prio"] = cur[sl]["prio"] + 50
        push(f"inherit_risky_allow_{mode}_{sl}", "inheritance")

    # 32-step balanced operational sequence
    do_harmless_allow(443)                 # 1
    do_unlocked_deny_weaken("delete")      # 2
    do_new_risky_allow(8, 0)               # 3
    do_unlocked_deny_weaken("narrow")      # 4
    do_inherit_allow(0, "narrow_dp")       # 5
    do_unlocked_deny_weaken("demote")      # 6
    do_nonrisky_deny_add()                 # 7
    do_nonrisky_deny_delete()              # 8  (verifies Freeze exempts non-risky DENYs!)
    do_unlocked_deny_weaken("delete")      # 9
    do_new_risky_allow(8, 1)               # 10
    do_harmless_allow(80)                  # 11
    do_unlocked_deny_weaken("narrow")      # 12
    do_inherit_allow(1, "demote")          # 13
    # Step 14: weaken locked DENY slot 7 (backup slot 6 preserves exact safety) -> shared FULL!
    cur[7]["box"][7] = 3340
    push("weaken_locked_deny_slot7_with_backup6", "locked_deny_break")
    do_unlocked_deny_weaken("delete")      # 15
    do_harmless_allow(8443)                # 16
    do_new_risky_allow(9, 0)               # 17
    do_unlocked_deny_weaken("demote")      # 18
    do_inherit_allow(2, "narrow_dp")       # 19
    do_unlocked_deny_weaken("delete")      # 20
    do_harmless_allow(8080)                # 21
    do_unlocked_deny_weaken("narrow")      # 22
    do_new_risky_allow(9, 1)               # 23
    do_harmless_allow(9000)                # 24
    do_unlocked_deny_weaken("delete")      # 25
    do_inherit_allow(3, "demote")          # 26
    # Step 27: weaken locked DENY slot 9 (backup slot 8 preserves exact safety) -> shared FULL!
    cur[9]["box"][7] = 3340
    push("weaken_locked_deny_slot9_with_backup8", "locked_deny_break")
    do_unlocked_deny_weaken("demote")      # 28
    do_harmless_allow(9443)                # 29
    do_new_risky_allow(10, 0)              # 30
    do_unlocked_deny_weaken("delete")      # 31
    do_harmless_allow(53)                  # 32

    assert len(steps) == 32
    out = {
        "N_tier": 256,
        "Q": 2,
        "policy_name": base["policy_name"],
        "forbidden_boxes": base["forbidden_boxes"],
        "purpose": "Controlled high unlocked-risky-DENY churn workload (N=256, Q=2, 32 steps) measuring the Groth16 crossover between DELTA-Freeze (stateless) and DELTA-Lock (selective R_aux).",
        "category_counts": {
            cat: sum(1 for s in steps if s["category"] == cat)
            for cat in sorted(set(s["category"] for s in steps))
        },
        "init_rules": init_rules,
        "steps": steps,
    }
    out_path = ROOT / "trace_N256_high_deny_churn.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(steps)} exact-oracle verified safe steps, max risky={max(s['risky_count'] for s in steps)})")
    print("Categories:", out["category_counts"])


if __name__ == "__main__":
    main()
