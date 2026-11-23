"""Generate a controlled 11-step N=64 inheritance mechanism-ablation trace.

Every step is independently verified safe by exact_oracle.exact_safe_box_subtract,
and every inheritance step explicitly asserts that the edited ALLOW still has
non-empty intersection with the forbidden policy F (so Weak-Light must reject it
and only Strong-Light's inheritance branch can accept it).
"""

import copy
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import models
from exact_oracle import exact_safe_box_subtract


def to_model_rules(raw_rules):
    return [
        models.Rule(prio=r["prio"], action=r["action"], box=models.Box5D(*r["box"]))
        for r in raw_rules
    ]


def has_risk_intersection(raw_rule, fboxes):
    if raw_rule["action"] != "ALLOW":
        return False
    b = models.Box5D(*raw_rule["box"])
    return any(not b.intersect(fb).is_empty() for fb in fboxes)


def main():
    base = json.loads((ROOT / "trace_N64_Q2.json").read_text(encoding="utf-8"))
    fboxes = [models.Box5D(*fb) for fb in base["forbidden_boxes"]]
    pol = models.Policy(name=base["policy_name"], forbidden_boxes=tuple(fboxes))

    init_rules = copy.deepcopy(base["init_rules"])
    ok0, cex0 = exact_safe_box_subtract(to_model_rules(init_rules), pol)
    assert ok0, f"Initial state unsafe: {cex0}"

    cur = copy.deepcopy(init_rules)
    steps = []

    def push_step(op_name, category, expected_weak, expected_strong, note):
        ok, cex = exact_safe_box_subtract(to_model_rules(cur), pol)
        assert ok, f"Step {len(steps)+1} ({op_name}) unsafe: {cex}"
        steps.append(
            {
                "step": len(steps) + 1,
                "op_name": op_name,
                "category": category,
                "expected_weak_light": expected_weak,
                "expected_strong_light": expected_strong,
                "note": note,
                "rules": copy.deepcopy(cur),
            }
        )

    # Step 1: Narrow existing risky ALLOW (slot 16) on destination port; keep non-empty F_0 hit
    cur[16]["box"][6] = 3280
    cur[16]["box"][7] = 3360
    assert has_risk_intersection(cur[16], fboxes)
    push_step(
        "narrow_risky_allow_dp",
        "inheritance_narrow",
        False,
        True,
        "Narrow slot 16 dp [3250..3450] -> [3280..3360]; still intersects F_0 on [3300..3360].",
    )

    # Step 2: Narrow existing risky ALLOW (slot 17) on protocol TCP+UDP -> TCP; keep non-empty F_1 hit
    cur[17]["box"][8] = 1
    assert has_risk_intersection(cur[17], fboxes)
    push_step(
        "narrow_risky_allow_proto",
        "inheritance_narrow",
        False,
        True,
        "Narrow slot 17 proto TCP+UDP -> TCP; still intersects F_1 on TCP.",
    )

    # Step 3: Narrow existing risky ALLOW (slot 18) on destination IP; keep non-empty F_0 hit
    cur[18]["box"][3] = 169083263
    assert has_risk_intersection(cur[18], fboxes)
    push_step(
        "narrow_risky_allow_dst",
        "inheritance_narrow",
        False,
        True,
        "Narrow slot 18 dst [169083136..169083391] -> [169083136..169083263]; still intersects F_0.",
    )

    # Step 4: Demote priority of existing risky ALLOW (slot 19); same box, still non-empty F_1 hit
    cur[19]["prio"] = 2130
    assert has_risk_intersection(cur[19], fboxes)
    push_step(
        "demote_risky_allow_prio",
        "inheritance_demote",
        False,
        True,
        "Demote slot 19 prio 2030 -> 2130 (lower precedence); box unchanged and still intersects F_1.",
    )

    # Step 5: Simultaneously narrow & demote existing risky ALLOW (slot 16); still non-empty F_0 hit
    cur[16]["prio"] = 2050
    cur[16]["box"][6] = 3290
    cur[16]["box"][7] = 3340
    assert has_risk_intersection(cur[16], fboxes)
    push_step(
        "narrow_and_demote_risky_allow",
        "inheritance_both",
        False,
        True,
        "Narrow slot 16 dp [3280..3360] -> [3290..3340] and demote prio 2000 -> 2050; still intersects F_0.",
    )

    # Step 6: Harmless ALLOW insert outside F_0, F_1 (slot 24)
    cur[24] = {
        "prio": 3000,
        "action": "ALLOW",
        "box": [0, 4294967295, 169082880, 169083135, 0, 65535, 443, 443, 1],
    }
    assert not has_risk_intersection(cur[24], fboxes)
    push_step(
        "add_harmless_allow",
        "harmless",
        True,
        True,
        "Insert harmless HTTPS ALLOW at slot 24 (disjoint from F_0, F_1).",
    )

    # Step 7: Add redundant DENY (slot 25)
    cur[25] = {
        "prio": 500,
        "action": "DENY",
        "box": [3325231104, 3325296639, 169082880, 169083135, 0, 65535, 22, 22, 1],
    }
    push_step(
        "add_redundant_deny",
        "harmless",
        True,
        True,
        "Insert new unlocked DENY at slot 25.",
    )

    # Step 8: Insert NEW shadowed risky ALLOW (slot 26, subnet 2, covered by DENY slot 8/9)
    cur[26] = {
        "prio": 2200,
        "action": "ALLOW",
        "box": [3325231104, 3325296639, 169083392, 169083647, 0, 65535, 3260, 3440, 3],
    }
    assert has_risk_intersection(cur[26], fboxes)
    push_step(
        "add_new_risky_allow_1",
        "new_or_expand_risky",
        False,
        False,
        "Insert brand-new shadowed risky ALLOW at slot 26 (requires Cert or FULL).",
    )

    # Step 9: Expand previously narrowed risky ALLOW (slot 16) back out -> violates inheritance!
    cur[16]["box"][6] = 3270
    cur[16]["box"][7] = 3380
    assert has_risk_intersection(cur[16], fboxes)
    push_step(
        "expand_existing_risky_allow",
        "new_or_expand_risky",
        False,
        False,
        "Expand slot 16 dp [3290..3340] -> [3270..3380]; violates BoxContains(old, new), requires Cert or FULL.",
    )

    # Step 10: Insert second NEW shadowed risky ALLOW (slot 27, subnet 3, covered by DENY slot 14,15)
    cur[27] = {
        "prio": 2210,
        "action": "ALLOW",
        "box": [3405774848, 3405840383, 169083648, 169083903, 0, 65535, 3260, 3440, 3],
    }
    assert has_risk_intersection(cur[27], fboxes)
    push_step(
        "add_new_risky_allow_2",
        "new_or_expand_risky",
        False,
        False,
        "Insert brand-new shadowed risky ALLOW at slot 27 (multi-DENY cover by slots 14,15).",
    )

    # Step 11: Narrow locked DENY slot 7 (which protects slot 19) while backup DENY slot 6 keeps config exact-safe
    cur[7]["box"][7] = 3340
    push_step(
        "narrow_locked_deny_with_backup",
        "locked_deny_break",
        False,
        False,
        "Narrow locked DENY slot 7 dp_u 3410 -> 3340 while redundant DENY slot 6 keeps config exact-safe; forces Checkpoint FULL.",
    )

    out = {
        "N_tier": base["N_tier"],
        "Q": base["Q"],
        "policy_name": base["policy_name"],
        "forbidden_boxes": base["forbidden_boxes"],
        "purpose": "Controlled mechanism ablation isolating Strong-Light ALLOW inheritance vs Weak-Light and Cert2.",
        "caveat": "Synthetic controlled fixture designed to isolate inheritance branch; does not measure production operation frequency.",
        "init_rules": init_rules,
        "steps": steps,
    }
    out_path = ROOT / "trace_N64_inheritance_ablation.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} with {len(steps)} exact-oracle verified safe steps.")


if __name__ == "__main__":
    main()
