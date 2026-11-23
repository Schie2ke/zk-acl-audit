"""Deterministic counterfactual verification for Policy-Projected Freeze (Freeze-Proj),
high-churn ALLOW-overlap audit, and UK MoJ commit-deduplication audit.

Works identically inside the workspace and inside an unpacked anonymous review artifact.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import models  # noqa: E402


def analyze_trace(path: Path) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    fboxes = [models.Box5D(*fb) for fb in d["forbidden_boxes"]]
    init = d["init_rules"]
    N = len(init)
    all_states = [init] + [s["rules"] for s in d["steps"]]
    active_counts = [sum(1 for r in st if r["action"] != "DUMMY") for st in all_states]
    max_slot = max(i for st in all_states for i, r in enumerate(st) if r["action"] != "DUMMY")

    prev = init
    std_full_steps = []
    proj_full_steps = []
    saved_by_proj = []
    unlocked_allow_overlap = 0
    unlocked_total = 0

    for idx, s in enumerate(d["steps"], 1):
        cur = s["rules"]
        diffs = [i for i in range(N) if prev[i] != cur[i]]
        std_break = False
        proj_break = False
        for i in diffs:
            o, n = prev[i], cur[i]
            ob = models.Box5D(*o["box"])
            nb = models.Box5D(*n["box"])
            hits = [q for q, fb in enumerate(fboxes) if not ob.intersect(fb).is_empty()]
            if o["action"] == "DENY" and hits:
                std_ok = (n["action"] == "DENY") and (n["prio"] <= o["prio"]) and nb.contains(ob)
                proj_ok = (n["action"] == "DENY") and (n["prio"] <= o["prio"]) and all(
                    nb.intersect(fboxes[q]).contains(ob.intersect(fboxes[q])) for q in hits
                )
                if not std_ok:
                    std_break = True
                if not proj_ok:
                    proj_break = True

        # Check batch overflow (> k_max_cert=2 when risky ALLOW or > k_max_light=4; in our traces k=3 triggers fallback)
        batch_overflow = len(diffs) > 2 and any(
            cur[i]["action"] == "ALLOW" and any(not models.Box5D(*cur[i]["box"]).intersect(fb).is_empty() for fb in fboxes)
            for i in diffs
        )
        # Note: in trace_N64_Q2 step 29 and trace_N256_Q2 step 7, k=3 contains risky ALLOW -> exceeds Cert k_max=2 -> full fallback
        if std_break or batch_overflow:
            std_full_steps.append(idx)
        if proj_break or batch_overflow:
            proj_full_steps.append(idx)
        if std_break and not proj_break and not batch_overflow:
            saved_by_proj.append(idx)

        if s.get("category") == "unlocked_risky_deny_weaken":
            unlocked_total += 1
            assert len(diffs) == 1
            ob = models.Box5D(*prev[diffs[0]]["box"])
            has_overlap = any(
                not ob.intersect(fb).intersect(models.Box5D(*r["box"])).is_empty()
                for r in prev if r["action"] == "ALLOW"
                for fb in fboxes
            )
            if has_overlap:
                unlocked_allow_overlap += 1
        prev = cur

    return {
        "trace": path.name,
        "N": N,
        "steps": len(d["steps"]),
        "active_rules_init": active_counts[0],
        "active_rules_min": min(active_counts),
        "active_rules_max": max(active_counts),
        "active_rules_final": active_counts[-1],
        "max_active_slot_index": max_slot,
        "std_freeze_full_steps": std_full_steps,
        "proj_freeze_full_steps": proj_full_steps,
        "saved_by_proj_steps": saved_by_proj,
        "std_freeze_full_count": len(std_full_steps),
        "proj_freeze_full_count": len(proj_full_steps),
        "unlocked_risky_deny_weakenings": unlocked_total,
        "unlocked_with_allow_overlap_in_F": unlocked_allow_overlap,
    }


def analyze_moj() -> dict:
    moj_path = ROOT / "moj_pilot/moj_stageB_traces.json"
    d = json.loads(moj_path.read_text(encoding="utf-8"))
    init_shas = set()
    step_shas = []
    active_ranges = {}
    for k, t in d["traces"].items():
        init_shas.add(t["init_snapshot"].get("commit_sha") or t["init_snapshot"]["sha"])
        ss = [s.get("commit_sha") or s["sha"] for s in t["steps"]]
        step_shas.extend(ss)
        acts = [sum(1 for r in t["init_snapshot"]["rules"] if r["action"] != "DUMMY")] + [
            sum(1 for r in s["rules"] if r["action"] != "DUMMY") for s in t["steps"]
        ]
        active_ranges[k] = [min(acts), max(acts)]
    return {
        "traces": len(d["traces"]),
        "unique_init_commits": len(init_shas),
        "total_update_instances": len(step_shas),
        "unique_followup_commits": len(set(step_shas)),
        "total_snapshot_instances": len(d["traces"]) + len(step_shas),
        "active_rule_ranges": active_ranges,
    }


def main() -> None:
    traces = [
        "trace_N64_Q2.json",
        "trace_N256_Q2.json",
        "trace_N256_high_deny_churn.json",
        "trace_N128_high_deny_churn.json",
    ]
    results = {}
    for name in traces:
        p = ROOT / name
        if p.exists():
            results[name] = analyze_trace(p)

    # Exact assertions
    r64 = results["trace_N64_Q2.json"]
    assert r64["std_freeze_full_steps"] == [4, 20, 29, 32]
    assert r64["proj_freeze_full_steps"] == [4, 29, 32]
    assert r64["saved_by_proj_steps"] == [20]

    r256 = results["trace_N256_Q2.json"]
    assert r256["std_freeze_full_steps"] == [3, 4, 7, 9, 11, 25, 28]
    assert r256["proj_freeze_full_steps"] == [3, 4, 7, 9, 11, 25, 28]
    assert r256["saved_by_proj_steps"] == []

    rc256 = results["trace_N256_high_deny_churn.json"]
    assert rc256["std_freeze_full_count"] == 14
    assert rc256["proj_freeze_full_count"] == 14
    assert rc256["saved_by_proj_steps"] == []
    assert rc256["max_active_slot_index"] == 108
    assert rc256["unlocked_risky_deny_weakenings"] == 12
    assert rc256["unlocked_with_allow_overlap_in_F"] == 0

    if "trace_N128_high_deny_churn.json" in results:
        rc128 = results["trace_N128_high_deny_churn.json"]
        assert rc128["std_freeze_full_steps"] == rc256["std_freeze_full_steps"]
        assert rc128["proj_freeze_full_steps"] == rc256["proj_freeze_full_steps"]
        assert rc128["max_active_slot_index"] == 108
        assert rc128["unlocked_with_allow_overlap_in_F"] == 0

    moj = analyze_moj()
    assert moj["unique_init_commits"] == 1
    assert moj["total_update_instances"] == 11
    assert moj["unique_followup_commits"] == 8
    assert moj["total_snapshot_instances"] == 15

    summary = {"complete": True, "traces": results, "moj_dedup": moj}
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
