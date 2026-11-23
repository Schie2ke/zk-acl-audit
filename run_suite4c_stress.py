"""Suite 4C: High-Churn Granular-Subnet Multi-DENY Stress Benchmark (Spec v2.1 Checkpoint 2).

Deliberately removes catch-all policy-wide DENY shortcuts to stress-test:
  1. Large lock sets (20-40+ simultaneously locked DENYs across 16 internal subnets)
  2. Real multi-DENY split certificates (TCP/UDP & port splits) on the DELTA fast path
  3. Genuine stale-lock accumulation as shadowed ALLOWs are decommissioned
  4. Strategy comparison: greedy_first vs lock_reuse_first vs lock_reuse_compact50
  5. Sensitivity sweep over DENY-modification churn intensity (5%, 15%, 30%) to find
     honest fallback rate q and empirical R1CS work-reduction boundaries.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import os
import random
import time
from typing import Dict, List, Sequence, Tuple

from certificate import StrategyType, find_cover_cert
from exact_oracle import exact_safe_box_subtract
from models import (
    Box5D,
    CircuitTier,
    DUMMY_RULE,
    IPV4_MAX,
    PORT_MAX,
    PROTO_BOTH,
    PROTO_TCP,
    PROTO_UDP,
    Policy,
    Rule,
    cidr_to_range,
    non_rfc1918_ipv4_intervals,
)
from run_checkpoint2 import estimate_r1cs_constraints, pad_rules
from state_machine import AuditProver, AuditVerifier, ControlPlane


def make_16subnet_policy() -> Tuple[Policy, List[Tuple[int, int]]]:
    """Forbidden region: external 203.0.113.0/16 (or broad non-RFC1918) to 16 internal /24 subnets
    10.20.0.0/24 .. 10.20.15.0/24 (merged as 10.20.0.0/20) on sensitive ports [3300, 3399].
    Using Q=2 external source intervals keeps full-scan crisp while dst spans 16 distinct /24 zones.
    """
    dst_all_l, dst_all_u = cidr_to_range("10.20.0.0/20")  # 16 contiguous /24 subnets!
    subnets = [cidr_to_range(f"10.20.{s}.0/24") for s in range(16)]
    # Two disjoint non-RFC1918 source blocks
    src_blocks = [
        cidr_to_range("198.51.0.0/16"),
        cidr_to_range("203.0.0.0/16"),
    ]
    boxes = tuple(
        Box5D(sl, su, dst_all_l, dst_all_u, 0, PORT_MAX, 3300, 3399, PROTO_BOTH)
        for (sl, su) in src_blocks
    )
    return (Policy("multi_subnet_16zones", boxes), subnets)


def build_granular_baseline(
    rng: random.Random,
    policy: Policy,
    subnets: Sequence[Tuple[int, int]],
    n_tier: int = 256,
) -> List[Rule]:
    """Build a 16-subnet firewall with NO catch-all DENY across all subnets:
    - Each of the 16 subnets has its own granular DENY protections (mix of 2-way TCP/UDP splits,
      2-way port splits, and redundant per-subnet overlapping DENYs).
    - Half the subnets initially have active shadowed ALLOWs (so ~16-24 DENYs start locked),
      while the other subnets have unlocked DENYs waiting to be locked as services roll out.
    """
    rules: List[Rule] = []
    prio = 100
    src_blocks = [(b.src_l, b.src_u) for b in policy.forbidden_boxes]

    for s_idx, (dl, du) in enumerate(subnets):
        for sb_idx, (sl, su) in enumerate(src_blocks):
            base_box = Box5D(sl, su, dl, du, 0, PORT_MAX, 3300, 3399, PROTO_BOTH)
            mode = (s_idx + sb_idx) % 3
            if mode == 0:
                # 2-way TCP/UDP split DENYs (requires b>=1, 2 locks!)
                rules.append(Rule(prio, "DENY", base_box.with_proto(PROTO_TCP)))
                prio += 5
                rules.append(Rule(prio, "DENY", base_box.with_proto(PROTO_UDP)))
                prio += 5
            elif mode == 1:
                # 2-way port split DENYs (requires b>=1, 2 locks!)
                rules.append(Rule(prio, "DENY", base_box.with_axis(3, 3300, 3349)))
                prio += 5
                rules.append(Rule(prio, "DENY", base_box.with_axis(3, 3350, 3399)))
                prio += 5
            else:
                # Redundant overlapping single DENYs (tests greedy_first vs lock_reuse_first!)
                rules.append(Rule(prio, "DENY", base_box))
                prio += 5
                rules.append(Rule(prio, "DENY", base_box.with_axis(3, 3290, 3410)))
                prio += 5

    # Active shadowed ALLOWs on subnets 0..7 initially (targeting specific subnets)
    aprio = 2000
    for s_idx in range(8):
        dl, du = subnets[s_idx]
        for (sl, su) in src_blocks:
            rules.append(Rule(aprio, "ALLOW", Box5D(sl, su, dl, du, 0, PORT_MAX, 3250, 3450, PROTO_BOTH)))
            aprio += 10

    # Ordinary non-risky ALLOWs on port 443 across subnets
    for s_idx in range(16):
        dl, du = subnets[s_idx]
        rules.append(Rule(aprio, "ALLOW", Box5D(0, IPV4_MAX, dl, du, 0, PORT_MAX, 443, 443, PROTO_TCP)))
        aprio += 10

    return pad_rules(rules, n_tier)


def generate_granular_stream(
    init_rules: Sequence[Rule],
    policy: Policy,
    subnets: Sequence[Tuple[int, int]],
    num_rounds: int,
    deny_churn_prob: float,
    seed: int,
) -> List[Tuple[str, List[Rule]]]:
    """Generate operational commit stream parameterized by deny_churn_prob in {0.05, 0.15, 0.30}.
    Includes subnet rollout/teardown (adds shadowed ALLOWs on new subnets and deletes ALLOWs
    on old subnets to create genuine stale locks!), plus random DENY modifications.
    """
    rng = random.Random(seed)
    src_blocks = [(b.src_l, b.src_u) for b in policy.forbidden_boxes]
    cur = list(init_rules)
    stream: List[Tuple[str, List[Rule]]] = []
    next_aprio = 3000
    next_dprio = 50

    for rnd in range(1, num_rounds + 1):
        cand = list(cur)
        free_slots = [i for i, r in enumerate(cur) if r.action == "DUMMY"]
        allow_slots = [i for i, r in enumerate(cur) if r.action == "ALLOW"]
        deny_slots = [i for i, r in enumerate(cur) if r.action == "DENY"]

        u = rng.random()
        if u < deny_churn_prob and deny_slots:
            # DENY churn event: edit/narrow/demote/delete a random DENY, or add redundant DENY
            sub = rng.choices(["add_redundant_deny", "widen_deny", "narrow_deny", "demote_deny", "delete_deny"], weights=[25, 25, 20, 15, 15], k=1)[0]
            op = f"deny_{sub}"
            if sub == "add_redundant_deny" and free_slots:
                s = rng.choice(free_slots)
                dl, du = rng.choice(subnets)
                sl, su = rng.choice(src_blocks)
                cand[s] = Rule(max(10, next_dprio), "DENY", Box5D(sl, su, dl, du, 0, PORT_MAX, 3300, 3399, PROTO_BOTH))
                next_dprio = max(10, next_dprio - 1) if next_dprio > 15 else 85
            else:
                s = rng.choice(deny_slots)
                old_r = cand[s]
                if sub == "widen_deny":
                    cand[s] = Rule(max(1, old_r.prio - 1), "DENY", old_r.box.with_axis(3, max(0, old_r.box.dp_l - 5), min(PORT_MAX, old_r.box.dp_u + 5)))
                elif sub == "narrow_deny":
                    if old_r.box.dp_u - old_r.box.dp_l > 10:
                        cand[s] = Rule(old_r.prio, "DENY", old_r.box.with_axis(3, old_r.box.dp_l + 3, old_r.box.dp_u - 3))
                    else:
                        cand[s] = DUMMY_RULE
                elif sub == "demote_deny":
                    cand[s] = Rule(old_r.prio + 20, "DENY", old_r.box)
                else:
                    cand[s] = DUMMY_RULE
        else:
            # Regular ALLOW/service lifecycle churn (rolling out & decommissioning subnets!)
            op = rng.choices(
                ["add_shadowed_subnet_allow", "decommission_allow", "add_harmless_allow", "batch_2_3", "accidental_unsafe"],
                weights=[32, 30, 22, 11, 5],
                k=1,
            )[0]
            if op == "add_shadowed_subnet_allow" and free_slots:
                s = rng.choice(free_slots)
                dl, du = rng.choice(subnets)
                sl, su = rng.choice(src_blocks)
                cand[s] = Rule(next_aprio, "ALLOW", Box5D(sl, su, dl, du, 0, PORT_MAX, 3260, 3440, PROTO_BOTH))
                next_aprio += 10
            elif op == "decommission_allow" and len(allow_slots) > 8:
                # Prefer deleting an older ALLOW to trigger real stale-lock accumulation
                s = rng.choice(allow_slots)
                cand[s] = DUMMY_RULE
            elif op == "add_harmless_allow" and free_slots:
                s = rng.choice(free_slots)
                dl, du = rng.choice(subnets)
                cand[s] = Rule(next_aprio, "ALLOW", Box5D(0, IPV4_MAX, dl, du, 0, PORT_MAX, 443, 443, PROTO_TCP))
                next_aprio += 10
            elif op == "batch_2_3" and len(free_slots) >= 3:
                for s in rng.sample(free_slots, rng.choice([2, 3])):
                    dl, du = rng.choice(subnets)
                    sl, su = rng.choice(src_blocks)
                    cand[s] = Rule(next_aprio, "ALLOW", Box5D(sl, su, dl, du, 0, PORT_MAX, 3280, 3420, PROTO_BOTH))
                    next_aprio += 10
            elif op == "accidental_unsafe" and free_slots:
                s = rng.choice(free_slots)
                dl, du = rng.choice(subnets)
                sl, su = rng.choice(src_blocks)
                cand[s] = Rule(1, "ALLOW", Box5D(sl, su, dl, du, 0, PORT_MAX, 3300, 3399, PROTO_TCP))

        stream.append((op, cand))
        if exact_safe_box_subtract(cand, policy)[0]:
            cur = cand
    return stream


def compute_active_needed_locks(rules: Sequence[Rule], policy: Policy, b: int, strategy: StrategyType) -> int:
    fresh = [0] * len(rules)
    for i, r in enumerate(rules):
        if r.action != "ALLOW" or r.box.is_empty():
            continue
        for fq in policy.forbidden_boxes:
            risk = fq.intersect(r.box)
            if risk.is_empty():
                continue
            st, cert, _ = find_cover_cert(risk, i, r.prio, rules, fresh, b=b, strategy=strategy, node_budget=1500)
            if st == "CERTIFIED" and cert is not None:
                for j in cert.cited_slots():
                    fresh[j] = 1
    return sum(fresh)


def run_churn_level(deny_churn_prob: float, n_tier: int = 256, num_rounds: int = 180, num_seeds: int = 3) -> Dict[str, object]:
    policy, subnets = make_16subnet_policy()
    tree_depth = n_tier.bit_length() - 1
    tier = CircuitTier(f"stress_N{n_tier}_b2_k4", b=2, K_cov=192, k_max=4)

    modes = [
        ("always_full", "lock_reuse_first", None),
        ("greedy_first", "greedy_first", None),
        ("lock_reuse_first", "lock_reuse_first", None),
        ("lock_reuse_compact60", "lock_reuse_first", 60),
    ]

    agg: Dict[str, Dict[str, object]] = {}
    for mname, _, _ in modes:
        agg[mname] = {
            "safe_commits": 0,
            "unsafe_rejected": 0,
            "fast_deltas": 0,
            "unplanned_fallbacks": 0,
            "periodic_compactions": 0,
            "fallback_causes": Counter(),
            "delta_risky_commits": 0,
            "delta_multi_deny_certs": 0,
            "total_r1cs": 0,
            "lock_hist": defaultdict(list),
            "stale_hist": defaultdict(list),
            "false_accepts": 0,
        }

    for s_idx in range(num_seeds):
        seed = 800 + int(deny_churn_prob * 1000) + s_idx * 31
        rng = random.Random(seed)
        init_rules = build_granular_baseline(rng, policy, subnets, n_tier=n_tier)
        assert exact_safe_box_subtract(init_rules, policy)[0]
        stream = generate_granular_stream(init_rules, policy, subnets, num_rounds, deny_churn_prob, seed + 1)

        for mname, strategy, compact_every in modes:
            rec = agg[mname]
            cp = ControlPlane(f"cp-4c-{mname}-{s_idx}".encode(), rng_seed=seed + 2)
            prover = AuditProver(rng_seed=seed + 3)
            verifier = AuditVerifier(cp, f"scope-4c-{mname}", N_tier=n_tier, mode_policy="STRICT_CONTIGUOUS")

            rules = list(init_rules)
            ver = 0
            cfg_tree, snap = cp.commit_snapshot(f"scope-4c-{mname}", ver, 1000, rules)
            st0, pf0, aux_tree, locks, _ = prover.prove_full(rules, cfg_tree, snap, policy, tier, strategy=strategy)
            assert st0 == "CERTIFIED" and pf0 is not None and aux_tree is not None and locks is not None
            assert verifier.verify_full(pf0, policy)[0]
            rec["lock_hist"][0].append(sum(locks))
            ml0 = compute_active_needed_locks(rules, policy, tier.b, strategy)
            rec["stale_hist"][0].append(max(0.0, (sum(locks) - ml0) / sum(locks)) if sum(locks) else 0.0)

            for r_idx, (_, cand_rules) in enumerate(stream, start=1):
                oracle_safe, _ = exact_safe_box_subtract(cand_rules, policy)
                ver_next = ver + 1
                cand_cfg, cand_snap = cp.commit_snapshot(
                    f"scope-4c-{mname}", ver_next, 1000 + ver_next * 10, cand_rules, cfg_tree
                )

                if mname == "always_full":
                    fst, fpf, f_aux, f_locks, _ = prover.prove_full(cand_rules, cand_cfg, cand_snap, policy, tier, strategy=strategy)
                    if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                        ok, _, vcost = verifier.verify_full(fpf, policy)
                        assert ok
                        if not oracle_safe:
                            rec["false_accepts"] += 1
                        rec["safe_commits"] += 1
                        rec["unplanned_fallbacks"] += 1
                        rec["total_r1cs"] += estimate_r1cs_constraints(vcost, tree_depth)
                        rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, f_aux, f_locks, ver_next
                    else:
                        assert not oracle_safe
                        rec["unsafe_rejected"] += 1
                else:
                    force_compact = (compact_every is not None) and (r_idx % compact_every == 0)
                    dst = "PERIODIC_COMPACTION"
                    dpf = d_aux = d_locks = None
                    dstats = {}
                    if not force_compact:
                        dst, dpf, d_aux, d_locks, dstats = prover.prove_delta(
                            rules, cfg_tree, locks, aux_tree, cand_rules, cand_cfg, cand_snap, policy, tier, strategy=strategy
                        )
                    if dst == "CERTIFIED" and dpf is not None and d_aux is not None and d_locks is not None:
                        ok, _, vcost = verifier.verify_delta(dpf, policy)
                        assert ok
                        if not oracle_safe:
                            rec["false_accepts"] += 1
                        rec["safe_commits"] += 1
                        rec["fast_deltas"] += 1
                        if dstats["risky_instances_checked"] > 0:
                            rec["delta_risky_commits"] += 1
                        rec["delta_multi_deny_certs"] += dstats["multi_deny_certs"]
                        rec["total_r1cs"] += estimate_r1cs_constraints(vcost, tree_depth)
                        rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, d_aux, d_locks, ver_next
                    else:
                        fst, fpf, f_aux, f_locks, _ = prover.prove_full(cand_rules, cand_cfg, cand_snap, policy, tier, strategy=strategy)
                        if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                            ok, _, vcost = verifier.verify_full(fpf, policy)
                            assert ok
                            if not oracle_safe:
                                rec["false_accepts"] += 1
                            rec["safe_commits"] += 1
                            if force_compact:
                                rec["periodic_compactions"] += 1
                            else:
                                rec["unplanned_fallbacks"] += 1
                                rec["fallback_causes"][dst] += 1
                            rec["total_r1cs"] += estimate_r1cs_constraints(vcost, tree_depth)
                            rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, f_aux, f_locks, ver_next
                        else:
                            assert not oracle_safe, f"Safe commit failed fallback FULL: {fst}"
                            rec["unsafe_rejected"] += 1

                if r_idx in (60, 120, 180):
                    rec["lock_hist"][r_idx].append(sum(locks))
                    ml = compute_active_needed_locks(rules, policy, tier.b, strategy)
                    rec["stale_hist"][r_idx].append(max(0.0, (sum(locks) - ml) / sum(locks)) if sum(locks) else 0.0)

    base_r1cs = agg["always_full"]["total_r1cs"]
    out: Dict[str, Dict[str, object]] = {}
    for mname, _, _ in modes:
        rec = agg[mname]
        assert rec["false_accepts"] == 0
        sn = rec["safe_commits"]
        q_unp = rec["unplanned_fallbacks"] / sn if sn else 0.0
        q_tot = (rec["unplanned_fallbacks"] + rec["periodic_compactions"]) / sn if sn else 0.0
        red = base_r1cs / rec["total_r1cs"] if rec["total_r1cs"] else 0.0
        out[mname] = {
            "safe_commits": sn,
            "unsafe_rejected": rec["unsafe_rejected"],
            "false_accepts": 0,
            "fast_deltas": rec["fast_deltas"],
            "q_unplanned": round(q_unp, 4),
            "q_total": round(q_tot, 4),
            "fallback_causes": dict(rec["fallback_causes"]),
            "delta_risky_commits": rec["delta_risky_commits"],
            "delta_multi_deny_certs": rec["delta_multi_deny_certs"],
            "r1cs_reduction_vs_full": round(red, 2),
            "locks_by_round": {str(k): round(sum(v) / len(v), 1) for k, v in sorted(rec["lock_hist"].items())},
            "stale_ratio_by_round": {str(k): round(sum(v) / len(v), 4) for k, v in sorted(rec["stale_hist"].items())},
        }
    return {"deny_churn_prob": deny_churn_prob, "N_tier": n_tier, "modes": out}


def main() -> None:
    t0 = time.perf_counter()
    print("=" * 78)
    print("Suite 4C: 16-Subnet Granular-DENY High-Churn Stress Sweep (NO catch-all DENY)")
    print("=" * 78)
    results = {}
    for churn in [0.05, 0.15, 0.30]:
        print(f"\n--- DENY churn probability = {churn*100:.0f}% (N_tier=256, 180 rounds x 3 seeds) ---")
        res = run_churn_level(deny_churn_prob=churn, n_tier=256, num_rounds=180, num_seeds=3)
        results[f"churn_{int(churn*100)}pct"] = res
        for mname, mv in res["modes"].items():
            print(
                f"  [{mname:21s}] q_unp={mv['q_unplanned']*100:5.1f}%, q_tot={mv['q_total']*100:5.1f}%, "
                f"R1CS_red={mv['r1cs_reduction_vs_full']:5.2f}x, multi_deny_deltas={mv['delta_multi_deny_certs']:3d}, "
                f"locks={mv['locks_by_round']}, stale={mv['stale_ratio_by_round']}"
            )
            if mv["fallback_causes"]:
                print(f"      causes={mv['fallback_causes']}")

    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "checkpoint2_stress_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"runtime_sec": round(time.perf_counter() - t0, 2), "stress_sweep": results}, f, indent=2)
    print(f"\nStress report saved to: {out_path} ({time.perf_counter() - t0:.2f} s)")


if __name__ == "__main__":
    main()
