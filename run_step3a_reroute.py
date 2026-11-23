"""Step 3A: Close Checkpoint 2 loose ends before Circom compilation (Spec v2.1 / Checkpoint 3 prep).

Delivers:
  1. C10 test: Applied unsafe snapshot recovery (v0 safe -> v1 unsafe applied & rejected -> v2 safe)
     plus Light Condition-B attack test (unlocked risky ALLOW promoted from prio 20 -> 5 rejected by Light).
  2. Exact per-round stale-lock tracking (computed strictly from the maintained active_certs set,
     recorded BEFORE and AFTER every FULL compaction).
  3. Routing comparison on identical saved policy-agnostic traces:
     n_Light, n_Cert, n_Full, n_RecoveryFull, n_RejectedUnsafe for Cert(k_max=2) vs Cert(k_max=4)
     under BOTH workflows (Pre-Deployment Admission vs Applied-Snapshot Gap Recovery).
  4. Exports canonical policy-agnostic traces (trace_N64_Q2.json, trace_N256_Q2.json)
     for Step 3B real Circom Groth16 3-way trace ablation (Always FULL vs Light+FULL vs Light+Cert+FULL).
"""

from __future__ import annotations

from collections import Counter
import json
import os
import random
from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple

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
)
from run_checkpoint2 import pad_rules
from run_suite4c_stress import build_granular_baseline, generate_granular_stream, make_16subnet_policy
from state_machine import (
    AuditProver,
    AuditVerifier,
    ControlPlane,
    DeltaLightProof,
    DeltaSlotEdit,
)


def run_c10_and_light_security_tests() -> Dict[str, object]:
    """Test C10 (v0 safe -> v1 unsafe applied -> v2 safe recovery) and Light Condition-B bypass attempt."""
    pol = Policy("c10_pol", (Box5D(10, 50, 10, 50, 0, 10, 22, 22, PROTO_BOTH),))
    tier_full = CircuitTier("FULL_b2", b=2, K_cov=16, k_max=4)
    tier_light = CircuitTier("LIGHT_k4", b=0, K_cov=0, k_max=4)
    tier_cert = CircuitTier("CERT_b2_k2", b=2, K_cov=16, k_max=2)

    cp = ControlPlane(b"cp-c10", rng_seed=101)
    prover = AuditProver(rng_seed=102)
    v_strict = AuditVerifier(cp, "scope-c10", N_tier=16, mode_policy="STRICT_CONTIGUOUS")
    v_gap = AuditVerifier(cp, "scope-c10", N_tier=16, mode_policy="GAP_TOLERANT")

    # v0: DENY at prio 10 (slot 0), ALLOW at prio 20 (slot 1, unlocked!)
    r0 = pad_rules([
        Rule(10, "DENY", Box5D(10, 50, 10, 50, 0, 10, 22, 22, PROTO_BOTH)),
        Rule(20, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 22, 22, PROTO_BOTH)),
    ], 16)
    cfg0, snap0 = cp.commit_snapshot("scope-c10", 0, 1000, r0)
    st0, pf0, aux0, locks0, _ = prover.prove_full(r0, cfg0, snap0, pol, tier_full)
    assert st0 == "CERTIFIED" and locks0 == [1] + [0] * 15
    assert v_strict.verify_full(pf0, pol)[0]
    assert v_gap.verify_full(pf0, pol)[0]

    # Test Light Condition-B attack: promote UNLOCKED risky ALLOW (slot 1) from prio 20 -> prio 5!
    r_v1_unsafe = list(r0)
    r_v1_unsafe[1] = Rule(5, "ALLOW", r0[1].box)
    assert not exact_safe_box_subtract(r_v1_unsafe, pol)[0]
    cfg1, snap1 = cp.commit_snapshot("scope-c10", 1, 1010, r_v1_unsafe, cfg0)
    st_l1, pf_l1, _ = prover.prove_delta_light(r0, cfg0, locks0, aux0, r_v1_unsafe, cfg1, snap1, pol, tier_light)
    assert st_l1 == "REQUIRES_CERT_RISKY_ALLOW" and pf_l1 is None

    # Malicious prover forges a DeltaLightProof claiming slot 1 has old_lock=0 so it's fine!
    forged_light = DeltaLightProof(
        snapshot=snap1,
        prev_cfg_root=cfg0.root,
        prev_aux_root=aux0.root,
        tier=tier_light,
        slot_edits=[
            DeltaSlotEdit(
                slot=1,
                old_rule=r0[1],
                old_cfg_salt=cfg0.salts[1],
                new_rule=r_v1_unsafe[1],
                new_cfg_salt=cfg1.salts[1],
                cfg_siblings=cfg0.get_proof(1),
                old_lock=0,  # Truly 0, yet Condition B MUST REJECT!
                old_aux_salt=aux0.salts[1],
                old_aux_siblings=aux0.get_proof(1),
            )
        ],
    )
    ok_fl, msg_fl, _ = v_strict.verify_delta_light(forged_light, pol)
    assert not ok_fl and msg_fl == "LIGHT_FORBIDS_RISKY_ALLOW"
    ok_flg, msg_flg, _ = v_gap.verify_delta_light(forged_light, pol)
    assert not ok_flg and msg_flg == "LIGHT_FORBIDS_RISKY_ALLOW"
    # Verify Cert also rejects unsafe v1
    st_c1, _, _, _, _ = prover.prove_delta(r0, cfg0, locks0, aux0, r_v1_unsafe, cfg1, snap1, pol, tier_cert)
    assert st_c1 == "PROVEN_NO_CERT_AT_DEPTH_B"

    # Now v1 was APPLIED and REJECTED (anchor remains at v0!).
    # v2 restores safety (slot 1 back to prio 25, plus harmless ALLOW at slot 2).
    r_v2_safe = list(r0)
    r_v2_safe[1] = Rule(25, "ALLOW", r0[1].box)
    assert exact_safe_box_subtract(r_v2_safe, pol)[0]
    cfg2, snap2 = cp.commit_snapshot("scope-c10", 2, 1020, r_v2_safe, cfg0)

    # Attempt to attach v2 directly to v0 as DELTA-Cert -> MUST FAIL in BOTH strict and gap-tolerant!
    st_d2, pf_d2, _, _, _ = prover.prove_delta(r0, cfg0, locks0, aux0, r_v2_safe, cfg2, snap2, pol, tier_cert)
    assert st_d2 == "CERTIFIED" and pf_d2 is not None
    ok_ds, msg_ds, _ = v_strict.verify_delta(pf_d2, pol)
    ok_dg, msg_dg, _ = v_gap.verify_delta(pf_d2, pol)
    assert not ok_ds and msg_ds == "DELTA_REQUIRES_CONTIGUOUS_VERSION"
    assert not ok_dg and msg_dg == "DELTA_REQUIRES_CONTIGUOUS_VERSION"

    # Now submit FULL(v2): STRICT rejects version gap; GAP_TOLERANT recovers current_safe & resets contiguous_since=2!
    st_f2, pf_f2, _, _, _ = prover.prove_full(r_v2_safe, cfg2, snap2, pol, tier_full)
    assert st_f2 == "CERTIFIED" and pf_f2 is not None
    ok_fs, msg_fs, _ = v_strict.verify_full(pf_f2, pol)
    ok_fg, msg_fg, _ = v_gap.verify_full(pf_f2, pol)
    assert not ok_fs and msg_fs == "VERSION_GAP_REJECTED_STRICT"
    assert ok_fg and v_gap.state.current_safe and v_gap.state.contiguous_since == 2 and v_gap.state.gaps == [(0, 2)]

    return {
        "passed": True,
        "forged_light_unlocked_risky_allow_rejection": msg_fl,
        "v2_as_delta_strict_rejection": msg_ds,
        "v2_as_delta_gap_tolerant_rejection": msg_dg,
        "v2_as_full_strict_rejection": msg_fs,
        "v2_as_full_gap_tolerant_recovery": {
            "accepted": ok_fg,
            "current_safe": v_gap.state.current_safe,
            "contiguous_since": v_gap.state.contiguous_since,
            "gaps": v_gap.state.gaps,
        },
    }


def replay_trace_with_routing(
    init_rules: Sequence[Rule],
    stream: Sequence[Tuple[str, List[Rule]]],
    policy: Policy,
    workflow: Literal["PRE_DEPLOY_ADMISSION", "APPLIED_SNAPSHOT_RECOVERY"],
    arch_mode: Literal["ALWAYS_FULL", "LIGHT_FULL", "LIGHT_CERT_FULL"],
    cert_k_max: int = 2,
    light_k_max: int = 4,
    b: int = 2,
    K_cov: int = 192,
    compact_every: Optional[int] = None,
    seed: int = 900,
) -> Dict[str, object]:
    """Replay a fixed policy-agnostic stream under exact Light/Cert/FULL routing with:
      - strict per-round active_certs stale-lock tracking (before & after compaction),
      - explicit per-round audit log matching GPT's schema,
      - exact separation of denominators and recovery events.
    """
    n_tier = len(init_rules)
    tier_full = CircuitTier(f"FULL_N{n_tier}_b{b}_K{K_cov}", b=b, K_cov=K_cov, k_max=0)
    tier_light = CircuitTier(f"LIGHT_N{n_tier}_k{light_k_max}", b=0, K_cov=0, k_max=light_k_max)
    tier_cert = CircuitTier(f"CERT_N{n_tier}_b{b}_k{cert_k_max}", b=b, K_cov=K_cov, k_max=cert_k_max)

    cp = ControlPlane(f"cp-3a-{seed}".encode(), rng_seed=seed)
    prover = AuditProver(rng_seed=seed + 1)
    v_mode = "STRICT_CONTIGUOUS" if workflow == "PRE_DEPLOY_ADMISSION" else "GAP_TOLERANT"
    verifier = AuditVerifier(cp, "scope-3a", N_tier=n_tier, mode_policy=v_mode)

    # Maintained active certificates: (allow_slot, q) -> set[deny_slot]
    active_certs: Dict[Tuple[int, int], Set[int]] = {}

    def calc_true_stale(locks_vec: Sequence[int]) -> Tuple[int, int, float]:
        referenced: Set[int] = set()
        for cited_set in active_certs.values():
            referenced.update(cited_set)
        total_l = sum(locks_vec)
        stale_l = sum(1 for j, p in enumerate(locks_vec) if p == 1 and j not in referenced)
        ratio = (stale_l / total_l) if total_l > 0 else 0.0
        return (total_l, stale_l, ratio)

    # Round 0 baseline
    rules = list(init_rules)
    ver_counter = 0
    cfg_tree, snap0 = cp.commit_snapshot("scope-3a", ver_counter, 1000, rules)
    st0, pf0, aux_tree, locks, _ = prover.prove_full(rules, cfg_tree, snap0, policy, tier_full, strategy="lock_reuse_first")
    assert st0 == "CERTIFIED" and pf0 is not None and aux_tree is not None and locks is not None
    assert verifier.verify_full(pf0, policy)[0]
    active_certs = {key: cert.cited_slots() for key, (cert, _, _) in pf0.risk_certs.items()}

    counts = Counter()
    full_reasons = Counter()
    peak_stale_ratio_pre_compact = 0.0
    peak_stale_count_pre_compact = 0
    peak_stale_ratio_post_compact = 0.0
    round_logs: List[Dict[str, object]] = []
    safe_anchor_rules = list(rules)
    safe_anchor_cfg = cfg_tree
    safe_anchor_aux = aux_tree
    safe_anchor_locks = list(locks)

    for prop_id, (op_name, cand_rules) in enumerate(stream, start=1):
        oracle_safe, _ = exact_safe_box_subtract(cand_rules, policy)
        old_anchor_ver = verifier.state.last_ver
        assert old_anchor_ver is not None

        if workflow == "PRE_DEPLOY_ADMISSION":
            observed_ver = old_anchor_ver + 1
            cand_kind = "proposed"
            # Propose against last safe anchor
            cand_cfg, cand_snap = cp.commit_snapshot("scope-3a", observed_ver, 1000 + prop_id * 10, cand_rules, safe_anchor_cfg)
        else:
            # APPLIED_SNAPSHOT_RECOVERY: every event is an applied snapshot with strictly incrementing version!
            ver_counter += 1
            observed_ver = ver_counter
            cand_kind = "applied_snapshot"
            cand_cfg, cand_snap = cp.commit_snapshot("scope-3a", observed_ver, 1000 + prop_id * 10, cand_rules, safe_anchor_cfg)

        # Record pre-step stale ratio
        tot_pre, st_pre, rat_pre = calc_true_stale(safe_anchor_locks)
        if rat_pre > peak_stale_ratio_pre_compact:
            peak_stale_ratio_pre_compact = rat_pre
        if st_pre > peak_stale_count_pre_compact:
            peak_stale_count_pre_compact = st_pre

        needs_gap_recovery = (observed_ver != old_anchor_ver + 1)
        force_compact = (compact_every is not None) and (prop_id % compact_every == 0)

        decision = "REJECT"
        proof_mode = "NONE"
        recovery_reason = "NONE"

        if arch_mode == "ALWAYS_FULL" or needs_gap_recovery or force_compact:
            if needs_gap_recovery:
                recovery_reason = "GAP_RECOVERY_AFTER_UNSAFE"
            elif force_compact:
                recovery_reason = "PERIODIC_COMPACTION"
            else:
                recovery_reason = "ALWAYS_FULL_BASELINE"

            fst, fpf, f_aux, f_locks, _ = prover.prove_full(cand_rules, cand_cfg, cand_snap, policy, tier_full, strategy="lock_reuse_first")
            if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                ok_f, _, _ = verifier.verify_full(fpf, policy)
                assert ok_f
                assert oracle_safe, "Soundness violation!"
                decision = "ACCEPT"
                proof_mode = "FULL"
                counts["n_Full"] += 1
                full_reasons[recovery_reason] += 1
                safe_anchor_rules, safe_anchor_cfg, safe_anchor_aux, safe_anchor_locks = cand_rules, cand_cfg, f_aux, f_locks
                active_certs = {key: cert.cited_slots() for key, (cert, _, _) in fpf.risk_certs.items()}
            else:
                assert not oracle_safe, f"Safe config failed FULL: {fst}"
                counts["n_RejectedUnsafe"] += 1
                recovery_reason = f"UNSAFE_REJECTED:{fst}"
        else:
            # Try Light first
            lst, lpf, _ = prover.prove_delta_light(
                safe_anchor_rules, safe_anchor_cfg, safe_anchor_locks, safe_anchor_aux,
                cand_rules, cand_cfg, cand_snap, policy, tier_light
            )
            if lst == "CERTIFIED" and lpf is not None:
                ok_l, _, _ = verifier.verify_delta_light(lpf, policy)
                assert ok_l and oracle_safe
                decision = "ACCEPT"
                proof_mode = "LIGHT"
                counts["n_Light"] += 1
                # Update maintained active_certs for any deleted/edited ALLOW slots
                for ed in lpf.slot_edits:
                    for q in range(len(policy.forbidden_boxes)):
                        active_certs.pop((ed.slot, q), None)
                safe_anchor_rules, safe_anchor_cfg = cand_rules, cand_cfg
            elif arch_mode == "LIGHT_CERT_FULL" and lst in ("REQUIRES_CERT_RISKY_ALLOW",):
                # Try Cert
                cst, cpf, c_aux, c_locks, _ = prover.prove_delta(
                    safe_anchor_rules, safe_anchor_cfg, safe_anchor_locks, safe_anchor_aux,
                    cand_rules, cand_cfg, cand_snap, policy, tier_cert, strategy="lock_reuse_first"
                )
                if cst == "CERTIFIED" and cpf is not None and c_aux is not None and c_locks is not None:
                    ok_c, _, _ = verifier.verify_delta(cpf, policy)
                    assert ok_c and oracle_safe
                    decision = "ACCEPT"
                    proof_mode = "CERT"
                    counts["n_Cert"] += 1
                    for ed in cpf.slot_edits:
                        for q in range(len(policy.forbidden_boxes)):
                            active_certs.pop((ed.slot, q), None)
                    for key, (cert, _, _) in cpf.risk_certs.items():
                        active_certs[key] = cert.cited_slots()
                    safe_anchor_rules, safe_anchor_cfg, safe_anchor_aux, safe_anchor_locks = cand_rules, cand_cfg, c_aux, c_locks
                else:
                    # Fallback to FULL
                    recovery_reason = f"CERT_FALLBACK:{cst}"
                    fst, fpf, f_aux, f_locks, _ = prover.prove_full(cand_rules, cand_cfg, cand_snap, policy, tier_full, strategy="lock_reuse_first")
                    if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                        ok_f, _, _ = verifier.verify_full(fpf, policy)
                        assert ok_f and oracle_safe
                        decision = "ACCEPT"
                        proof_mode = "FULL"
                        counts["n_Full"] += 1
                        full_reasons[recovery_reason] += 1
                        safe_anchor_rules, safe_anchor_cfg, safe_anchor_aux, safe_anchor_locks = cand_rules, cand_cfg, f_aux, f_locks
                        active_certs = {key: cert.cited_slots() for key, (cert, _, _) in fpf.risk_certs.items()}
                    else:
                        assert not oracle_safe
                        counts["n_RejectedUnsafe"] += 1
                        recovery_reason = f"UNSAFE_REJECTED:{fst}"
            else:
                # Light rejected (either LIGHT_FULL mode on risky ALLOW, or locked DENY / k > k_max) -> Fallback FULL
                recovery_reason = f"LIGHT_FALLBACK:{lst}"
                fst, fpf, f_aux, f_locks, _ = prover.prove_full(cand_rules, cand_cfg, cand_snap, policy, tier_full, strategy="lock_reuse_first")
                if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                    ok_f, _, _ = verifier.verify_full(fpf, policy)
                    assert ok_f and oracle_safe
                    decision = "ACCEPT"
                    proof_mode = "FULL"
                    counts["n_Full"] += 1
                    full_reasons[recovery_reason] += 1
                    safe_anchor_rules, safe_anchor_cfg, safe_anchor_aux, safe_anchor_locks = cand_rules, cand_cfg, f_aux, f_locks
                    active_certs = {key: cert.cited_slots() for key, (cert, _, _) in fpf.risk_certs.items()}
                else:
                    assert not oracle_safe
                    counts["n_RejectedUnsafe"] += 1
                    recovery_reason = f"UNSAFE_REJECTED:{fst}"

        tot_post, st_post, rat_post = calc_true_stale(safe_anchor_locks)
        if rat_post > peak_stale_ratio_post_compact:
            peak_stale_ratio_post_compact = rat_post

        round_logs.append({
            "proposal_id": prop_id,
            "op_name": op_name,
            "candidate_kind": cand_kind,
            "observed_version": observed_ver,
            "old_safe_anchor_version": old_anchor_ver,
            "decision": decision,
            "proof_mode": proof_mode,
            "new_safe_anchor_version": verifier.state.last_ver,
            "contiguous_since": verifier.state.contiguous_since,
            "recovery_reason": recovery_reason,
            "locks_total": tot_post,
            "stale_locks": st_post,
            "stale_ratio": round(rat_post, 4),
        })

    n_safe = counts["n_Light"] + counts["n_Cert"] + counts["n_Full"]
    n_total = n_safe + counts["n_RejectedUnsafe"]
    return {
        "workflow": workflow,
        "arch_mode": arch_mode,
        "cert_k_max": cert_k_max,
        "compact_every": compact_every,
        "total_events_denominator": n_total,
        "safe_events_denominator": n_safe,
        "counts": dict(counts),
        "full_reasons": dict(full_reasons),
        "q_over_safe": round(counts["n_Full"] / n_safe, 4) if n_safe else 0.0,
        "q_over_all": round(counts["n_Full"] / n_total, 4) if n_total else 0.0,
        "true_peak_stale_ratio_pre_step": round(peak_stale_ratio_pre_compact, 4),
        "true_peak_stale_count_pre_step": peak_stale_count_pre_compact,
        "true_peak_stale_ratio_post_step": round(peak_stale_ratio_post_compact, 4),
        "gaps_recorded": len(verifier.state.gaps),
        "sample_logs_first5": round_logs[:5],
    }


def serialize_rule(r: Rule) -> Dict[str, object]:
    return {
        "prio": r.prio,
        "action": r.action,
        "box": [
            r.box.src_l, r.box.src_u, r.box.dst_l, r.box.dst_u,
            r.box.sp_l, r.box.sp_u, r.box.dp_l, r.box.dp_u, r.box.proto_mask,
        ],
    }


def export_circom_trace(
    out_path: str,
    n_tier: int,
    num_rounds: int,
    deny_churn_prob: float,
    seed: int,
) -> Dict[str, object]:
    """Export a canonical policy-agnostic trace (N=64 or N=256, Q=2) with rich multi-DENY shadowing
    so Step 3B real Circom Groth16 circuits replay the exact same trace across Always FULL,
    Light+FULL, and Light+Cert+FULL!"""
    rng = random.Random(seed)
    if n_tier == 64:
        # 4 internal /24 subnets (10.20.0.0/22), Q=2 external source blocks, NO catch-all DENY!
        dst_all_l, dst_all_u = cidr_to_range("10.20.0.0/22")
        subnets = [cidr_to_range(f"10.20.{s}.0/24") for s in range(4)]
        src_blocks = [cidr_to_range("198.51.0.0/16"), cidr_to_range("203.0.0.0/16")]
        policy = Policy(
            "multi_subnet_4zones_Q2",
            tuple(Box5D(sl, su, dst_all_l, dst_all_u, 0, PORT_MAX, 3300, 3399, PROTO_BOTH) for sl, su in src_blocks),
        )
        rules: List[Rule] = []
        prio = 100
        for s_idx, (dl, du) in enumerate(subnets):
            for sb_idx, (sl, su) in enumerate(src_blocks):
                bb = Box5D(sl, su, dl, du, 0, PORT_MAX, 3300, 3399, PROTO_BOTH)
                if (s_idx + sb_idx) % 3 == 0:
                    rules.append(Rule(prio, "DENY", bb.with_proto(PROTO_TCP))); prio += 5
                    rules.append(Rule(prio, "DENY", bb.with_proto(PROTO_UDP))); prio += 5
                elif (s_idx + sb_idx) % 3 == 1:
                    rules.append(Rule(prio, "DENY", bb.with_axis(3, 3300, 3349))); prio += 5
                    rules.append(Rule(prio, "DENY", bb.with_axis(3, 3350, 3399))); prio += 5
                else:
                    rules.append(Rule(prio, "DENY", bb)); prio += 5
                    rules.append(Rule(prio, "DENY", bb.with_axis(3, 3290, 3410))); prio += 5
        aprio = 2000
        for s_idx in range(2):
            dl, du = subnets[s_idx]
            for sl, su in src_blocks:
                rules.append(Rule(aprio, "ALLOW", Box5D(sl, su, dl, du, 0, PORT_MAX, 3250, 3450, PROTO_BOTH)))
                aprio += 10
        for s_idx in range(4):
            dl, du = subnets[s_idx]
            rules.append(Rule(aprio, "ALLOW", Box5D(0, IPV4_MAX, dl, du, 0, PORT_MAX, 443, 443, PROTO_TCP)))
            aprio += 10
        init_rules = pad_rules(rules, 64)
    else:
        policy, subnets = make_16subnet_policy()
        init_rules = build_granular_baseline(rng, policy, subnets, n_tier=n_tier)

    assert exact_safe_box_subtract(init_rules, policy)[0]
    stream = generate_granular_stream(init_rules, policy, subnets, num_rounds=num_rounds, deny_churn_prob=deny_churn_prob, seed=seed + 1)

    # Keep only safe transitions for clean 3-way trace replay (and record unsafe count separately)
    safe_steps = []
    unsafe_count = 0
    for idx, (op_name, cand_rules) in enumerate(stream, start=1):
        if exact_safe_box_subtract(cand_rules, policy)[0]:
            safe_steps.append({
                "step": len(safe_steps) + 1,
                "orig_round": idx,
                "op_name": op_name,
                "rules": [serialize_rule(r) for r in cand_rules],
            })
        else:
            unsafe_count += 1

    payload = {
        "N_tier": n_tier,
        "Q": len(policy.forbidden_boxes),
        "policy_name": policy.name,
        "forbidden_boxes": [
            [b.src_l, b.src_u, b.dst_l, b.dst_u, b.sp_l, b.sp_u, b.dp_l, b.dp_u, b.proto_mask]
            for b in policy.forbidden_boxes
        ],
        "deny_churn_prob": deny_churn_prob,
        "unsafe_proposals_blocked_pre_deploy": unsafe_count,
        "init_rules": [serialize_rule(r) for r in init_rules],
        "steps": safe_steps,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return {
        "path": out_path,
        "N_tier": n_tier,
        "Q": len(policy.forbidden_boxes),
        "safe_steps": len(safe_steps),
        "unsafe_blocked": unsafe_count,
    }


def main() -> None:
    print("=" * 78)
    print("Step 3A: Closing Checkpoint 2 Loose Ends + Light/Cert(k=2 vs k=4) Rerouting")
    print("=" * 78)

    print("\n[1] Running C10 (applied unsafe recovery) + Light Condition-B security test...")
    c10 = run_c10_and_light_security_tests()
    print(f"  PASS C10 & Light Condition-B: {c10}")

    print("\n[2] Re-routing identical 16-subnet trace (N=256, 180 rounds, 15% DENY churn)...")
    policy, subnets = make_16subnet_policy()
    init_rules = build_granular_baseline(random.Random(915), policy, subnets, n_tier=256)
    stream = generate_granular_stream(init_rules, policy, subnets, num_rounds=180, deny_churn_prob=0.15, seed=916)

    routing_results = {}
    configs = [
        ("pre_deploy_LIGHT_FULL", "PRE_DEPLOY_ADMISSION", "LIGHT_FULL", 2, None),
        ("pre_deploy_LIGHT_CERT_k2", "PRE_DEPLOY_ADMISSION", "LIGHT_CERT_FULL", 2, None),
        ("pre_deploy_LIGHT_CERT_k4", "PRE_DEPLOY_ADMISSION", "LIGHT_CERT_FULL", 4, None),
        ("pre_deploy_LIGHT_CERT_k2_compact60", "PRE_DEPLOY_ADMISSION", "LIGHT_CERT_FULL", 2, 60),
        ("applied_snap_LIGHT_FULL", "APPLIED_SNAPSHOT_RECOVERY", "LIGHT_FULL", 2, None),
        ("applied_snap_LIGHT_CERT_k2", "APPLIED_SNAPSHOT_RECOVERY", "LIGHT_CERT_FULL", 2, None),
        ("applied_snap_LIGHT_CERT_k4", "APPLIED_SNAPSHOT_RECOVERY", "LIGHT_CERT_FULL", 4, None),
    ]
    for name, wf, am, ck, comp in configs:
        res = replay_trace_with_routing(init_rules, stream, policy, wf, am, cert_k_max=ck, compact_every=comp)
        routing_results[name] = res
        c = res["counts"]
        print(
            f"  [{name:34s}] Light={c.get('n_Light',0):3d}, Cert={c.get('n_Cert',0):3d}, "
            f"Full={c.get('n_Full',0):3d}, UnsfRej={c.get('n_RejectedUnsafe',0):2d} | "
            f"q_safe={res['q_over_safe']*100:5.1f}%, true_peak_stale={res['true_peak_stale_ratio_pre_step']*100:5.1f}% "
            f"(gaps={res['gaps_recorded']})"
        )
        if res["full_reasons"]:
            print(f"      full_reasons={res['full_reasons']}")

    print("\n[3] Exporting canonical policy-agnostic traces for Step 3B real Circom benchmarks...")
    base_dir = os.path.dirname(os.path.abspath(__file__))
    t64 = export_circom_trace(os.path.join(base_dir, "trace_N64_Q2.json"), n_tier=64, num_rounds=35, deny_churn_prob=0.15, seed=3001)
    t256 = export_circom_trace(os.path.join(base_dir, "trace_N256_Q2.json"), n_tier=256, num_rounds=35, deny_churn_prob=0.15, seed=3002)
    print(f"  Exported N=64 trace:  {t64}")
    print(f"  Exported N=256 trace: {t256}")

    out_path = os.path.join(base_dir, "step3a_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"c10_and_light_security": c10, "routing_comparison": routing_results, "exported_traces": [t64, t256]}, f, indent=2)
    print(f"\nSaved Step 3A report to: {out_path}")


if __name__ == "__main__":
    main()
