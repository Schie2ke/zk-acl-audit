"""Checkpoint 2 Verification & Feasibility Evaluation Suite (Spec v2.1).

Runs 4 independent suites:
  Suite 1: Independent exact oracle cross-check (500 random small-domain configs).
  Suite 2: 9 adversarial & boundary regression tests (C1-C9).
  Suite 3: Multi-round randomized adversarial fuzzing (250 chains x 20 rounds = 5,000 transitions).
  Suite 4: Shadowed-dependency feasibility benchmark (static coverage across b=0..3,
           plus 200-round operational change streams comparing greedy_first vs
           lock_reuse_first with/without periodic lock compaction).
"""

from __future__ import annotations

from collections import Counter, defaultdict
import copy
import json
import os
import random
import time
from typing import Dict, List, Optional, Sequence, Tuple

from certificate import CertStatus, StrategyType, find_cover_cert
from exact_oracle import exact_safe_box_subtract, exact_safe_exhaustive
from models import (
    Box5D,
    CircuitTier,
    DUMMY_RULE,
    EMPTY_BOX,
    IPV4_MAX,
    PORT_MAX,
    PROTO_BOTH,
    PROTO_TCP,
    PROTO_UDP,
    Policy,
    Rule,
    cidr_to_range,
    non_rfc1918_ipv4_intervals,
    rule_precedes,
)
from state_machine import AuditProver, AuditVerifier, ControlPlane, DeltaAuxUpdate


# ---------------------------------------------------------------------------
# Helpers for building realistic 5D policies and rules
# ---------------------------------------------------------------------------

def make_non_rfc1918_policy(
    dst_cidr: str = "10.10.0.0/16",
    dp_range: Tuple[int, int] = (3300, 3399),
    proto_mask: int = PROTO_BOTH,
    name: str = "non_rfc1918_to_sensitive_ports",
) -> Policy:
    dst_l, dst_u = cidr_to_range(dst_cidr)
    boxes = tuple(
        Box5D(sl, su, dst_l, dst_u, 0, PORT_MAX, dp_range[0], dp_range[1], proto_mask)
        for (sl, su) in non_rfc1918_ipv4_intervals()
    )
    return Policy(name=name, forbidden_boxes=boxes)


def pad_rules(rules: Sequence[Rule], n_tier: int) -> List[Rule]:
    if len(rules) > n_tier:
        raise ValueError(f"Too many rules ({len(rules)}) for N_tier={n_tier}")
    return list(rules) + [DUMMY_RULE] * (n_tier - len(rules))


def estimate_r1cs_constraints(
    verifier_cost: Dict[str, int],
    tree_depth: int,
) -> int:
    """Transparent analytical R1CS constraint estimate (for comparative Checkpoint 2 sizing ONLY;
    actual compiled Circom constraints will be measured in Checkpoint 3).
    Unit estimates (BN254 Poseidon + circomlib):
      - Full tree hashing: ~250 constraints/internal Poseidon + ~500/leaf hash -> ~750 per leaf slot
      - Single Merkle path opening/update of depth d: ~500 + 250*d constraints
      - 5D box intersection/scan check: ~180 constraints
      - Covering tree node/leaf geometric check: ~220 constraints
    """
    return (
        verifier_cost["full_leaf_hashes"] * 750
        + verifier_cost["merkle_path_checks"] * (500 + 250 * tree_depth)
        + verifier_cost["risk_boxes_scanned"] * 180
        + verifier_cost["tree_nodes_checked"] * 220
    )


# ---------------------------------------------------------------------------
# Suite 1: Independent exact oracle cross-check (small bounded domain)
# ---------------------------------------------------------------------------

def run_suite1_oracle_crosscheck(num_trials: int = 500, seed: int = 101) -> Dict[str, object]:
    rng = random.Random(seed)
    domain = Box5D(0, 7, 0, 7, 0, 1, 0, 3, PROTO_BOTH)
    # 2 forbidden boxes inside small domain
    policy = Policy(
        name="small_domain_policy",
        forbidden_boxes=(
            Box5D(0, 3, 4, 7, 0, 1, 2, 3, PROTO_BOTH),
            Box5D(5, 7, 0, 2, 0, 1, 0, 1, PROTO_TCP),
        ),
    )

    safe_cnt = 0
    unsafe_cnt = 0
    for trial in range(num_trials):
        k_rules = rng.randint(6, 14)
        rules: List[Rule] = []
        for _ in range(k_rules):
            sl = rng.randint(0, 7)
            su = rng.randint(sl, 7)
            dl = rng.randint(0, 7)
            du = rng.randint(dl, 7)
            spl = rng.randint(0, 1)
            spu = rng.randint(spl, 1)
            dpl = rng.randint(0, 3)
            dpu = rng.randint(dpl, 3)
            pm = rng.choice([PROTO_TCP, PROTO_UDP, PROTO_BOTH])
            act = rng.choice(["ALLOW", "DENY", "DENY"])  # bias slightly to get both safe & unsafe
            prio = rng.randint(1, 8) * 10  # intentional priority ties to test (prio, slot)
            rules.append(Rule(prio=prio, action=act, box=Box5D(sl, su, dl, du, spl, spu, dpl, dpu, pm)))
        rules = pad_rules(rules, 16)

        ok_ex, pkt_ex = exact_safe_exhaustive(rules, policy, domain)
        ok_sub, pkt_sub = exact_safe_box_subtract(rules, policy)
        assert ok_ex == ok_sub, (
            f"Oracle mismatch on trial {trial}: exhaustive=({ok_ex},{pkt_ex}) vs subtract=({ok_sub},{pkt_sub})"
        )
        if ok_sub:
            safe_cnt += 1
        else:
            unsafe_cnt += 1

    return {
        "trials": num_trials,
        "matches": num_trials,
        "safe_configs": safe_cnt,
        "unsafe_configs": unsafe_cnt,
        "passed": True,
    }


# ---------------------------------------------------------------------------
# Suite 2: 9 explicit adversarial & boundary regression tests (C1 - C9)
# ---------------------------------------------------------------------------

def run_suite2_regression_counterexamples() -> Dict[str, object]:
    results: Dict[str, Dict[str, object]] = {}
    full_box = Box5D(0, 100, 0, 100, 0, 10, 0, 10, PROTO_BOTH)
    pol_simple = Policy("simple_forbid", (Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH),))
    tier_b2 = CircuitTier("tier_b2_k4", b=2, K_cov=16, k_max=4)

    # --- C1: Two-round new-dependency + delete-DENY attack ---
    cp = ControlPlane(b"cp-secret-c1", rng_seed=1)
    prover = AuditProver(rng_seed=2)
    verifier = AuditVerifier(cp, "scope-c1", N_tier=16, mode_policy="STRICT_CONTIGUOUS")

    # Round 0: DENY D at prio 100 (slot 0), no ALLOW -> D unlocked (p=0)
    r0 = pad_rules([Rule(100, "DENY", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))], 16)
    cfg0, snap0 = cp.commit_snapshot("scope-c1", 0, 1000, r0)
    st0, p0, aux0, locks0, _ = prover.prove_full(r0, cfg0, snap0, pol_simple, tier_b2)
    assert st0 == "CERTIFIED" and locks0 is not None and locks0[0] == 0
    ok0, msg0, _ = verifier.verify_full(p0, pol_simple)
    assert ok0, msg0

    # Round 1: Add ALLOW A at prio 200 (slot 1) citing D -> DELTA accepts and MUST lock slot 0!
    r1 = list(r0)
    r1[1] = Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    cfg1, snap1 = cp.commit_snapshot("scope-c1", 1, 1010, r1, cfg0)
    st1, p1, aux1, locks1, _ = prover.prove_delta(r0, cfg0, locks0, aux0, r1, cfg1, snap1, pol_simple, tier_b2)
    assert st1 == "CERTIFIED" and locks1 is not None and locks1[0] == 1
    ok1, msg1, _ = verifier.verify_delta(p1, pol_simple)
    assert ok1, msg1

    # Round 2: Delete D (slot 0 -> DUMMY). Honest prover refuses fast path; malicious prover forgery fails!
    r2 = list(r1)
    r2[0] = DUMMY_RULE
    assert not exact_safe_box_subtract(r2, pol_simple)[0]
    cfg2, snap2 = cp.commit_snapshot("scope-c1", 2, 1020, r2, cfg1)
    st2, p2, _, _, _ = prover.prove_delta(r1, cfg1, locks1, aux1, r2, cfg2, snap2, pol_simple, tier_b2)
    assert st2 == "FALLBACK_DELETE_LOCKED_DENY" and p2 is None

    # Malicious prover forgery: lie that old_lock=0 using stale aux0 proof against R_aux_1!
    forged_edit = copy.deepcopy(p1.slot_edits[0])
    from state_machine import DeltaProof, DeltaSlotEdit
    mal_edit = DeltaSlotEdit(
        slot=0,
        old_rule=r1[0],
        old_cfg_salt=cfg1.salts[0],
        new_rule=r2[0],
        new_cfg_salt=cfg2.salts[0],
        cfg_siblings=cfg1.get_proof(0),
        old_lock=0,  # LIE! Real lock in aux1 is 1
        old_aux_salt=aux0.salts[0],
        old_aux_siblings=aux0.get_proof(0),
    )
    forged_p2 = DeltaProof(
        snapshot=snap2,
        prev_cfg_root=cfg1.root,
        prev_aux_root=aux1.root,
        new_aux_root=aux1.root,
        tier=tier_b2,
        slot_edits=[mal_edit],
        aux_updates=[],
        risk_certs={},
    )
    ok_mal2, msg_mal2, _ = verifier.verify_delta(forged_p2, pol_simple)
    assert not ok_mal2 and msg_mal2 == "INVALID_OLD_AUX_PROOF"
    results["C1_two_round_new_dep_delete_deny"] = {
        "passed": True,
        "honest_delta_status": st2,
        "forged_delta_rejection": msg_mal2,
    }

    # --- C2: Same-batch k=2 attack (delete D + add ALLOW citing deleted D) ---
    cp2 = ControlPlane(b"cp-secret-c2", rng_seed=3)
    ver2 = AuditVerifier(cp2, "scope-c2", N_tier=16, mode_policy="STRICT_CONTIGUOUS")
    cfg2_0, snap2_0 = cp2.commit_snapshot("scope-c2", 0, 1000, r0)
    st, pf, aux2_0, locks2_0, _ = prover.prove_full(r0, cfg2_0, snap2_0, pol_simple, tier_b2)
    assert st == "CERTIFIED" and ver2.verify_full(pf, pol_simple)[0]

    # Same batch deletes slot 0 (D) and adds slot 1 (ALLOW A)
    r_batch = list(r0)
    r_batch[0] = DUMMY_RULE
    r_batch[1] = Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    assert not exact_safe_box_subtract(r_batch, pol_simple)[0]
    cfg2_1, snap2_1 = cp2.commit_snapshot("scope-c2", 1, 1010, r_batch, cfg2_0)
    st_b, pf_b, _, _, _ = prover.prove_delta(r0, cfg2_0, locks2_0, aux2_0, r_batch, cfg2_1, snap2_1, pol_simple, tier_b2)
    assert st_b == "PROVEN_NO_CERT_AT_DEPTH_B" and pf_b is None

    # Malicious prover tries citing old cfg2_0 opening for deleted slot 0!
    _, cert_from_old, _ = find_cover_cert(
        pol_simple.forbidden_boxes[0], 1, 200, r0, locks2_0, b=2
    )
    assert cert_from_old is not None
    wcfg = cfg2_0.clone()
    e0 = DeltaSlotEdit(0, r0[0], wcfg.salts[0], r_batch[0], cfg2_1.salts[0], wcfg.get_proof(0), 0, aux2_0.salts[0], aux2_0.get_proof(0))
    wcfg.update_leaf(0, r_batch[0].serialize(), cfg2_1.salts[0])
    e1 = DeltaSlotEdit(1, r0[1], wcfg.salts[1], r_batch[1], cfg2_1.salts[1], wcfg.get_proof(1), 0, aux2_0.salts[1], aux2_0.get_proof(1))
    wcfg.update_leaf(1, r_batch[1].serialize(), cfg2_1.salts[1])
    waux = aux2_0.clone()
    nsalt = b"\xaa" * 16
    aupd = DeltaAuxUpdate(0, 0, waux.salts[0], 1, nsalt, waux.get_proof(0))
    waux.update_leaf(0, b"\x01", nsalt)
    forged_batch = DeltaProof(
        snapshot=snap2_1,
        prev_cfg_root=cfg2_0.root,
        prev_aux_root=aux2_0.root,
        new_aux_root=waux.root,
        tier=tier_b2,
        slot_edits=[e0, e1],
        aux_updates=[aupd],
        risk_certs={
            (1, 0): (
                cert_from_old,
                {0: (r0[0], cfg2_0.salts[0], cfg2_0.get_proof(0))},  # stale opening!
                {0: (1, nsalt, waux.get_proof(0))},
            )
        },
    )
    ok_fb, msg_fb, _ = ver2.verify_delta(forged_batch, pol_simple)
    assert not ok_fb and "INVALID_CFG_OPENING" in msg_fb
    results["C2_same_batch_delete_and_cite"] = {
        "passed": True,
        "honest_delta_status": st_b,
        "forged_delta_rejection": msg_fb,
    }

    # --- C3: 2D checkerboard hole counterexample ---
    pol_2d = Policy("2d_square", (Box5D(0, 99, 0, 99, 0, 0, 80, 80, PROTO_TCP),))
    r_hole = pad_rules([
        Rule(10, "DENY", Box5D(0, 49, 0, 49, 0, 0, 80, 80, PROTO_TCP)),   # left-src, left-dst
        Rule(20, "DENY", Box5D(50, 99, 50, 99, 0, 0, 80, 80, PROTO_TCP)), # right-src, right-dst
        Rule(30, "ALLOW", Box5D(0, 99, 0, 99, 0, 0, 80, 80, PROTO_TCP)),  # entire 2D square
    ], 16)
    ok_hole, wit_hole = exact_safe_box_subtract(r_hole, pol_2d)
    assert not ok_hole and wit_hole is not None
    st_hole, cert_hole, _ = find_cover_cert(pol_2d.forbidden_boxes[0], 2, 30, r_hole, [0] * 16, b=2)
    assert st_hole == "PROVEN_NO_CERT_AT_DEPTH_B" and cert_hole is None

    # Complete all 4 quadrants -> SAFE and CERTIFIED at b=2
    r_quad = list(r_hole)
    r_quad[3] = Rule(15, "DENY", Box5D(0, 49, 50, 99, 0, 0, 80, 80, PROTO_TCP))
    r_quad[4] = Rule(25, "DENY", Box5D(50, 99, 0, 49, 0, 0, 80, 80, PROTO_TCP))
    assert exact_safe_box_subtract(r_quad, pol_2d)[0]
    cp3 = ControlPlane(b"cp-secret-c3", rng_seed=4)
    ver3 = AuditVerifier(cp3, "scope-c3", N_tier=16)
    cfg3, snap3 = cp3.commit_snapshot("scope-c3", 0, 1000, r_quad)
    st_q, pf_q, _, _, _ = prover.prove_full(r_quad, cfg3, snap3, pol_2d, tier_b2)
    assert st_q == "CERTIFIED" and ver3.verify_full(pf_q, pol_2d)[0]
    results["C3_2d_checkerboard_hole_vs_complete"] = {
        "passed": True,
        "hole_oracle_safe": ok_hole,
        "hole_solver_status": st_hole,
        "complete_4quad_b2_status": st_q,
    }

    # --- C4: 3-DENY prefix cover (fails b=1, passes b=2) ---
    pol_pfx = Policy("prefix_24", (Box5D(*cidr_to_range("203.0.113.0/24"), 0, 0, 0, 0, 22, 22, PROTO_TCP),))
    r_pfx = pad_rules([
        Rule(10, "DENY", Box5D(*cidr_to_range("203.0.113.0/26"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
        Rule(20, "DENY", Box5D(*cidr_to_range("203.0.113.64/26"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
        Rule(30, "DENY", Box5D(*cidr_to_range("203.0.113.128/25"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
        Rule(40, "ALLOW", Box5D(*cidr_to_range("203.0.113.0/24"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
    ], 16)
    assert exact_safe_box_subtract(r_pfx, pol_pfx)[0]
    st_b1, _, _ = find_cover_cert(pol_pfx.forbidden_boxes[0], 3, 40, r_pfx, [0] * 16, b=1)
    st_b2, _, _ = find_cover_cert(pol_pfx.forbidden_boxes[0], 3, 40, r_pfx, [0] * 16, b=2)
    assert st_b1 == "PROVEN_NO_CERT_AT_DEPTH_B" and st_b2 == "CERTIFIED"
    results["C4_3_deny_prefix_depth_boundary"] = {
        "passed": True,
        "status_b1": st_b1,
        "status_b2": st_b2,
    }

    # --- C5: Middle insertion (k=1), locked DENY demotion (rejected), safe narrowing (conservative fallback) ---
    cp5 = ControlPlane(b"cp-secret-c5", rng_seed=5)
    ver5 = AuditVerifier(cp5, "scope-c5", N_tier=16)
    r5_0 = pad_rules([
        Rule(100, "DENY", Box5D(0, 199, 0, 100, 0, 10, 2, 2, PROTO_BOTH)),
        Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH)),
    ], 16)
    cfg5_0, snap5_0 = cp5.commit_snapshot("scope-c5", 0, 1000, r5_0)
    st5, p5_0, aux5_0, locks5_0, _ = prover.prove_full(r5_0, cfg5_0, snap5_0, pol_simple, tier_b2)
    assert st5 == "CERTIFIED" and locks5_0[0] == 1 and ver5.verify_full(p5_0, pol_simple)[0]

    # Middle insert prio 150 into free slot 2 -> only 1 leaf changed!
    r5_1 = list(r5_0)
    r5_1[2] = Rule(150, "DENY", Box5D(60, 80, 60, 80, 0, 10, 2, 2, PROTO_BOTH))
    cfg5_1, snap5_1 = cp5.commit_snapshot("scope-c5", 1, 1010, r5_1, cfg5_0)
    st5_1, p5_1, aux5_1, locks5_1, dstats5_1 = prover.prove_delta(
        r5_0, cfg5_0, locks5_0, aux5_0, r5_1, cfg5_1, snap5_1, pol_simple, tier_b2
    )
    assert st5_1 == "CERTIFIED" and dstats5_1["changed_slots"] == 1 and ver5.verify_delta(p5_1, pol_simple)[0]

    # Attempt demoting locked DENY from prio 100 -> 300 (now AFTER ALLOW 200!)
    r5_dem = list(r5_1)
    r5_dem[0] = Rule(300, "DENY", r5_1[0].box)
    cfg5_dem, snap5_dem = cp5.commit_snapshot("scope-c5", 2, 1020, r5_dem, cfg5_1)
    st_dem, _, _, _, _ = prover.prove_delta(r5_1, cfg5_1, locks5_1, aux5_1, r5_dem, cfg5_dem, snap5_dem, pol_simple, tier_b2)
    assert st_dem == "FALLBACK_DEMOTE_LOCKED_DENY"

    # Safe narrowing of locked DENY [0,199] -> [10,50] (still semantically SAFE, triggers conservative fallback -> FULL passes)
    r5_nar = list(r5_1)
    r5_nar[0] = Rule(100, "DENY", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    assert exact_safe_box_subtract(r5_nar, pol_simple)[0]
    cfg5_nar, snap5_nar = cp5.commit_snapshot("scope-c5", 2, 1020, r5_nar, cfg5_1)
    st_nar, _, _, _, _ = prover.prove_delta(r5_1, cfg5_1, locks5_1, aux5_1, r5_nar, cfg5_nar, snap5_nar, pol_simple, tier_b2)
    assert st_nar == "FALLBACK_NARROW_LOCKED_DENY"
    st_nar_full, p5_nar_full, _, _, _ = prover.prove_full(r5_nar, cfg5_nar, snap5_nar, pol_simple, tier_b2)
    assert st_nar_full == "CERTIFIED" and ver5.verify_full(p5_nar_full, pol_simple)[0]
    results["C5_middle_insert_demote_and_safe_narrow"] = {
        "passed": True,
        "middle_insert_changed_slots": dstats5_1["changed_slots"],
        "demote_locked_status": st_dem,
        "safe_narrow_delta_status": st_nar,
        "safe_narrow_fallback_full": st_nar_full,
    }

    # --- C6: Policy change P -> P' attempting to reuse old baseline via DELTA ---
    pol_other = Policy("other_policy", (Box5D(10, 50, 10, 50, 0, 10, 3, 3, PROTO_BOTH),))
    r5_2 = list(r5_nar)
    r5_2[3] = Rule(250, "DENY", Box5D(1, 2, 1, 2, 0, 1, 1, 1, PROTO_TCP))
    cfg5_2, snap5_2 = cp5.commit_snapshot("scope-c5", 3, 1030, r5_2, cfg5_nar)
    _, _, aux5_nar, locks5_nar, _ = prover.prove_full(r5_nar, cfg5_nar, snap5_nar, pol_simple, tier_b2)
    st_p, p_chg, _, _, _ = prover.prove_delta(r5_nar, cfg5_nar, locks5_nar, aux5_nar, r5_2, cfg5_2, snap5_2, pol_other, tier_b2)
    assert st_p == "CERTIFIED"
    ok_pm, msg_pm, _ = ver5.verify_delta(p_chg, pol_other)
    assert not ok_pm and msg_pm == "POLICY_MISMATCH"
    results["C6_policy_change_delta_rejected"] = {"passed": True, "rejection": msg_pm}

    # --- C7: Version gap v0 -> v2 skipping unsafe v1 (STRICT vs GAP_TOLERANT) ---
    cp7 = ControlPlane(b"cp-secret-c7", rng_seed=7)
    ver7_strict = AuditVerifier(cp7, "scope-c7", N_tier=16, mode_policy="STRICT_CONTIGUOUS")
    ver7_gap = AuditVerifier(cp7, "scope-c7", N_tier=16, mode_policy="GAP_TOLERANT")
    cfg7_0, snap7_0 = cp7.commit_snapshot("scope-c7", 0, 1000, r0)
    _, pf7_0, _, _, _ = prover.prove_full(r0, cfg7_0, snap7_0, pol_simple, tier_b2)
    assert ver7_strict.verify_full(pf7_0, pol_simple)[0]
    assert ver7_gap.verify_full(pf7_0, pol_simple)[0]

    # v1 is UNSAFE (not submitted), v2 restores safety
    cfg7_2, snap7_2 = cp7.commit_snapshot("scope-c7", 2, 1020, r0, cfg7_0)
    _, pf7_2, _, _, _ = prover.prove_full(r0, cfg7_2, snap7_2, pol_simple, tier_b2)
    ok_s, msg_s, _ = ver7_strict.verify_full(pf7_2, pol_simple)
    ok_g, msg_g, _ = ver7_gap.verify_full(pf7_2, pol_simple)
    assert not ok_s and msg_s == "VERSION_GAP_REJECTED_STRICT"
    assert ok_g and ver7_gap.state.current_safe and ver7_gap.state.contiguous_since == 2 and ver7_gap.state.gaps == [(0, 2)]
    results["C7_version_gap_strict_vs_gap_tolerant"] = {
        "passed": True,
        "strict_rejection": msg_s,
        "gap_tolerant_accepted": ok_g,
        "gap_tolerant_contiguous_since": ver7_gap.state.contiguous_since,
        "gap_tolerant_recorded_gaps": ver7_gap.state.gaps,
    }

    # --- C8: K_cov overflow after legal DELTAs triggering FULL ---
    tier_small_k = CircuitTier("tier_small_K2", b=2, K_cov=2, k_max=2)
    tier_large_k = CircuitTier("tier_large_K8", b=2, K_cov=8, k_max=2)
    cp8 = ControlPlane(b"cp-secret-c8", rng_seed=8)
    ver8 = AuditVerifier(cp8, "scope-c8", N_tier=16)
    r8_0 = pad_rules([
        Rule(10, "DENY", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH)),
        Rule(20, "ALLOW", Box5D(10, 20, 10, 20, 0, 10, 2, 2, PROTO_BOTH)),  # risky #1
    ], 16)
    cfg8_0, snap8_0 = cp8.commit_snapshot("scope-c8", 0, 1000, r8_0)
    _, pf8_0, aux8_0, locks8_0, _ = prover.prove_full(r8_0, cfg8_0, snap8_0, pol_simple, tier_small_k)
    assert ver8.verify_full(pf8_0, pol_simple)[0]

    # Add risky #2 and risky #3 via legal DELTAs (exceeds K_cov=2!)
    r8_1 = list(r8_0)
    r8_1[2] = Rule(30, "ALLOW", Box5D(21, 30, 10, 20, 0, 10, 2, 2, PROTO_BOTH))
    r8_1[3] = Rule(40, "ALLOW", Box5D(31, 40, 10, 20, 0, 10, 2, 2, PROTO_BOTH))
    cfg8_1, snap8_1 = cp8.commit_snapshot("scope-c8", 1, 1010, r8_1, cfg8_0)
    st8_1, p8_1, aux8_1, locks8_1, _ = prover.prove_delta(r8_0, cfg8_0, locks8_0, aux8_0, r8_1, cfg8_1, snap8_1, pol_simple, tier_small_k)
    assert st8_1 == "CERTIFIED" and ver8.verify_delta(p8_1, pol_simple)[0]

    # Trigger FULL under small K_cov=2 -> explicitly K_COV_EXCEEDED; upgrade tier -> CERTIFIED!
    cfg8_2, snap8_2 = cp8.commit_snapshot("scope-c8", 2, 1020, r8_1, cfg8_1)
    st_k_small, _, _, _, _ = prover.prove_full(r8_1, cfg8_2, snap8_2, pol_simple, tier_small_k)
    st_k_large, pf8_2, _, _, _ = prover.prove_full(r8_1, cfg8_2, snap8_2, pol_simple, tier_large_k)
    assert st_k_small == "K_COV_EXCEEDED" and st_k_large == "CERTIFIED" and ver8.verify_full(pf8_2, pol_simple)[0]
    results["C8_K_cov_overflow_and_tier_upgrade"] = {
        "passed": True,
        "small_tier_status": st_k_small,
        "upgraded_tier_status": st_k_large,
    }

    # --- C9: Root-equality leakage faithfully recorded in L(t) ---
    cp9 = ControlPlane(b"cp-secret-c9", rng_seed=9)
    ver9a = AuditVerifier(cp9, "scope-c9a", N_tier=16)
    ver9b = AuditVerifier(cp9, "scope-c9b", N_tier=16)
    cfg9_0a, snap9_0a = cp9.commit_snapshot("scope-c9a", 0, 1000, r0)
    cfg9_0b, snap9_0b = cp9.commit_snapshot("scope-c9b", 0, 1000, r0)
    _, pf9a, aux9a, locks9a, _ = prover.prove_full(r0, cfg9_0a, snap9_0a, pol_simple, tier_b2)
    _, pf9b, aux9b, locks9b, _ = prover.prove_full(r0, cfg9_0b, snap9_0b, pol_simple, tier_b2)
    assert ver9a.verify_full(pf9a, pol_simple)[0] and ver9b.verify_full(pf9b, pol_simple)[0]

    # Case A: harmless ALLOW (no forbidden intersection) -> aux_root unchanged
    r9_harmless = list(r0)
    r9_harmless[1] = Rule(200, "ALLOW", Box5D(80, 90, 80, 90, 0, 10, 8, 8, PROTO_TCP))
    cfg9_1a, snap9_1a = cp9.commit_snapshot("scope-c9a", 1, 1010, r9_harmless, cfg9_0a)
    _, d9a, _, _, _ = prover.prove_delta(r0, cfg9_0a, locks9a, aux9a, r9_harmless, cfg9_1a, snap9_1a, pol_simple, tier_b2)
    assert ver9a.verify_delta(d9a, pol_simple)[0]

    # Case B: shadowed ALLOW locking DENY -> aux_root changes
    r9_shadowed = list(r0)
    r9_shadowed[1] = Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    cfg9_1b, snap9_1b = cp9.commit_snapshot("scope-c9b", 1, 1010, r9_shadowed, cfg9_0b)
    _, d9b, _, _, _ = prover.prove_delta(r0, cfg9_0b, locks9b, aux9b, r9_shadowed, cfg9_1b, snap9_1b, pol_simple, tier_b2)
    assert ver9b.verify_delta(d9b, pol_simple)[0]

    rec_a = ver9a.leakage_log[-1]
    rec_b = ver9b.leakage_log[-1]
    assert rec_a.aux_root_eq_prev is True and rec_b.aux_root_eq_prev is False
    results["C9_root_equality_leakage_logged"] = {
        "passed": True,
        "harmless_aux_root_eq_prev": rec_a.aux_root_eq_prev,
        "newly_locked_aux_root_eq_prev": rec_b.aux_root_eq_prev,
    }

    return {"all_passed": True, "cases": results}


# ---------------------------------------------------------------------------
# Suite 3: Randomized Multi-Round Adversarial Fuzzing
# ---------------------------------------------------------------------------

def _random_box(rng: random.Random, max_ip: int = 31, max_port: int = 7) -> Box5D:
    sl = rng.randint(0, max_ip)
    su = rng.randint(sl, max_ip)
    dl = rng.randint(0, max_ip)
    du = rng.randint(dl, max_ip)
    spl = rng.randint(0, 3)
    spu = rng.randint(spl, 3)
    dpl = rng.randint(0, max_port)
    dpu = rng.randint(dpl, max_port)
    pm = rng.choice([PROTO_TCP, PROTO_UDP, PROTO_BOTH])
    return Box5D(sl, su, dl, du, spl, spu, dpl, dpu, pm)


def run_suite3_adversarial_fuzz(
    num_chains: int = 250,
    rounds_per_chain: int = 20,
    seed: int = 303,
) -> Dict[str, object]:
    rng = random.Random(seed)
    n_tier = 16
    policy = Policy(
        "fuzz_policy",
        (
            Box5D(0, 15, 16, 31, 0, 3, 2, 3, PROTO_BOTH),
            Box5D(20, 31, 0, 10, 0, 3, 0, 1, PROTO_TCP),
        ),
    )
    tier = CircuitTier("fuzz_b2", b=2, K_cov=32, k_max=2)

    stats = Counter()
    false_accepts = 0
    forgeries_attempted = 0
    forgeries_rejected = 0

    for c_idx in range(num_chains):
        cp = ControlPlane(f"fuzz-key-{c_idx}".encode(), rng_seed=seed + c_idx)
        prover = AuditProver(rng_seed=seed * 7 + c_idx)
        verifier = AuditVerifier(cp, f"fuzz-{c_idx}", N_tier=n_tier, mode_policy="STRICT_CONTIGUOUS")

        # Build a non-trivial safe shadowed initial baseline
        init_rules: List[Rule] = [
            Rule(100, "DENY", policy.forbidden_boxes[0]),
            Rule(110, "DENY", policy.forbidden_boxes[1]),
        ]
        # Add 2-4 shadowed ALLOWs and 2-4 other DENYs
        for _ in range(rng.randint(2, 4)):
            init_rules.append(Rule(rng.randint(120, 300), "ALLOW", _random_box(rng)))
        for _ in range(rng.randint(2, 4)):
            init_rules.append(Rule(rng.randint(50, 250), "DENY", _random_box(rng)))
        rules = pad_rules(init_rules, n_tier)
        assert exact_safe_box_subtract(rules, policy)[0]

        ver = 0
        cfg_tree, snap = cp.commit_snapshot(f"fuzz-{c_idx}", ver, 1000, rules)
        st, pf, aux_tree, locks, _ = prover.prove_full(rules, cfg_tree, snap, policy, tier, strategy="lock_reuse_first")
        assert st == "CERTIFIED" and pf is not None and aux_tree is not None and locks is not None
        ok, _, _ = verifier.verify_full(pf, policy)
        assert ok

        for _r in range(rounds_per_chain):
            cand_rules = list(rules)
            num_edits = rng.choice([1, 1, 1, 2])
            edit_slots = rng.sample(range(n_tier), num_edits)
            for s in edit_slots:
                op = rng.choice(["add_allow", "add_deny", "delete", "widen_or_narrow", "reprio"])
                if op == "add_allow":
                    cand_rules[s] = Rule(rng.randint(50, 350), "ALLOW", _random_box(rng))
                elif op == "add_deny":
                    cand_rules[s] = Rule(rng.randint(20, 250), "DENY", _random_box(rng))
                elif op == "delete":
                    cand_rules[s] = DUMMY_RULE
                elif op == "widen_or_narrow" and cand_rules[s].action != "DUMMY":
                    b_cur = cand_rules[s].box
                    ax = rng.randint(0, 3)
                    lo, hi = b_cur.axis_bounds(ax)
                    lim = 31 if ax < 2 else (3 if ax == 2 else 7)
                    if rng.random() < 0.5:
                        # widen
                        nlo = max(0, lo - rng.randint(0, 4))
                        nhi = min(lim, hi + rng.randint(0, 4))
                    else:
                        # narrow
                        nlo = min(hi, lo + rng.randint(0, 4))
                        nhi = max(nlo, hi - rng.randint(0, 4))
                    cand_rules[s] = Rule(cand_rules[s].prio, cand_rules[s].action, b_cur.with_axis(ax, nlo, nhi))
                elif op == "reprio" and cand_rules[s].action != "DUMMY":
                    cand_rules[s] = Rule(rng.randint(10, 350), cand_rules[s].action, cand_rules[s].box)

            ver_next = ver + 1
            cand_cfg, cand_snap = cp.commit_snapshot(f"fuzz-{c_idx}", ver_next, 1000 + ver_next * 10, cand_rules, cfg_tree)
            oracle_safe, _ = exact_safe_box_subtract(cand_rules, policy)
            stats["total_transitions"] += 1

            # Attempt DELTA first
            dst, dpf, d_aux, d_locks, _ = prover.prove_delta(
                rules, cfg_tree, locks, aux_tree, cand_rules, cand_cfg, cand_snap, policy, tier, strategy="lock_reuse_first"
            )
            if dst == "CERTIFIED" and dpf is not None and d_aux is not None and d_locks is not None:
                # 25% of the time, also test an adversarial tamper on a copy BEFORE verifying honest proof
                if rng.random() < 0.25 and dpf.slot_edits:
                    forgeries_attempted += 1
                    tampered = copy.deepcopy(dpf)
                    attack_type = rng.choice(["flip_lock_down", "tamper_root", "drop_cert"])
                    if attack_type == "flip_lock_down" and tampered.aux_updates:
                        u0 = tampered.aux_updates[0]
                        tampered.aux_updates[0] = DeltaAuxUpdate(u0.slot, 1, u0.old_aux_salt, 0, u0.new_aux_salt, u0.aux_siblings)
                    elif attack_type == "drop_cert" and tampered.risk_certs:
                        k0 = next(iter(tampered.risk_certs))
                        del tampered.risk_certs[k0]
                    else:
                        tampered.new_aux_root = b"\xff" * 32
                    ok_t, _, _ = verifier.verify_delta(tampered, policy)
                    if not ok_t:
                        forgeries_rejected += 1
                    else:
                        false_accepts += 1

                ok_d, _, _ = verifier.verify_delta(dpf, policy)
                assert ok_d
                if not oracle_safe:
                    false_accepts += 1
                stats["delta_accepted"] += 1
                rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, d_aux, d_locks, ver_next
            else:
                # Fallback to FULL
                fst, fpf, f_aux, f_locks, _ = prover.prove_full(
                    cand_rules, cand_cfg, cand_snap, policy, tier, strategy="lock_reuse_first"
                )
                if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                    ok_f, _, _ = verifier.verify_full(fpf, policy)
                    assert ok_f
                    if not oracle_safe:
                        false_accepts += 1
                    stats["fallback_full_accepted"] += 1
                    rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, f_aux, f_locks, ver_next
                else:
                    if oracle_safe:
                        stats[f"safe_uncertified_{fst}"] += 1
                    else:
                        stats["unsafe_correctly_rejected"] += 1
                    # Unsafe/uncertified change not deployed; keep previous state (do not advance ver)

    assert false_accepts == 0, f"CRITICAL SOUNDNESS FAILURE: {false_accepts} false accepts!"
    assert forgeries_rejected == forgeries_attempted, (
        f"Forgery bypass: {forgeries_attempted - forgeries_rejected}"
    )

    return {
        "chains": num_chains,
        "rounds_per_chain": rounds_per_chain,
        "false_accepts": false_accepts,
        "forgeries_attempted": forgeries_attempted,
        "forgeries_rejected": forgeries_rejected,
        "counts": dict(stats),
        "passed": True,
    }


# ---------------------------------------------------------------------------
# Suite 4: Core Feasibility Benchmark (32-bit IPv4 + 16-bit Port Shadowed Workloads)
# ---------------------------------------------------------------------------

def _build_shadowed_firewall(
    rng: random.Random,
    policy: Policy,
    n_tier: int,
    n_business_allows: int,
    n_shadowed_allows: int,
    n_deny_patterns: int,
) -> Tuple[List[Rule], Dict[str, int]]:
    """Construct a realistic 32-bit IPv4 + 16-bit port priority firewall with substantial
    non-empty F(P) intersections and multi-DENY / redundant-DENY shadowing dependencies.
    """
    rules: List[Rule] = []
    meta = {"total_active_init": 0, "redundant_deny_groups": 0}
    non_rfc = non_rfc1918_ipv4_intervals()
    dst_l, dst_u = cidr_to_range("10.10.0.0/16")

    # 1. High-priority DENY rules (prio 100..490, sparse by 10s):
    # Mix of:
    #   - Broad whole-policy DENYs for some forbidden boxes (redundant overlapping pairs too!)
    #   - 2-way split DENYs (TCP vs UDP, or 2 port sub-ranges, or 2 dst sub-ranges)
    #   - 3-way / 4-way multi-dimensional split DENYs (requiring b=2)
    #   - Occasional 5-to-6-way fragmented DENYs (testing b=2 vs b=3 boundary!)
    prio_cursor = 100
    for q_idx, fq in enumerate(policy.forbidden_boxes):
        pattern = rng.choices(
            ["single_redundant", "split_2way_proto", "split_2way_port", "split_3way_src", "split_4way_2d", "split_5way_src"],
            weights=[35, 18, 17, 15, 10, 5],
            k=1,
        )[0]

        if pattern == "single_redundant":
            # Two overlapping broad DENYs covering fq (creates realistic choice for lock_reuse vs greedy!)
            rules.append(Rule(prio_cursor, "DENY", fq))
            prio_cursor += 10
            # Slightly wider sibling DENY
            rules.append(Rule(prio_cursor, "DENY", fq.with_axis(3, fq.dp_l - 10, fq.dp_u + 10)))
            prio_cursor += 10
            meta["redundant_deny_groups"] += 1
        elif pattern == "split_2way_proto":
            rules.append(Rule(prio_cursor, "DENY", fq.with_proto(PROTO_TCP)))
            prio_cursor += 10
            rules.append(Rule(prio_cursor, "DENY", fq.with_proto(PROTO_UDP)))
            prio_cursor += 10
        elif pattern == "split_2way_port":
            mid = (fq.dp_l + fq.dp_u) // 2
            rules.append(Rule(prio_cursor, "DENY", fq.with_axis(3, fq.dp_l, mid)))
            prio_cursor += 10
            rules.append(Rule(prio_cursor, "DENY", fq.with_axis(3, mid + 1, fq.dp_u)))
            prio_cursor += 10
        elif pattern == "split_3way_src":
            span = (fq.src_u - fq.src_l) // 3
            s1 = fq.src_l + span
            s2 = fq.src_l + 2 * span
            rules.append(Rule(prio_cursor, "DENY", fq.with_axis(0, fq.src_l, s1)))
            prio_cursor += 10
            rules.append(Rule(prio_cursor, "DENY", fq.with_axis(0, s1 + 1, s2)))
            prio_cursor += 10
            rules.append(Rule(prio_cursor, "DENY", fq.with_axis(0, s2 + 1, fq.src_u)))
            prio_cursor += 10
        elif pattern == "split_4way_2d":
            ms = (fq.src_l + fq.src_u) // 2
            md = (fq.dst_l + fq.dst_u) // 2
            for (sl, su) in [(fq.src_l, ms), (ms + 1, fq.src_u)]:
                for (dl, du) in [(fq.dst_l, md), (md + 1, fq.dst_u)]:
                    rules.append(Rule(prio_cursor, "DENY", fq.with_axis(0, sl, su).with_axis(1, dl, du)))
                    prio_cursor += 10
        else:  # split_5way_src (needs b=3!)
            step = max(1, (fq.src_u - fq.src_l) // 5)
            cur = fq.src_l
            for k in range(5):
                nxt = fq.src_u if k == 4 else min(fq.src_u - (4 - k), cur + step)
                rules.append(Rule(prio_cursor, "DENY", fq.with_axis(0, cur, nxt)))
                prio_cursor += 10
                cur = nxt + 1

    # Add extra non-policy operational DENYs (e.g., blocking specific external threat CIDRs on web ports)
    for _ in range(n_deny_patterns):
        sl, su = rng.choice(non_rfc)
        sub_l = rng.randint(sl, max(sl, su - 65536))
        sub_u = min(su, sub_l + rng.randint(255, 65535))
        dp = rng.choice([80, 443, 8080, 8443])
        rules.append(Rule(prio_cursor, "DENY", Box5D(sub_l, sub_u, dst_l, dst_u, 0, PORT_MAX, dp, dp, PROTO_TCP)))
        prio_cursor += 10

    # 2. Mid/Low-priority ALLOW rules (prio 1000..4000, sparse by 20s):
    allow_prio = 1000
    # Shadowed broad ALLOWs (genuinely intersect F(P)!)
    for _ in range(n_shadowed_allows):
        choice = rng.choice(["full_broad", "single_non_rfc", "port_wide"])
        if choice == "full_broad":
            box = Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, 1, 65535, PROTO_BOTH)
        elif choice == "single_non_rfc":
            fq = rng.choice(policy.forbidden_boxes)
            box = fq.with_axis(3, max(1, fq.dp_l - 200), min(PORT_MAX, fq.dp_u + 200))
        else:
            box = Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, 3000, 4000, rng.choice([PROTO_TCP, PROTO_BOTH]))
        rules.append(Rule(allow_prio, "ALLOW", box))
        allow_prio += 20

    # Ordinary business ALLOWs (safe, non-intersecting: RFC1918 -> DB, or public -> HTTPS 443)
    rfc_l, rfc_u = cidr_to_range("10.0.0.0/8")
    for _ in range(n_business_allows):
        if rng.random() < 0.5:
            # Internal RFC1918 access to DB ports
            box = Box5D(rfc_l, rfc_u, dst_l, dst_u, 0, PORT_MAX, 3300, 3399, PROTO_TCP)
        else:
            # Public web access to 80/443
            dp = rng.choice([80, 443, 8080, 8443])
            box = Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, dp, dp, PROTO_TCP)
        rules.append(Rule(allow_prio, "ALLOW", box))
        allow_prio += 20

    meta["total_active_init"] = len(rules)
    return (pad_rules(rules, n_tier), meta)


def run_suite4a_static_coverage(num_configs: int = 120, seed: int = 404) -> Dict[str, object]:
    """Measure exact 2D coverage matrix across b in {0, 1, 2, 3} on shadowed 32-bit firewalls."""
    rng = random.Random(seed)
    policy = make_non_rfc1918_policy()
    n_tier = 128

    configs: List[List[Rule]] = []
    oracle_safe_count = 0
    configs_with_risky = 0
    total_risky_instances = 0

    for _ in range(num_configs):
        rules, _ = _build_shadowed_firewall(
            rng, policy, n_tier=n_tier, n_business_allows=20, n_shadowed_allows=6, n_deny_patterns=10
        )
        ok, _ = exact_safe_box_subtract(rules, policy)
        assert ok, "Constructed shadowed benchmark must be semantically safe"
        oracle_safe_count += 1
        configs.append(rules)

        rcnt = 0
        for r in rules:
            if r.action == "ALLOW":
                for fq in policy.forbidden_boxes:
                    if not fq.intersect(r.box).is_empty():
                        rcnt += 1
        if rcnt > 0:
            configs_with_risky += 1
        total_risky_instances += rcnt

    by_depth: Dict[str, Dict[str, object]] = {}
    for b in [0, 1, 2, 3]:
        prover = AuditProver(rng_seed=seed + b)
        cp = ControlPlane(b"cp-4a", rng_seed=seed + b)
        tier = CircuitTier(f"static_b{b}", b=b, K_cov=64, k_max=4)
        status_counts: Counter[str] = Counter()
        eff_depth_hist: Counter[int] = Counter()
        multi_deny_total = 0
        certified_risky_total = 0
        t0 = time.perf_counter()

        for idx, rules in enumerate(configs):
            cfg_tree, snap = cp.commit_snapshot("scope-4a", idx, 1000 + idx, rules)
            st, pf, _, _, pstats = prover.prove_full(
                rules, cfg_tree, snap, policy, tier, strategy="lock_reuse_first", node_budget=1500
            )
            status_counts[st] += 1
            if st == "CERTIFIED" and pf is not None:
                eff_depth_hist[pstats["max_eff_depth"]] += 1
                multi_deny_total += pstats["multi_deny_certs"]
                certified_risky_total += pstats["risky_instances"]

        elapsed = time.perf_counter() - t0
        by_depth[f"b={b}"] = {
            "max_leaves_2_pow_b": 1 << b,
            "status_breakdown": dict(status_counts),
            "coverage_rate": round(status_counts["CERTIFIED"] / num_configs, 4),
            "max_effective_depth_dist": dict(sorted(eff_depth_hist.items())),
            "multi_deny_cert_fraction": round(
                multi_deny_total / certified_risky_total, 4
            ) if certified_risky_total else 0.0,
            "avg_solver_ms_per_config": round(1000.0 * elapsed / num_configs, 2),
        }

    return {
        "num_configs": num_configs,
        "N_tier": n_tier,
        "all_semantically_safe": oracle_safe_count == num_configs,
        "configs_with_nonempty_risk_intersection": configs_with_risky,
        "avg_risky_instances_per_config": round(total_risky_instances / num_configs, 2),
        "by_depth": by_depth,
    }


def _build_stable_shadowed_baseline(
    rng: random.Random,
    policy: Policy,
    n_tier: int,
) -> List[Rule]:
    """Build a realistic enterprise baseline (always b<=2 certifiable) with rich redundant + multi-DENY
    shadowing so 200-round operational change streams genuinely stress lock management."""
    rules: List[Rule] = []
    non_rfc = non_rfc1918_ipv4_intervals()
    dst_l, dst_u = cidr_to_range("10.10.0.0/16")
    rfc_l, rfc_u = cidr_to_range("10.0.0.0/8")

    # Core high-priority DENYs (prio 100..400, sparse by 20):
    # Each forbidden box gets BOTH a broad canonical DENY and a secondary overlapping/split DENY pair
    # (realistic redundant perimeter/zone DENY hygiene, creating real strategy differentiation!)
    prio = 100
    for q_idx, fq in enumerate(policy.forbidden_boxes):
        # Secondary narrower/split DENYs at higher priority (so greedy_first may grab them first!)
        if q_idx % 2 == 0:
            rules.append(Rule(prio, "DENY", fq.with_proto(PROTO_TCP)))
            prio += 10
            rules.append(Rule(prio, "DENY", fq.with_proto(PROTO_UDP)))
            prio += 10
        else:
            mid = (fq.dp_l + fq.dp_u) // 2
            rules.append(Rule(prio, "DENY", fq.with_axis(3, fq.dp_l, mid)))
            prio += 10
            rules.append(Rule(prio, "DENY", fq.with_axis(3, mid + 1, fq.dp_u)))
            prio += 10
        # Canonical broad backup DENY covering full fq (and wider ports)
        rules.append(Rule(prio, "DENY", fq.with_axis(3, fq.dp_l - 50, fq.dp_u + 50)))
        prio += 20

    # Extra operational non-policy DENYs (for realistic edits to unlocked DENYs)
    for _ in range(16):
        sl, su = rng.choice(non_rfc)
        sub_l = rng.randint(sl, max(sl, su - 65536))
        sub_u = min(su, sub_l + rng.randint(255, 65535))
        dp = rng.choice([80, 443, 8080, 8443])
        rules.append(Rule(prio, "DENY", Box5D(sub_l, sub_u, dst_l, dst_u, 0, PORT_MAX, dp, dp, PROTO_TCP)))
        prio += 10

    # Broad shadowed ALLOWs (10 rules intersecting F(P))
    aprio = 1000
    for _ in range(10):
        fq = rng.choice(policy.forbidden_boxes)
        if rng.random() < 0.4:
            box = Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, 3000, 4000, PROTO_BOTH)
        else:
            box = fq.with_axis(3, fq.dp_l - 100, fq.dp_u + 100)
        rules.append(Rule(aprio, "ALLOW", box))
        aprio += 20

    # Ordinary non-risky ALLOWs (30 rules)
    for _ in range(30):
        if rng.random() < 0.5:
            box = Box5D(rfc_l, rfc_u, dst_l, dst_u, 0, PORT_MAX, 3300, 3399, PROTO_TCP)
        else:
            dp = rng.choice([80, 443, 8080, 8443])
            box = Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, dp, dp, PROTO_TCP)
        rules.append(Rule(aprio, "ALLOW", box))
        aprio += 20

    return pad_rules(rules, n_tier)


def _compute_minimal_referenced_locks(
    rules: Sequence[Rule],
    policy: Policy,
    b: int,
    strategy: StrategyType,
) -> int:
    """Estimate current non-stale locks by solving fresh from zero locks (for stale-lock metric)."""
    fresh_locks = [0] * len(rules)
    for i, r in enumerate(rules):
        if r.action != "ALLOW" or r.box.is_empty():
            continue
        for fq in policy.forbidden_boxes:
            risk = fq.intersect(r.box)
            if risk.is_empty():
                continue
            st, cert, _ = find_cover_cert(risk, i, r.prio, rules, fresh_locks, b=b, strategy=strategy, node_budget=1500)
            if st == "CERTIFIED" and cert is not None:
                for j in cert.cited_slots():
                    fresh_locks[j] = 1
    return sum(fresh_locks)


def _generate_change_stream(
    init_rules: Sequence[Rule],
    policy: Policy,
    num_rounds: int,
    seed: int,
) -> List[Tuple[str, List[Rule]]]:
    """Pre-generate a deterministic, realistic sequence of operational firewall commits
    (identical stream replayed fairly across all strategies!).
    Includes realistic mix of:
      - adding shadowed ALLOWs (non-empty F(P) intersection)
      - adding ordinary business ALLOWs
      - deleting old ALLOWs (creates stale locks!)
      - adding new / widening existing DENYs
      - editing/deleting non-critical or existing DENYs (some safe, some unsafe!)
      - occasional multi-slot batches (k=2..4 and rare bulk k=6 > k_max)
    """
    rng = random.Random(seed)
    n_tier = len(init_rules)
    dst_l, dst_u = cidr_to_range("10.10.0.0/16")
    rfc_l, rfc_u = cidr_to_range("10.0.0.0/8")
    non_rfc = non_rfc1918_ipv4_intervals()

    stream: List[Tuple[str, List[Rule]]] = []
    cur = list(init_rules)
    next_allow_prio = 2500
    next_deny_prio = 650

    for rnd in range(1, num_rounds + 1):
        cand = list(cur)
        free_slots = [i for i, r in enumerate(cur) if r.action == "DUMMY"]
        allow_slots = [i for i, r in enumerate(cur) if r.action == "ALLOW"]
        deny_slots = [i for i, r in enumerate(cur) if r.action == "DENY"]

        op = rng.choices(
            [
                "add_shadowed_allow",
                "add_harmless_allow",
                "delete_allow",
                "add_or_widen_deny",
                "edit_random_deny_safe_narrow_or_del",
                "batch_small_2_3",
                "bulk_refactor_gt_kmax",
                "accidental_unsafe_allow",
            ],
            weights=[20, 16, 20, 14, 12, 10, 3, 5],
            k=1,
        )[0]

        if op == "add_shadowed_allow" and free_slots:
            s = rng.choice(free_slots)
            fq = rng.choice(policy.forbidden_boxes)
            box = fq.with_axis(3, fq.dp_l - 80, fq.dp_u + 80) if rng.random() < 0.7 else Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, 3200, 3500, PROTO_BOTH)
            cand[s] = Rule(next_allow_prio, "ALLOW", box)
            next_allow_prio += 10
        elif op == "add_harmless_allow" and free_slots:
            s = rng.choice(free_slots)
            dp = rng.choice([80, 443, 8080, 8443])
            box = Box5D(rfc_l, rfc_u, dst_l, dst_u, 0, PORT_MAX, 3300, 3399, PROTO_TCP) if rng.random() < 0.5 else Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, dp, dp, PROTO_TCP)
            cand[s] = Rule(next_allow_prio, "ALLOW", box)
            next_allow_prio += 10
        elif op == "delete_allow" and len(allow_slots) > 12:
            s = rng.choice(allow_slots)
            cand[s] = DUMMY_RULE
        elif op == "add_or_widen_deny":
            if rng.random() < 0.5 and free_slots:
                s = rng.choice(free_slots)
                if rng.random() < 0.4:
                    # Add a new redundant DENY covering one forbidden box (tests lock choices!)
                    fq = rng.choice(policy.forbidden_boxes)
                    cand[s] = Rule(rng.randint(50, 95), "DENY", fq)
                else:
                    sl, su = rng.choice(non_rfc)
                    sub_l = rng.randint(sl, max(sl, su - 65536))
                    sub_u = min(su, sub_l + 4095)
                    cand[s] = Rule(next_deny_prio, "DENY", Box5D(sub_l, sub_u, dst_l, dst_u, 0, PORT_MAX, 8080, 8080, PROTO_TCP))
                    next_deny_prio += 5
            elif deny_slots:
                s = rng.choice(deny_slots)
                old_r = cand[s]
                # Monotonic widening (safe!)
                nbox = old_r.box.with_axis(3, max(0, old_r.box.dp_l - 5), min(PORT_MAX, old_r.box.dp_u + 5))
                cand[s] = Rule(max(1, old_r.prio - 1), "DENY", nbox)
        elif op == "edit_random_deny_safe_narrow_or_del" and deny_slots:
            # Pick a random DENY and narrow, demote, or delete it (realistic ops churn; may be safe or unsafe!)
            s = rng.choice(deny_slots)
            old_r = cand[s]
            sub_op = rng.choice(["delete", "narrow", "demote"])
            if sub_op == "delete":
                cand[s] = DUMMY_RULE
            elif sub_op == "narrow":
                # Narrow port range slightly if possible
                if old_r.box.dp_u - old_r.box.dp_l > 20:
                    cand[s] = Rule(old_r.prio, "DENY", old_r.box.with_axis(3, old_r.box.dp_l + 5, old_r.box.dp_u - 5))
                else:
                    cand[s] = DUMMY_RULE
            else:
                cand[s] = Rule(old_r.prio + 15, "DENY", old_r.box)
        elif op == "batch_small_2_3" and len(free_slots) >= 3:
            k = rng.choice([2, 3])
            for s in rng.sample(free_slots, k):
                if rng.random() < 0.5:
                    fq = rng.choice(policy.forbidden_boxes)
                    cand[s] = Rule(next_allow_prio, "ALLOW", fq.with_axis(3, fq.dp_l - 20, fq.dp_u + 20))
                else:
                    cand[s] = Rule(next_allow_prio, "ALLOW", Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, 443, 443, PROTO_TCP))
                next_allow_prio += 10
        elif op == "bulk_refactor_gt_kmax" and len(free_slots) >= 6:
            for s in rng.sample(free_slots, 6):
                cand[s] = Rule(next_allow_prio, "ALLOW", Box5D(0, IPV4_MAX, dst_l, dst_u, 0, PORT_MAX, 443, 443, PROTO_TCP))
                next_allow_prio += 10
        elif op == "accidental_unsafe_allow" and free_slots:
            # Misconfigured high-priority ALLOW (prio 5 < all DENYs!) -> MUST BE REJECTED!
            s = rng.choice(free_slots)
            fq = rng.choice(policy.forbidden_boxes)
            cand[s] = Rule(5, "ALLOW", fq)

        stream.append((op, cand))
        # Only deploy semantically safe commits onto live config (unsafe commits are caught & blocked in CI!)
        if exact_safe_box_subtract(cand, policy)[0]:
            cur = cand

    return stream


def run_suite4b_change_stream_benchmark(
    n_tier: int = 256,
    num_rounds: int = 200,
    num_seeds: int = 3,
    b: int = 2,
    k_max: int = 4,
    K_cov: int = 128,
) -> Dict[str, object]:
    """Replay identical operational change streams across:
      1. always_full (baseline)
      2. greedy_first (no periodic compaction)
      3. lock_reuse_first (no periodic compaction)
      4. lock_reuse_first + periodic compaction every 50 rounds
    """
    policy = make_non_rfc1918_policy()
    tree_depth = n_tier.bit_length() - 1
    tier = CircuitTier(f"stream_N{n_tier}_b{b}_k{k_max}", b=b, K_cov=K_cov, k_max=k_max)

    modes = [
        ("always_full", "lock_reuse_first", None),
        ("greedy_first", "greedy_first", None),
        ("lock_reuse_first", "lock_reuse_first", None),
        ("lock_reuse_compact50", "lock_reuse_first", 50),
    ]

    agg: Dict[str, Dict[str, object]] = {}
    for mname, _, _ in modes:
        agg[mname] = {
            "safe_commits": 0,
            "unsafe_commits_rejected": 0,
            "fast_delta_commits": 0,
            "fallback_full_commits": 0,
            "periodic_compaction_fulls": 0,
            "fallback_causes": Counter(),
            "delta_with_risky_intersections": 0,
            "delta_multi_deny_certs": 0,
            "total_verifier_merkle_checks": 0,
            "total_verifier_full_leaf_hashes": 0,
            "total_est_r1cs_constraints": 0,
            "total_prover_solver_nodes": 0,
            "total_wall_ms": 0.0,
            "failed_delta_wall_ms_included": 0.0,
            "lock_snapshots": defaultdict(list),       # round -> list[total_locks]
            "stale_ratio_snapshots": defaultdict(list),  # round -> list[stale_ratio]
            "false_accepts": 0,
        }

    for s_idx in range(num_seeds):
        seed = 500 + s_idx * 17
        rng = random.Random(seed)
        init_rules = _build_stable_shadowed_baseline(rng, policy, n_tier=n_tier)
        assert exact_safe_box_subtract(init_rules, policy)[0]
        stream = _generate_change_stream(init_rules, policy, num_rounds=num_rounds, seed=seed + 1)

        for mname, strategy, compact_every in modes:
            rec = agg[mname]
            cp = ControlPlane(f"cp-4b-{mname}-{s_idx}".encode(), rng_seed=seed + 2)
            prover = AuditProver(rng_seed=seed + 3)
            verifier = AuditVerifier(cp, f"scope-4b-{mname}", N_tier=n_tier, mode_policy="STRICT_CONTIGUOUS")

            # Baseline round 0
            rules = list(init_rules)
            ver = 0
            cfg_tree, snap = cp.commit_snapshot(f"scope-4b-{mname}", ver, 1000, rules)
            st0, pf0, aux_tree, locks, _ = prover.prove_full(rules, cfg_tree, snap, policy, tier, strategy=strategy)
            assert st0 == "CERTIFIED" and pf0 is not None and aux_tree is not None and locks is not None
            ok0, _, _ = verifier.verify_full(pf0, policy)
            assert ok0

            rec["lock_snapshots"][0].append(sum(locks))
            min_l0 = _compute_minimal_referenced_locks(rules, policy, b, strategy)
            rec["stale_ratio_snapshots"][0].append(
                max(0.0, (sum(locks) - min_l0) / sum(locks)) if sum(locks) > 0 else 0.0
            )

            for r_idx, (op_name, cand_rules) in enumerate(stream, start=1):
                oracle_safe, _ = exact_safe_box_subtract(cand_rules, policy)
                ver_next = ver + 1
                t_start = time.perf_counter()
                cand_cfg, cand_snap = cp.commit_snapshot(
                    f"scope-4b-{mname}", ver_next, 1000 + ver_next * 10, cand_rules, cfg_tree
                )

                used_mode = ""
                if mname == "always_full":
                    fst, fpf, f_aux, f_locks, fstats = prover.prove_full(
                        cand_rules, cand_cfg, cand_snap, policy, tier, strategy=strategy
                    )
                    rec["total_prover_solver_nodes"] += fstats["solver_nodes"]
                    if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                        ok, _, vcost = verifier.verify_full(fpf, policy)
                        assert ok
                        if not oracle_safe:
                            rec["false_accepts"] += 1
                        rec["safe_commits"] += 1
                        rec["fallback_full_commits"] += 1
                        rec["total_verifier_merkle_checks"] += vcost["merkle_path_checks"]
                        rec["total_verifier_full_leaf_hashes"] += vcost["full_leaf_hashes"]
                        rec["total_est_r1cs_constraints"] += estimate_r1cs_constraints(vcost, tree_depth)
                        rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, f_aux, f_locks, ver_next
                        used_mode = "FULL"
                    else:
                        assert not oracle_safe, f"Safe commit failed always_full: {fst}"
                        rec["unsafe_commits_rejected"] += 1
                else:
                    # Periodic compaction check (for safe commits on compaction round)
                    force_compact = (compact_every is not None) and (r_idx % compact_every == 0)
                    delta_failed_ms = 0.0
                    dst = "PERIODIC_COMPACTION"
                    dpf = None
                    d_aux = None
                    d_locks = None

                    if not force_compact:
                        t_d0 = time.perf_counter()
                        dst, dpf, d_aux, d_locks, dstats = prover.prove_delta(
                            rules, cfg_tree, locks, aux_tree, cand_rules, cand_cfg, cand_snap,
                            policy, tier, strategy=strategy
                        )
                        rec["total_prover_solver_nodes"] += dstats["solver_nodes"]
                        if dst != "CERTIFIED":
                            delta_failed_ms = 1000.0 * (time.perf_counter() - t_d0)
                            rec["failed_delta_wall_ms_included"] += delta_failed_ms

                    if dst == "CERTIFIED" and dpf is not None and d_aux is not None and d_locks is not None:
                        ok, _, vcost = verifier.verify_delta(dpf, policy)
                        assert ok
                        if not oracle_safe:
                            rec["false_accepts"] += 1
                        rec["safe_commits"] += 1
                        rec["fast_delta_commits"] += 1
                        if dstats["risky_instances_checked"] > 0:
                            rec["delta_with_risky_intersections"] += 1
                        rec["delta_multi_deny_certs"] += dstats["multi_deny_certs"]
                        rec["total_verifier_merkle_checks"] += vcost["merkle_path_checks"]
                        rec["total_verifier_full_leaf_hashes"] += vcost["full_leaf_hashes"]
                        rec["total_est_r1cs_constraints"] += estimate_r1cs_constraints(vcost, tree_depth)
                        rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, d_aux, d_locks, ver_next
                        used_mode = "DELTA"
                    else:
                        # Fallback to FULL (whether due to locked DENY, batch > k_max, compaction, or unsafe check)
                        fst, fpf, f_aux, f_locks, fstats = prover.prove_full(
                            cand_rules, cand_cfg, cand_snap, policy, tier, strategy=strategy
                        )
                        rec["total_prover_solver_nodes"] += fstats["solver_nodes"]
                        if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                            ok, _, vcost = verifier.verify_full(fpf, policy)
                            assert ok
                            if not oracle_safe:
                                rec["false_accepts"] += 1
                            rec["safe_commits"] += 1
                            if force_compact:
                                rec["periodic_compaction_fulls"] += 1
                            else:
                                rec["fallback_full_commits"] += 1
                                rec["fallback_causes"][dst] += 1
                            rec["total_verifier_merkle_checks"] += vcost["merkle_path_checks"]
                            rec["total_verifier_full_leaf_hashes"] += vcost["full_leaf_hashes"]
                            rec["total_est_r1cs_constraints"] += estimate_r1cs_constraints(vcost, tree_depth)
                            rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, f_aux, f_locks, ver_next
                            used_mode = "FULL"
                        else:
                            assert not oracle_safe, f"Safe commit failed fallback FULL: {fst}"
                            rec["unsafe_commits_rejected"] += 1

                rec["total_wall_ms"] += 1000.0 * (time.perf_counter() - t_start)

                if r_idx in (50, 100, 150, 200):
                    rec["lock_snapshots"][r_idx].append(sum(locks))
                    min_l = _compute_minimal_referenced_locks(rules, policy, b, strategy)
                    rec["stale_ratio_snapshots"][r_idx].append(
                        max(0.0, (sum(locks) - min_l) / sum(locks)) if sum(locks) > 0 else 0.0
                    )

    # Summarize cleanly
    base_r1cs = agg["always_full"]["total_est_r1cs_constraints"]
    summary: Dict[str, Dict[str, object]] = {}
    for mname, _, _ in modes:
        rec = agg[mname]
        assert rec["false_accepts"] == 0
        safe_n = rec["safe_commits"]
        total_fulls = rec["fallback_full_commits"] + rec["periodic_compaction_fulls"]
        q_total = total_fulls / safe_n if safe_n else 0.0
        q_unplanned = rec["fallback_full_commits"] / safe_n if safe_n else 0.0
        est_r1cs_avg = rec["total_est_r1cs_constraints"] / safe_n if safe_n else 0.0
        r1cs_reduction = (base_r1cs / rec["total_est_r1cs_constraints"]) if rec["total_est_r1cs_constraints"] else 0.0

        summary[mname] = {
            "safe_commits": safe_n,
            "unsafe_commits_rejected": rec["unsafe_commits_rejected"],
            "false_accepts": rec["false_accepts"],
            "fast_delta_commits": rec["fast_delta_commits"],
            "unplanned_fallback_fulls": rec["fallback_full_commits"],
            "periodic_compaction_fulls": rec["periodic_compaction_fulls"],
            "fallback_rate_q_unplanned": round(q_unplanned, 4),
            "fallback_rate_q_total": round(q_total, 4),
            "fallback_causes": dict(rec["fallback_causes"]),
            "delta_with_risky_intersections": rec["delta_with_risky_intersections"],
            "delta_multi_deny_certs": rec["delta_multi_deny_certs"],
            "avg_est_r1cs_per_safe_commit": round(est_r1cs_avg, 1),
            "est_r1cs_work_reduction_vs_full": round(r1cs_reduction, 2),
            "avg_wall_ms_per_commit_incl_failed_delta": round(
                rec["total_wall_ms"] / (safe_n + rec["unsafe_commits_rejected"]), 2
            ),
            "lock_count_by_round": {
                str(rk): round(sum(vals) / len(vals), 2)
                for rk, vals in sorted(rec["lock_snapshots"].items())
            },
            "stale_lock_ratio_by_round": {
                str(rk): round(sum(vals) / len(vals), 4)
                for rk, vals in sorted(rec["stale_ratio_snapshots"].items())
            },
        }

    return {
        "N_tier": n_tier,
        "tree_depth": tree_depth,
        "rounds_per_seed": num_rounds,
        "num_seeds": num_seeds,
        "b": b,
        "k_max": k_max,
        "K_cov": K_cov,
        "modes": summary,
    }


def main() -> None:
    t_all = time.perf_counter()
    print("=" * 78)
    print("Checkpoint 2: zk-firewall-audit (Spec v2.1) Independent Reference & Evaluation")
    print("=" * 78)

    print("\n[Suite 1] Running independent exact oracle cross-check (500 small-domain configs)...")
    s1 = run_suite1_oracle_crosscheck(num_trials=500)
    print(f"  PASS: {s1['matches']}/{s1['trials']} exact matches (safe={s1['safe_configs']}, unsafe={s1['unsafe_configs']})")

    print("\n[Suite 2] Running 9 explicit adversarial & boundary regression tests (C1-C9)...")
    s2 = run_suite2_regression_counterexamples()
    for k, v in s2["cases"].items():
        print(f"  PASS {k}: {v}")

    print("\n[Suite 3] Running randomized multi-round adversarial fuzzing (250 chains x 20 rounds)...")
    s3 = run_suite3_adversarial_fuzz(num_chains=250, rounds_per_chain=20)
    print(
        f"  PASS: transitions={s3['counts'].get('total_transitions', 0)}, "
        f"false_accepts={s3['false_accepts']}, "
        f"forgeries_rejected={s3['forgeries_rejected']}/{s3['forgeries_attempted']}"
    )
    print(f"  Breakdown: {s3['counts']}")

    print("\n[Suite 4A] Running static certificate coverage benchmark across b in {0,1,2,3}...")
    s4a = run_suite4a_static_coverage(num_configs=120)
    print(
        f"  Configs={s4a['num_configs']}, with_risky={s4a['configs_with_nonempty_risk_intersection']}, "
        f"avg_risky_instances={s4a['avg_risky_instances_per_config']}"
    )
    for bk, bv in s4a["by_depth"].items():
        print(
            f"  {bk} (<= {bv['max_leaves_2_pow_b']} leaves): coverage={bv['coverage_rate']*100:.1f}%, "
            f"multi_deny_frac={bv['multi_deny_cert_fraction']*100:.1f}%, "
            f"status={bv['status_breakdown']}, avg_ms={bv['avg_solver_ms_per_config']}"
        )

    print("\n[Suite 4B-1] Running 200-round shadowed change stream (N_tier=256, 3 seeds = 600 commits)...")
    s4b_256 = run_suite4b_change_stream_benchmark(n_tier=256, num_rounds=200, num_seeds=3)
    for mname, mv in s4b_256["modes"].items():
        print(
            f"  [{mname:22s}] q_unplanned={mv['fallback_rate_q_unplanned']*100:5.1f}%, "
            f"q_total={mv['fallback_rate_q_total']*100:5.1f}%, "
            f"R1CS_reduction={mv['est_r1cs_work_reduction_vs_full']:5.2f}x, "
            f"locks@200={mv['lock_count_by_round']['200']:4.1f}, "
            f"stale@200={mv['stale_lock_ratio_by_round']['200']*100:4.1f}%"
        )
        if mv["fallback_causes"]:
            print(f"      fallback_causes={mv['fallback_causes']}")

    print("\n[Suite 4B-2] Running 200-round shadowed change stream (N_tier=1024, 3 seeds = 600 commits)...")
    s4b_1024 = run_suite4b_change_stream_benchmark(n_tier=1024, num_rounds=200, num_seeds=3)
    for mname, mv in s4b_1024["modes"].items():
        print(
            f"  [{mname:22s}] q_unplanned={mv['fallback_rate_q_unplanned']*100:5.1f}%, "
            f"q_total={mv['fallback_rate_q_total']*100:5.1f}%, "
            f"R1CS_reduction={mv['est_r1cs_work_reduction_vs_full']:5.2f}x, "
            f"locks@200={mv['lock_count_by_round']['200']:4.1f}, "
            f"stale@200={mv['stale_lock_ratio_by_round']['200']*100:4.1f}%"
        )
        if mv["fallback_causes"]:
            print(f"      fallback_causes={mv['fallback_causes']}")

    report = {
        "spec_version": "v2.1",
        "total_runtime_sec": round(time.perf_counter() - t_all, 2),
        "suite1_oracle_crosscheck": s1,
        "suite2_regression_counterexamples": s2,
        "suite3_adversarial_fuzz": s3,
        "suite4a_static_coverage": s4a,
        "suite4b_stream_N256": s4b_256,
        "suite4b_stream_N1024": s4b_1024,
    }
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "checkpoint2_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"\nReport saved to: {out_path} (total runtime: {report['total_runtime_sec']} s)")


if __name__ == "__main__":
    main()
