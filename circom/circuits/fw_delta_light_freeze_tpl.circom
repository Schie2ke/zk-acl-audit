pragma circom 2.0.0;

include "fw_delta_freeze_common.circom";

/*
 * DELTA-Light-Freeze (Stateless Policy-Scoped DENY Preservation + Strong-Light Inheritance).
 * Zero auxiliary lock tree (R_aux): directly preserves Safe(C_t, P) -> Safe(C_{t+1}, P).
 *  - Condition A-Freeze: every edited slot whose old rule was a DENY intersecting F(P)
 *    must remain DENY with new_prio <= old_prio and new_box >= old_box.
 *    (DENYs disjoint from F(P) may be freely modified or deleted!)
 *  - Condition B: every edited final ALLOW either has empty intersection with all F_q
 *    OR satisfies monotonic inheritance (old_action == ALLOW, old_prio <= new_prio, old_box >= new_box).
 */

template DeltaLightFreeze(d, Q, k_max) {
    // Public inputs (6 — zero aux root!)
    signal input scope_id;
    signal input prev_ver;
    signal input new_ver;
    signal input prev_cfg_root;
    signal input new_cfg_root;
    signal input policy_hash;

    // Private policy witness
    signal input policy_boxes[Q][10];

    // Private edit witnesses
    signal input edit_active[k_max];
    signal input edit_slot[k_max];

    signal input old_prio[k_max];
    signal input old_action[k_max];
    signal input old_box[k_max][10];
    signal input old_cfg_salt[k_max];

    signal input new_prio[k_max];
    signal input new_action[k_max];
    signal input new_box[k_max][10];
    signal input new_cfg_salt[k_max];

    signal input cfg_sibs[k_max][d];

    signal scope_sq <== scope_id * scope_id;
    new_ver === prev_ver + 1;

    component ph = PolicyHash(Q);
    for (var q = 0; q < Q; q++) {
        for (var i = 0; i < 10; i++) {
            ph.boxes[q][i] <== policy_boxes[q][i];
        }
    }
    ph.out === policy_hash;

    signal cfg_roots[k_max + 1];
    cfg_roots[0] <== prev_cfg_root;

    component slotBits[k_max];
    component rcOld[k_max];
    component rcNew[k_max];
    component oldCfgLH[k_max];
    component newCfgLH[k_max];
    component cfgUpd[k_max];
    component oldHitsF[k_max];
    component prioLE[k_max];
    component boxCont[k_max];
    component inheritedPrio[k_max];
    component inheritedBox[k_max];
    component inters[k_max][Q];

    signal old_risky_deny[k_max];
    signal need_mono[k_max];
    signal inheritedActionPrio[k_max];
    signal inherited[k_max];
    signal editedAllow[k_max];
    signal need_empty[k_max];

    for (var u = 0; u < k_max; u++) {
        edit_active[u] * (edit_active[u] - 1) === 0;

        slotBits[u] = Num2Bits(d);
        slotBits[u].in <== edit_slot[u];

        rcOld[u] = RangeCheckRule();
        rcOld[u].prio   <== old_prio[u];
        rcOld[u].action <== old_action[u];
        for (var i = 0; i < 10; i++) {
            rcOld[u].box[i] <== old_box[u][i];
        }

        rcNew[u] = RangeCheckRule();
        rcNew[u].prio   <== new_prio[u];
        rcNew[u].action <== new_action[u];
        for (var i = 0; i < 10; i++) {
            rcNew[u].box[i] <== new_box[u][i];
        }

        // Sequential single-leaf config Merkle update
        oldCfgLH[u] = CfgLeafHash();
        oldCfgLH[u].slot_idx <== edit_slot[u];
        oldCfgLH[u].word0    <== rcOld[u].word0;
        oldCfgLH[u].word1    <== rcOld[u].word1;
        oldCfgLH[u].cfg_salt <== old_cfg_salt[u];

        newCfgLH[u] = CfgLeafHash();
        newCfgLH[u].slot_idx <== edit_slot[u];
        newCfgLH[u].word0    <== rcNew[u].word0;
        newCfgLH[u].word1    <== rcNew[u].word1;
        newCfgLH[u].cfg_salt <== new_cfg_salt[u];

        cfgUpd[u] = MerkleUpdateStep(d);
        cfgUpd[u].active        <== edit_active[u];
        cfgUpd[u].old_leaf_hash <== oldCfgLH[u].out;
        cfgUpd[u].new_leaf_hash <== newCfgLH[u].out;
        cfgUpd[u].cur_root      <== cfg_roots[u];
        for (var bit = 0; bit < d; bit++) {
            cfgUpd[u].idx_bits[bit] <== slotBits[u].out[bit];
            cfgUpd[u].siblings[bit] <== cfg_sibs[u][bit];
        }
        cfg_roots[u + 1] <== cfgUpd[u].next_root;

        // Condition A-Freeze: if active && old is DENY intersecting F(P) -> monotonic DENY preservation
        oldHitsF[u] = BoxHitsPolicy(Q);
        for (var q = 0; q < Q; q++) {
            for (var i = 0; i < 10; i++) {
                oldHitsF[u].policy_boxes[q][i] <== policy_boxes[q][i];
            }
        }
        for (var i = 0; i < 10; i++) {
            oldHitsF[u].box[i] <== old_box[u][i];
        }
        old_risky_deny[u] <== rcOld[u].is_deny * oldHitsF[u].hits;
        need_mono[u] <== edit_active[u] * old_risky_deny[u];
        need_mono[u] * (1 - rcNew[u].is_deny) === 0;

        prioLE[u] = LessEqThan(33);
        prioLE[u].in[0] <== new_prio[u];
        prioLE[u].in[1] <== old_prio[u];
        need_mono[u] * (1 - prioLE[u].out) === 0;

        boxCont[u] = BoxContains();
        for (var i = 0; i < 10; i++) {
            boxCont[u].outer[i] <== new_box[u][i];
            boxCont[u].inner[i] <== old_box[u][i];
        }
        need_mono[u] * (1 - boxCont[u].out) === 0;

        // Condition B: Strong-Light monotonic inheritance or empty intersection with all F_q
        inheritedPrio[u] = LessEqThan(33);
        inheritedPrio[u].in[0] <== old_prio[u];
        inheritedPrio[u].in[1] <== new_prio[u];

        inheritedBox[u] = BoxContains();
        for (var i = 0; i < 10; i++) {
            inheritedBox[u].outer[i] <== old_box[u][i];
            inheritedBox[u].inner[i] <== new_box[u][i];
        }

        inheritedActionPrio[u] <== rcOld[u].is_allow * inheritedPrio[u].out;
        inherited[u] <== inheritedActionPrio[u] * inheritedBox[u].out;
        editedAllow[u] <== edit_active[u] * rcNew[u].is_allow;
        need_empty[u] <== editedAllow[u] * (1 - inherited[u]);

        for (var q = 0; q < Q; q++) {
            inters[u][q] = BoxIntersect();
            for (var i = 0; i < 10; i++) {
                inters[u][q].a[i] <== policy_boxes[q][i];
                inters[u][q].b[i] <== new_box[u][i];
            }
            need_empty[u] * (1 - inters[u][q].is_empty) === 0;
        }
    }

    // Pairwise distinct slots across active edits
    var num_pairs = (k_max * (k_max - 1)) \ 2;
    component pairEq[num_pairs];
    signal both_act[num_pairs];
    var p = 0;
    for (var u1 = 0; u1 < k_max; u1++) {
        for (var u2 = u1 + 1; u2 < k_max; u2++) {
            pairEq[p] = IsEqual();
            pairEq[p].in[0] <== edit_slot[u1];
            pairEq[p].in[1] <== edit_slot[u2];
            both_act[p] <== edit_active[u1] * edit_active[u2];
            both_act[p] * pairEq[p].out === 0;
            p++;
        }
    }

    cfg_roots[k_max] === new_cfg_root;
}
