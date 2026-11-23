pragma circom 2.0.0;

include "fw_common.circom";

/*
 * DELTA-Light, with optional monotonic inheritance for edited ALLOWs.
 * Enforces:
 *   - Condition A: verified old_lock against prev_aux_root + Eq. (2) monotonic
 *     preservation for locked DENYs, plus sequential Merkle replacement on R_cfg.
 *   - Condition B: every edited slot whose final action is ALLOW has empty
 *     intersection with all Q forbidden policy boxes F_q.
 *   - Condition C: R_aux_new == R_aux_old (zero covering cert slots, zero aux updates).
 */

template DeltaLight(d, Q, k_max, allowInheritance) {
    assert(allowInheritance == 0 || allowInheritance == 1);
    // Public inputs
    signal input scope_id;
    signal input prev_ver;
    signal input new_ver;
    signal input prev_cfg_root;
    signal input prev_aux_root;
    signal input new_cfg_root;
    signal input policy_hash;

    // Private policy witness (bound strictly to policy_hash)
    signal input policy_boxes[Q][10];

    // Private edit witnesses (padded to k_max)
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

    signal input old_lock[k_max];
    signal input old_aux_salt[k_max];
    signal input old_aux_sibs[k_max][d];

    // Bind scope_id explicitly into R1CS & enforce strict contiguous version
    signal scope_sq <== scope_id * scope_id;
    new_ver === prev_ver + 1;

    // Bind policy_boxes strictly to public policy_hash
    component ph = PolicyHash(Q);
    for (var q = 0; q < Q; q++) {
        for (var i = 0; i < 10; i++) {
            ph.boxes[q][i] <== policy_boxes[q][i];
        }
    }
    ph.out === policy_hash;

    // Sequential config root chain
    signal cfg_roots[k_max + 1];
    cfg_roots[0] <== prev_cfg_root;

    component slotBits[k_max];
    component rcOld[k_max];
    component rcNew[k_max];
    component oldCfgLH[k_max];
    component newCfgLH[k_max];
    component cfgUpd[k_max];
    component oldAuxLH[k_max];
    component oldAuxMP[k_max];
    component prioLE[k_max];
    component boxCont[k_max];
    component inters[k_max][Q];

    signal need_mono[k_max];
    signal need_empty[k_max];
    component inheritedPrio[k_max * allowInheritance];
    component inheritedBox[k_max * allowInheritance];
    signal inheritedActionPrio[k_max * allowInheritance];
    signal inherited[k_max * allowInheritance];
    signal editedAllow[k_max * allowInheritance];

    for (var u = 0; u < k_max; u++) {
        edit_active[u] * (edit_active[u] - 1) === 0;

        // Single d-bit decomposition of edit_slot[u] shared across cfg & aux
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

        // Condition A (Aux auth): verify old_lock[u] against prev_aux_root
        oldAuxLH[u] = AuxLeafHash();
        oldAuxLH[u].slot_idx <== edit_slot[u];
        oldAuxLH[u].lock_bit <== old_lock[u];
        oldAuxLH[u].aux_salt <== old_aux_salt[u];

        oldAuxMP[u] = MerkleRootFromLeaf(d);
        oldAuxMP[u].leaf_hash <== oldAuxLH[u].out;
        for (var bit = 0; bit < d; bit++) {
            oldAuxMP[u].idx_bits[bit] <== slotBits[u].out[bit];
            oldAuxMP[u].siblings[bit] <== old_aux_sibs[u][bit];
        }
        edit_active[u] * (oldAuxMP[u].root - prev_aux_root) === 0;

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

        // Condition A (Eq. 2): if active && old_lock == 1 -> monotonic DENY preservation
        need_mono[u] <== edit_active[u] * old_lock[u];
        need_mono[u] * (1 - rcOld[u].is_deny) === 0;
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

        // Condition B: if active && new_action == ALLOW -> empty intersection with ALL F_q
        if (allowInheritance == 1) {
            inheritedPrio[u] = LessEqThan(33);
            inheritedPrio[u].in[0] <== old_prio[u];
            inheritedPrio[u].in[1] <== new_prio[u];
            inheritedBox[u] = BoxContains();
            inheritedBox[u].outer <== old_box[u];
            inheritedBox[u].inner <== new_box[u];
            inheritedActionPrio[u] <== rcOld[u].is_allow * inheritedPrio[u].out;
            inherited[u] <== inheritedActionPrio[u] * inheritedBox[u].out;
            editedAllow[u] <== edit_active[u] * rcNew[u].is_allow;
            need_empty[u] <== editedAllow[u] * (1 - inherited[u]);
        } else {
            need_empty[u] <== edit_active[u] * rcNew[u].is_allow;
        }
        for (var q = 0; q < Q; q++) {
            inters[u][q] = BoxIntersect();
            for (var i = 0; i < 10; i++) {
                inters[u][q].a[i] <== policy_boxes[q][i];
                inters[u][q].b[i] <== new_box[u][i];
            }
            need_empty[u] * (1 - inters[u][q].is_empty) === 0;
        }
    }

    // Enforce pairwise distinct slots across all active edits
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
