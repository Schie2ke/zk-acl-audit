pragma circom 2.0.0;

include "fw_delta_freeze_common.circom";

// Single-leaf replacement against the final configuration and old precedence.
template DeltaReplace(d, Q, k_max) {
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

    signal input cite_slot[k_max][Q];
    signal input cite_prio[k_max][Q];
    signal input cite_action[k_max][Q];
    signal input cite_box[k_max][Q][10];
    signal input cite_salt[k_max][Q];
    signal input cite_sibs[k_max][Q][d];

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
    component oldIntersection[k_max][Q];
    component cert[k_max][Q];
    component prioLE[k_max];
    component boxCont[k_max];
    component inheritedPrio[k_max];
    component inheritedBox[k_max];
    component inters[k_max][Q];

    signal editedDeny[k_max];
    signal orderedDeny[k_max];
    signal preserved[k_max];
    signal weakened[k_max];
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

        // Circuit-derived activation for every edited DENY and policy box.
        editedDeny[u] <== edit_active[u] * rcOld[u].is_deny;

        prioLE[u] = LessEqThan(33);
        prioLE[u].in[0] <== new_prio[u];
        prioLE[u].in[1] <== old_prio[u];
        orderedDeny[u] <== rcNew[u].is_deny * prioLE[u].out;

        boxCont[u] = BoxContains();
        for (var i = 0; i < 10; i++) {
            boxCont[u].outer[i] <== new_box[u][i];
            boxCont[u].inner[i] <== old_box[u][i];
        }
        preserved[u] <== orderedDeny[u] * boxCont[u].out;
        weakened[u] <== editedDeny[u] * (1 - preserved[u]);

        for (var q = 0; q < Q; q++) {
            oldIntersection[u][q] = BoxIntersect();
            for (var i = 0; i < 10; i++) {
                oldIntersection[u][q].a[i] <== old_box[u][i];
                oldIntersection[u][q].b[i] <== policy_boxes[q][i];
            }
            cert[u][q] = EarlierCoverLeaf(d);
            cert[u][q].active <== weakened[u] * (1 - oldIntersection[u][q].is_empty);
            cert[u][q].final_root <== new_cfg_root;
            cert[u][q].old_slot <== edit_slot[u];
            cert[u][q].old_prio <== old_prio[u];
            cert[u][q].slot <== cite_slot[u][q];
            cert[u][q].prio <== cite_prio[u][q];
            cert[u][q].action <== cite_action[u][q];
            cert[u][q].salt <== cite_salt[u][q];
            for (var i = 0; i < 10; i++) {
                cert[u][q].region[i] <== oldIntersection[u][q].out[i];
                cert[u][q].box[i] <== cite_box[u][q][i];
            }
            for (var h = 0; h < d; h++) {
                cert[u][q].siblings[h] <== cite_sibs[u][q][h];
            }
        }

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

template EarlierCoverLeaf(d) {
    signal input active, final_root, old_slot, old_prio;
    signal input slot, prio, action, salt, box[10], region[10], siblings[d];

    component index = Num2Bits(d);
    index.in <== slot;
    component rule = RangeCheckRule();
    rule.prio <== prio;
    rule.action <== action;
    component contains = BoxContains();
    for (var i = 0; i < 10; i++) {
        rule.box[i] <== box[i];
        contains.outer[i] <== box[i];
        contains.inner[i] <== region[i];
    }
    component same = IsEqual();
    same.in[0] <== old_slot;
    same.in[1] <== slot;
    component earlier = RulePrecedes(d);
    earlier.prio_i <== old_prio;
    earlier.slot_i <== old_slot;
    earlier.prio_j <== prio;
    earlier.slot_j <== slot;
    component leaf = CfgLeafHash();
    leaf.slot_idx <== slot;
    leaf.word0 <== rule.word0;
    leaf.word1 <== rule.word1;
    leaf.cfg_salt <== salt;
    component membership = MerkleRootFromLeaf(d);
    membership.leaf_hash <== leaf.out;
    for (var h = 0; h < d; h++) {
        membership.idx_bits[h] <== index.out[h];
        membership.siblings[h] <== siblings[h];
    }
    active * (membership.root - final_root) === 0;
    active * (1 - rule.is_deny) === 0;
    active * (1 - contains.out) === 0;
    active * (1 - earlier.out) === 0;
    active * same.out === 0;
}

component main {public [scope_id, prev_ver, new_ver, prev_cfg_root, new_cfg_root, policy_hash]} = DeltaReplace(5, 4, 1);
