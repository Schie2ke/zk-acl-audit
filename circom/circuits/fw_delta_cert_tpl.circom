pragma circom 2.0.0;

include "fw_common.circom";

/*
 * DELTA-Cert Circuit Template (Spec v2.1 / Checkpoint 3).
 * Two-phase atomic incremental state transition:
 *   - Phase A: sequential R_cfg single-leaf updates (pairwise distinct active slots)
 *     + verified old_lock proofs against prev_aux_root + Eq. (2) monotonic preservation.
 *   - Phase B (Part 1): monotonic atomic R_aux updates (prev_aux_root -> new_aux_root)
 *     hardcoding new_lock === 1 so 1 -> 0 unlocking is impossible in R1CS.
 *   - Phase B (Part 2): depth-b covering certificates for every edited final ALLOW
 *     verified strictly against FINAL new_cfg_root and FINAL new_aux_root.
 */

template DeltaCert(d, Q, k_max, b, max_aux_upds) {
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;

    // Public inputs
    signal input scope_id;
    signal input prev_ver;
    signal input new_ver;
    signal input prev_cfg_root;
    signal input prev_aux_root;
    signal input new_cfg_root;
    signal input new_aux_root;
    signal input policy_hash;

    // Private policy witness
    signal input policy_boxes[Q][10];

    // Phase A edit witnesses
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

    // Phase B (Part 1) monotonic auxiliary tree update witnesses
    signal input aux_upd_active[max_aux_upds];
    signal input aux_upd_slot[max_aux_upds];
    signal input aux_upd_old_lock[max_aux_upds];
    signal input aux_upd_old_salt[max_aux_upds];
    signal input aux_upd_new_salt[max_aux_upds];
    signal input aux_upd_sibs[max_aux_upds][d];

    // Phase B (Part 2) covering certificate witnesses for each (u, q)
    signal input cert_tree_boxes[k_max][Q][TOTAL_BOXES][10];
    signal input cert_split_kind[k_max][Q][NUM_INTERNAL];
    signal input cert_split_axis[k_max][Q][NUM_INTERNAL];
    signal input cert_split_point[k_max][Q][NUM_INTERNAL];
    signal input cert_cite_slot[k_max][Q][NUM_LEAVES];
    signal input cert_deny_prio[k_max][Q][NUM_LEAVES];
    signal input cert_deny_action[k_max][Q][NUM_LEAVES];
    signal input cert_deny_box[k_max][Q][NUM_LEAVES][10];
    signal input cert_deny_cfg_salt[k_max][Q][NUM_LEAVES];
    signal input cert_deny_cfg_sibs[k_max][Q][NUM_LEAVES][d];
    signal input cert_deny_aux_salt[k_max][Q][NUM_LEAVES];
    signal input cert_deny_aux_sibs[k_max][Q][NUM_LEAVES][d];

    signal scope_sq <== scope_id * scope_id;
    new_ver === prev_ver + 1;

    component ph = PolicyHash(Q);
    for (var q = 0; q < Q; q++) {
        for (var i = 0; i < 10; i++) {
            ph.boxes[q][i] <== policy_boxes[q][i];
        }
    }
    ph.out === policy_hash;

    // --- Phase A ---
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
    signal need_mono[k_max];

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
    }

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

    // --- Phase B (Part 1): Atomic monotonic aux lock updates (new_lock === 1 hardcoded!) ---
    signal aux_roots[max_aux_upds + 1];
    aux_roots[0] <== prev_aux_root;

    component auxBits[max_aux_upds];
    component auxOldLH[max_aux_upds];
    component auxNewLH[max_aux_upds];
    component auxUpd[max_aux_upds];

    for (var m = 0; m < max_aux_upds; m++) {
        aux_upd_active[m] * (aux_upd_active[m] - 1) === 0;

        auxBits[m] = Num2Bits(d);
        auxBits[m].in <== aux_upd_slot[m];

        auxOldLH[m] = AuxLeafHash();
        auxOldLH[m].slot_idx <== aux_upd_slot[m];
        auxOldLH[m].lock_bit <== aux_upd_old_lock[m];
        auxOldLH[m].aux_salt <== aux_upd_old_salt[m];

        // Monotonicity guaranteed structurally: new lock_bit is hardcoded to 1!
        auxNewLH[m] = AuxLeafHash();
        auxNewLH[m].slot_idx <== aux_upd_slot[m];
        auxNewLH[m].lock_bit <== 1;
        auxNewLH[m].aux_salt <== aux_upd_new_salt[m];

        auxUpd[m] = MerkleUpdateStep(d);
        auxUpd[m].active        <== aux_upd_active[m];
        auxUpd[m].old_leaf_hash <== auxOldLH[m].out;
        auxUpd[m].new_leaf_hash <== auxNewLH[m].out;
        auxUpd[m].cur_root      <== aux_roots[m];
        for (var bit = 0; bit < d; bit++) {
            auxUpd[m].idx_bits[bit] <== auxBits[m].out[bit];
            auxUpd[m].siblings[bit] <== aux_upd_sibs[m][bit];
        }
        aux_roots[m + 1] <== auxUpd[m].next_root;
    }

    aux_roots[max_aux_upds] === new_aux_root;

    // --- Phase B (Part 2): Verify covering certs against FINAL roots ---
    component inters[k_max][Q];
    component certs[k_max][Q];
    signal act_allow[k_max];
    signal need_cert[k_max][Q];

    for (var u = 0; u < k_max; u++) {
        act_allow[u] <== edit_active[u] * rcNew[u].is_allow;
        for (var q = 0; q < Q; q++) {
            inters[u][q] = BoxIntersect();
            for (var i = 0; i < 10; i++) {
                inters[u][q].a[i] <== policy_boxes[q][i];
                inters[u][q].b[i] <== new_box[u][i];
            }
            need_cert[u][q] <== act_allow[u] * (1 - inters[u][q].is_empty);

            certs[u][q] = VerifyCoverCert(d, b);
            certs[u][q].active     <== need_cert[u][q];
            certs[u][q].allow_slot <== edit_slot[u];
            certs[u][q].allow_prio <== new_prio[u];
            certs[u][q].cfg_root   <== new_cfg_root; // Strictly FINAL config root!
            certs[u][q].aux_root   <== new_aux_root; // Strictly FINAL aux root!

            for (var i = 0; i < 10; i++) {
                certs[u][q].root_risk_box[i] <== inters[u][q].out[i];
            }
            for (var k = 0; k < TOTAL_BOXES; k++) {
                for (var i = 0; i < 10; i++) {
                    certs[u][q].tree_boxes[k][i] <== cert_tree_boxes[u][q][k][i];
                }
            }
            for (var k = 0; k < NUM_INTERNAL; k++) {
                certs[u][q].split_kind[k]  <== cert_split_kind[u][q][k];
                certs[u][q].split_axis[k]  <== cert_split_axis[u][q][k];
                certs[u][q].split_point[k] <== cert_split_point[u][q][k];
            }
            for (var l = 0; l < NUM_LEAVES; l++) {
                certs[u][q].cite_slot[l]     <== cert_cite_slot[u][q][l];
                certs[u][q].deny_prio[l]     <== cert_deny_prio[u][q][l];
                certs[u][q].deny_action[l]   <== cert_deny_action[u][q][l];
                certs[u][q].deny_cfg_salt[l] <== cert_deny_cfg_salt[u][q][l];
                certs[u][q].deny_aux_salt[l] <== cert_deny_aux_salt[u][q][l];
                for (var i = 0; i < 10; i++) {
                    certs[u][q].deny_box[l][i] <== cert_deny_box[u][q][l][i];
                }
                for (var bit = 0; bit < d; bit++) {
                    certs[u][q].deny_cfg_sibs[l][bit] <== cert_deny_cfg_sibs[u][q][l][bit];
                    certs[u][q].deny_aux_sibs[l][bit] <== cert_deny_aux_sibs[u][q][l][bit];
                }
            }
        }
    }
}
