pragma circom 2.0.0;

include "fw_delta_freeze_common.circom";

/*
 * DELTA-Cert-Freeze (Stateless Policy-Scoped DENY Preservation + Final-Config Covering Certs).
 * Zero auxiliary lock tree (R_aux):
 *  - Phase A: sequential R_cfg single-leaf updates (pairwise distinct active slots) +
 *    Condition A-Freeze (old DENY intersecting F(P) must be monotonically preserved).
 *  - Phase B: depth-b covering certificates for every edited final ALLOW verified
 *    strictly against FINAL new_cfg_root via VerifyCoverCertNoAux(d, b).
 */

template DeltaCertFreeze(d, Q, k_max, b) {
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;

    // Public inputs (6 — zero aux roots!)
    signal input scope_id;
    signal input prev_ver;
    signal input new_ver;
    signal input prev_cfg_root;
    signal input new_cfg_root;
    signal input policy_hash;

    signal input policy_boxes[Q][10];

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
    component oldHitsF[k_max];
    component prioLE[k_max];
    component boxCont[k_max];
    signal old_risky_deny[k_max];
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

    // --- Phase B: Covering certs strictly against FINAL new_cfg_root (no aux!) ---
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

            certs[u][q] = VerifyCoverCertNoAux(d, b);
            certs[u][q].active     <== need_cert[u][q];
            certs[u][q].allow_slot <== edit_slot[u];
            certs[u][q].allow_prio <== new_prio[u];
            certs[u][q].cfg_root   <== new_cfg_root;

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
                for (var i = 0; i < 10; i++) {
                    certs[u][q].deny_box[l][i] <== cert_deny_box[u][q][l][i];
                }
                for (var bit = 0; bit < d; bit++) {
                    certs[u][q].deny_cfg_sibs[l][bit] <== cert_deny_cfg_sibs[u][q][l][bit];
                }
            }
        }
    }
}
