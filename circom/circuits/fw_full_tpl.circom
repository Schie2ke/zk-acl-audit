pragma circom 2.0.0;

include "fw_common.circom";
include "fw_full_risk_pool.circom";

/*
 * FULL Baseline Circuit Template (Spec v2.1 / Checkpoint 3).
 *
 * Implements 100% deterministic, zero-Fiat-Shamir exact 1-to-1 risk-pool binding:
 *   1. Exhaustively range-checks all N rules and reconstructs R_cfg & R_aux.
 *   2. Scans all N * Q pairs (i, q), counting risky instances cnt[NQ] <= K_cov.
 *   3. Binds every m = i*Q + q with is_risky[m] == 1 deterministically to unique
 *      pool slot s = cnt[m] via injective packed tuple (meta, w0, w1).
 *   4. Verifies every active pool slot s < cnt[NQ] with VerifyCoverCert(d, b)
 *      against R_cfg and R_aux (forcing lock_bit == 1 on every cited DENY).
 */

template FullAudit(d, Q, b, K_cov) {
    var N = 1 << d;
    var NQ = N * Q;
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;

    // Public inputs
    signal input scope_id;
    signal input ver;
    signal input cfg_root;
    signal input aux_root;
    signal input policy_hash;

    // Private policy witness
    signal input policy_boxes[Q][10];

    // Full N-slot configuration & auxiliary lock witnesses
    signal input rules_prio[N];
    signal input rules_action[N];
    signal input rules_box[N][10];
    signal input rules_cfg_salt[N];
    signal input aux_locks[N];
    signal input aux_salts[N];

    // K_cov covering pool witnesses
    signal input pool_slot[K_cov];
    signal input pool_q[K_cov];
    signal input pool_prio[K_cov];
    signal input pool_box[K_cov][10];

    signal input cert_tree_boxes[K_cov][TOTAL_BOXES][10];
    signal input cert_split_kind[K_cov][NUM_INTERNAL];
    signal input cert_split_axis[K_cov][NUM_INTERNAL];
    signal input cert_split_point[K_cov][NUM_INTERNAL];
    signal input cert_cite_slot[K_cov][NUM_LEAVES];
    signal input cert_deny_prio[K_cov][NUM_LEAVES];
    signal input cert_deny_action[K_cov][NUM_LEAVES];
    signal input cert_deny_box[K_cov][NUM_LEAVES][10];
    signal input cert_deny_cfg_salt[K_cov][NUM_LEAVES];
    signal input cert_deny_cfg_sibs[K_cov][NUM_LEAVES][d];
    signal input cert_deny_aux_salt[K_cov][NUM_LEAVES];
    signal input cert_deny_aux_sibs[K_cov][NUM_LEAVES][d];

    // Bind scope_id and ver explicitly into R1CS
    signal scope_sq <== scope_id * scope_id;
    signal ver_sq   <== ver * ver;

    // Bind policy_boxes to public policy_hash
    component ph = PolicyHash(Q);
    for (var q = 0; q < Q; q++) {
        for (var i = 0; i < 10; i++) {
            ph.boxes[q][i] <== policy_boxes[q][i];
        }
    }
    ph.out === policy_hash;

    // 1. Exhaustively range-check all N rules & locks and rebuild BOTH full trees
    component rcRules[N];
    component cfgLHs[N];
    component auxLHs[N];
    component cfgTree = FullMerkleTree(d);
    component auxTree = FullMerkleTree(d);

    for (var i = 0; i < N; i++) {
        rcRules[i] = RangeCheckRule();
        rcRules[i].prio   <== rules_prio[i];
        rcRules[i].action <== rules_action[i];
        for (var j = 0; j < 10; j++) {
            rcRules[i].box[j] <== rules_box[i][j];
        }

        cfgLHs[i] = CfgLeafHash();
        cfgLHs[i].slot_idx <== i;
        cfgLHs[i].word0    <== rcRules[i].word0;
        cfgLHs[i].word1    <== rcRules[i].word1;
        cfgLHs[i].cfg_salt <== rules_cfg_salt[i];
        cfgTree.leaves[i]  <== cfgLHs[i].out;

        auxLHs[i] = AuxLeafHash();
        auxLHs[i].slot_idx <== i;
        auxLHs[i].lock_bit <== aux_locks[i];
        auxLHs[i].aux_salt <== aux_salts[i];
        auxTree.leaves[i]  <== auxLHs[i].out;
    }

    cfgTree.root === cfg_root;
    auxTree.root === aux_root;

    component riskPool = FullRiskPool(d, Q, K_cov);
    riskPool.policy_boxes <== policy_boxes;
    riskPool.rules_prio <== rules_prio;
    riskPool.rules_box <== rules_box;
    riskPool.pool_slot <== pool_slot;
    riskPool.pool_q <== pool_q;
    riskPool.pool_prio <== pool_prio;
    riskPool.pool_box <== pool_box;
    for (var i = 0; i < N; i++) {
        riskPool.rules_allow[i] <== rcRules[i].is_allow;
    }

    component certs[K_cov];
    for (var s = 0; s < K_cov; s++) {
        certs[s] = VerifyCoverCert(d, b);
        certs[s].active     <== riskPool.pool_active[s];
        certs[s].allow_slot <== pool_slot[s];
        certs[s].allow_prio <== pool_prio[s];
        certs[s].cfg_root   <== cfg_root;
        certs[s].aux_root   <== aux_root;
        for (var j = 0; j < 10; j++) {
            certs[s].root_risk_box[j] <== pool_box[s][j];
        }
        for (var k = 0; k < TOTAL_BOXES; k++) {
            for (var j = 0; j < 10; j++) {
                certs[s].tree_boxes[k][j] <== cert_tree_boxes[s][k][j];
            }
        }
        for (var k = 0; k < NUM_INTERNAL; k++) {
            certs[s].split_kind[k]  <== cert_split_kind[s][k];
            certs[s].split_axis[k]  <== cert_split_axis[s][k];
            certs[s].split_point[k] <== cert_split_point[s][k];
        }
        for (var l = 0; l < NUM_LEAVES; l++) {
            certs[s].cite_slot[l]     <== cert_cite_slot[s][l];
            certs[s].deny_prio[l]     <== cert_deny_prio[s][l];
            certs[s].deny_action[l]   <== cert_deny_action[s][l];
            certs[s].deny_cfg_salt[l] <== cert_deny_cfg_salt[s][l];
            certs[s].deny_aux_salt[l] <== cert_deny_aux_salt[s][l];
            for (var j = 0; j < 10; j++) {
                certs[s].deny_box[l][j] <== cert_deny_box[s][l][j];
            }
            for (var bit = 0; bit < d; bit++) {
                certs[s].deny_cfg_sibs[l][bit] <== cert_deny_cfg_sibs[s][l][bit];
                certs[s].deny_aux_sibs[l][bit] <== cert_deny_aux_sibs[s][l][bit];
            }
        }
    }

}
