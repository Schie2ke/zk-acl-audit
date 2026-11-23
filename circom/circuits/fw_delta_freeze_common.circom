pragma circom 2.0.0;

include "fw_common.circom";

/*
 * Shared primitives for Stateless Policy-Scoped DENY Preservation (DELTA-Freeze).
 * Preserves Safe(C_t, P) directly with ZERO auxiliary lock tree (R_aux).
 */

template BoxHitsPolicy(Q) {
    // Assumes policy_boxes and box are already range-checked by caller.
    signal input policy_boxes[Q][10];
    signal input box[10];
    signal output hits;

    component inters[Q];
    component ors[Q];
    signal acc[Q + 1];
    acc[0] <== 0;

    for (var q = 0; q < Q; q++) {
        inters[q] = BoxIntersect();
        for (var i = 0; i < 10; i++) {
            inters[q].a[i] <== policy_boxes[q][i];
            inters[q].b[i] <== box[i];
        }
        ors[q] = BoolOr();
        ors[q].a <== acc[q];
        ors[q].b <== 1 - inters[q].is_empty;
        acc[q + 1] <== ors[q].out;
    }
    hits <== acc[Q];
}

template VerifyCoverCertNoAux(d, b) {
    // Identical to VerifyCoverCert(d, b) except zero auxiliary lock tree checks.
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;

    signal input active;
    signal input root_risk_box[10];
    signal input allow_slot;
    signal input allow_prio;
    signal input cfg_root;

    signal input tree_boxes[TOTAL_BOXES][10];
    signal input split_kind[NUM_INTERNAL];
    signal input split_axis[NUM_INTERNAL];
    signal input split_point[NUM_INTERNAL];

    signal input cite_slot[NUM_LEAVES];
    signal input deny_prio[NUM_LEAVES];
    signal input deny_action[NUM_LEAVES];
    signal input deny_box[NUM_LEAVES][10];
    signal input deny_cfg_salt[NUM_LEAVES];
    signal input deny_cfg_sibs[NUM_LEAVES][d];

    component geometry = CoverTreeGeometry(b);
    geometry.active <== active;
    geometry.root_risk_box <== root_risk_box;
    geometry.tree_boxes <== tree_boxes;
    geometry.split_kind <== split_kind;
    geometry.split_axis <== split_axis;
    geometry.split_point <== split_point;

    component slotBits[NUM_LEAVES];
    component rcDeny[NUM_LEAVES];
    component cfgLH[NUM_LEAVES];
    component cfgMP[NUM_LEAVES];
    component prec[NUM_LEAVES];
    component cont[NUM_LEAVES];
    signal need_leaf[NUM_LEAVES];

    for (var l = 0; l < NUM_LEAVES; l++) {
        var boxIdx = NUM_INTERNAL + l;
        need_leaf[l] <== geometry.need_leaf[l];

        slotBits[l] = Num2Bits(d);
        slotBits[l].in <== cite_slot[l];

        rcDeny[l] = RangeCheckRule();
        rcDeny[l].prio   <== deny_prio[l];
        rcDeny[l].action <== deny_action[l];
        for (var i = 0; i < 10; i++) {
            rcDeny[l].box[i] <== deny_box[l][i];
        }

        cfgLH[l] = CfgLeafHash();
        cfgLH[l].slot_idx <== cite_slot[l];
        cfgLH[l].word0    <== rcDeny[l].word0;
        cfgLH[l].word1    <== rcDeny[l].word1;
        cfgLH[l].cfg_salt <== deny_cfg_salt[l];

        cfgMP[l] = MerkleRootFromLeaf(d);
        cfgMP[l].leaf_hash <== cfgLH[l].out;
        for (var bit = 0; bit < d; bit++) {
            cfgMP[l].idx_bits[bit] <== slotBits[l].out[bit];
            cfgMP[l].siblings[bit] <== deny_cfg_sibs[l][bit];
        }
        need_leaf[l] * (cfgMP[l].root - cfg_root) === 0;
        need_leaf[l] * (1 - rcDeny[l].is_deny) === 0;

        prec[l] = RulePrecedes(d);
        prec[l].prio_j <== deny_prio[l];
        prec[l].slot_j <== cite_slot[l];
        prec[l].prio_i <== allow_prio;
        prec[l].slot_i <== allow_slot;
        need_leaf[l] * (1 - prec[l].out) === 0;

        cont[l] = BoxContains();
        for (var i = 0; i < 10; i++) {
            cont[l].outer[i] <== deny_box[l][i];
            cont[l].inner[i] <== tree_boxes[boxIdx][i];
        }
        need_leaf[l] * (1 - cont[l].out) === 0;
    }
}
