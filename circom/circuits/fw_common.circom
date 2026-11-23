pragma circom 2.0.0;

include "poseidon.circom";
include "comparators.circom";
include "bitify.circom";
include "gates.circom";

/*
 * Shared canonical firewall semantics, range checks, domain-separated salted
 * Poseidon Merkle primitives, and depth-b binary axis-split 5D covering
 * certificate verification (Spec v2.1 / Checkpoint 3).
 *
 * All three circuits (FULL, DELTA-Light, DELTA-Cert) instantiate these exact
 * templates to guarantee identical field encoding, hashing, priority ordering,
 * and 5D box geometry.
 */

// ---------------------------------------------------------------------------
// 1. Range checks & canonical injective field packing
// ---------------------------------------------------------------------------

template RangeCheckBox() {
    // 10-element box tuple:
    // [0] src_l (32b), [1] src_u (32b), [2] dst_l (32b), [3] dst_u (32b),
    // [4] sp_l (16b),  [5] sp_u (16b),  [6] dp_l (16b),  [7] dp_u (16b),
    // [8] p_tcp (1b),  [9] p_udp (1b)
    signal input box[10];
    signal output word0; // 128-bit injective pack of src/dst bounds
    signal output word1; // 66-bit injective pack of sp/dp/proto

    component b0 = Num2Bits(32); b0.in <== box[0];
    component b1 = Num2Bits(32); b1.in <== box[1];
    component b2 = Num2Bits(32); b2.in <== box[2];
    component b3 = Num2Bits(32); b3.in <== box[3];

    component b4 = Num2Bits(16); b4.in <== box[4];
    component b5 = Num2Bits(16); b5.in <== box[5];
    component b6 = Num2Bits(16); b6.in <== box[6];
    component b7 = Num2Bits(16); b7.in <== box[7];

    box[8] * (box[8] - 1) === 0;
    box[9] * (box[9] - 1) === 0;

    word0 <== box[0]
            + box[1] * (1 << 32)
            + box[2] * (1 << 64)
            + box[3] * (1 << 96);

    word1 <== box[4]
            + box[5] * (1 << 16)
            + box[6] * (1 << 32)
            + box[7] * (1 << 48)
            + box[8] * (1 << 64)
            + box[9] * (1 << 65);
}

template RangeCheckRule() {
    // action: 0 = DUMMY, 1 = DENY, 2 = ALLOW
    signal input prio;
    signal input action;
    signal input box[10];

    signal output word0;
    signal output word1;
    signal output is_dummy;
    signal output is_deny;
    signal output is_allow;

    component rcBox = RangeCheckBox();
    for (var i = 0; i < 10; i++) {
        rcBox.box[i] <== box[i];
    }
    component rcPrio = Num2Bits(32);
    rcPrio.in <== prio;

    // Enforce action in {0, 1, 2} strictly in R1CS
    signal a_m1 <== action - 1;
    signal a_prod <== action * a_m1;
    a_prod * (action - 2) === 0;

    component eq0 = IsEqual(); eq0.in[0] <== action; eq0.in[1] <== 0;
    component eq1 = IsEqual(); eq1.in[0] <== action; eq1.in[1] <== 1;
    component eq2 = IsEqual(); eq2.in[0] <== action; eq2.in[1] <== 2;

    is_dummy <== eq0.out;
    is_deny  <== eq1.out;
    is_allow <== eq2.out;

    word0 <== rcBox.word0;
    // 66 + 32 + 2 = 100 bits < 254 bits (injective!)
    word1 <== rcBox.word1
            + prio   * (1 << 66)
            + action * (1 << 98);
}

// ---------------------------------------------------------------------------
// 2. Domain-separated Poseidon leaf, policy, and Merkle primitives
// ---------------------------------------------------------------------------

template CfgLeafHash() {
    signal input slot_idx;
    signal input word0;
    signal input word1;
    signal input cfg_salt;
    signal output out;

    component h = Poseidon(5);
    h.inputs[0] <== 1001; // TAG_CFG_LEAF
    h.inputs[1] <== slot_idx;
    h.inputs[2] <== word0;
    h.inputs[3] <== word1;
    h.inputs[4] <== cfg_salt;
    out <== h.out;
}

template AuxLeafHash() {
    signal input slot_idx;
    signal input lock_bit;
    signal input aux_salt;
    signal output out;

    lock_bit * (lock_bit - 1) === 0;

    component h = Poseidon(4);
    h.inputs[0] <== 1002; // TAG_AUX_LEAF
    h.inputs[1] <== slot_idx;
    h.inputs[2] <== lock_bit;
    h.inputs[3] <== aux_salt;
    out <== h.out;
}

template PolicyHash(Q) {
    signal input boxes[Q][10];
    signal output out;

    component rcs[Q];
    component bhs[Q];
    component ph = Poseidon(Q + 1);
    ph.inputs[0] <== 1005; // TAG_POLICY

    for (var q = 0; q < Q; q++) {
        rcs[q] = RangeCheckBox();
        for (var i = 0; i < 10; i++) {
            rcs[q].box[i] <== boxes[q][i];
        }
        bhs[q] = Poseidon(3);
        bhs[q].inputs[0] <== 1004; // TAG_POLICY_BOX
        bhs[q].inputs[1] <== rcs[q].word0;
        bhs[q].inputs[2] <== rcs[q].word1;
        ph.inputs[q + 1] <== bhs[q].out;
    }
    out <== ph.out;
}

template MerkleRootFromLeaf(d) {
    signal input leaf_hash;
    signal input idx_bits[d]; // LSB-first bit decomposition of slot_idx
    signal input siblings[d];
    signal output root;

    signal cur[d + 1];
    cur[0] <== leaf_hash;

    component h[d];
    signal left[d];
    signal right[d];

    for (var lvl = 0; lvl < d; lvl++) {
        // idx_bits[lvl] == 0 -> (cur, sib); idx_bits[lvl] == 1 -> (sib, cur)
        left[lvl]  <== cur[lvl] + idx_bits[lvl] * (siblings[lvl] - cur[lvl]);
        right[lvl] <== siblings[lvl] + idx_bits[lvl] * (cur[lvl] - siblings[lvl]);

        h[lvl] = Poseidon(2);
        h[lvl].inputs[0] <== left[lvl];
        h[lvl].inputs[1] <== right[lvl];
        cur[lvl + 1] <== h[lvl].out;
    }
    root <== cur[d];
}

template MerkleUpdateStep(d) {
    signal input active;
    signal input idx_bits[d];
    signal input old_leaf_hash;
    signal input new_leaf_hash;
    signal input siblings[d];
    signal input cur_root;
    signal output next_root;

    active * (active - 1) === 0;

    component oldM = MerkleRootFromLeaf(d);
    oldM.leaf_hash <== old_leaf_hash;
    for (var i = 0; i < d; i++) {
        oldM.idx_bits[i] <== idx_bits[i];
        oldM.siblings[i] <== siblings[i];
    }

    component newM = MerkleRootFromLeaf(d);
    newM.leaf_hash <== new_leaf_hash;
    for (var i = 0; i < d; i++) {
        newM.idx_bits[i] <== idx_bits[i];
        newM.siblings[i] <== siblings[i];
    }

    // When active == 1, old leaf MUST verify against cur_root
    active * (oldM.root - cur_root) === 0;
    // When active == 0, root MUST remain unchanged
    next_root <== cur_root + active * (newM.root - cur_root);
}

template FullMerkleTree(d) {
    var N = 1 << d;
    signal input leaves[N];
    signal output root;

    signal nodes[2 * N];
    for (var i = 0; i < N; i++) {
        nodes[N + i] <== leaves[i];
    }
    component h[N - 1];
    for (var i = N - 1; i >= 1; i--) {
        h[i - 1] = Poseidon(2);
        h[i - 1].inputs[0] <== nodes[2 * i];
        h[i - 1].inputs[1] <== nodes[2 * i + 1];
        nodes[i] <== h[i - 1].out;
    }
    root <== nodes[1];
}

// ---------------------------------------------------------------------------
// 3. Exact 5D box geometry & priority predicates (inputs MUST be range-checked)
// ---------------------------------------------------------------------------

template BoolOr() {
    signal input a;
    signal input b;
    signal output out;
    out <== a + b - a * b;
}

template BoxIsEmpty() {
    // Assumes all box fields are already range-checked (32b/16b/1b)
    signal input box[10];
    signal output out;

    component gt0 = GreaterThan(32); gt0.in[0] <== box[0]; gt0.in[1] <== box[1];
    component gt1 = GreaterThan(32); gt1.in[0] <== box[2]; gt1.in[1] <== box[3];
    component gt2 = GreaterThan(16); gt2.in[0] <== box[4]; gt2.in[1] <== box[5];
    component gt3 = GreaterThan(16); gt3.in[0] <== box[6]; gt3.in[1] <== box[7];
    signal no_proto <== (1 - box[8]) * (1 - box[9]);

    component o1 = BoolOr(); o1.a <== gt0.out; o1.b <== gt1.out;
    component o2 = BoolOr(); o2.a <== o1.out;  o2.b <== gt2.out;
    component o3 = BoolOr(); o3.a <== o2.out;  o3.b <== gt3.out;
    component o4 = BoolOr(); o4.a <== o3.out;  o4.b <== no_proto;
    out <== o4.out;
}

template BoxIntersect() {
    // Assumes a and b are range-checked
    signal input a[10];
    signal input b[10];
    signal output out[10];
    signal output is_empty;

    // Lower bounds: max(a_l, b_l)
    component g0 = GreaterThan(32); g0.in[0] <== a[0]; g0.in[1] <== b[0];
    out[0] <== b[0] + g0.out * (a[0] - b[0]);

    component g2 = GreaterThan(32); g2.in[0] <== a[2]; g2.in[1] <== b[2];
    out[2] <== b[2] + g2.out * (a[2] - b[2]);

    component g4 = GreaterThan(16); g4.in[0] <== a[4]; g4.in[1] <== b[4];
    out[4] <== b[4] + g4.out * (a[4] - b[4]);

    component g6 = GreaterThan(16); g6.in[0] <== a[6]; g6.in[1] <== b[6];
    out[6] <== b[6] + g6.out * (a[6] - b[6]);

    // Upper bounds: min(a_u, b_u)
    component l1 = LessThan(32); l1.in[0] <== a[1]; l1.in[1] <== b[1];
    out[1] <== b[1] + l1.out * (a[1] - b[1]);

    component l3 = LessThan(32); l3.in[0] <== a[3]; l3.in[1] <== b[3];
    out[3] <== b[3] + l3.out * (a[3] - b[3]);

    component l5 = LessThan(16); l5.in[0] <== a[5]; l5.in[1] <== b[5];
    out[5] <== b[5] + l5.out * (a[5] - b[5]);

    component l7 = LessThan(16); l7.in[0] <== a[7]; l7.in[1] <== b[7];
    out[7] <== b[7] + l7.out * (a[7] - b[7]);

    // Protocol intersection
    out[8] <== a[8] * b[8];
    out[9] <== a[9] * b[9];

    component emp = BoxIsEmpty();
    for (var i = 0; i < 10; i++) {
        emp.box[i] <== out[i];
    }
    is_empty <== emp.out;
}

template BoxContains() {
    // Returns 1 iff outer >= inner (full 5D containment). Assumes both range-checked.
    // Uses LessEqThan(33) for 32-bit unsigned and LessEqThan(17) for 16-bit unsigned
    // so in[1] + 1 never overflows 2^n at IPV4_MAX / PORT_MAX.
    signal input outer[10];
    signal input inner[10];
    signal output out;

    component outEmp = BoxIsEmpty();
    component inEmp  = BoxIsEmpty();
    for (var i = 0; i < 10; i++) {
        outEmp.box[i] <== outer[i];
        inEmp.box[i]  <== inner[i];
    }

    component le0 = LessEqThan(33); le0.in[0] <== outer[0]; le0.in[1] <== inner[0];
    component le1 = LessEqThan(33); le1.in[0] <== inner[1]; le1.in[1] <== outer[1];
    component le2 = LessEqThan(33); le2.in[0] <== outer[2]; le2.in[1] <== inner[2];
    component le3 = LessEqThan(33); le3.in[0] <== inner[3]; le3.in[1] <== outer[3];
    component le4 = LessEqThan(17); le4.in[0] <== outer[4]; le4.in[1] <== inner[4];
    component le5 = LessEqThan(17); le5.in[0] <== inner[5]; le5.in[1] <== outer[5];
    component le6 = LessEqThan(17); le6.in[0] <== outer[6]; le6.in[1] <== inner[6];
    component le7 = LessEqThan(17); le7.in[0] <== inner[7]; le7.in[1] <== outer[7];

    // inner_p => outer_p  <=>  1 - inner_p * (1 - outer_p)
    signal p8_ok <== 1 - inner[8] * (1 - outer[8]);
    signal p9_ok <== 1 - inner[9] * (1 - outer[9]);

    signal c1 <== (1 - outEmp.out) * le0.out;
    signal c2 <== c1 * le1.out;
    signal c3 <== c2 * le2.out;
    signal c4 <== c3 * le3.out;
    signal c5 <== c4 * le4.out;
    signal c6 <== c5 * le5.out;
    signal c7 <== c6 * le6.out;
    signal c8 <== c7 * le7.out;
    signal c9 <== c8 * p8_ok;
    signal nonempty_ok <== c9 * p9_ok;

    // If inner is empty, containment holds unconditionally; else require nonempty_ok
    component res = BoolOr();
    res.a <== inEmp.out;
    res.b <== nonempty_ok;
    out <== res.out;
}

template BoxEqual() {
    signal input a[10];
    signal input b[10];
    signal output out;

    component eq[10];
    signal acc[11];
    acc[0] <== 1;
    for (var i = 0; i < 10; i++) {
        eq[i] = IsEqual();
        eq[i].in[0] <== a[i];
        eq[i].in[1] <== b[i];
        acc[i + 1] <== acc[i] * eq[i].out;
    }
    out <== acc[10];
}

template IntAxesEqual() {
    signal input a[10];
    signal input b[10];
    signal output out;

    component eq[8];
    signal acc[9];
    acc[0] <== 1;
    for (var i = 0; i < 8; i++) {
        eq[i] = IsEqual();
        eq[i].in[0] <== a[i];
        eq[i].in[1] <== b[i];
        acc[i + 1] <== acc[i] * eq[i].out;
    }
    out <== acc[8];
}

template RulePrecedes(d) {
    // Strictly checks (prio_j, slot_j) < (prio_i, slot_i).
    // Assumes prio_* are 32-bit range-checked and slot_* are d-bit range-checked.
    signal input prio_j;
    signal input slot_j;
    signal input prio_i;
    signal input slot_i;
    signal output out;

    component ltP = LessThan(32); ltP.in[0] <== prio_j; ltP.in[1] <== prio_i;
    component eqP = IsEqual();    eqP.in[0] <== prio_j; eqP.in[1] <== prio_i;
    component ltS = LessThan(d);  ltS.in[0] <== slot_j; ltS.in[1] <== slot_i;

    out <== ltP.out + eqP.out * ltS.out;
}

// ---------------------------------------------------------------------------
// 4. Depth-b binary axis-split covering certificate verification
// ---------------------------------------------------------------------------

template VerifySplitNode() {
    // Assumes parent, left, right are already range-checked!
    // split_kind: 0 = TRIVIAL_EMPTY_RIGHT, 1 = PROTO_AXIS, 2 = INT_AXIS
    signal input active;
    signal input parent[10];
    signal input left[10];
    signal input right[10];
    signal input split_kind;
    signal input axis;        // 0..3 for INT_AXIS
    signal input split_point; // 32-bit integer

    active * (active - 1) === 0;
    component rcSp = Num2Bits(32);
    rcSp.in <== split_point;

    // Enforce split_kind in {0, 1, 2}
    signal sk_m1 <== split_kind - 1;
    signal sk_p <== split_kind * sk_m1;
    sk_p * (split_kind - 2) === 0;

    component isTriv  = IsEqual(); isTriv.in[0]  <== split_kind; isTriv.in[1]  <== 0;
    component isProto = IsEqual(); isProto.in[0] <== split_kind; isProto.in[1] <== 1;
    component isInt   = IsEqual(); isInt.in[0]   <== split_kind; isInt.in[1]   <== 2;

    component pEmp = BoxIsEmpty();
    component lEmp = BoxIsEmpty();
    component rEmp = BoxIsEmpty();
    for (var i = 0; i < 10; i++) {
        pEmp.box[i] <== parent[i];
        lEmp.box[i] <== left[i];
        rEmp.box[i] <== right[i];
    }

    // If active && parent is empty -> both children MUST be empty
    signal act_emp <== active * pEmp.out;
    act_emp * (1 - lEmp.out) === 0;
    act_emp * (1 - rEmp.out) === 0;

    signal act_nonemp <== active * (1 - pEmp.out);

    // --- Mode 0: TRIVIAL_EMPTY_RIGHT (left == parent && right is empty) ---
    component eqLP = BoxEqual();
    for (var i = 0; i < 10; i++) {
        eqLP.a[i] <== left[i];
        eqLP.b[i] <== parent[i];
    }
    signal triv_ok <== eqLP.out * rEmp.out;

    // --- Mode 1: PROTO_AXIS ---
    component lIntEq = IntAxesEqual();
    component rIntEq = IntAxesEqual();
    for (var i = 0; i < 10; i++) {
        lIntEq.a[i] <== left[i];  lIntEq.b[i] <== parent[i];
        rIntEq.a[i] <== right[i]; rIntEq.b[i] <== parent[i];
    }
    component lIntOk = BoolOr(); lIntOk.a <== lEmp.out; lIntOk.b <== lIntEq.out;
    component rIntOk = BoolOr(); rIntOk.a <== rEmp.out; rIntOk.b <== rIntEq.out;

    signal l_tcp <== (1 - lEmp.out) * left[8];
    signal r_tcp <== (1 - rEmp.out) * right[8];
    signal l_udp <== (1 - lEmp.out) * left[9];
    signal r_udp <== (1 - rEmp.out) * right[9];
    component uTcp = BoolOr(); uTcp.a <== l_tcp; uTcp.b <== r_tcp;
    component uUdp = BoolOr(); uUdp.a <== l_udp; uUdp.b <== r_udp;
    component tcpEq = IsEqual(); tcpEq.in[0] <== uTcp.out; tcpEq.in[1] <== parent[8];
    component udpEq = IsEqual(); udpEq.in[0] <== uUdp.out; udpEq.in[1] <== parent[9];

    signal pr1 <== lIntOk.out * rIntOk.out;
    signal pr2 <== tcpEq.out * udpEq.out;
    signal proto_ok <== pr1 * pr2;

    // --- Mode 2: INT_AXIS ---
    // Enforce axis in {0,1,2,3} when isInt
    component axEq[4];
    for (var ax = 0; ax < 4; ax++) {
        axEq[ax] = IsEqual();
        axEq[ax].in[0] <== axis;
        axEq[ax].in[1] <== ax;
    }
    signal ax_valid <== axEq[0].out + axEq[1].out + axEq[2].out + axEq[3].out;
    // Per-axis equality for all 4 integer axes + protocol equality
    component eqL_l[4]; component eqL_u[4];
    component eqR_l[4]; component eqR_u[4];
    component leSplit[4]; component ltSplit[4];
    component eqLuS[4]; component eqRlS1[4];

    signal s1[4];
    signal s2[4];
    signal sp1[4];
    signal sp2[4];
    signal sp3[4];
    signal sp12[4];
    signal axis_same_both[4];
    signal axis_split_ok[4];

    for (var ax = 0; ax < 4; ax++) {
        var li = 2 * ax;
        var ui = 2 * ax + 1;

        eqL_l[ax] = IsEqual(); eqL_l[ax].in[0] <== left[li];  eqL_l[ax].in[1] <== parent[li];
        eqL_u[ax] = IsEqual(); eqL_u[ax].in[0] <== left[ui];  eqL_u[ax].in[1] <== parent[ui];
        eqR_l[ax] = IsEqual(); eqR_l[ax].in[0] <== right[li]; eqR_l[ax].in[1] <== parent[li];
        eqR_u[ax] = IsEqual(); eqR_u[ax].in[0] <== right[ui]; eqR_u[ax].in[1] <== parent[ui];

        s1[ax] <== eqL_l[ax].out * eqL_u[ax].out;
        s2[ax] <== eqR_l[ax].out * eqR_u[ax].out;
        axis_same_both[ax] <== s1[ax] * s2[ax];

        // Split condition on ax: parent_l <= s < parent_u, left=[parent_l, s], right=[s+1, parent_u]
        leSplit[ax] = LessEqThan(33); leSplit[ax].in[0] <== parent[li]; leSplit[ax].in[1] <== split_point;
        ltSplit[ax] = LessThan(33);   ltSplit[ax].in[0] <== split_point; ltSplit[ax].in[1] <== parent[ui];
        eqLuS[ax]   = IsEqual();      eqLuS[ax].in[0]   <== left[ui];    eqLuS[ax].in[1]   <== split_point;
        eqRlS1[ax]  = IsEqual();      eqRlS1[ax].in[0]  <== right[li];   eqRlS1[ax].in[1]  <== split_point + 1;

        sp1[ax]  <== leSplit[ax].out * ltSplit[ax].out;
        sp2[ax]  <== eqL_l[ax].out * eqLuS[ax].out;
        sp3[ax]  <== eqRlS1[ax].out * eqR_u[ax].out;
        sp12[ax] <== sp1[ax] * sp2[ax];
        axis_split_ok[ax] <== sp12[ax] * sp3[ax];
    }

    // Protocol bits must match parent on both children for INT_AXIS
    component eqLp8 = IsEqual(); eqLp8.in[0] <== left[8];  eqLp8.in[1] <== parent[8];
    component eqLp9 = IsEqual(); eqLp9.in[0] <== left[9];  eqLp9.in[1] <== parent[9];
    component eqRp8 = IsEqual(); eqRp8.in[0] <== right[8]; eqRp8.in[1] <== parent[8];
    component eqRp9 = IsEqual(); eqRp9.in[0] <== right[9]; eqRp9.in[1] <== parent[9];
    signal pL_ok <== eqLp8.out * eqLp9.out;
    signal pR_ok <== eqRp8.out * eqRp9.out;
    signal pBoth_ok <== pL_ok * pR_ok;

    // For each axis ax: if ax == selected axis -> require axis_split_ok[ax], else require axis_same_both[ax]
    signal per_ax_ok[4];
    for (var ax = 0; ax < 4; ax++) {
        per_ax_ok[ax] <== axis_same_both[ax] + axEq[ax].out * (axis_split_ok[ax] - axis_same_both[ax]);
    }
    signal io1 <== per_ax_ok[0] * per_ax_ok[1];
    signal io2 <== per_ax_ok[2] * per_ax_ok[3];
    signal io3 <== io1 * io2;
    signal io4 <== io3 * pBoth_ok;
    signal int_ok <== io4 * ax_valid;

    // Enforce selected mode holds whenever active && !parent_empty
    signal m_triv  <== isTriv.out  * triv_ok;
    signal m_proto <== isProto.out * proto_ok;
    signal m_int   <== isInt.out   * int_ok;
    signal mode_ok <== m_triv + m_proto + m_int;
    act_nonemp * (1 - mode_ok) === 0;
}

// Shared root, partition, and nonempty-leaf checks for both citation backends.
template CoverTreeGeometry(b) {
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;
    signal input active;
    signal input root_risk_box[10];
    signal input tree_boxes[TOTAL_BOXES][10];
    signal input split_kind[NUM_INTERNAL];
    signal input split_axis[NUM_INTERNAL];
    signal input split_point[NUM_INTERNAL];
    signal output need_leaf[NUM_LEAVES];

    active * (active - 1) === 0;

    // Range-check ALL boxes in the tree unconditionally
    component rcTree[TOTAL_BOXES];
    for (var k = 0; k < TOTAL_BOXES; k++) {
        rcTree[k] = RangeCheckBox();
        for (var i = 0; i < 10; i++) {
            rcTree[k].box[i] <== tree_boxes[k][i];
        }
    }

    // Bind tree root box == root_risk_box when active
    component eqRoot = BoxEqual();
    for (var i = 0; i < 10; i++) {
        eqRoot.a[i] <== tree_boxes[0][i];
        eqRoot.b[i] <== root_risk_box[i];
    }
    active * (1 - eqRoot.out) === 0;

    // Verify all internal split nodes
    component splits[NUM_INTERNAL];
    for (var k = 0; k < NUM_INTERNAL; k++) {
        splits[k] = VerifySplitNode();
        splits[k].active <== active;
        for (var i = 0; i < 10; i++) {
            splits[k].parent[i] <== tree_boxes[k][i];
            splits[k].left[i]   <== tree_boxes[2 * k + 1][i];
            splits[k].right[i]  <== tree_boxes[2 * k + 2][i];
        }
        splits[k].split_kind  <== split_kind[k];
        splits[k].axis        <== split_axis[k];
        splits[k].split_point <== split_point[k];
    }

    component leafEmp[NUM_LEAVES];
    for (var l = 0; l < NUM_LEAVES; l++) {
        var boxIdx = NUM_INTERNAL + l;
        leafEmp[l] = BoxIsEmpty();
        for (var i = 0; i < 10; i++) {
            leafEmp[l].box[i] <== tree_boxes[boxIdx][i];
        }
        need_leaf[l] <== active * (1 - leafEmp[l].out);

    }
}

template VerifyCoverCert(d, b) {
    // Fixed full binary tree of depth b:
    //   num_nodes = 2^b - 1 internal nodes (heap index 0 .. 2^b - 2)
    //   num_leaves = 2^b leaves (index 0 .. 2^b - 1, corresponding to heap index 2^b-1 .. 2^(b+1)-2)
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;

    signal input active;
    signal input root_risk_box[10]; // assumed range-checked by caller
    signal input allow_slot;        // assumed d-bit range-checked by caller
    signal input allow_prio;        // assumed 32-bit range-checked by caller
    signal input cfg_root;
    signal input aux_root;

    // Full heap of boxes: node 0 is root, children of k are 2k+1 and 2k+2
    signal input tree_boxes[TOTAL_BOXES][10];
    signal input split_kind[NUM_INTERNAL];
    signal input split_axis[NUM_INTERNAL];
    signal input split_point[NUM_INTERNAL];

    // Leaf citations (for each of the 2^b leaves)
    signal input cite_slot[NUM_LEAVES];
    signal input deny_prio[NUM_LEAVES];
    signal input deny_action[NUM_LEAVES];
    signal input deny_box[NUM_LEAVES][10];
    signal input deny_cfg_salt[NUM_LEAVES];
    signal input deny_cfg_sibs[NUM_LEAVES][d];
    signal input deny_aux_salt[NUM_LEAVES];
    signal input deny_aux_sibs[NUM_LEAVES][d];

    component geometry = CoverTreeGeometry(b);
    geometry.active <== active;
    geometry.root_risk_box <== root_risk_box;
    geometry.tree_boxes <== tree_boxes;
    geometry.split_kind <== split_kind;
    geometry.split_axis <== split_axis;
    geometry.split_point <== split_point;

    // Verify all 2^b leaves
    component slotBits[NUM_LEAVES];
    component rcDeny[NUM_LEAVES];
    component cfgLH[NUM_LEAVES];
    component cfgMP[NUM_LEAVES];
    component auxLH[NUM_LEAVES];
    component auxMP[NUM_LEAVES];
    component prec[NUM_LEAVES];
    component cont[NUM_LEAVES];
    signal need_leaf[NUM_LEAVES];

    for (var l = 0; l < NUM_LEAVES; l++) {
        var boxIdx = NUM_INTERNAL + l;
        need_leaf[l] <== geometry.need_leaf[l];

        // Single d-bit decomposition of cite_slot used consistently across
        // CfgLeafHash, AuxLeafHash, Merkle paths, AND RulePrecedes!
        slotBits[l] = Num2Bits(d);
        slotBits[l].in <== cite_slot[l];

        rcDeny[l] = RangeCheckRule();
        rcDeny[l].prio   <== deny_prio[l];
        rcDeny[l].action <== deny_action[l];
        for (var i = 0; i < 10; i++) {
            rcDeny[l].box[i] <== deny_box[l][i];
        }

        // 1. Verify DENY exists in cfg_root at cite_slot[l]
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

        // 2. Enforce action == DENY (1)
        need_leaf[l] * (1 - rcDeny[l].is_deny) === 0;

        // 3. Enforce strict priority (deny_prio, cite_slot) < (allow_prio, allow_slot)
        prec[l] = RulePrecedes(d);
        prec[l].prio_j <== deny_prio[l];
        prec[l].slot_j <== cite_slot[l];
        prec[l].prio_i <== allow_prio;
        prec[l].slot_i <== allow_slot;
        need_leaf[l] * (1 - prec[l].out) === 0;

        // 4. Enforce full 5D containment deny_box >= leaf_box
        cont[l] = BoxContains();
        for (var i = 0; i < 10; i++) {
            cont[l].outer[i] <== deny_box[l][i];
            cont[l].inner[i] <== tree_boxes[boxIdx][i];
        }
        need_leaf[l] * (1 - cont[l].out) === 0;

        // 5. Enforce lock bit == 1 in aux_root at EXACT SAME cite_slot[l]
        auxLH[l] = AuxLeafHash();
        auxLH[l].slot_idx <== cite_slot[l];
        auxLH[l].lock_bit <== 1;
        auxLH[l].aux_salt <== deny_aux_salt[l];

        auxMP[l] = MerkleRootFromLeaf(d);
        auxMP[l].leaf_hash <== auxLH[l].out;
        for (var bit = 0; bit < d; bit++) {
            auxMP[l].idx_bits[bit] <== slotBits[l].out[bit];
            auxMP[l].siblings[bit] <== deny_aux_sibs[l][bit];
        }
        need_leaf[l] * (auxMP[l].root - aux_root) === 0;
    }
}

// The cited slot stays private. Both lookups use the same range-checked selector.
template VerifyCoverCertLookup(d, b, checkAuxLock) {
    assert(checkAuxLock == 0 || checkAuxLock == 1);
    var N = 1 << d;
    var NUM_INTERNAL = (1 << b) - 1;
    var NUM_LEAVES = 1 << b;
    var TOTAL_BOXES = (1 << (b + 1)) - 1;

    signal input active;
    signal input root_risk_box[10];
    signal input allow_slot;
    signal input allow_prio;
    signal input cfg_leaves[N];
    signal input aux_locks[N * checkAuxLock];
    signal input tree_boxes[TOTAL_BOXES][10];
    signal input split_kind[NUM_INTERNAL];
    signal input split_axis[NUM_INTERNAL];
    signal input split_point[NUM_INTERNAL];
    signal input cite_slot[NUM_LEAVES];
    signal input deny_prio[NUM_LEAVES];
    signal input deny_action[NUM_LEAVES];
    signal input deny_box[NUM_LEAVES][10];
    signal input deny_cfg_salt[NUM_LEAVES];

    component geometry = CoverTreeGeometry(b);
    geometry.active <== active;
    geometry.root_risk_box <== root_risk_box;
    geometry.tree_boxes <== tree_boxes;
    geometry.split_kind <== split_kind;
    geometry.split_axis <== split_axis;
    geometry.split_point <== split_point;

    component slotBits[NUM_LEAVES];
    component eq[NUM_LEAVES][N];
    component rcDeny[NUM_LEAVES];
    component cfgLH[NUM_LEAVES];
    component prec[NUM_LEAVES];
    component cont[NUM_LEAVES];
    signal cfgAcc[NUM_LEAVES][N + 1];
    signal lockAcc[NUM_LEAVES * checkAuxLock][N + 1];

    for (var l = 0; l < NUM_LEAVES; l++) {
        slotBits[l] = Num2Bits(d);
        slotBits[l].in <== cite_slot[l];
        cfgAcc[l][0] <== 0;
        if (checkAuxLock == 1) {
            lockAcc[l][0] <== 0;
        }
        for (var i = 0; i < N; i++) {
            eq[l][i] = IsEqual();
            eq[l][i].in[0] <== cite_slot[l];
            eq[l][i].in[1] <== i;
            cfgAcc[l][i + 1] <== cfgAcc[l][i] + eq[l][i].out * cfg_leaves[i];
            if (checkAuxLock == 1) {
                lockAcc[l][i + 1] <== lockAcc[l][i] + eq[l][i].out * aux_locks[i];
            }
        }

        rcDeny[l] = RangeCheckRule();
        rcDeny[l].prio <== deny_prio[l];
        rcDeny[l].action <== deny_action[l];
        rcDeny[l].box <== deny_box[l];
        cfgLH[l] = CfgLeafHash();
        cfgLH[l].slot_idx <== cite_slot[l];
        cfgLH[l].word0 <== rcDeny[l].word0;
        cfgLH[l].word1 <== rcDeny[l].word1;
        cfgLH[l].cfg_salt <== deny_cfg_salt[l];
        geometry.need_leaf[l] * (cfgLH[l].out - cfgAcc[l][N]) === 0;
        geometry.need_leaf[l] * (1 - rcDeny[l].is_deny) === 0;

        prec[l] = RulePrecedes(d);
        prec[l].prio_j <== deny_prio[l];
        prec[l].slot_j <== cite_slot[l];
        prec[l].prio_i <== allow_prio;
        prec[l].slot_i <== allow_slot;
        geometry.need_leaf[l] * (1 - prec[l].out) === 0;

        cont[l] = BoxContains();
        cont[l].outer <== deny_box[l];
        cont[l].inner <== tree_boxes[NUM_INTERNAL + l];
        geometry.need_leaf[l] * (1 - cont[l].out) === 0;
        if (checkAuxLock == 1) {
            geometry.need_leaf[l] * (1 - lockAcc[l][N]) === 0;
        }
    }
}
