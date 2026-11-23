pragma circom 2.0.0;

include "fw_common.circom";

// Identical deterministic risk-pool binding independent of citation backend.
template FullRiskPool(d, Q, K_cov) {
    var N = 1 << d;
    var NQ = N * Q;
    assert(d <= 12 && Q > 0 && Q <= 256 && NQ < (1 << 16));
    assert(K_cov >= 0 && K_cov < (1 << 16));
    signal input policy_boxes[Q][10];
    signal input rules_prio[N];
    signal input rules_allow[N];
    signal input rules_box[N][10];
    signal input pool_slot[K_cov];
    signal input pool_q[K_cov];
    signal input pool_prio[K_cov];
    signal input pool_box[K_cov][10];
    signal output pool_active[K_cov];

    // 2. Scan all N * Q pairs (i, q) and compute running prefix counter cnt[m]
    component inters[N][Q];
    signal is_risky[NQ];
    signal cnt[NQ + 1];
    signal act_meta[NQ];
    signal act_w0[NQ];
    signal act_w1[NQ];
    cnt[0] <== 0;

    for (var i = 0; i < N; i++) {
        for (var q = 0; q < Q; q++) {
            var m = i * Q + q;
            inters[i][q] = BoxIntersect();
            for (var j = 0; j < 10; j++) {
                inters[i][q].a[j] <== policy_boxes[q][j];
                inters[i][q].b[j] <== rules_box[i][j];
            }
            is_risky[m] <== rules_allow[i] * (1 - inters[i][q].is_empty);
            cnt[m + 1]  <== cnt[m] + is_risky[m];

            // Injective linear pack (all fields already range-checked!)
            act_meta[m] <== i + q * (1 << 12) + rules_prio[i] * (1 << 20);
            act_w0[m]   <== inters[i][q].out[0]
                          + inters[i][q].out[1] * (1 << 32)
                          + inters[i][q].out[2] * (1 << 64)
                          + inters[i][q].out[3] * (1 << 96);
            act_w1[m]   <== inters[i][q].out[4]
                          + inters[i][q].out[5] * (1 << 16)
                          + inters[i][q].out[6] * (1 << 32)
                          + inters[i][q].out[7] * (1 << 48)
                          + inters[i][q].out[8] * (1 << 64)
                          + inters[i][q].out[9] * (1 << 65);
        }
    }

    // Enforce global risk count <= K_cov strictly in R1CS
    component capCheck = LessEqThan(16);
    capCheck.in[0] <== cnt[NQ];
    capCheck.in[1] <== K_cov;
    capCheck.out === 1;

    // 3. Range-check pool slots & verify covering certificates for active pool slots
    component poolActLT[K_cov];
    component rcPoolSlot[K_cov];
    component rcPoolQ[K_cov];
    component rcPoolPrio[K_cov];
    component rcPoolBox[K_cov];
    signal pool_meta[K_cov];

    for (var s = 0; s < K_cov; s++) {
        poolActLT[s] = LessThan(16);
        poolActLT[s].in[0] <== s;
        poolActLT[s].in[1] <== cnt[NQ];
        pool_active[s] <== poolActLT[s].out;

        rcPoolSlot[s] = Num2Bits(d);  rcPoolSlot[s].in <== pool_slot[s];
        rcPoolQ[s]    = Num2Bits(8);  rcPoolQ[s].in    <== pool_q[s];
        rcPoolPrio[s] = Num2Bits(32); rcPoolPrio[s].in <== pool_prio[s];

        rcPoolBox[s] = RangeCheckBox();
        for (var j = 0; j < 10; j++) {
            rcPoolBox[s].box[j] <== pool_box[s][j];
        }
        pool_meta[s] <== pool_slot[s] + pool_q[s] * (1 << 12) + pool_prio[s] * (1 << 20);

    }

    // 4. Deterministic 1-to-1 binding: every m with is_risky[m] == 1 MUST match pool[cnt[m]]
    component eqSlot[NQ][K_cov];
    signal acc_meta[NQ][K_cov + 1];
    signal acc_w0[NQ][K_cov + 1];
    signal acc_w1[NQ][K_cov + 1];

    for (var m = 0; m < NQ; m++) {
        acc_meta[m][0] <== 0;
        acc_w0[m][0]   <== 0;
        acc_w1[m][0]   <== 0;
        for (var s = 0; s < K_cov; s++) {
            eqSlot[m][s] = IsEqual();
            eqSlot[m][s].in[0] <== cnt[m];
            eqSlot[m][s].in[1] <== s;

            acc_meta[m][s + 1] <== acc_meta[m][s] + eqSlot[m][s].out * pool_meta[s];
            acc_w0[m][s + 1]   <== acc_w0[m][s]   + eqSlot[m][s].out * rcPoolBox[s].word0;
            acc_w1[m][s + 1]   <== acc_w1[m][s]   + eqSlot[m][s].out * rcPoolBox[s].word1;
        }
        is_risky[m] * (acc_meta[m][K_cov] - act_meta[m]) === 0;
        is_risky[m] * (acc_w0[m][K_cov]   - act_w0[m])   === 0;
        is_risky[m] * (acc_w1[m][K_cov]   - act_w1[m])   === 0;
    }
}
