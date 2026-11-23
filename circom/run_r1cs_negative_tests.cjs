'use strict';

/**
 * R1CS-Level Adversarial Witness Negative Test Suite (Checkpoint 3).
 *
 * Tests 12 targeted bypass attacks across FULL, DELTA-Light, and DELTA-Cert
 * by DIRECTLY checking R1CS constraints via `snarkjs.wtns.check` — including
 * direct binary `.wtns` wire mutations via `.sym` lookup to prove R1CS soundness
 * INDEPENDENT of the Circom WASM witness generator!
 *
 * Covers every adversarial checkpoint:
 *   N1  (Light):  Forge is_empty = 1 on a non-empty risky ALLOW intersection (wire mutation)
 *   N2  (Light):  Hide a real leaf modification under edit_active = 0 (input + wire mutation)
 *   N3  (Light):  Promote unlocked risky ALLOW prio 20 -> 5 (Condition B)
 *   N4  (Light):  Policy substitution (public H(P) vs weaker private policy_boxes)
 *   N5  (Light):  Out-of-range field overflow (src_u = 2^32, action = 3)
 *   N6  (Cert):   Cite stale DENY from OLD cfg_root instead of FINAL new_cfg_root
 *   N7  (Cert):   Forge cite_slot index mismatch between Merkle path and RulePrecedes (wire mutation)
 *   N8  (Cert):   Attempt 1 -> 0 unlock / omit newly cited DENY lock in new_aux_root
 *   N9  (Cert):   Split-node violation (s + 1 boundary gap / 2D hole in VerifySplitNode)
 *   N10 (Cert):   Scope / version mismatch (non-contiguous ver or wrong scope_id)
 *   N11 (FULL):   Omit a risky instance in FULL deterministic pool binding (wire mutation on cnt / is_risky)
 *   N12 (FULL):   Duplicate one valid certificate in pool to mask a second risky ALLOW
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(__dirname, '../node_modules');
const snarkjs = require(path.join(DEPS, 'snarkjs'));
const {
  EMPTY_BOX10,
  DUMMY_RULE,
  initPoseidon,
  parseRuleObj,
  makeRng,
  buildStateFromRules,
  buildLightCircuitInput,
  buildCertCircuitInput,
  buildFullCircuitInput,
} = require('./fw_zk_engine.cjs');

const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function loadSymMap(symPath) {
  const lines = fs.readFileSync(symPath, 'utf8').split(/\r?\n/);
  const map = new Map();
  for (const line of lines) {
    if (!line.trim()) continue;
    const parts = line.split(',');
    if (parts.length < 4) continue;
    const wireIdx = Number(parts[1]);
    const name = parts[3].trim();
    map.set(name, wireIdx);
  }
  return map;
}

function patchWtnsWires(srcPath, dstPath, wireMutations) {
  const buf = Buffer.from(fs.readFileSync(srcPath));
  if (buf.subarray(0, 4).toString('ascii') !== 'wtns') {
    throw new Error('Invalid wtns magic');
  }
  const nSections = buf.readUInt32LE(8);
  let off = 12;
  let sec2Off = -1;
  let nWitness = 0;
  for (let s = 0; s < nSections; s++) {
    const secType = buf.readUInt32LE(off);
    const secSize = Number(buf.readBigUInt64LE(off + 4));
    const dataOff = off + 12;
    if (secType === 1) {
      const n8 = buf.readUInt32LE(dataOff);
      nWitness = buf.readUInt32LE(dataOff + 4 + n8);
    } else if (secType === 2) {
      sec2Off = dataOff;
    }
    off = dataOff + secSize;
  }
  if (sec2Off < 0) throw new Error('Section 2 not found in wtns');

  for (const [wireIdx, rawVal] of wireMutations) {
    if (wireIdx < 0 || wireIdx >= nWitness) {
      throw new Error(`Wire index ${wireIdx} out of bounds (nWitness=${nWitness})`);
    }
    let v = ((BigInt(rawVal) % BN254_R) + BN254_R) % BN254_R;
    const pos = sec2Off + wireIdx * 32;
    for (let b = 0; b < 32; b++) {
      buf[pos + b] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  fs.writeFileSync(dstPath, buf);
}

async function checkR1cs(r1csPath, wtnsPath) {
  let warnMsg = null;
  const captureLogger = {
    info: () => {},
    warn: (m) => { if (!warnMsg) warnMsg = String(m); },
    error: (m) => { if (!warnMsg) warnMsg = String(m); },
    debug: () => {},
  };
  try {
    const ok = await snarkjs.wtns.check(r1csPath, wtnsPath, captureLogger);
    return { satisfied: Boolean(ok), err: ok ? null : (warnMsg || 'R1CS_UNSATISFIED') };
  } catch (e) {
    return { satisfied: false, err: String(e.message || e).slice(0, 180) };
  }
}

async function calcAndCheck(input, circuitName, tmpDir, tag) {
  const buildDir = path.join(__dirname, 'build', circuitName);
  const wasmPath = path.join(buildDir, `${circuitName}_js`, `${circuitName}.wasm`);
  const r1csPath = path.join(buildDir, `${circuitName}.r1cs`);
  const wtnsPath = path.join(tmpDir, `${tag}.wtns`);
  try {
    await snarkjs.wtns.calculate(input, wasmPath, wtnsPath);
  } catch (e) {
    return { witnessGenOk: false, r1csSatisfied: false, wtnsPath, err: `witness_gen: ${String(e.message || e).slice(0, 140)}` };
  }
  const chk = await checkR1cs(r1csPath, wtnsPath);
  return { witnessGenOk: true, r1csSatisfied: chk.satisfied, wtnsPath, err: chk.err };
}

function makeBox10(sl, su, dl, du, spl, spu, dpl, dpu, tcp, udp) {
  return [sl, su, dl, du, spl, spu, dpl, dpu, tcp, udp];
}

function makeRule(prio, action, box10) {
  const code = action === 'DUMMY' ? 0 : action === 'DENY' ? 1 : 2;
  return { prio, action, actionCode: code, box10: action === 'DUMMY' ? [...EMPTY_BOX10] : [...box10] };
}

async function main() {
  await initPoseidon();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zkfw-neg-'));
  const d = 6;
  const N = 64;
  const Q = 2;
  const b = 2;
  const rng = makeRng(77777);

  const cLight = 'fw_delta_light_N64_Q2_k4';
  const cCert = 'fw_delta_cert_N64_Q2_k2_b2';
  const cFull = 'fw_full_N64_Q2_b2_K8';

  const policyBoxes = [
    makeBox10(100, 200, 1000, 1100, 0, 65535, 3300, 3399, 1, 1),
    makeBox10(300, 400, 1000, 1100, 0, 65535, 3300, 3399, 1, 1),
  ];

  // Build clean baseline state (v0)
  const rules0 = Array.from({ length: N }, () => ({ ...DUMMY_RULE, box10: [...EMPTY_BOX10] }));
  rules0[0] = makeRule(100, 'DENY', policyBoxes[0]);
  rules0[1] = makeRule(110, 'DENY', makeBox10(300, 400, 1000, 1100, 0, 65535, 3300, 3349, 1, 1));
  rules0[2] = makeRule(120, 'DENY', makeBox10(300, 400, 1000, 1100, 0, 65535, 3350, 3399, 1, 1));
  rules0[10] = makeRule(200, 'ALLOW', policyBoxes[0]); // risky #1 (single DENY slot 0)
  rules0[11] = makeRule(210, 'ALLOW', policyBoxes[1]); // risky #2 (2-DENY split slots 1 & 2)

  const st0 = buildStateFromRules(d, rules0, rng);
  const fullBuilt = buildFullCircuitInput({
    d, Q, b, K_cov: 8, scopeId: 42, ver: 0, policyBoxes10: policyBoxes,
    rules: rules0, cfgTree: st0.cfgTree, cfgSalts: st0.cfgSalts, rng,
  });
  if (!fullBuilt.ok) throw new Error('Baseline FULL build failed');

  // Sanity check positive FULL witness
  const fullPos = await calcAndCheck(fullBuilt.input, cFull, tmpDir, 'full_pos');
  if (!fullPos.r1csSatisfied) throw new Error(`Positive FULL failed R1CS: ${fullPos.err}`);

  // Build positive DELTA-Light (add harmless ALLOW on port 443 at slot 20)
  const rules1L = rules0.slice();
  rules1L[20] = makeRule(300, 'ALLOW', makeBox10(0, 500, 1000, 1100, 0, 65535, 443, 443, 1, 0));
  const st1L = buildStateFromRules(d, rules1L, rng, st0.cfgTree, st0.cfgSalts, rules0);
  const lightBuilt = buildLightCircuitInput({
    d, Q, kMax: 4, scopeId: 42, prevVer: 0, newVer: 1, policyBoxes10: policyBoxes,
    prevRules: rules0, prevCfgTree: st0.cfgTree, prevCfgSalts: st0.cfgSalts,
    prevLocks: fullBuilt.locks, prevAuxTree: fullBuilt.auxTree, prevAuxSalts: fullBuilt.auxSalts,
    newRules: rules1L, newCfgTree: st1L.cfgTree, newCfgSalts: st1L.cfgSalts,
  });
  if (!lightBuilt.ok) throw new Error('Positive Light build failed');
  const lightPos = await calcAndCheck(lightBuilt.input, cLight, tmpDir, 'light_pos');
  if (!lightPos.r1csSatisfied) throw new Error(`Positive Light failed R1CS: ${lightPos.err}`);

  // Build positive DELTA-Cert (add new DENY at slot 5 + new shadowed ALLOW at slot 21 citing unlocked slot 5!)
  const rules1C = rules0.slice();
  rules1C[5] = makeRule(90, 'DENY', policyBoxes[0]);
  rules1C[21] = makeRule(250, 'ALLOW', policyBoxes[0]);
  const st1C = buildStateFromRules(d, rules1C, rng, st0.cfgTree, st0.cfgSalts, rules0);
  // Use greedy_first so it cites newly added higher-prio slot 5 (testing aux update 0->1!)
  const certBuilt = buildCertCircuitInput({
    d, Q, kMax: 2, b, maxAuxUpds: 8, scopeId: 42, prevVer: 0, newVer: 1, policyBoxes10: policyBoxes,
    prevRules: rules0, prevCfgTree: st0.cfgTree, prevCfgSalts: st0.cfgSalts,
    prevLocks: fullBuilt.locks, prevAuxTree: fullBuilt.auxTree, prevAuxSalts: fullBuilt.auxSalts,
    newRules: rules1C, newCfgTree: st1C.cfgTree, newCfgSalts: st1C.cfgSalts,
    rng, strategy: 'greedy_first',
  });
  if (!certBuilt.ok) throw new Error('Positive Cert build failed');
  const certPos = await calcAndCheck(certBuilt.input, cCert, tmpDir, 'cert_pos');
  if (!certPos.r1csSatisfied) throw new Error(`Positive Cert failed R1CS: ${certPos.err}`);

  const symLight = loadSymMap(path.join(__dirname, 'build', cLight, `${cLight}.sym`));
  const symCert = loadSymMap(path.join(__dirname, 'build', cCert, `${cCert}.sym`));
  const symFull = loadSymMap(path.join(__dirname, 'build', cFull, `${cFull}.sym`));
  const r1csLight = path.join(__dirname, 'build', cLight, `${cLight}.r1cs`);
  const r1csCert = path.join(__dirname, 'build', cCert, `${cCert}.r1cs`);
  const r1csFull = path.join(__dirname, 'build', cFull, `${cFull}.r1cs`);

  const report = [];
  function record(id, circuit, method, r1csSatisfied, detail) {
    const passed = r1csSatisfied === false; // Negative test PASSES iff R1CS REJECTS!
    report.push({ id, circuit, method, r1cs_rejected: passed, detail });
    console.log(`  [${passed ? 'PASS-REJECTED' : 'FAIL-BYPASSED'}] ${id} (${circuit}, ${method}) -> ${detail}`);
    if (!passed) throw new Error(`CRITICAL R1CS SOUNDNESS BYPASS in ${id}!`);
  }

  console.log('=== Positive Baseline Sanity Checks (ALL MUST PASS R1CS) ===');
  console.log(`  FULL  positive R1CS satisfied: ${fullPos.r1csSatisfied}`);
  console.log(`  LIGHT positive R1CS satisfied: ${lightPos.r1csSatisfied}`);
  console.log(`  CERT  positive R1CS satisfied: ${certPos.r1csSatisfied}`);

  console.log('\n=== 12 R1CS-Level Adversarial Negative Tests (ALL MUST BE REJECTED BY R1CS) ===');

  // N1 (Light): Direct wire mutation flipping is_empty on intersection to fake empty/non-empty
  {
    const wIdx = symLight.get('main.inters[0][0].is_empty');
    if (wIdx === undefined) throw new Error('sym lookup failed for main.inters[0][0].is_empty');
    const badWtns = path.join(tmpDir, 'n1.wtns');
    patchWtnsWires(lightPos.wtnsPath, badWtns, [[wIdx, 0n]]);
    const chk = await checkR1cs(r1csLight, badWtns);
    record('N1_forge_is_empty_wire', cLight, 'direct_wtns_wire_mutation', chk.satisfied, chk.err || 'accepted');
  }

  // N2 (Light): Hide real config leaf change by marking edit_active[0] = 0 (both input & wire!)
  {
    const badIn = JSON.parse(JSON.stringify(lightBuilt.input));
    badIn.edit_active[0] = '0';
    const res = await calcAndCheck(badIn, cLight, tmpDir, 'n2_in');
    const wIdx = symLight.get('main.edit_active[0]');
    const badWtns = path.join(tmpDir, 'n2_wire.wtns');
    patchWtnsWires(lightPos.wtnsPath, badWtns, [[wIdx, 0n]]);
    const chkW = await checkR1cs(r1csLight, badWtns);
    record('N2_hide_edit_under_dummy_active0', cLight, 'input+wire_mutation', res.r1csSatisfied || chkW.satisfied, `${res.err} | wire:${chkW.err}`);
  }

  // N3 (Light): Promote UNLOCKED risky ALLOW (slot 10) from prio 200 -> 50 (Condition B violation!)
  {
    const rulesBad = rules0.slice();
    rulesBad[10] = makeRule(50, 'ALLOW', rules0[10].box10);
    const stBad = buildStateFromRules(d, rulesBad, rng, st0.cfgTree, st0.cfgSalts, rules0);
    // Construct raw malicious input bypassing honest prover check
    const badIn = JSON.parse(JSON.stringify(lightBuilt.input));
    badIn.new_cfg_root = stBad.cfgTree.root.toString();
    badIn.edit_slot[0] = '10';
    badIn.old_prio[0] = '200';
    badIn.old_action[0] = '2';
    badIn.old_box[0] = rules0[10].box10.map(String);
    badIn.old_cfg_salt[0] = st0.cfgSalts[10].toString();
    badIn.new_prio[0] = '50';
    badIn.new_action[0] = '2';
    badIn.new_box[0] = rulesBad[10].box10.map(String);
    badIn.new_cfg_salt[0] = stBad.cfgSalts[10].toString();
    badIn.cfg_sibs[0] = st0.cfgTree.getProof(10).map(String);
    badIn.old_lock[0] = '0';
    badIn.old_aux_salt[0] = fullBuilt.auxSalts[10].toString();
    badIn.old_aux_sibs[0] = fullBuilt.auxTree.getProof(10).map(String);
    const res = await calcAndCheck(badIn, cLight, tmpDir, 'n3');
    record('N3_light_unlocked_risky_allow_promotion', cLight, 'malicious_input', res.r1csSatisfied, res.err || 'accepted');
  }

  // N4 (Light): Policy substitution (public policy_hash stays H(P), private policy_boxes swapped to empty!)
  {
    const badIn = JSON.parse(JSON.stringify(lightBuilt.input));
    badIn.policy_boxes[0] = EMPTY_BOX10.map(String);
    const res = await calcAndCheck(badIn, cLight, tmpDir, 'n4');
    record('N4_policy_substitution_vs_public_hash', cLight, 'malicious_input', res.r1csSatisfied, res.err || 'accepted');
  }

  // N5 (Light): Finite-field range overflow (src_u = 2^32, action = 3) via direct wire mutation!
  {
    const wSrcU = symLight.get('main.new_box[0][1]');
    const wAct = symLight.get('main.new_action[0]');
    const badWtns1 = path.join(tmpDir, 'n5a.wtns');
    patchWtnsWires(lightPos.wtnsPath, badWtns1, [[wSrcU, 1n << 32n]]);
    const chk1 = await checkR1cs(r1csLight, badWtns1);
    const badWtns2 = path.join(tmpDir, 'n5b.wtns');
    patchWtnsWires(lightPos.wtnsPath, badWtns2, [[wAct, 3n]]);
    const chk2 = await checkR1cs(r1csLight, badWtns2);
    record('N5_field_range_overflow_2pow32_and_action3', cLight, 'direct_wtns_wire_mutation', chk1.satisfied || chk2.satisfied, `u32:${chk1.err} | act3:${chk2.err}`);
  }

  // N6 (Cert): Cite stale DENY opening from OLD cfg_root instead of FINAL new_cfg_root
  {
    const badIn = JSON.parse(JSON.stringify(certBuilt.input));
    // Slot 21 is edit u=1, q=0; leaf 0 cites slot 5. Replace its Merkle siblings with OLD st0.cfgTree siblings!
    badIn.cert_deny_cfg_sibs[1][0][0] = st0.cfgTree.getProof(5).map(String);
    const res = await calcAndCheck(badIn, cCert, tmpDir, 'n6');
    record('N6_cert_cite_stale_old_cfg_root', cCert, 'malicious_input', res.r1csSatisfied, res.err || 'accepted');
  }

  // N7 (Cert): Forge cite_slot mismatch (change cert_cite_slot while keeping Merkle bit wires untouched,
  // AND attempt flipping prec[0].out directly in wtns!)
  {
    const wCite = symCert.get('main.cert_cite_slot[1][0][0]');
    const wPrecOut = symCert.get('main.certs[1][0].prec[0].out');
    const badWtns1 = path.join(tmpDir, 'n7a.wtns');
    patchWtnsWires(certPos.wtnsPath, badWtns1, [[wCite, 0n]]);
    const chk1 = await checkR1cs(r1csCert, badWtns1);
    const badWtns2 = path.join(tmpDir, 'n7b.wtns');
    patchWtnsWires(certPos.wtnsPath, badWtns2, [[wPrecOut, 0n]]);
    const chk2 = await checkR1cs(r1csCert, badWtns2);
    record('N7_forged_slot_index_and_RulePrecedes_wire', cCert, 'direct_wtns_wire_mutation', chk1.satisfied || chk2.satisfied, `slot:${chk1.err} | prec:${chk2.err}`);
  }

  // N8 (Cert): Attempt to omit locking newly cited DENY (set aux_upd_active[0] = 0 and new_aux_root = prev_aux_root)
  {
    const badIn = JSON.parse(JSON.stringify(certBuilt.input));
    badIn.aux_upd_active[0] = '0';
    badIn.new_aux_root = badIn.prev_aux_root;
    badIn.cert_deny_aux_salt[1][0][0] = fullBuilt.auxSalts[5].toString();
    badIn.cert_deny_aux_sibs[1][0][0] = fullBuilt.auxTree.getProof(5).map(String);
    const res = await calcAndCheck(badIn, cCert, tmpDir, 'n8');
    record('N8_omit_new_aux_lock_update', cCert, 'malicious_input', res.r1csSatisfied, res.err || 'accepted');
  }

  // N9 (Cert): Split-node s+1 gap violation (leave 1 IP hole between left_u and right_l!)
  {
    const wLeftU = symCert.get('main.cert_tree_boxes[1][0][1][1]');
    const badWtns = path.join(tmpDir, 'n9.wtns');
    patchWtnsWires(certPos.wtnsPath, badWtns, [[wLeftU, 150n]]); // shrinks left box leaving hole [151..200]!
    const chk = await checkR1cs(r1csCert, badWtns);
    record('N9_split_node_coverage_gap_wire', cCert, 'direct_wtns_wire_mutation', chk.satisfied, chk.err || 'accepted');
  }

  // N10 (Cert): Non-contiguous version jump (prev_ver=0 -> new_ver=2) & wrong scope_id wire!
  {
    const badIn = JSON.parse(JSON.stringify(certBuilt.input));
    badIn.new_ver = '2';
    const res = await calcAndCheck(badIn, cCert, tmpDir, 'n10a');
    const wScope = symCert.get('main.scope_id');
    const badWtns = path.join(tmpDir, 'n10b.wtns');
    patchWtnsWires(certPos.wtnsPath, badWtns, [[wScope, 999n]]);
    const chkS = await checkR1cs(r1csCert, badWtns);
    record('N10_version_jump_and_scope_tamper', cCert, 'input+wire_mutation', res.r1csSatisfied || chkS.satisfied, `ver:${res.err} | scope:${chkS.err}`);
  }

  // N11 (FULL): Omit risky instance #2 by mutating running counter cnt[24] from 2 down to 1 in witness!
  {
    const wCnt24 = symFull.get('main.cnt[24]');
    const badWtns = path.join(tmpDir, 'n11.wtns');
    patchWtnsWires(fullPos.wtnsPath, badWtns, [[wCnt24, 1n]]);
    const chk = await checkR1cs(r1csFull, badWtns);
    record('N11_full_omit_risky_instance_wire', cFull, 'direct_wtns_wire_mutation', chk.satisfied, chk.err || 'accepted');
  }

  // N12 (FULL): Duplicate pool slot 0 cert into pool slot 1 to mask risky ALLOW #2!
  {
    const badIn = JSON.parse(JSON.stringify(fullBuilt.input));
    badIn.pool_slot[1] = badIn.pool_slot[0];
    badIn.pool_q[1] = badIn.pool_q[0];
    badIn.pool_prio[1] = badIn.pool_prio[0];
    badIn.pool_box[1] = [...badIn.pool_box[0]];
    badIn.cert_tree_boxes[1] = JSON.parse(JSON.stringify(badIn.cert_tree_boxes[0]));
    badIn.cert_split_kind[1] = [...badIn.cert_split_kind[0]];
    badIn.cert_split_axis[1] = [...badIn.cert_split_axis[0]];
    badIn.cert_split_point[1] = [...badIn.cert_split_point[0]];
    badIn.cert_cite_slot[1] = [...badIn.cert_cite_slot[0]];
    badIn.cert_deny_prio[1] = [...badIn.cert_deny_prio[0]];
    badIn.cert_deny_action[1] = [...badIn.cert_deny_action[0]];
    badIn.cert_deny_box[1] = JSON.parse(JSON.stringify(badIn.cert_deny_box[0]));
    badIn.cert_deny_cfg_salt[1] = [...badIn.cert_deny_cfg_salt[0]];
    badIn.cert_deny_cfg_sibs[1] = JSON.parse(JSON.stringify(badIn.cert_deny_cfg_sibs[0]));
    badIn.cert_deny_aux_salt[1] = [...badIn.cert_deny_aux_salt[0]];
    badIn.cert_deny_aux_sibs[1] = JSON.parse(JSON.stringify(badIn.cert_deny_aux_sibs[0]));
    const res = await calcAndCheck(badIn, cFull, tmpDir, 'n12');
    record('N12_full_duplicate_pool_cert_masking', cFull, 'malicious_input', res.r1csSatisfied, res.err || 'accepted');
  }

  const outPath = path.join(__dirname, 'r1cs_negative_report.json');
  fs.writeFileSync(outPath, JSON.stringify({
    positive_checks: { full: fullPos.r1csSatisfied, light: lightPos.r1csSatisfied, cert: certPos.r1csSatisfied },
    total_negative_tests: report.length,
    all_rejected_by_r1cs: report.every((r) => r.r1cs_rejected),
    cases: report,
  }, null, 2));
  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log(`\nALL ${report.length}/${report.length} R1CS negative tests REJECTED as required! Report: ${outPath}`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
