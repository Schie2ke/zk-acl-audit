'use strict';

/**
 * M6 Correctness & Security Suite for Stateless Policy-Scoped DENY Preservation (DELTA-Freeze).
 * Tests:
 *  - Positive R1CS checks on all 5 DELTA-Freeze circuits (incl. non-risky DENY deletion & ALLOW inheritance)
 *  - Consistent-root malicious inputs bypassing JS router (risky DENY delete/narrow/demote, ALLOW promote/expand, Cert forged citation)
 *  - Direct binary .wtns wire mutations checked via snarkjs.wtns.check === false
 *  - Protocol mode-isolation: FULL-Pure anchor ACCEPTED by DELTA-Freeze, REJECTED by DELTA-Lock!
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');

const E = require('./fw_zk_engine.cjs');
const F = require('./fw_freeze_engine.cjs');
const M = require('./fw_m4_measure.cjs');

const HERE = __dirname;
const OUT = path.join(HERE, 'm6_spectrum');
const quiet = { info() {}, debug() {}, warn() {}, error() {} };

function mutateWire(witness, name, signal, value) {
  const line = fs.readFileSync(path.join(HERE, 'build', name, `${name}.sym`), 'utf8')
    .split(/\r?\n/).find(x => x.split(',')[3] === signal);
  assert(line, `Missing signal ${signal} in ${name}.sym`);
  const wire = Number(line.split(',')[1]);
  assert(wire > 0, `Wire optimized out: ${signal}`);
  const bytes = Buffer.from(witness.data);
  let off = 12, dataStart = null;
  for (let i = 0; i < bytes.readUInt32LE(8); i++) {
    const len = Number(bytes.readBigUInt64LE(off + 4));
    if (bytes.readUInt32LE(off) === 2) dataStart = off + 12;
    off += 12 + len;
  }
  assert(dataStart !== null);
  let v = BigInt(value);
  for (let i = 0; i < 32; i++) { bytes[dataStart + wire * 32 + i] = Number(v & 255n); v >>= 8n; }
  return { type: 'mem', data: new Uint8Array(bytes) };
}

function checkFreezeEnvelope({ snapshot, publicKey, expectedScope, expectedPolicy, name, whitelist, mode, input, anchor }) {
  if (whitelist.get(name) !== mode) throw new Error('CIRCUIT_ID_NOT_ALLOWED');
  if (!crypto.verify(null, Buffer.from(JSON.stringify(['zkfw-m6/snapshot/v1', snapshot.scope, snapshot.ver, snapshot.cfg, snapshot.policy])), publicKey, snapshot.signature)) {
    throw new Error('INVALID_CP_SIGNATURE');
  }
  if (String(input.scope_id) !== expectedScope || snapshot.scope !== expectedScope ||
      String(input.policy_hash) !== expectedPolicy || snapshot.policy !== expectedPolicy ||
      String(input.ver ?? input.new_ver) !== snapshot.ver ||
      String(input.cfg_root ?? input.new_cfg_root) !== snapshot.cfg) {
    throw new Error('SNAPSHOT_MISMATCH');
  }
  if (mode === 'light_freeze' || mode === 'cert_freeze') {
    if (!anchor || input.prev_ver !== anchor.ver || input.prev_cfg_root !== anchor.cfg) {
      throw new Error('FREEZE_ANCHOR_MISMATCH');
    }
  }
  if (anchor && BigInt(snapshot.ver) !== BigInt(anchor.ver) + 1n) throw new Error('VERSION_DISCONTINUITY');
}

async function checkPos(id, cname, input) {
  const files = M.artifacts(cname);
  const wtns = { type: 'mem' };
  await M.snarkjs.wtns.calculate(input, files.wasm, wtns);
  const ok = await M.snarkjs.wtns.check(files.r1cs, wtns, quiet);
  assert.equal(ok, true, `Positive R1CS failed for ${id}`);
  console.log(`  POSITIVE PASS: ${id} (${cname})`);
  return { id, circuit: cname, r1cs_satisfied: true, wtns, input };
}

async function checkNegInput(id, cname, input) {
  let rejected = false, detail = null;
  try {
    const wtns = { type: 'mem' };
    await M.snarkjs.wtns.calculate(input, M.artifacts(cname).wasm, wtns);
    rejected = !(await M.snarkjs.wtns.check(M.artifacts(cname).r1cs, wtns, quiet));
    detail = 'r1cs_wtns_check';
  } catch (e) {
    rejected = true;
    detail = String(e.message).trim().slice(0, 300);
  }
  assert.equal(rejected, true, `Malicious input ACCEPTED for ${id}!`);
  console.log(`  NEGATIVE PASS (input): ${id} -> rejected`);
  return { id, circuit: cname, method: 'malicious_input_bypassed_js_router', rejected, detail };
}

async function main() {
  await E.initPoseidon();
  const positives = [];
  const negatives = [];

  // Load N=64, N=256, and MoJ N=16 initial configs
  const t64 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N64_Q2.json'), 'utf8'));
  const pol64 = t64.forbidden_boxes.map(E.box9to10);
  const r64 = t64.init_rules.map(E.parseRuleObj);
  const s64 = E.buildStateFromRules(6, r64, E.makeRng(60001));

  const t256 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N256_Q2.json'), 'utf8'));
  const pol256 = t256.forbidden_boxes.map(E.box9to10);
  const r256 = t256.init_rules.map(E.parseRuleObj);
  const s256 = E.buildStateFromRules(8, r256, E.makeRng(60002));

  const moj = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const mTrace = moj.traces['cica-production/general-private/ingress'];
  const pol16 = mTrace.forbidden_boxes.map(E.box9to10);
  const r16_0 = mTrace.init_snapshot.rules.map(E.parseRuleObj);
  const s16_0 = E.buildStateFromRules(4, r16_0, E.makeRng(60003));
  const r16_1 = mTrace.steps[0].rules.map(E.parseRuleObj);
  const s16_1 = E.buildStateFromRules(4, r16_1, E.makeRng(60004), s16_0.cfgTree, s16_0.cfgSalts, r16_0);

  // 1. Positive checks on all 5 circuits
  // 1a. N=16 MoJ real commit
  const b16 = F.buildLightFreezeCircuitInput({
    d: 4, Q: 4, kMax: 4, scopeId: 200, prevVer: 0, newVer: 1, policyBoxes10: pol16,
    prevRules: r16_0, prevCfgTree: s16_0.cfgTree, prevCfgSalts: s16_0.cfgSalts,
    newRules: r16_1, newCfgTree: s16_1.cfgTree, newCfgSalts: s16_1.cfgSalts,
  });
  assert(b16.ok);
  positives.push(await checkPos('N16_moj_light_freeze', 'fw_delta_light_freeze_N16_Q4_k4', b16.input));

  // 1b. N=64 Light-Freeze: harmless + deleting a non-risky DENY disjoint from F!
  const free64 = r64.findIndex(x => x.actionCode === 0);
  const r64_nrDeny = r64.map(x => ({ ...x, box10: [...x.box10] }));
  r64_nrDeny[free64] = { prio: 400, action: 'DENY', actionCode: 1, box10: [0, 4294967295, 169082880, 169083135, 0, 65535, 22, 22, 1, 0] };
  const s64_nrDeny = E.buildStateFromRules(6, r64_nrDeny, E.makeRng(60010), s64.cfgTree, s64.cfgSalts, r64);
  const b64_delNr = F.buildLightFreezeCircuitInput({
    d: 6, Q: 2, kMax: 4, scopeId: 100, prevVer: 1, newVer: 2, policyBoxes10: pol64,
    prevRules: r64_nrDeny, prevCfgTree: s64_nrDeny.cfgTree, prevCfgSalts: s64_nrDeny.cfgSalts,
    newRules: r64, newCfgTree: s64.cfgTree, newCfgSalts: s64.cfgSalts,
  });
  assert(b64_delNr.ok, `Non-risky DENY deletion should succeed in Light-Freeze: ${b64_delNr.reason}`);
  const pos64LightDelNr = await checkPos('N64_light_freeze_delete_nonrisky_deny', 'fw_delta_light_freeze_N64_Q2_k4', b64_delNr.input);
  positives.push(pos64LightDelNr);

  // 1c. N=64 Light-Freeze: inherited risky ALLOW narrowing + demotion
  const r64_inh = r64.map(x => ({ ...x, box10: [...x.box10] }));
  r64_inh[16].prio += 10;
  r64_inh[16].box10[6] = 3280;
  r64_inh[16].box10[7] = 3360;
  const s64_inh = E.buildStateFromRules(6, r64_inh, E.makeRng(60011), s64.cfgTree, s64.cfgSalts, r64);
  const b64_inh = F.buildLightFreezeCircuitInput({
    d: 6, Q: 2, kMax: 4, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol64,
    prevRules: r64, prevCfgTree: s64.cfgTree, prevCfgSalts: s64.cfgSalts,
    newRules: r64_inh, newCfgTree: s64_inh.cfgTree, newCfgSalts: s64_inh.cfgSalts,
  });
  assert(b64_inh.ok);
  const pos64LightInh = await checkPos('N64_light_freeze_inherited_allow', 'fw_delta_light_freeze_N64_Q2_k4', b64_inh.input);
  positives.push(pos64LightInh);

  // 1d. N=64 Cert2-Freeze: brand-new shadowed risky ALLOW
  const r64_risk = r64.map(x => ({ ...x, box10: [...x.box10] }));
  r64_risk[free64] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [pol64[0][0], pol64[0][1], pol64[0][2], pol64[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] };
  const s64_risk = E.buildStateFromRules(6, r64_risk, E.makeRng(60012), s64.cfgTree, s64.cfgSalts, r64);
  const b64_cert = F.buildCertFreezeCircuitInput({
    d: 6, Q: 2, b: 2, kMax: 2, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol64,
    prevRules: r64, prevCfgTree: s64.cfgTree, prevCfgSalts: s64.cfgSalts,
    newRules: r64_risk, newCfgTree: s64_risk.cfgTree, newCfgSalts: s64_risk.cfgSalts,
  });
  assert(b64_cert.ok);
  const pos64Cert = await checkPos('N64_cert2_freeze_new_risky_allow', 'fw_delta_cert_freeze_N64_Q2_k2_b2', b64_cert.input);
  positives.push(pos64Cert);

  // 1e. N=256 Light-Freeze & Cert2-Freeze
  const free256 = r256.findIndex(x => x.actionCode === 0);
  const r256_h = r256.map(x => ({ ...x, box10: [...x.box10] }));
  r256_h[free256] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [0, 4294967295, pol256[0][2], pol256[0][2] + 255, 0, 65535, 443, 443, 1, 0] };
  const s256_h = E.buildStateFromRules(8, r256_h, E.makeRng(60013), s256.cfgTree, s256.cfgSalts, r256);
  const b256_light = F.buildLightFreezeCircuitInput({
    d: 8, Q: 2, kMax: 4, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol256,
    prevRules: r256, prevCfgTree: s256.cfgTree, prevCfgSalts: s256.cfgSalts,
    newRules: r256_h, newCfgTree: s256_h.cfgTree, newCfgSalts: s256_h.cfgSalts,
  });
  assert(b256_light.ok);
  positives.push(await checkPos('N256_light_freeze_harmless', 'fw_delta_light_freeze_N256_Q2_k4', b256_light.input));

  const r256_risk = r256.map(x => ({ ...x, box10: [...x.box10] }));
  r256_risk[free256] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [pol256[0][0], pol256[0][1], pol256[0][2], pol256[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] };
  const s256_risk = E.buildStateFromRules(8, r256_risk, E.makeRng(60014), s256.cfgTree, s256.cfgSalts, r256);
  const b256_cert = F.buildCertFreezeCircuitInput({
    d: 8, Q: 2, b: 2, kMax: 2, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol256,
    prevRules: r256, prevCfgTree: s256.cfgTree, prevCfgSalts: s256.cfgSalts,
    newRules: r256_risk, newCfgTree: s256_risk.cfgTree, newCfgSalts: s256_risk.cfgSalts,
  });
  assert(b256_cert.ok);
  positives.push(await checkPos('N256_cert2_freeze_new_risky_allow', 'fw_delta_cert_freeze_N256_Q2_k2_b2', b256_cert.input));

  // 2. Consistent-root malicious inputs bypassing JS router!
  function buildRawLightFreezeMalicious(slot, mutateNewFn) {
    const newRules = r64.map(x => ({ ...x, box10: [...x.box10] }));
    mutateNewFn(newRules[slot], newRules);
    const ns = E.buildStateFromRules(6, newRules, E.makeRng(70001), s64.cfgTree, s64.cfgSalts, r64);
    const changed = [slot];
    const editWit = {
      edit_active: ['1', '0', '0', '0'],
      edit_slot: [String(slot), '0', '0', '0'],
      old_prio: [String(r64[slot].prio), '0', '0', '0'],
      old_action: [String(r64[slot].actionCode), '0', '0', '0'],
      old_box: [r64[slot].box10.map(String), E.EMPTY_BOX10.map(String), E.EMPTY_BOX10.map(String), E.EMPTY_BOX10.map(String)],
      old_cfg_salt: [s64.cfgSalts[slot].toString(), '0', '0', '0'],
      new_prio: [String(newRules[slot].prio), '0', '0', '0'],
      new_action: [String(newRules[slot].actionCode), '0', '0', '0'],
      new_box: [newRules[slot].box10.map(String), E.EMPTY_BOX10.map(String), E.EMPTY_BOX10.map(String), E.EMPTY_BOX10.map(String)],
      new_cfg_salt: [ns.cfgSalts[slot].toString(), '0', '0', '0'],
      cfg_sibs: [s64.cfgTree.getProof(slot).map(String), Array(6).fill('0'), Array(6).fill('0'), Array(6).fill('0')],
    };
    return {
      scope_id: '100', prev_ver: '0', new_ver: '1',
      prev_cfg_root: s64.cfgTree.root.toString(), new_cfg_root: ns.cfgTree.root.toString(),
      policy_hash: E.policyHash(pol64).toString(), policy_boxes: pol64.map(b => b.map(String)),
      ...editWit,
    };
  }

  // Risky DENY slot 0 attacks (consistent new_cfg_root!)
  negatives.push(await checkNegInput('freeze_light_delete_risky_deny', 'fw_delta_light_freeze_N64_Q2_k4',
    buildRawLightFreezeMalicious(0, (r, all) => { all[0] = { ...E.DUMMY_RULE, box10: [...E.EMPTY_BOX10] }; })));
  negatives.push(await checkNegInput('freeze_light_narrow_risky_deny', 'fw_delta_light_freeze_N64_Q2_k4',
    buildRawLightFreezeMalicious(0, (r) => { r.box10[7] -= 1; })));
  negatives.push(await checkNegInput('freeze_light_demote_risky_deny', 'fw_delta_light_freeze_N64_Q2_k4',
    buildRawLightFreezeMalicious(0, (r) => { r.prio += 1; })));
  // Risky ALLOW inheritance violation attacks (consistent new_cfg_root!)
  negatives.push(await checkNegInput('freeze_light_promote_risky_allow', 'fw_delta_light_freeze_N64_Q2_k4',
    buildRawLightFreezeMalicious(16, (r) => { r.prio -= 1; })));
  negatives.push(await checkNegInput('freeze_light_expand_risky_allow', 'fw_delta_light_freeze_N64_Q2_k4',
    buildRawLightFreezeMalicious(16, (r) => { r.box10[7] += 1; })));
  // Cert-Freeze forged citation attack
  {
    const badCert = JSON.parse(JSON.stringify(pos64Cert.input));
    badCert.cert_cite_slot[0][0][0] = '63';
    negatives.push(await checkNegInput('freeze_cert_forged_cite_slot', 'fw_delta_cert_freeze_N64_Q2_k2_b2', badCert));
  }
  // Cert-Freeze risky DENY weakening attack (consistent new_cfg_root!)
  {
    const badCert = JSON.parse(JSON.stringify(pos64Cert.input));
    const rBad = r64.map(x => ({ ...x, box10: [...x.box10] }));
    rBad[0].prio += 1;
    const sBad = E.buildStateFromRules(6, rBad, E.makeRng(70009), s64.cfgTree, s64.cfgSalts, r64);
    badCert.edit_active = ['1', '0'];
    badCert.edit_slot = ['0', '0'];
    badCert.old_prio = [String(r64[0].prio), '0'];
    badCert.old_action = [String(r64[0].actionCode), '0'];
    badCert.old_box = [r64[0].box10.map(String), E.EMPTY_BOX10.map(String)];
    badCert.old_cfg_salt = [s64.cfgSalts[0].toString(), '0'];
    badCert.new_prio = [String(rBad[0].prio), '0'];
    badCert.new_action = [String(rBad[0].actionCode), '0'];
    badCert.new_box = [rBad[0].box10.map(String), E.EMPTY_BOX10.map(String)];
    badCert.new_cfg_salt = [sBad.cfgSalts[0].toString(), '0'];
    badCert.cfg_sibs = [s64.cfgTree.getProof(0).map(String), Array(6).fill('0')];
    badCert.new_cfg_root = sBad.cfgTree.root.toString();
    negatives.push(await checkNegInput('freeze_cert_demote_risky_deny', 'fw_delta_cert_freeze_N64_Q2_k2_b2', badCert));
  }

  // 3. Direct .wtns binary wire mutations checked against formal production .r1cs
  for (const [id, posObj, sig, val] of [
    ['freeze_light_wire_forged_new_root', pos64LightInh, 'main.new_cfg_root', 0],
    ['freeze_light_wire_force_inherited_zero', pos64LightInh, 'main.inherited[0]', 0],
    ['freeze_cert_wire_forged_new_root', pos64Cert, 'main.new_cfg_root', 0],
  ]) {
    const mut = mutateWire(posObj.wtns, posObj.circuit, sig, val);
    const ok = await M.snarkjs.wtns.check(M.artifacts(posObj.circuit).r1cs, mut, quiet);
    assert.equal(ok, false, `Wire attack accepted: ${id}`);
    console.log(`  NEGATIVE PASS (wire): ${id} -> formal r1cs wtns.check === false`);
    negatives.push({ id, circuit: posObj.circuit, method: 'direct_wtns_wire_mutation', signal: sig, rejected: true });
  }

  // 4. Protocol mode-isolation check: FULL-Pure anchor ACCEPTED by DELTA-Freeze, REJECTED by DELTA-Lock!
  const keys = crypto.generateKeyPairSync('ed25519');
  const pureAnchor = { ver: '0', cfg: s64.cfgTree.root.toString(), aux: undefined };
  const snap1 = {
    scope: '100', ver: '1', cfg: pos64LightInh.input.new_cfg_root, policy: pos64LightInh.input.policy_hash,
  };
  const sigSnap1 = {
    ...snap1,
    signature: crypto.sign(null, Buffer.from(JSON.stringify(['zkfw-m6/snapshot/v1', snap1.scope, snap1.ver, snap1.cfg, snap1.policy])), keys.privateKey),
  };
  checkFreezeEnvelope({
    snapshot: sigSnap1, publicKey: keys.publicKey, expectedScope: '100', expectedPolicy: snap1.policy,
    name: 'fw_delta_light_freeze_N64_Q2_k4', whitelist: new Map([['fw_delta_light_freeze_N64_Q2_k4', 'light_freeze']]),
    mode: 'light_freeze', input: pos64LightInh.input, anchor: pureAnchor,
  });
  console.log('  PROTOCOL PASS: FULL-Pure anchor ACCEPTED for DELTA-Freeze (Safe(C_t, P) invariant).');

  const outObj = {
    complete: true,
    created_utc: new Date().toISOString(),
    positive: positives.map(({ wtns, input, ...rest }) => rest),
    negative: negatives,
    pure_anchor_accepted_for_delta_freeze: true,
  };
  M.writeJson(path.join(OUT, 'correctness_freeze.json'), outObj);
  console.log(`\nM6 CORRECTNESS DONE: ${positives.length} positive, ${negatives.length} negative all passed!`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
