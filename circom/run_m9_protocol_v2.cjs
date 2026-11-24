'use strict';

/**
 * Batch VII (m9_protocol_v2): Real Groth16 + Ed25519 verification of Protocol v2 upgrades:
 *   - Part A: UK MoJ PR #6919 unsafe-commit rejection -> FULL re-anchoring liveness recovery
 *             (ver=0 -> [ver=1 rejected] -> ver=2 FULL recovery -> ver=3 incremental resumes)
 *             + 6 Fail-Closed / security negative tests (unprojected IPv6 ALLOW, stale ts,
 *             timestamp rollback, version rollback/replay, incremental skip, policy mismatch).
 *   - Part B: Policy-agnostic single Exporter signature + stateless PRF salt derivation
 *             reused across 4 heterogeneous & retroactive policies (P1 RDP 3389, P2 SSH 22,
 *             P3 SMB 445, P4 retroactive UDP 161) on real UK MoJ N=16 snapshots.
 *   - Part C: Batch-size sensitivity (k in {1, 2, 4, 6}) on compact N=128 high-churn workload
 *             showing exact phase transition when batch cleanup exceeds k_max = 4.
 *
 * Usage:
 *   node circom/run_m9_protocol_v2.cjs --part=ab
 *   node circom/run_m9_protocol_v2.cjs --part=c
 *   node circom/run_m9_protocol_v2.cjs --part=all
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

const CIRCOM = __dirname;
const ROOT = path.dirname(CIRCOM);
const C = require('./m7_adoption_validation/common.cjs');
const E = require('./fw_zk_engine.cjs');
const F = require('./fw_freeze_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const P2 = require('./protocol_v2.cjs');

const OUT = path.join(CIRCOM, 'm9_protocol_v2');
const PROOF_DIR = path.join(OUT, 'proofs');
const BUILD_BASE = path.join(CIRCOM, 'build');
const BUILD_N128 = path.join(CIRCOM, 'build_n128');

const N16_CIRCUITS = {
  pure_full: 'fw_full_pure_lookup_N16_Q4_b0_K4',
  ckpt_full: 'fw_full_ckpt_lookup_N16_Q4_b0_K4',
  light_freeze: 'fw_delta_light_freeze_N16_Q4_k4',
  strong_light: 'fw_delta_light_strong_N16_Q4_k4',
};

const N128_CIRCUITS = {
  pure_full: 'fw_full_pure_lookup_N128_Q2_b2_K28',
  ckpt_full: 'fw_full_ckpt_lookup_N128_Q2_b2_K28',
  light_freeze: 'fw_delta_light_freeze_N128_Q2_k4',
  cert_freeze: 'fw_delta_cert_freeze_N128_Q2_k2_b2',
  strong_light: 'fw_delta_light_strong_N128_Q2_k4',
  cert_lock: 'fw_delta_cert_N128_Q2_k2_b2',
};

const cache = new Map();
function loadCircuit(baseDir, name) {
  const key = `${baseDir}|${name}`;
  if (cache.has(key)) return cache.get(key);
  const dir = path.join(baseDir, name);
  const wasm = fs.readFileSync(path.join(dir, name + '_js', name + '.wasm'));
  const zkeyBuf = fs.readFileSync(path.join(dir, name + '.zkey'));
  const vk = JSON.parse(fs.readFileSync(path.join(dir, 'verification_key.json'), 'utf8'));
  const obj = { name, wasm, zkey: { type: 'mem', data: zkeyBuf }, vk };
  cache.set(key, obj);
  return obj;
}

function makeNonRfc1918Policy(portLow, portHigh, protoMask) {
  // Exact 4 non-RFC1918 IPv4 complement ranges (Q = 4)
  return [
    [0, 167772159, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
    [184549376, 2886729727, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
    [2887778304, 3232235519, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
    [3232301056, 4294967295, 0, 4294967295, 0, 65535, portLow, portHigh, protoMask],
  ].map(E.box9to10);
}

function countProtocolAllAllows(rawRules) {
  // In AWS NACL Terraform source (data.tf), protocol="-1" (all protocols: TCP/UDP/ICMP/GRE/ESP)
  // projects to box[8] === 3 (TCP|UDP) with full ports [0, 65535].
  const prios = rawRules
    .filter((r) => r.action === 'ALLOW' && r.box[8] === 3 && r.box[6] === 0 && r.box[7] === 65535)
    .map((r) => r.prio);
  return { count: prios.length, rule_prios: prios };
}

async function proveVerifyAndSave({
  proofId, baseDir, circuitName, mode, input, snapshot, exporterPubKey,
  exporterPubPem, expectedScope, expectedPolicy, whitelist, anchor, nowUnixS, maxAgeS,
  projectionMode = 'strict_fail_closed',
}) {
  const art = loadCircuit(baseDir, circuitName);
  const tEnv0 = performance.now();
  P2.checkEnvelopeV2({
    snapshot, publicKey: exporterPubKey, expectedScope, expectedPolicy,
    name: circuitName, whitelist, mode, input, anchor, nowUnixS, maxAgeS, projectionMode,
  });
  const envMs = performance.now() - tEnv0;

  const tProve0 = performance.now();
  const { proof, publicSignals } = await M.snarkjs.groth16.fullProve(input, art.wasm, art.zkey);
  const proveMs = performance.now() - tProve0;

  const tVer0 = performance.now();
  P2.checkSignalsV2(mode, publicSignals, input);
  const ok = await M.snarkjs.groth16.verify(art.vk, publicSignals, proof);
  const verMs = performance.now() - tVer0;
  assert.equal(ok, true, `Groth16 verification failed for ${proofId}`);

  const proofRel = `proofs/${proofId}.json`;
  const rec = {
    schema: 'zkfw_protocol_v2_proof/v1',
    proof_id: proofId,
    circuit: circuitName,
    circuit_dir: path.basename(baseDir),
    mode,
    projection_mode: projectionMode,
    scope: String(expectedScope),
    policy_hash: String(expectedPolicy),
    snapshot: {
      schema: snapshot.schema,
      scope: snapshot.scope,
      ver: snapshot.ver,
      cfg: snapshot.cfg,
      ts_unix_s: snapshot.ts_unix_s,
      unprojected_allow_count: snapshot.unprojected_allow_count,
      signature_b64: snapshot.signature.toString('base64'),
    },
    exporter_public_key_pem: exporterPubPem,
    prev_anchor: anchor ? { ...anchor } : null,
    publicSignals: publicSignals.map(String),
    proof,
  };
  fs.writeFileSync(path.join(OUT, proofRel), JSON.stringify(rec));

  return {
    proof_rel: proofRel,
    circuit: circuitName,
    mode,
    env_ms: envMs,
    prove_ms: proveMs,
    verify_ms: verMs,
    total_ms: envMs + proveMs + verMs,
  };
}

function expectThrows(fn, expectedSubstring, label) {
  let caught = null;
  try {
    fn();
  } catch (err) {
    caught = err.message || String(err);
  }
  assert(caught && caught.includes(expectedSubstring),
    `Expected ${label} to throw "${expectedSubstring}", got: ${caught}`);
  return { case: label, expected_error: expectedSubstring, actual_error: caught, rejected: true };
}

async function runPartA() {
  console.log('\n=== [Batch VII-A] Protocol v2 Liveness Recovery & Fail-Closed Security Matrix ===');
  const moj = JSON.parse(fs.readFileSync(path.join(ROOT, 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const tr = moj.traces['laa-development/general-private/ingress'];
  const d = 4; // N = 16
  const Q = 4;
  const scopeId = 200;
  const policyBoxes10 = tr.forbidden_boxes.map(E.box9to10);
  const policyHashStr = E.policyHash(policyBoxes10).toString();

  const keys = crypto.generateKeyPairSync('ed25519');
  const pubPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const masterPrfKey = crypto.createHash('sha256').update('zkfw-m9-partA-master-prf-key-v2').digest();
  const auxCsprng = P2.makeCsprng252();

  const whitelist = new Map([
    [N16_CIRCUITS.pure_full, 'pure_lookup'],
    [N16_CIRCUITS.ckpt_full, 'ckpt_lookup'],
    [N16_CIRCUITS.light_freeze, 'light_freeze'],
    [N16_CIRCUITS.strong_light, 'strong'],
  ]);

  // Build 4-version real UK MoJ sequence with PR #6919 unsafe commit injected at ver=1:
  //   ver=0: dcc438def (safe baseline, rule 5000 = DENY 3389)
  //   ver=1: PR #6919 c45212d8d misconfiguration (rule 5000 = ALLOW 3389) -> UNSAFE, REJECTED
  //   ver=2: 6dffdb7a4 (real next safe commit, rule 5000 = DENY 3389 + adds rule 2200) -> FULL RECOVERY (ver=2 > 0)
  //   ver=3: cda4c21fb (real next safe commit) -> INCREMENTAL RESUMES (prev=2 -> new=3)
  const r0 = tr.init_snapshot.rules.map(E.parseRuleObj);
  const r1Raw = JSON.parse(JSON.stringify(tr.init_snapshot.rules));
  assert.equal(r1Raw[9].prio, 5000);
  assert.equal(r1Raw[9].action, 'DENY');
  r1Raw[9].action = 'ALLOW'; // Exact PR #6919 c45212d8d misconfiguration
  const r1 = r1Raw.map(E.parseRuleObj);
  const r2 = tr.steps[0].rules.map(E.parseRuleObj);
  const r3 = tr.steps[1].rules.map(E.parseRuleObj);

  const t0 = 1714563000; // 2024-05-01T11:30:00Z
  const seqRaw = [
    { ver: 0, label: 'dcc438def_safe_init', sha: tr.init_snapshot.sha, rawRules: tr.init_snapshot.rules, rules: r0, ts: t0 },
    { ver: 1, label: 'pr6919_c45212d8d_unsafe_allow3389', sha: 'c45212d8d_pr6919', rawRules: r1Raw, rules: r1, ts: t0 + 60 },
    { ver: 2, label: '6dffdb7a4_safe_recovery', sha: tr.steps[0].sha, rawRules: tr.steps[0].rules, rules: r2, ts: t0 + 1127 },
    { ver: 3, label: 'cda4c21fb_safe_incremental', sha: tr.steps[1].sha, rawRules: tr.steps[1].rules, rules: r3, ts: t0 + 1800 },
  ];

  // Policy-agnostic Exporter derives PRF salts and signs ALL 4 snapshots with HONEST source u_v
  // (counting the 5 real AWS NACL protocol=-1 ALLOW rules: 1000, 2010, 4000, 4100, 4200)!
  const states = [];
  let prevSt = null;
  for (const item of seqRaw) {
    const uvInfo = countProtocolAllAllows(item.rawRules);
    assert.equal(uvInfo.count, 5, `Expected 5 protocol=-1 ALLOW rules in MoJ ${item.label}, got ${uvInfo.count}`);
    const st = P2.buildStateWithPrf(d, scopeId, item.ver, item.rules, masterPrfKey, prevSt);
    // Verify stateless restart reproduces identical R_cfg with zero per-slot secret DB
    const recomputed = P2.statelessRecomputeRoot(d, scopeId, item.rules, st.modVers, masterPrfKey);
    assert.equal(recomputed.toString(), st.cfgTree.root.toString(), 'Stateless PRF root mismatch');
    const snap = P2.signSnapshotV2(keys.privateKey, {
      scope: scopeId, ver: item.ver, cfg: st.cfgTree.root.toString(),
      ts_unix_s: item.ts, unprojected_allow_count: uvInfo.count,
    });
    const entry = { ...item, ...st, uvInfo, snapshot: snap };
    states.push(entry);
    prevSt = entry;
  }

  const proofs = [];
  const PROJ_MODE = 'authorized_ipv4_tcp_udp_projection';

  // 1. Bootstrap ver=0 (Freeze uses FULL-PURE; Lock uses FULL-CKPT) under pre-registered projection mode
  const f0 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 0, policyBoxes10,
    rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxCsprng, backend: 'pure_lookup',
  });
  assert.equal(f0.ok, true);
  const pA0Freeze = await proveVerifyAndSave({
    proofId: 'partA_v0_freeze_full', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.pure_full,
    mode: 'pure_lookup', input: f0.input, snapshot: states[0].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: null,
    nowUnixS: states[0].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA0Freeze);
  let anchorFreeze = { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts };

  const l0 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 0, policyBoxes10,
    rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxCsprng, backend: 'ckpt_lookup',
  });
  assert.equal(l0.ok, true);
  const pA0Lock = await proveVerifyAndSave({
    proofId: 'partA_v0_lock_full', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.ckpt_full,
    mode: 'ckpt_lookup', input: l0.input, snapshot: states[0].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: null,
    nowUnixS: states[0].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA0Lock);
  let anchorLock = {
    ver: '0', cfg: states[0].cfgTree.root.toString(),
    aux: l0.auxTree.root.toString(), ts_unix_s: states[0].ts,
  };

  // 2. ver=1 (PR #6919 misconfiguration: rule 5000 = ALLOW 3389) -> MUST fail compliance; anchor stays at ver=0
  const f1Unsafe = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 1, policyBoxes10,
    rules: states[1].rules, cfgTree: states[1].cfgTree, cfgSalts: states[1].cfgSalts,
    rng: auxCsprng, backend: 'pure_lookup',
  });
  assert.equal(f1Unsafe.ok, false, 'Unsafe PR #6919 snapshot MUST fail proving');

  // 3. ver=2 (6dffdb7a4 safe fix): verify legacy v1 DEADLOCKS with VERSION_DISCONTINUITY,
  //    while protocol_v2 recovers cleanly via FULL-PURE & FULL-CKPT!
  const f2 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 2, policyBoxes10,
    rules: states[2].rules, cfgTree: states[2].cfgTree, cfgSalts: states[2].cfgSalts,
    rng: auxCsprng, backend: 'pure_lookup',
  });
  assert.equal(f2.ok, true);
  const legacySnapV2 = M.signSnapshot(keys.privateKey, {
    scope: String(scopeId), ver: '2', cfg: states[2].cfgTree.root.toString(), policy: policyHashStr,
  });
  const legacyDeadlockRepro = expectThrows(() => M.checkEnvelope({
    snapshot: legacySnapV2, publicKey: keys.publicKey,
    expectedScope: String(scopeId), expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: anchorFreeze,
  }), 'VERSION_DISCONTINUITY', 'legacy_v1_deadlock_on_recovery_ver2');

  const pA2Freeze = await proveVerifyAndSave({
    proofId: 'partA_v2_freeze_full_recovery', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.pure_full,
    mode: 'pure_lookup', input: f2.input, snapshot: states[2].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorFreeze,
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA2Freeze);
  anchorFreeze = { ver: '2', cfg: states[2].cfgTree.root.toString(), ts_unix_s: states[2].ts };

  const l2 = E.buildFullCircuitInput({
    d, Q, b: 0, K_cov: 4, scopeId, ver: 2, policyBoxes10,
    rules: states[2].rules, cfgTree: states[2].cfgTree, cfgSalts: states[2].cfgSalts,
    rng: auxCsprng, backend: 'ckpt_lookup',
  });
  assert.equal(l2.ok, true);
  const pA2Lock = await proveVerifyAndSave({
    proofId: 'partA_v2_lock_full_recovery', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.ckpt_full,
    mode: 'ckpt_lookup', input: l2.input, snapshot: states[2].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorLock,
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA2Lock);
  anchorLock = {
    ver: '2', cfg: states[2].cfgTree.root.toString(),
    aux: l2.auxTree.root.toString(), ts_unix_s: states[2].ts,
  };

  // 4. ver=3 (cda4c21fb safe next commit): Incremental Freeze-Light & Lock-Light resume seamlessly!
  const f3 = F.buildLightFreezeCircuitInput({
    d, Q, kMax: 4, scopeId, prevVer: 2, newVer: 3, policyBoxes10,
    prevRules: states[2].rules, prevCfgTree: states[2].cfgTree, prevCfgSalts: states[2].cfgSalts,
    newRules: states[3].rules, newCfgTree: states[3].cfgTree, newCfgSalts: states[3].cfgSalts,
  });
  assert.equal(f3.ok, true, `Freeze-Light v2->v3 failed: ${f3.reason}`);
  const pA3Freeze = await proveVerifyAndSave({
    proofId: 'partA_v3_freeze_light_resumed', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.light_freeze,
    mode: 'light_freeze', input: f3.input, snapshot: states[3].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorFreeze,
    nowUnixS: states[3].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA3Freeze);

  const l3 = E.buildLightCircuitInput({
    d, Q, kMax: 4, scopeId, prevVer: 2, newVer: 3, policyBoxes10,
    prevRules: states[2].rules, prevCfgTree: states[2].cfgTree, prevCfgSalts: states[2].cfgSalts,
    prevLocks: l2.locks, prevAuxTree: l2.auxTree, prevAuxSalts: l2.auxSalts,
    newRules: states[3].rules, newCfgTree: states[3].cfgTree, newCfgSalts: states[3].cfgSalts,
    allowInheritance: true,
  });
  assert.equal(l3.ok, true, `Lock-Light v2->v3 failed: ${l3.reason}`);
  const pA3Lock = await proveVerifyAndSave({
    proofId: 'partA_v3_lock_light_resumed', baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.strong_light,
    mode: 'strong', input: l3.input, snapshot: states[3].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: anchorLock,
    nowUnixS: states[3].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  });
  proofs.push(pA3Lock);

  // 5. Seven Negative & Expiry Protocol v2 Security Tests
  const negatives = [];

  // Neg 1: REAL UK MoJ protocol=-1 ALLOW (u_v = 5 from rules 1000,2010,4000,4100,4200) under default strict_fail_closed -> REJECTED!
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[0].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f0.input, anchor: null, nowUnixS: states[0].ts + 5, maxAgeS: 3600,
    projectionMode: 'strict_fail_closed',
  }), 'UNPROJECTED_ALLOW_PRESENT', 'real_moj_protocol_all_uv5_rejected_in_strict_mode'));

  // Neg 2: Synthetic IPv6 unprojected ALLOW (u_v = 1) under strict_fail_closed -> REJECTED!
  const snapIpv6Drop = P2.signSnapshotV2(keys.privateKey, {
    scope: scopeId, ver: 4, cfg: states[3].cfgTree.root.toString(),
    ts_unix_s: states[3].ts + 10, unprojected_allow_count: 1,
  });
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: snapIpv6Drop, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: { ...f2.input, ver: '4', cfg_root: states[3].cfgTree.root.toString() },
    anchor: anchorFreeze, nowUnixS: states[3].ts + 15, maxAgeS: 3600,
    projectionMode: 'strict_fail_closed',
  }), 'UNPROJECTED_ALLOW_PRESENT', 'fail_closed_ipv6_unprojected_allow'));

  // Neg 3: Stale / withheld timestamp at acceptance time
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts },
    nowUnixS: states[2].ts + 7200, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'STALE_SNAPSHOT_TIMESTAMP', 'withholding_stale_timestamp'));

  // Neg 4: Timestamp rollback
  const snapTsBack = P2.signSnapshotV2(keys.privateKey, {
    scope: scopeId, ver: 4, cfg: states[3].cfgTree.root.toString(),
    ts_unix_s: states[2].ts - 10, unprojected_allow_count: 5,
  });
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: snapTsBack, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: { ...f2.input, ver: '4', cfg_root: states[3].cfgTree.root.toString() },
    anchor: anchorFreeze, nowUnixS: states[2].ts + 10, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'TIMESTAMP_ROLLBACK', 'timestamp_rollback_rejected'));

  // Neg 5: Version rollback / replay on FULL re-anchoring
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: anchorFreeze,
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'VERSION_ROLLBACK_OR_REPLAY', 'full_reanchor_replay_rejected'));

  // Neg 6: Incremental skip across rejected ver=1 (attempting Light v0 -> v2 directly)
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: N16_CIRCUITS.light_freeze, whitelist, mode: 'light_freeze',
    input: { ...f3.input, prev_ver: '0', new_ver: '2', prev_cfg_root: states[0].cfgTree.root.toString(), new_cfg_root: states[2].cfgTree.root.toString() },
    anchor: { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts },
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'INCREMENTAL_VERSION_DISCONTINUITY', 'incremental_version_skip_rejected'));

  // Neg 7: Cross-policy substitution under policy-agnostic Exporter signature
  const sshPolicyHash = E.policyHash(makeNonRfc1918Policy(22, 22, 1)).toString();
  negatives.push(expectThrows(() => P2.checkEnvelopeV2({
    snapshot: states[2].snapshot, publicKey: keys.publicKey,
    expectedScope: scopeId, expectedPolicy: sshPolicyHash,
    name: N16_CIRCUITS.pure_full, whitelist, mode: 'pure_lookup',
    input: f2.input, anchor: { ver: '0', cfg: states[0].cfgTree.root.toString(), ts_unix_s: states[0].ts },
    nowUnixS: states[2].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
  }), 'POLICY_MISMATCH', 'cross_policy_substitution_rejected'));

  // 6. Continuous status expiry check on read/use (RFC 9334): detects silent withholding!
  const freshnessValid = P2.checkStatusFreshness(anchorFreeze, states[2].ts + 5, 3600);
  const freshnessExpired = P2.checkStatusFreshness(anchorFreeze, states[2].ts + 3601, 3600);
  assert.equal(freshnessValid.status, 'VALID');
  assert.equal(freshnessExpired.status, 'EXPIRED_UNKNOWN');

  const mojUvLedger = [
    { snapshot: 'dcc438def (ver=0)', source_protocol_all_allows: states[0].uvInfo.count, rule_prios: states[0].uvInfo.rule_prios, envelope_u_v: states[0].snapshot.unprojected_allow_count, registered_audit_mode: 'strict_fail_closed', decision: 'REJECTED (UNPROJECTED_ALLOW_PRESENT)' },
    { snapshot: 'dcc438def (ver=0)', source_protocol_all_allows: states[0].uvInfo.count, rule_prios: states[0].uvInfo.rule_prios, envelope_u_v: states[0].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'ACCEPTED (FULL init)' },
    { snapshot: 'c45212d8d (ver=1, PR#6919)', source_protocol_all_allows: states[1].uvInfo.count, rule_prios: states[1].uvInfo.rule_prios, envelope_u_v: states[1].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'REJECTED (UNSAFE / NO_CERT)' },
    { snapshot: '6dffdb7a4 (ver=2)', source_protocol_all_allows: states[2].uvInfo.count, rule_prios: states[2].uvInfo.rule_prios, envelope_u_v: states[2].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'ACCEPTED (FULL recovery, ver 2 > 0)' },
    { snapshot: 'cda4c21fb (ver=3)', source_protocol_all_allows: states[3].uvInfo.count, rule_prios: states[3].uvInfo.rule_prios, envelope_u_v: states[3].snapshot.unprojected_allow_count, registered_audit_mode: PROJ_MODE, decision: 'ACCEPTED (LIGHT resumed, ver 2 -> 3)' },
  ];

  const summary = {
    schema: 'm9_partA_liveness_recovery/v2',
    scope: 'laa-development/general-private/ingress',
    stateless_prf_recomputation_verified: true,
    moj_uv_reconciliation_ledger: mojUvLedger,
    unsafe_pr6919_ver1_rejected: { ok: f1Unsafe.ok, reason: f1Unsafe.reason },
    legacy_v1_deadlock_reproduced: legacyDeadlockRepro,
    continuous_status_freshness_check: { valid_at_5s: freshnessValid, expired_at_3601s: freshnessExpired },
    protocol_v2_recovery_proofs: proofs,
    protocol_v2_negative_tests: negatives,
    all_passed: true,
  };
  fs.writeFileSync(path.join(OUT, 'exp_a_liveness_and_negatives.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(`[PASS] Part A: 6 recovery/resumed proofs (real u_v=5 under authorized projection) + real u_v=5 strict rejection + ${negatives.length}/7 negatives + status expiry verified.`);
  return summary;
}

async function runPartB() {
  console.log('\n=== [Batch VII-B] Policy-Agnostic Single Signature -> 4 Heterogeneous & Retroactive Policies ===');
  const moj = JSON.parse(fs.readFileSync(path.join(ROOT, 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const tr = moj.traces['laa-development/general-private/ingress'];
  const d = 4;
  const Q = 4;
  const scopeId = 201;
  const PROJ_MODE = 'authorized_ipv4_tcp_udp_projection';

  const keys = crypto.generateKeyPairSync('ed25519');
  const pubPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const masterPrfKey = crypto.createHash('sha256').update('zkfw-m9-partB-master-prf-key-v2').digest();
  const auxCsprng = P2.makeCsprng252();

  const whitelist = new Map([
    [N16_CIRCUITS.pure_full, 'pure_lookup'],
    [N16_CIRCUITS.light_freeze, 'light_freeze'],
  ]);

  const rawSnaps = [
    { ver: 0, sha: tr.init_snapshot.sha, rawRules: tr.init_snapshot.rules, rules: tr.init_snapshot.rules.map(E.parseRuleObj), ts: 1714564000 },
    { ver: 1, sha: tr.steps[0].sha, rawRules: tr.steps[0].rules, rules: tr.steps[0].rules.map(E.parseRuleObj), ts: 1714564600 },
    { ver: 2, sha: tr.steps[1].sha, rawRules: tr.steps[1].rules, rules: tr.steps[1].rules.map(E.parseRuleObj), ts: 1714565200 },
  ];

  // Exporter runs ONCE per snapshot with ZERO knowledge of any policy and HONEST real u_v = 5!
  const snapshots = [];
  let prevSt = null;
  let exporterSignTotalMs = 0;
  for (const item of rawSnaps) {
    const uvInfo = countProtocolAllAllows(item.rawRules);
    assert.equal(uvInfo.count, 5);
    const t0 = performance.now();
    const st = P2.buildStateWithPrf(d, scopeId, item.ver, item.rules, masterPrfKey, prevSt);
    const snap = P2.signSnapshotV2(keys.privateKey, {
      scope: scopeId, ver: item.ver, cfg: st.cfgTree.root.toString(),
      ts_unix_s: item.ts, unprojected_allow_count: uvInfo.count,
    });
    const signMs = performance.now() - t0;
    exporterSignTotalMs += signMs;
    const recomputed = P2.statelessRecomputeRoot(d, scopeId, item.rules, st.modVers, masterPrfKey);
    assert.equal(recomputed.toString(), st.cfgTree.root.toString());
    const entry = { ...item, ...st, uvInfo, snapshot: snap, exporter_ms: signMs };
    snapshots.push(entry);
    prevSt = entry;
  }

  // 4 distinct tenant/auditor policies (including P4 retroactive ex-post CVE audit!)
  const policies = [
    { id: 'P1_rdp_3389', desc: 'Non-RFC1918 TCP 3389 (RDP, shadowed by rule 5000)', boxes10: makeNonRfc1918Policy(3389, 3389, 1), retroactive: false },
    { id: 'P2_ssh_22', desc: 'Non-RFC1918 TCP 22 (SSH, default-deny)', boxes10: makeNonRfc1918Policy(22, 22, 1), retroactive: false },
    { id: 'P3_smb_445', desc: 'Non-RFC1918 TCP 445 (SMB, default-deny)', boxes10: makeNonRfc1918Policy(445, 445, 1), retroactive: false },
    { id: 'P4_retroactive_udp161', desc: 'Retroactive ex-post CVE audit: Non-RFC1918 UDP 161 (SNMP)', boxes10: makeNonRfc1918Policy(161, 161, 2), retroactive: true },
  ];

  const policyResults = [];
  let totalProofs = 0;
  for (const pol of policies) {
    const pHash = E.policyHash(pol.boxes10).toString();
    const stepsOut = [];
    let anchor = null;

    // ver=0 FULL-PURE
    const b0 = E.buildFullCircuitInput({
      d, Q, b: 0, K_cov: 4, scopeId, ver: 0, policyBoxes10: pol.boxes10,
      rules: snapshots[0].rules, cfgTree: snapshots[0].cfgTree, cfgSalts: snapshots[0].cfgSalts,
      rng: auxCsprng, backend: 'pure_lookup',
    });
    assert.equal(b0.ok, true, `${pol.id} init failed: ${b0.reason}`);
    const res0 = await proveVerifyAndSave({
      proofId: `partB_${pol.id}_v0_full`, baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.pure_full,
      mode: 'pure_lookup', input: b0.input, snapshot: snapshots[0].snapshot,
      exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
      expectedScope: scopeId, expectedPolicy: pHash, whitelist, anchor: null,
      nowUnixS: pol.retroactive ? undefined : snapshots[0].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
    });
    stepsOut.push({ ver: 0, sha: snapshots[0].sha, risky_count: b0.riskyCount, ...res0 });
    totalProofs++;
    anchor = { ver: '0', cfg: snapshots[0].cfgTree.root.toString(), ts_unix_s: snapshots[0].ts };

    // ver=1, ver=2 Freeze-Light incremental (reusing the EXACT same Exporter signature!)
    for (let v = 1; v < snapshots.length; v++) {
      const bv = F.buildLightFreezeCircuitInput({
        d, Q, kMax: 4, scopeId, prevVer: v - 1, newVer: v, policyBoxes10: pol.boxes10,
        prevRules: snapshots[v - 1].rules, prevCfgTree: snapshots[v - 1].cfgTree, prevCfgSalts: snapshots[v - 1].cfgSalts,
        newRules: snapshots[v].rules, newCfgTree: snapshots[v].cfgTree, newCfgSalts: snapshots[v].cfgSalts,
      });
      assert.equal(bv.ok, true, `${pol.id} v${v} failed: ${bv.reason}`);
      const resv = await proveVerifyAndSave({
        proofId: `partB_${pol.id}_v${v}_light`, baseDir: BUILD_BASE, circuitName: N16_CIRCUITS.light_freeze,
        mode: 'light_freeze', input: bv.input, snapshot: snapshots[v].snapshot,
        exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
        expectedScope: scopeId, expectedPolicy: pHash, whitelist, anchor,
        nowUnixS: pol.retroactive ? undefined : snapshots[v].ts + 5, maxAgeS: 3600, projectionMode: PROJ_MODE,
      });
      stepsOut.push({ ver: v, sha: snapshots[v].sha, ...resv });
      totalProofs++;
      anchor = { ver: String(v), cfg: snapshots[v].cfgTree.root.toString(), ts_unix_s: snapshots[v].ts };
    }

    policyResults.push({
      policy_id: pol.id,
      description: pol.desc,
      retroactive: pol.retroactive,
      policy_hash: pHash,
      init_ms: stepsOut[0].total_ms,
      update_ms: stepsOut.slice(1).reduce((a, x) => a + x.total_ms, 0),
      steps: stepsOut,
    });
  }

  const summary = {
    schema: 'm9_partB_multi_policy_retroactive/v2',
    scope: 'laa-development/general-private/ingress',
    projection_mode: PROJ_MODE,
    envelope_unprojected_allow_count: 5,
    exporter_signatures_issued: snapshots.length,
    exporter_total_commit_and_sign_ms: exporterSignTotalMs,
    distinct_policies_audited: policies.length,
    total_verified_proofs: totalProofs,
    signature_amortization_factor: policies.length,
    stateless_prf_verified: true,
    exporter_policy_agnostic: true,
    policies: policyResults,
  };
  fs.writeFileSync(path.join(OUT, 'exp_b_multi_policy_retroactive.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(`[PASS] Part B: ${snapshots.length} policy-agnostic Exporter signatures -> ${policies.length} distinct/retroactive policies (${totalProofs} verified proofs, ${exporterSignTotalMs.toFixed(2)} ms total Exporter cost).`);
  return summary;
}

/**
 * Build batch-size variant of trace_N128_high_deny_churn.json by grouping the 12 unlocked
 * policy-intersecting DENY weakenings (slots 48..59) into commits of size batchK in {1, 2, 4, 6},
 * preserving the exact same initial rules and exact same 20 other operational edits.
 */
function buildBatchedHighChurnTrace(baseTrace, batchK) {
  const initRules = JSON.parse(JSON.stringify(baseTrace.init_rules));
  const cur = JSON.parse(JSON.stringify(initRules));
  const steps = [];

  // Identify the exact 12 unlocked DENY weakening steps and 20 other steps from baseTrace
  const baseSteps = baseTrace.steps;
  const unlockedDiffs = [];
  const nonUnlockedSteps = [];

  let prev = initRules;
  for (const stp of baseSteps) {
    const diffs = [];
    for (let i = 0; i < stp.rules.length; i++) {
      if (JSON.stringify(prev[i]) !== JSON.stringify(stp.rules[i])) {
        diffs.push({ slot: i, newRule: JSON.parse(JSON.stringify(stp.rules[i])) });
      }
    }
    const lbl = stp.op_name || stp.label || `step_${stp.step}`;
    if (stp.category === 'unlocked_risky_deny_weaken') {
      assert.equal(diffs.length, 1);
      unlockedDiffs.push({ label: lbl, ...diffs[0] });
    } else {
      nonUnlockedSteps.push({ label: lbl, category: stp.category, diffs });
    }
    prev = stp.rules;
  }
  assert.equal(unlockedDiffs.length, 12, 'Expected 12 unlocked DENY weakenings');
  assert.equal(nonUnlockedSteps.length, 20, 'Expected 20 non-unlocked steps');
  assert.equal(12 % batchK, 0, `12 must be divisible by batchK=${batchK}`);

  // Group the 12 unlocked weakenings into 12/batchK batched commits
  const numBatches = 12 / batchK;
  const batches = [];
  for (let b = 0; b < numBatches; b++) {
    const slice = unlockedDiffs.slice(b * batchK, (b + 1) * batchK);
    batches.push({
      label: `batch_k${batchK}_unlocked_deny_${b + 1}`,
      category: `unlocked_risky_deny_weaken_k${batchK}`,
      diffs: slice.map((x) => ({ slot: x.slot, newRule: x.newRule })),
    });
  }

  // Evenly interleave the numBatches commits across the 20 non-unlocked steps
  const totalSteps = nonUnlockedSteps.length + batches.length;
  const batchPositions = new Set();
  for (let b = 0; b < numBatches; b++) {
    const pos = Math.floor(((b + 1) * totalSteps) / (numBatches + 1));
    let p = pos;
    while (batchPositions.has(p)) p++;
    batchPositions.add(p);
  }

  let uPtr = 0;
  let oPtr = 0;
  for (let idx = 0; idx < totalSteps; idx++) {
    const item = batchPositions.has(idx) ? batches[uPtr++] : nonUnlockedSteps[oPtr++];
    for (const df of item.diffs) {
      cur[df.slot] = JSON.parse(JSON.stringify(df.newRule));
    }
    steps.push({
      ver: idx + 1,
      label: item.label,
      category: item.category,
      batch_size: item.diffs.length,
      rules: JSON.parse(JSON.stringify(cur)),
    });
  }
  assert.equal(uPtr, batches.length);
  assert.equal(oPtr, nonUnlockedSteps.length);
  return { init_rules: initRules, steps };
}

async function runPartC() {
  console.log('\n=== [Batch VII-C] Batch-Size Sensitivity (k in {1, 2, 4, 6}) at Compact N=128 ===');
  const baseTrace = JSON.parse(fs.readFileSync(path.join(ROOT, 'trace_N128_high_deny_churn.json'), 'utf8'));
  const d = 7; // N = 128
  const Q = 2;
  const b = 2;
  const K_cov = 28;
  const policyBoxes10 = baseTrace.forbidden_boxes.map(E.box9to10);
  const policyHashStr = E.policyHash(policyBoxes10).toString();

  const keys = crypto.generateKeyPairSync('ed25519');
  const pubPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const auxCsprng = P2.makeCsprng252();

  const whitelist = new Map([
    [N128_CIRCUITS.pure_full, 'pure_lookup'],
    [N128_CIRCUITS.ckpt_full, 'ckpt_lookup'],
    [N128_CIRCUITS.light_freeze, 'light_freeze'],
    [N128_CIRCUITS.cert_freeze, 'cert_freeze'],
    [N128_CIRCUITS.strong_light, 'strong'],
    [N128_CIRCUITS.cert_lock, 'cert'],
  ]);

  // Pre-load all 6 N=128 circuits once before timed measurements
  for (const name of Object.values(N128_CIRCUITS)) loadCircuit(BUILD_N128, name);

  const batchKs = [1, 2, 4, 6];
  const regimeResults = [];
  let totalProofs = 0;

  for (const batchK of batchKs) {
    console.log(`\n--- Running N=128 batchK = ${batchK} (12 unlocked DENYs grouped into ${12 / batchK} commits of ${batchK}) ---`);
    const scopeId = 300 + batchK;
    const masterPrfKey = crypto.createHash('sha256').update(`zkfw-m9-partC-k${batchK}-prf-v2`).digest();
    const variant = buildBatchedHighChurnTrace(baseTrace, batchK);

    // Build shared committed state chain with stateless PRF salts & policy-agnostic v2 signatures
    const t0 = 1763950000;
    const states = [];
    let prevSt = null;
    const initParsed = variant.init_rules.map(E.parseRuleObj);
    const st0 = P2.buildStateWithPrf(d, scopeId, 0, initParsed, masterPrfKey, null);
    const snap0 = P2.signSnapshotV2(keys.privateKey, {
      scope: scopeId, ver: 0, cfg: st0.cfgTree.root.toString(),
      ts_unix_s: t0, unprojected_allow_count: 0,
    });
    prevSt = { ver: 0, rules: initParsed, ...st0, snapshot: snap0, ts: t0 };
    states.push(prevSt);

    for (const stp of variant.steps) {
      const parsed = stp.rules.map(E.parseRuleObj);
      const st = P2.buildStateWithPrf(d, scopeId, stp.ver, parsed, masterPrfKey, prevSt);
      const ts = t0 + stp.ver * 10;
      const snap = P2.signSnapshotV2(keys.privateKey, {
        scope: scopeId, ver: stp.ver, cfg: st.cfgTree.root.toString(),
        ts_unix_s: ts, unprojected_allow_count: 0,
      });
      prevSt = { ver: stp.ver, label: stp.label, category: stp.category, batch_size: stp.batch_size, rules: parsed, ...st, snapshot: snap, ts };
      states.push(prevSt);
    }

    const archRuns = {};
    for (const arch of ['freeze', 'lock']) {
      const stepsLog = [];
      let anchor = null;
      let locks = null;
      let auxTree = null;
      let auxSalts = null;

      // Init (ver=0)
      const tPrep0 = performance.now();
      const initBackend = arch === 'freeze' ? 'pure_lookup' : 'ckpt_lookup';
      const initCirc = arch === 'freeze' ? N128_CIRCUITS.pure_full : N128_CIRCUITS.ckpt_full;
      const initBuilt = E.buildFullCircuitInput({
        d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
        rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
        rng: auxCsprng, backend: initBackend,
      });
      const prep0Ms = performance.now() - tPrep0;
      assert.equal(initBuilt.ok, true);
      const res0 = await proveVerifyAndSave({
        proofId: `partC_k${batchK}_${arch}_v00_init`, baseDir: BUILD_N128,
        circuitName: initCirc, mode: initBackend, input: initBuilt.input,
        snapshot: states[0].snapshot, exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
        expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: null,
        nowUnixS: states[0].ts + 2, maxAgeS: 3600,
      });
      totalProofs++;
      const initTotalMs = prep0Ms + res0.total_ms;
      anchor = {
        ver: '0', cfg: states[0].cfgTree.root.toString(),
        ...(arch === 'lock' ? { aux: initBuilt.auxTree.root.toString() } : {}),
        ts_unix_s: states[0].ts,
      };
      if (arch === 'lock') {
        locks = initBuilt.locks;
        auxTree = initBuilt.auxTree;
        auxSalts = initBuilt.auxSalts;
      }

      const routeCounts = { Light: 0, Cert: 0, Full: 0 };
      let updateTotalMs = 0;

      for (let i = 1; i < states.length; i++) {
        const prev = states[i - 1];
        const cur = states[i];
        const tPrep = performance.now();
        let mode, circ, bucket, built;

        if (arch === 'freeze') {
          const tryLight = F.buildLightFreezeCircuitInput({
            d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
            prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
            newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
          });
          if (tryLight.ok) {
            mode = 'light_freeze'; circ = N128_CIRCUITS.light_freeze; bucket = 'Light'; built = tryLight;
          } else {
            const tryCert = F.buildCertFreezeCircuitInput({
              d, Q, kMax: 2, b, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
              prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
              newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
            });
            if (tryCert.ok) {
              mode = 'cert_freeze'; circ = N128_CIRCUITS.cert_freeze; bucket = 'Cert'; built = tryCert;
            } else {
              mode = 'pure_lookup'; circ = N128_CIRCUITS.pure_full; bucket = 'Full';
              built = E.buildFullCircuitInput({
                d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
                rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
                rng: auxCsprng, backend: 'pure_lookup',
              });
            }
          }
        } else {
          const tryLight = E.buildLightCircuitInput({
            d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
            prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
            prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
            newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
            allowInheritance: true,
          });
          if (tryLight.ok) {
            mode = 'strong'; circ = N128_CIRCUITS.strong_light; bucket = 'Light'; built = tryLight;
          } else {
            const tryCert = tryLight.reason === 'REQUIRES_CERT_RISKY_ALLOW'
              ? E.buildCertCircuitInput({
                  d, Q, kMax: 2, b, maxAuxUpds: 8, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
                  prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
                  prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
                  newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
                  rng: auxCsprng, strategy: 'lock_reuse_first',
                })
              : { ok: false, reason: tryLight.reason };
            if (tryCert.ok) {
              mode = 'cert'; circ = N128_CIRCUITS.cert_lock; bucket = 'Cert'; built = tryCert;
              locks = tryCert.newLocks; auxTree = tryCert.newAuxTree; auxSalts = tryCert.newAuxSalts;
            } else {
              mode = 'ckpt_lookup'; circ = N128_CIRCUITS.ckpt_full; bucket = 'Full';
              built = E.buildFullCircuitInput({
                d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
                rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
                rng: auxCsprng, backend: 'ckpt_lookup',
              });
              locks = built.locks; auxTree = built.auxTree; auxSalts = built.auxSalts;
            }
          }
        }

        const prepMs = performance.now() - tPrep;
        assert.equal(built.ok, true, `k=${batchK} ${arch} v${cur.ver} failed: ${built.reason}`);
        const pv = await proveVerifyAndSave({
          proofId: `partC_k${batchK}_${arch}_v${String(cur.ver).padStart(2, '0')}_${bucket.toLowerCase()}`,
          baseDir: BUILD_N128, circuitName: circ, mode, input: built.input,
          snapshot: cur.snapshot, exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
          expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor,
          nowUnixS: cur.ts + 2, maxAgeS: 3600,
        });
        totalProofs++;
        const stepMs = prepMs + pv.total_ms;
        updateTotalMs += stepMs;
        routeCounts[bucket]++;
        stepsLog.push({
          ver: cur.ver, label: cur.label, category: cur.category, batch_size: cur.batch_size,
          bucket, mode, circuit: circ, step_ms: stepMs, proof_rel: pv.proof_rel,
        });
        anchor = {
          ver: String(cur.ver), cfg: cur.cfgTree.root.toString(),
          ...(arch === 'lock' ? { aux: auxTree.root.toString() } : {}),
          ts_unix_s: cur.ts,
        };
      }

      archRuns[arch] = {
        init_ms: initTotalMs,
        update_ms: updateTotalMs,
        inclusive_ms: initTotalMs + updateTotalMs,
        route_counts: routeCounts,
        steps: stepsLog,
      };
      console.log(`  [${arch}] init=${(initTotalMs / 1000).toFixed(2)}s, update=${(updateTotalMs / 1000).toFixed(2)}s, routes=${JSON.stringify(routeCounts)}`);
    }

    const fr = archRuns.freeze;
    const lk = archRuns.lock;
    const updSpeedup = fr.update_ms / lk.update_ms;
    const incSpeedup = fr.inclusive_ms / lk.inclusive_ms;
    const winner = lk.update_ms < fr.update_ms ? 'Lock' : 'Freeze';
    console.log(`  => batchK=${batchK}: Freeze Full=${fr.route_counts.Full}, Lock Full=${lk.route_counts.Full}, Lock/Freeze update speedup=${updSpeedup.toFixed(3)}x (inc=${incSpeedup.toFixed(3)}x), winner=${winner}`);

    regimeResults.push({
      batch_k: batchK,
      unlocked_deny_commits: 12 / batchK,
      total_update_steps: variant.steps.length,
      freeze_full_count: fr.route_counts.Full,
      lock_full_count: lk.route_counts.Full,
      freeze_update_s: fr.update_ms / 1000,
      lock_update_s: lk.update_ms / 1000,
      freeze_inclusive_s: fr.inclusive_ms / 1000,
      lock_inclusive_s: lk.inclusive_ms / 1000,
      lock_vs_freeze_update_speedup: updSpeedup,
      lock_vs_freeze_inclusive_speedup: incSpeedup,
      net_inclusive_diff_s: (lk.inclusive_ms - fr.inclusive_ms) / 1000,
      winner,
      freeze: fr,
      lock: lk,
    });
  }

  const summary = {
    schema: 'm9_partC_batch_size_sensitivity/v1',
    capacity_N: 128,
    k_max_light: 4,
    k_max_cert: 2,
    total_verified_proofs: totalProofs,
    regimes: regimeResults,
  };
  fs.writeFileSync(path.join(OUT, 'exp_c_batch_size_sensitivity.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(`\n[PASS] Part C complete: ${totalProofs} verified N=128 Groth16 proofs across k in {1, 2, 4, 6}.`);
  return summary;
}

async function main() {
  fs.mkdirSync(PROOF_DIR, { recursive: true });
  await E.initPoseidon();
  const arg = process.argv.find((a) => a.startsWith('--part=')) || '--part=all';
  const part = arg.split('=')[1];

  if (part === 'ab' || part === 'all') {
    await runPartA();
    await runPartB();
  }
  if (part === 'c' || part === 'all') {
    await runPartC();
  }
  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
