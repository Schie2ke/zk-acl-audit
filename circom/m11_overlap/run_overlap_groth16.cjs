'use strict';

/**
 * Same-session paired Groth16 evaluation of the Overlapping-ALLOW Redundant-DENY
 * high-churn workload (N=128, d=7, Q=2, K_cov=28, 32 steps) + Load-Bearing Locked-DENY
 * Deletion Negative Counterexample.
 *
 * Uses unmodified compiled N=128 Groth16 circuits & keys from the configured N=128 build directory
 * and Protocol v2 PRF salts + Ed25519 snapshot signatures. Does NOT modify any files in the sealed repo.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

require('../project_dependencies.cjs');
const REPO_CIRCOM = path.dirname(__dirname);
const OUT_DIR = process.env.ZKFW_OVERLAP_OUT || __dirname;
const PROOF_DIR = path.join(OUT_DIR, 'proofs');
fs.mkdirSync(PROOF_DIR, { recursive: true });

const E = require(path.join(REPO_CIRCOM, 'fw_zk_engine.cjs'));
const F = require(path.join(REPO_CIRCOM, 'fw_freeze_engine.cjs'));
const M = require(path.join(REPO_CIRCOM, 'fw_m4_measure.cjs'));
const P2 = require(path.join(REPO_CIRCOM, 'protocol_v2.cjs'));

const BUILD_N128 = process.env.ZKFW_BUILD_N128 || path.join(REPO_CIRCOM, 'build_n128');
const CSET = {
  pure_full: 'fw_full_pure_lookup_N128_Q2_b2_K28',
  ckpt_full: 'fw_full_ckpt_lookup_N128_Q2_b2_K28',
  light_freeze: 'fw_delta_light_freeze_N128_Q2_k4',
  cert_freeze: 'fw_delta_cert_freeze_N128_Q2_k2_b2',
  strong_light: 'fw_delta_light_strong_N128_Q2_k4',
  cert_lock: 'fw_delta_cert_N128_Q2_k2_b2',
};

const cache = new Map();
function loadCircuit(name) {
  if (cache.has(name)) return cache.get(name);
  const dir = path.join(BUILD_N128, name);
  const wasm = fs.readFileSync(path.join(dir, name + '_js', name + '.wasm'));
  const zkeyBuf = fs.readFileSync(path.join(dir, name + '.zkey'));
  const vk = JSON.parse(fs.readFileSync(path.join(dir, 'verification_key.json'), 'utf8'));
  const obj = { name, wasm, zkey: { type: 'mem', data: zkeyBuf }, vk };
  cache.set(name, obj);
  return obj;
}

const WHITELIST = new Map([
  [CSET.pure_full, 'pure_lookup'],
  [CSET.ckpt_full, 'ckpt_lookup'],
  [CSET.light_freeze, 'light_freeze'],
  [CSET.cert_freeze, 'cert_freeze'],
  [CSET.strong_light, 'strong'],
  [CSET.cert_lock, 'cert'],
]);

async function proveAndVerifyStep({
  proofId, circuitName, mode, input, snapshot, keys, pubPem,
  scopeId, policyHashStr, anchor, nowUnixS,
}) {
  const art = loadCircuit(circuitName);
  const tEnv0 = performance.now();
  P2.checkEnvelopeV2({
    snapshot, publicKey: keys.publicKey, expectedScope: scopeId, expectedPolicy: policyHashStr,
    name: circuitName, whitelist: WHITELIST, mode, input, anchor, nowUnixS, maxAgeS: 3600,
    projectionMode: 'strict_fail_closed',
  });
  const envMs = performance.now() - tEnv0;

  const tProve0 = performance.now();
  const { proof, publicSignals } = await M.snarkjs.groth16.fullProve(input, art.wasm, art.zkey);
  const proveMs = performance.now() - tProve0;

  const tVer0 = performance.now();
  P2.checkSignalsV2(mode, publicSignals, input);
  const ok = await M.snarkjs.groth16.verify(art.vk, publicSignals, proof);
  const verMs = performance.now() - tVer0;
  assert.equal(ok, true, `Groth16 verify failed for ${proofId}`);

  const nextAnchor = P2.advanceAnchorV2(anchor, mode, snapshot, input);
  fs.writeFileSync(path.join(PROOF_DIR, `${proofId}.json`), JSON.stringify({
    proof_id: proofId, circuit: circuitName, mode,
    publicSignals: publicSignals.map(String), proof,
    prev_anchor: anchor, next_anchor: nextAnchor,
    snapshot: {...snapshot, signature: undefined, signature_b64: snapshot.signature.toString("base64")},
    exporter_public_key_pem: pubPem, policy_hash: policyHashStr,
    projection_mode: "strict_fail_closed",
  }));

  return { nextAnchor, env_ms: envMs, prove_ms: proveMs, verify_ms: verMs, total_ms: envMs + proveMs + verMs };
}

async function main() {
  const dryRun = process.argv.includes('--dry-run');
  await E.initPoseidon();
  const tr = JSON.parse(fs.readFileSync(path.join(OUT_DIR, 'trace_N128_overlap_redundant_deny.json'), 'utf8'));
  const d = 7, Q = 2, b = 2, K_cov = 28, scopeId = 100;
  const policyBoxes10 = tr.forbidden_boxes.map(E.box9to10);
  const policyHashStr = E.policyHash(policyBoxes10).toString();

  // Preload all 6 circuits before timing
  if (!dryRun) {
    for (const cname of Object.values(CSET)) loadCircuit(cname);
  }

  const keys = crypto.generateKeyPairSync('ed25519');
  const pubPem = keys.publicKey.export({ type: 'spki', format: 'pem' });
  const masterSaltKey = crypto.randomBytes(32);
  const baseTs = 1770000000;

  // Build shared PRF-salted config state chain
  const initRules = tr.init_rules.map(E.parseRuleObj);
  const s0Built = P2.buildStateWithPrf(d, scopeId, 0, initRules, masterSaltKey, null);
  const snap0 = P2.signSnapshotV2(keys.privateKey, {
    scope: scopeId, ver: 0, cfg: s0Built.cfgTree.root.toString(), ts_unix_s: baseTs,
    unprojected_allow_count: 0,
  });
  const states = [{ ver: 0, rules: initRules, ...s0Built, snapshot: snap0, ts: baseTs }];

  for (let i = 0; i < tr.steps.length; i++) {
    const prev = states[i];
    const nr = tr.steps[i].rules.map(E.parseRuleObj);
    const nextBuilt = P2.buildStateWithPrf(d, scopeId, i + 1, nr, masterSaltKey, prev);
    const ts = baseTs + (i + 1) * 10;
    const snap = P2.signSnapshotV2(keys.privateKey, {
      scope: scopeId, ver: i + 1, cfg: nextBuilt.cfgTree.root.toString(), ts_unix_s: ts,
      unprojected_allow_count: 0,
    });
    states.push({ ver: i + 1, rules: nr, ...nextBuilt, snapshot: snap, ts, meta: tr.steps[i] });
  }

  // First verify Lock initialization locks slots 109..114 and leaves 48..59 UNLOCKED!
  const auxRngDry = E.makeRng(910001);
  const ckptInitCheck = E.buildFullCircuitInput({
    d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
    rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxRngDry, backend: 'ckpt_lookup',
  });
  assert.equal(ckptInitCheck.ok, true, `ckpt init failed: ${ckptInitCheck.reason}`);
  const lbLocks = tr.load_bearing_deny_slots.map((s) => ckptInitCheck.locks[s]);
  const redLocks = tr.redundant_deny_slots.map((s) => ckptInitCheck.locks[s]);
  console.log('Init lock check:');
  console.log('  load-bearing DENYs (109..114) locks:', lbLocks);
  console.log('  redundant DENYs (48..59) locks:', redLocks);
  assert(lbLocks.every((x) => x === 1), 'Expected all load-bearing DENYs 109..114 to be LOCKED (1)!');
  assert(redLocks.every((x) => x === 0), 'Expected all redundant DENYs 48..59 to be UNLOCKED (0)!');

  const results = {};
  let lockStateAfterStep4 = null;

  for (const arch of ['freeze', 'lock']) {
    const isLock = (arch === 'lock');
    const auxRng = E.makeRng(isLock ? 920001 : 920002);
    let anchor = null;
    let locks = null, auxTree = null, auxSalts = null;

    const tPrep0 = performance.now();
    const initMode = isLock ? 'ckpt_lookup' : 'pure_lookup';
    const initCirc = isLock ? CSET.ckpt_full : CSET.pure_full;
    const initBuilt = E.buildFullCircuitInput({
      d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
      rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
      rng: auxRng, backend: initMode,
    });
    const prep0Ms = performance.now() - tPrep0;
    assert.equal(initBuilt.ok, true);

    let initMs = prep0Ms;
    if (!dryRun) {
      const r0 = await proveAndVerifyStep({
        proofId: `overlap_${arch}_v00`, circuitName: initCirc, mode: initMode,
        input: initBuilt.input, snapshot: states[0].snapshot, keys, pubPem,
        scopeId, policyHashStr, anchor: null, nowUnixS: states[0].ts + 2,
      });
      anchor = r0.nextAnchor;
      initMs += r0.total_ms;
    } else {
      anchor = P2.advanceAnchorV2(null, initMode, states[0].snapshot, initBuilt.input);
    }
    if (isLock) {
      locks = initBuilt.locks; auxTree = initBuilt.auxTree; auxSalts = initBuilt.auxSalts;
    }

    const modeCounts = {};
    let updateMs = 0;
    const stepLog = [];

    for (let i = 1; i < states.length; i++) {
      const prev = states[i - 1];
      const cur = states[i];
      const tPrep = performance.now();
      let mode = null, circ = null, built = null;

      if (!isLock) {
        const tryFL = F.buildLightFreezeCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
          prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
          newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
        });
        if (tryFL.ok) {
          mode = 'light_freeze'; circ = CSET.light_freeze; built = tryFL;
        } else {
          if (tryFL.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            const tryFC = F.buildCertFreezeCircuitInput({
              d, Q, kMax: 2, b, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
              prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
              newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
            });
            if (tryFC.ok) { mode = 'cert_freeze'; circ = CSET.cert_freeze; built = tryFC; }
          }
          if (!mode) {
            mode = 'pure_lookup'; circ = CSET.pure_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
              rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
              rng: auxRng, backend: 'pure_lookup',
            });
          }
        }
      } else {
        const tryLL = E.buildLightCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
          prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
          prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
          newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
          allowInheritance: true,
        });
        if (tryLL.ok) {
          mode = 'strong'; circ = CSET.strong_light; built = tryLL;
        } else {
          if (tryLL.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            const tryLC = E.buildCertCircuitInput({
              d, Q, kMax: 2, b, maxAuxUpds: 8, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
              prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
              prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
              newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
              rng: auxRng, strategy: 'lock_reuse_first',
            });
            if (tryLC.ok) {
              mode = 'cert'; circ = CSET.cert_lock; built = tryLC;
              locks = tryLC.newLocks; auxTree = tryLC.newAuxTree; auxSalts = tryLC.newAuxSalts;
            }
          }
          if (!mode) {
            mode = 'ckpt_lookup'; circ = CSET.ckpt_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
              rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
              rng: auxRng, backend: 'ckpt_lookup',
            });
            locks = built.locks; auxTree = built.auxTree; auxSalts = built.auxSalts;
          }
        }
      }
      const prepMs = performance.now() - tPrep;
      assert.equal(built.ok, true, `${arch} step ${i} build failed: ${built.reason}`);
      modeCounts[mode] = (modeCounts[mode] || 0) + 1;

      let stepMs = prepMs;
      if (!dryRun) {
        const rs = await proveAndVerifyStep({
          proofId: `overlap_${arch}_v${String(i).padStart(2, '0')}`, circuitName: circ, mode,
          input: built.input, snapshot: cur.snapshot, keys, pubPem,
          scopeId, policyHashStr, anchor, nowUnixS: cur.ts + 2,
        });
        anchor = rs.nextAnchor;
        stepMs += rs.total_ms;
      } else {
        anchor = P2.advanceAnchorV2(anchor, mode, cur.snapshot, built.input);
      }
      updateMs += stepMs;
      stepLog.push({ ver: i, category: cur.meta.category, mode, ms: stepMs });

      if (isLock && i === 4) {
        lockStateAfterStep4 = {
          state: cur, anchor: { ...anchor },
          locks: locks.slice(), auxTree, auxSalts: auxSalts.slice(),
        };
      }
    }

    const fullCount = (modeCounts.pure_lookup || 0) + (modeCounts.ckpt_lookup || 0);
    results[arch] = {
      init_s: +(initMs / 1000).toFixed(2),
      update_s: +(updateMs / 1000).toFixed(2),
      total_with_init_s: +((initMs + updateMs) / 1000).toFixed(2),
      full_fallbacks: fullCount,
      mode_counts: modeCounts,
      unlocked_step_modes: stepLog.filter((s) => s.category === 'unlocked_risky_deny_weaken').map((s) => s.mode),
    };
    console.log(`[${arch}] full_fallbacks=${fullCount}, modes=${JSON.stringify(modeCounts)}, update=${results[arch].update_s}s, with_init=${results[arch].total_with_init_s}s`);
  }

  // Negative Counterexample Test: attempt deleting load-bearing LOCKED DENY slot 109 after step 4!
  const neg = tr.negative_counterexample;
  const baseSt = lockStateAfterStep4.state;
  const negRules = neg.unsafe_rules.map(E.parseRuleObj);
  const negBuiltSt = P2.buildStateWithPrf(d, scopeId, 5, negRules, masterSaltKey, baseSt);
  const negSalts = negBuiltSt.cfgSalts;
  const negTree = negBuiltSt.cfgTree;

  const negLL = E.buildLightCircuitInput({
    d, Q, kMax: 4, scopeId, prevVer: 4, newVer: 5, policyBoxes10,
    prevRules: baseSt.rules, prevCfgTree: baseSt.cfgTree, prevCfgSalts: baseSt.cfgSalts,
    prevLocks: lockStateAfterStep4.locks, prevAuxTree: lockStateAfterStep4.auxTree, prevAuxSalts: lockStateAfterStep4.auxSalts,
    newRules: negRules, newCfgTree: negTree, newCfgSalts: negSalts,
    allowInheritance: true,
  });
  const negFullCkpt = E.buildFullCircuitInput({
    d, Q, b, K_cov, scopeId, ver: 5, policyBoxes10,
    rules: negRules, cfgTree: negTree, cfgSalts: negSalts,
    rng: E.makeRng(999001), backend: 'ckpt_lookup',
  });
  const negFullPure = E.buildFullCircuitInput({
    d, Q, b, K_cov, scopeId, ver: 5, policyBoxes10,
    rules: negRules, cfgTree: negTree, cfgSalts: negSalts,
    rng: E.makeRng(999002), backend: 'pure_lookup',
  });

  // Also test raw Circom witness/R1CS rejection when a malicious prover constructs LOCK-LIGHT input
  // directly via E.buildEditWitness (bypassing JS front-end check!) for deleting locked slot 109!
  const evidenceDir = path.join(OUT_DIR, 'negative');
  fs.mkdirSync(evidenceDir, { recursive: true });
  const positiveControl = E.buildLightCircuitInput({
    d, Q, kMax: 4, scopeId, prevVer: 4, newVer: 5, policyBoxes10,
    prevRules: baseSt.rules, prevCfgTree: baseSt.cfgTree, prevCfgSalts: baseSt.cfgSalts,
    prevLocks: lockStateAfterStep4.locks, prevAuxTree: lockStateAfterStep4.auxTree,
    prevAuxSalts: lockStateAfterStep4.auxSalts,
    newRules: baseSt.rules, newCfgTree: baseSt.cfgTree, newCfgSalts: baseSt.cfgSalts,
    allowInheritance: true,
  });
  assert(positiveControl.ok);
  fs.writeFileSync(path.join(evidenceDir, 'positive_input.json'), JSON.stringify(positiveControl.input));
  let rawCircuitRejected = false;
  let rawCircuitError = null;
  if (!dryRun) {
    const editW = E.buildEditWitness({
      d, kMax: 4, changed: [109],
      prevRules: baseSt.rules, prevCfgTree: baseSt.cfgTree, prevCfgSalts: baseSt.cfgSalts,
      prevLocks: lockStateAfterStep4.locks, prevAuxTree: lockStateAfterStep4.auxTree, prevAuxSalts: lockStateAfterStep4.auxSalts,
      newRules: negRules, newCfgTree: negTree, newCfgSalts: negSalts,
    });
    const maliciousInput = {
      scope_id: String(scopeId),
      prev_ver: '4',
      new_ver: '5',
      prev_cfg_root: baseSt.cfgTree.root.toString(),
      prev_aux_root: lockStateAfterStep4.auxTree.root.toString(),
      new_cfg_root: negTree.root.toString(),
      policy_hash: policyHashStr,
      policy_boxes: policyBoxes10.map((bx) => bx.map(String)),
      ...editW,
    };
    fs.writeFileSync(path.join(evidenceDir, 'malicious_input.json'), JSON.stringify(maliciousInput));
    try {
      const artLL = loadCircuit(CSET.strong_light);
      await M.snarkjs.groth16.fullProve(maliciousInput, artLL.wasm, artLL.zkey);
    } catch (err) {
      rawCircuitRejected = true;
      rawCircuitError = String(err.message || err).slice(0, 220);
    }
  }

  const negSummary = {
    deleted_slot: 109,
    slot_109_lock_bit: lockStateAfterStep4.locks[109],
    exact_oracle_safe: neg.exact_oracle_safe,
    lock_light_ok: negLL.ok,
    lock_light_reason: negLL.reason,
    full_ckpt_ok: negFullCkpt.ok,
    full_ckpt_reason: negFullCkpt.reason,
    full_pure_ok: negFullPure.ok,
    full_pure_reason: negFullPure.reason,
    raw_circom_r1cs_rejected: rawCircuitRejected,
    raw_circom_error: rawCircuitError,
    anchor_retained_ver: lockStateAfterStep4.anchor.ver,
  };

  const speedupUpdate = results.lock.update_s > 0 ? +(results.freeze.update_s / results.lock.update_s).toFixed(2) : null;
  const speedupTotal = results.lock.total_with_init_s > 0 ? +(results.freeze.total_with_init_s / results.lock.total_with_init_s).toFixed(2) : null;

  const summary = {
    dry_run: dryRun,
    workload: 'N128_overlap_redundant_deny',
    init_risky_count: tr.init_risky_count,
    max_risky_count: tr.max_risky_count,
    load_bearing_denys_locked: lbLocks.every((x) => x === 1),
    redundant_denys_unlocked: redLocks.every((x) => x === 0),
    freeze: results.freeze,
    lock: results.lock,
    lock_vs_freeze_speedup_update: speedupUpdate,
    lock_vs_freeze_speedup_with_init: speedupTotal,
    negative_load_bearing_deletion: negSummary,
  };
  fs.writeFileSync(path.join(OUT_DIR, 'replay_summary.json'), JSON.stringify(summary, null, 2));
  console.log('\n=== OVERLAP EXPERIMENT SUMMARY ===');
  console.log(JSON.stringify(summary, null, 2));
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
