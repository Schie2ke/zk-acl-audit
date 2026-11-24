'use strict';

/**
 * Batch VIII (m10_hybrid_fl): Same-session 4-way paired evaluation of:
 *   1. Freeze      : Pure 0-bit stateless Freeze
 *   2. Lock        : Standalone 1-bit Lock (Lock-Light + Lock-Cert + Full-Ckpt)
 *   3. Hybrid-FL   : Route 1 — Starts with Full-Ckpt, uses 0-aux Freeze-Light (retaining
 *                    anchor.aux via Theorem thm:hybrid-fl!) on ordinary updates, and uses
 *                    Lock-Light ONLY when weakening an unlocked policy-intersecting DENY.
 *   4. Adaptive-FL : Route 1 + Route 2 — Starts in 0-bit Freeze (zero upfront Lock init
 *                    penalty); on the theta_up = 2-nd mandatory Freeze Full fallback caused
 *                    by a small-batch (k <= k_max) policy-intersecting DENY weakening,
 *                    piggybacks Full-Ckpt to enter Hybrid-FL mode; downgrades back to Freeze
 *                    on large-batch (k > k_max) full fallbacks or after W_cool quiet steps.
 *
 * Workloads (all using Protocol v2 PRF salts + policy-agnostic Ed25519 signatures):
 *   - moj_laa_N16       : Real UK MoJ inbound history (u_v=5, authorized_ipv4_tcp_udp_projection)
 *   - synth_64          : Low-churn N=64 (34 steps, strict_fail_closed u_v=0)
 *   - synth_128_churn_k1: Compact N=128 small-batch high-churn (32 steps, k=1, strict u_v=0)
 *   - synth_128_churn_k6: Compact N=128 large-batch high-churn (22 steps, k=6 > k_max, strict u_v=0)
 *
 * Also verifies the Hybrid-FL Anchor-Retention Security Negative Tests:
 *   - Checkpoint/Lock + light_freeze  ==> RETAINS anchor.aux (sound by Theorem thm:hybrid-fl)
 *   - Checkpoint/Lock + cert_freeze   ==> MUST DROP anchor.aux; subsequent Lock-Light REJECTED!
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

const CIRCOM = __dirname;
const ROOT = path.dirname(CIRCOM);
const E = require('./fw_zk_engine.cjs');
const F = require('./fw_freeze_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const P2 = require('./protocol_v2.cjs');

const OUT = path.join(CIRCOM, 'm10_hybrid_fl');
const PROOF_DIR = path.join(OUT, 'proofs');
const BUILD_BASE = path.join(CIRCOM, 'build');
const BUILD_N128 = path.join(CIRCOM, 'build_n128');

const CIRCUIT_SETS = {
  N16: {
    baseDir: BUILD_BASE,
    pure_full: 'fw_full_pure_lookup_N16_Q4_b0_K4',
    ckpt_full: 'fw_full_ckpt_lookup_N16_Q4_b0_K4',
    light_freeze: 'fw_delta_light_freeze_N16_Q4_k4',
    cert_freeze: null,
    strong_light: 'fw_delta_light_strong_N16_Q4_k4',
    cert_lock: null,
  },
  N64: {
    baseDir: BUILD_BASE,
    pure_full: 'fw_full_pure_lookup_N64_Q2_b2_K12',
    ckpt_full: 'fw_full_ckpt_lookup_N64_Q2_b2_K12',
    light_freeze: 'fw_delta_light_freeze_N64_Q2_k4',
    cert_freeze: 'fw_delta_cert_freeze_N64_Q2_k2_b2',
    strong_light: 'fw_delta_light_strong_N64_Q2_k4',
    cert_lock: 'fw_delta_cert_N64_Q2_k2_b2',
  },
  N128: {
    baseDir: BUILD_N128,
    pure_full: 'fw_full_pure_lookup_N128_Q2_b2_K28',
    ckpt_full: 'fw_full_ckpt_lookup_N128_Q2_b2_K28',
    light_freeze: 'fw_delta_light_freeze_N128_Q2_k4',
    cert_freeze: 'fw_delta_cert_freeze_N128_Q2_k2_b2',
    strong_light: 'fw_delta_light_strong_N128_Q2_k4',
    cert_lock: 'fw_delta_cert_N128_Q2_k2_b2',
  },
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

function buildWhitelist(cset) {
  const wl = new Map([
    [cset.pure_full, 'pure_lookup'],
    [cset.ckpt_full, 'ckpt_lookup'],
    [cset.light_freeze, 'light_freeze'],
    [cset.strong_light, 'strong'],
  ]);
  if (cset.cert_freeze) wl.set(cset.cert_freeze, 'cert_freeze');
  if (cset.cert_lock) wl.set(cset.cert_lock, 'cert');
  return wl;
}

function buildBatchedHighChurn(baseTrace, batchK) {
  const initRules = JSON.parse(JSON.stringify(baseTrace.init_rules));
  const cur = JSON.parse(JSON.stringify(initRules));
  const unlockedDiffs = [];
  const nonUnlockedSteps = [];
  let prev = initRules;
  for (const stp of baseTrace.steps) {
    const diffs = [];
    for (let i = 0; i < stp.rules.length; i++) {
      if (JSON.stringify(prev[i]) !== JSON.stringify(stp.rules[i])) {
        diffs.push({ slot: i, newRule: JSON.parse(JSON.stringify(stp.rules[i])) });
      }
    }
    const lbl = stp.op_name || `step_${stp.step}`;
    if (stp.category === 'unlocked_risky_deny_weaken') {
      assert.equal(diffs.length, 1);
      unlockedDiffs.push({ label: lbl, ...diffs[0] });
    } else {
      nonUnlockedSteps.push({ label: lbl, category: stp.category, diffs });
    }
    prev = stp.rules;
  }
  const numBatches = 12 / batchK;
  const batches = [];
  for (let b = 0; b < numBatches; b++) {
    const slice = unlockedDiffs.slice(b * batchK, (b + 1) * batchK);
    batches.push({
      label: `batch_k${batchK}_unlocked_deny_${b + 1}`,
      diffs: slice.map((x) => ({ slot: x.slot, newRule: x.newRule })),
    });
  }
  const totalSteps = nonUnlockedSteps.length + batches.length;
  const batchPositions = new Set();
  for (let b = 0; b < numBatches; b++) {
    let p = Math.floor(((b + 1) * totalSteps) / (numBatches + 1));
    while (batchPositions.has(p)) p++;
    batchPositions.add(p);
  }
  const steps = [];
  let uPtr = 0, oPtr = 0;
  for (let idx = 0; idx < totalSteps; idx++) {
    const item = batchPositions.has(idx) ? batches[uPtr++] : nonUnlockedSteps[oPtr++];
    for (const df of item.diffs) cur[df.slot] = JSON.parse(JSON.stringify(df.newRule));
    steps.push({ ver: idx + 1, label: item.label, rules: JSON.parse(JSON.stringify(cur)) });
  }
  return { init_rules: initRules, steps };
}

async function proveVerifyAndSave({
  proofId, baseDir, circuitName, mode, input, snapshot, exporterPubKey,
  exporterPubPem, expectedScope, expectedPolicy, whitelist, anchor, nowUnixS,
  projectionMode,
}) {
  const art = loadCircuit(baseDir, circuitName);
  const tEnv0 = performance.now();
  P2.checkEnvelopeV2({
    snapshot, publicKey: exporterPubKey, expectedScope, expectedPolicy,
    name: circuitName, whitelist, mode, input, anchor, nowUnixS, maxAgeS: 3600, projectionMode,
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

  const nextAnchor = P2.advanceAnchorV2(anchor, mode, snapshot, input);

  const proofRel = `proofs/${proofId}.json`;
  const rec = {
    schema: 'zkfw_hybrid_fl_proof/v1',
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
    next_anchor: { ...nextAnchor },
    publicSignals: publicSignals.map(String),
    proof,
  };
  fs.writeFileSync(path.join(OUT, proofRel), JSON.stringify(rec));

  return {
    proof_rel: proofRel,
    nextAnchor,
    env_ms: envMs,
    prove_ms: proveMs,
    verify_ms: verMs,
    total_ms: envMs + proveMs + verMs,
  };
}

async function runArchitecture({
  wid, arch, cset, d, Q, b, K_cov, scopeId, policyBoxes10, policyHashStr,
  states, keys, pubPem, whitelist, projectionMode, auxCsprng,
}) {
  const THETA_UP = 2; // Upgrade Freeze -> Hybrid-FL on 2nd small-batch DENY full fallback
  const W_COOL = 12;  // Quiet steps without Lock-Light before optional 0-cost Freeze-Cert downgrade

  let inLockMode = (arch === 'lock' || arch === 'hybrid_fl');
  let anchor = null;
  let locks = null;
  let auxTree = null;
  let auxSalts = null;

  let freezeDenyFallbacks = 0;
  let quietSinceLockLight = 0;
  let upgrades = 0;
  let downgrades = 0;

  // Init (ver=0)
  const tPrep0 = performance.now();
  const initMode = inLockMode ? 'ckpt_lookup' : 'pure_lookup';
  const initCirc = inLockMode ? cset.ckpt_full : cset.pure_full;
  const initBuilt = E.buildFullCircuitInput({
    d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
    rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxCsprng, backend: initMode,
  });
  const prep0Ms = performance.now() - tPrep0;
  assert.equal(initBuilt.ok, true);
  const r0 = await proveVerifyAndSave({
    proofId: `${wid}_${arch}_v00_init`, baseDir: cset.baseDir, circuitName: initCirc,
    mode: initMode, input: initBuilt.input, snapshot: states[0].snapshot,
    exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
    expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor: null,
    nowUnixS: states[0].ts + 2, projectionMode,
  });
  anchor = r0.nextAnchor;
  if (inLockMode) {
    locks = initBuilt.locks; auxTree = initBuilt.auxTree; auxSalts = initBuilt.auxSalts;
  }
  const initMs = prep0Ms + r0.total_ms;

  const modeCounts = {};
  let updateMs = 0;
  const stepRows = [];

  for (let i = 1; i < states.length; i++) {
    const prev = states[i - 1];
    const cur = states[i];
    const nChanged = E.changedSlots(prev.rules, cur.rules).length;
    const tPrep = performance.now();
    let mode = null, circ = null, built = null;

    if (arch === 'freeze' || (arch === 'adaptive_fl' && !inLockMode)) {
      // Currently in 0-bit Freeze mode
      const tryFL = F.buildLightFreezeCircuitInput({
        d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
        prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
        newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
      });
      if (tryFL.ok) {
        mode = 'light_freeze'; circ = cset.light_freeze; built = tryFL;
      } else {
        const tryFC = (cset.cert_freeze && tryFL.reason === 'REQUIRES_CERT_RISKY_ALLOW')
          ? F.buildCertFreezeCircuitInput({
              d, Q, kMax: 2, b, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
              prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
              newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
            })
          : { ok: false, reason: tryFL.reason };
        if (tryFC.ok) {
          mode = 'cert_freeze'; circ = cset.cert_freeze; built = tryFC;
        } else {
          // Mandatory Full fallback in Freeze!
          // Route 2 (Adaptive-FL): if this fallback was caused by a small-batch (<= k_max=4)
          // policy-intersecting DENY weakening, increment counter; on THETA_UP-th occurrence,
          // piggyback Full-Ckpt to enter Hybrid-FL mode!
          let doUpgrade = false;
          if (arch === 'adaptive_fl' && nChanged <= 4 && tryFL.reason && tryFL.reason.startsWith('RISKY_DENY_')) {
            freezeDenyFallbacks++;
            if (freezeDenyFallbacks >= THETA_UP) doUpgrade = true;
          }
          if (doUpgrade) {
            mode = 'ckpt_lookup'; circ = cset.ckpt_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
              rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
              rng: auxCsprng, backend: 'ckpt_lookup',
            });
            inLockMode = true;
            locks = built.locks; auxTree = built.auxTree; auxSalts = built.auxSalts;
            quietSinceLockLight = 0;
            upgrades++;
          } else {
            mode = 'pure_lookup'; circ = cset.pure_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
              rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
              rng: auxCsprng, backend: 'pure_lookup',
            });
          }
        }
      }
    } else if (arch === 'lock') {
      // Standalone 1-bit Lock (always uses Lock-Light / Lock-Cert / Full-Ckpt)
      const tryLL = E.buildLightCircuitInput({
        d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
        prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
        prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
        newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
        allowInheritance: true,
      });
      if (tryLL.ok) {
        mode = 'strong'; circ = cset.strong_light; built = tryLL;
      } else {
        const tryLC = (cset.cert_lock && tryLL.reason === 'REQUIRES_CERT_RISKY_ALLOW')
          ? E.buildCertCircuitInput({
              d, Q, kMax: 2, b, maxAuxUpds: 8, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
              prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
              prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
              newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
              rng: auxCsprng, strategy: 'lock_reuse_first',
            })
          : { ok: false, reason: tryLL.reason };
        if (tryLC.ok) {
          mode = 'cert'; circ = cset.cert_lock; built = tryLC;
          locks = tryLC.newLocks; auxTree = tryLC.newAuxTree; auxSalts = tryLC.newAuxSalts;
        } else {
          mode = 'ckpt_lookup'; circ = cset.ckpt_full;
          built = E.buildFullCircuitInput({
            d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
            rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
            rng: auxCsprng, backend: 'ckpt_lookup',
          });
          locks = built.locks; auxTree = built.auxTree; auxSalts = built.auxSalts;
        }
      }
    } else {
      // Hybrid-FL OR Adaptive-FL currently in Lock/Hybrid-FL mode!
      // Route 1: FIRST try 0-aux Freeze-Light (retains anchor.aux via Theorem thm:hybrid-fl!)
      const tryFL = F.buildLightFreezeCircuitInput({
        d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
        prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
        newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
      });
      if (tryFL.ok) {
        mode = 'light_freeze'; circ = cset.light_freeze; built = tryFL;
        quietSinceLockLight++;
      } else {
        // Freeze-Light rejected (either unlocked risky DENY weakened, or new risky ALLOW, or batch > 4).
        // Try Lock-Light next (specifically saves unlocked risky DENY weakenings!)
        const tryLL = E.buildLightCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
          prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
          prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
          newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
          allowInheritance: true,
        });
        if (tryLL.ok) {
          mode = 'strong'; circ = cset.strong_light; built = tryLL;
          quietSinceLockLight = 0;
        } else {
          // Check if Cert step
          if (tryLL.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            // In Adaptive-FL, if quiet for >= W_COOL steps without Lock-Light, 0-cost downgrade via Freeze-Cert!
            if (arch === 'adaptive_fl' && quietSinceLockLight >= W_COOL && cset.cert_freeze) {
              const tryFC = F.buildCertFreezeCircuitInput({
                d, Q, kMax: 2, b, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
                prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
                newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
              });
              if (tryFC.ok) {
                mode = 'cert_freeze'; circ = cset.cert_freeze; built = tryFC;
                inLockMode = false; locks = null; auxTree = null; auxSalts = null;
                freezeDenyFallbacks = 0; downgrades++;
              }
            }
            if (!mode && cset.cert_lock) {
              const tryLC = E.buildCertCircuitInput({
                d, Q, kMax: 2, b, maxAuxUpds: 8, scopeId, prevVer: prev.ver, newVer: cur.ver, policyBoxes10,
                prevRules: prev.rules, prevCfgTree: prev.cfgTree, prevCfgSalts: prev.cfgSalts,
                prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
                newRules: cur.rules, newCfgTree: cur.cfgTree, newCfgSalts: cur.cfgSalts,
                rng: auxCsprng, strategy: 'lock_reuse_first',
              });
              if (tryLC.ok) {
                mode = 'cert'; circ = cset.cert_lock; built = tryLC;
                locks = tryLC.newLocks; auxTree = tryLC.newAuxTree; auxSalts = tryLC.newAuxSalts;
                quietSinceLockLight++;
              }
            }
          }
          // Mandatory Full fallback while in Lock/Hybrid-FL mode
          if (!mode) {
            if (arch === 'adaptive_fl' && nChanged > 4) {
              // Large-batch fallback -> downgrade back to pure Freeze via Full-Pure!
              mode = 'pure_lookup'; circ = cset.pure_full;
              built = E.buildFullCircuitInput({
                d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
                rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
                rng: auxCsprng, backend: 'pure_lookup',
              });
              inLockMode = false; locks = null; auxTree = null; auxSalts = null;
              freezeDenyFallbacks = 0; downgrades++;
            } else {
              mode = 'ckpt_lookup'; circ = cset.ckpt_full;
              built = E.buildFullCircuitInput({
                d, Q, b, K_cov, scopeId, ver: cur.ver, policyBoxes10,
                rules: cur.rules, cfgTree: cur.cfgTree, cfgSalts: cur.cfgSalts,
                rng: auxCsprng, backend: 'ckpt_lookup',
              });
              locks = built.locks; auxTree = built.auxTree; auxSalts = built.auxSalts;
            }
          }
        }
      }
    }

    const prepMs = performance.now() - tPrep;
    assert.equal(built.ok, true, `${wid} ${arch} v${cur.ver} failed`);
    const pv = await proveVerifyAndSave({
      proofId: `${wid}_${arch}_v${String(cur.ver).padStart(2, '0')}_${mode}`,
      baseDir: cset.baseDir, circuitName: circ, mode, input: built.input,
      snapshot: cur.snapshot, exporterPubKey: keys.publicKey, exporterPubPem: pubPem,
      expectedScope: scopeId, expectedPolicy: policyHashStr, whitelist, anchor,
      nowUnixS: cur.ts + 2, projectionMode,
    });
    // Explicitly assert Theorem thm:hybrid-fl anchor retention on Lock + light_freeze!
    if ((arch === 'hybrid_fl' || (arch === 'adaptive_fl' && inLockMode)) && mode === 'light_freeze') {
      assert.equal(pv.nextAnchor.aux, anchor.aux, 'Hybrid-FL light_freeze MUST retain anchor.aux');
    }
    anchor = pv.nextAnchor;
    const stepMs = prepMs + pv.total_ms;
    updateMs += stepMs;
    modeCounts[mode] = (modeCounts[mode] || 0) + 1;
    stepRows.push({ ver: cur.ver, mode, circuit: circ, step_ms: stepMs, proof_rel: pv.proof_rel });
  }

  const fullCount = (modeCounts.pure_lookup || 0) + (modeCounts.ckpt_lookup || 0);
  console.log(`  [${arch.padEnd(11)}] init=${(initMs / 1000).toFixed(2)}s, update=${(updateMs / 1000).toFixed(2)}s, inc=${((initMs + updateMs) / 1000).toFixed(2)}s, full=${fullCount}, modes=${JSON.stringify(modeCounts)}`);
  return {
    arch,
    init_s: initMs / 1000,
    update_s: updateMs / 1000,
    inclusive_s: (initMs + updateMs) / 1000,
    full_count: fullCount,
    upgrades,
    downgrades,
    mode_counts: modeCounts,
    steps: stepRows,
  };
}

function runHybridAnchorSecurityTests() {
  // Verify exact asymmetric Hybrid-FL anchor transition rules:
  //   1. Checkpoint/Lock + light_freeze ==> RETAINS anchor.aux (sound by Theorem thm:hybrid-fl)
  //   2. Checkpoint/Lock + cert_freeze  ==> DROPS anchor.aux (prevents citing unlocked DENY while keeping aux!)
  //   3. Subsequent Lock-Light after cert_freeze ==> REJECTED (LOCK_ANCHOR_MISMATCH)!
  const lockAnchor = { ver: '5', cfg: '111', aux: '999', ts_unix_s: 1700000000 };
  const snap6 = { ver: '6', cfg: '222', ts_unix_s: 1700000010 };
  const afterFL = P2.advanceAnchorV2(lockAnchor, 'light_freeze', snap6, {});
  assert.equal(afterFL.aux, '999', 'Lock + light_freeze must retain aux');

  const afterFC = P2.advanceAnchorV2(lockAnchor, 'cert_freeze', snap6, {});
  assert.equal(afterFC.aux, undefined, 'Lock + cert_freeze must drop aux');

  // Verify checkEnvelopeV2 rejects Lock-Light immediately after cert_freeze downgrade
  const keys = crypto.generateKeyPairSync('ed25519');
  const snap7 = P2.signSnapshotV2(keys.privateKey, {
    scope: '500', ver: '7', cfg: '333', ts_unix_s: 1700000020, unprojected_allow_count: 0,
  });
  const wl = new Map([['fw_delta_light_strong_N64_Q2_k4', 'strong']]);
  let errMsg = null;
  try {
    P2.checkEnvelopeV2({
      snapshot: snap7, publicKey: keys.publicKey, expectedScope: '500', expectedPolicy: '777',
      name: 'fw_delta_light_strong_N64_Q2_k4', whitelist: wl, mode: 'strong',
      input: { scope_id: '500', policy_hash: '777', prev_ver: '6', new_ver: '7', prev_cfg_root: '222', prev_aux_root: '999', new_cfg_root: '333' },
      anchor: afterFC, nowUnixS: 1700000025, maxAgeS: 3600, projectionMode: 'strict_fail_closed',
    });
  } catch (err) {
    errMsg = err.message;
  }
  assert.equal(errMsg, 'LOCK_ANCHOR_MISMATCH');
  return {
    lock_plus_light_freeze_retains_aux: true,
    lock_plus_cert_freeze_drops_aux: true,
    lock_light_after_cert_freeze_rejected: errMsg,
  };
}

async function main() {
  fs.mkdirSync(PROOF_DIR, { recursive: true });
  await E.initPoseidon();

  const keys = crypto.generateKeyPairSync('ed25519');
  const pubPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const auxCsprng = P2.makeCsprng252();

  // Load traces
  const mojJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const mojTr = mojJson.traces['laa-development/general-private/ingress'];
  const s64Json = JSON.parse(fs.readFileSync(path.join(ROOT, 'trace_N64_Q2.json'), 'utf8'));
  const n128Base = JSON.parse(fs.readFileSync(path.join(ROOT, 'trace_N128_high_deny_churn.json'), 'utf8'));
  const n128k1 = buildBatchedHighChurn(n128Base, 1);
  const n128k6 = buildBatchedHighChurn(n128Base, 6);

  const workloads = [
    {
      wid: 'moj_laa_N16', cset: CIRCUIT_SETS.N16, d: 4, Q: 4, b: 0, K_cov: 4, scopeId: 401,
      forbidden_boxes: mojTr.forbidden_boxes,
      init_rules: mojTr.init_snapshot.rules,
      steps: mojTr.steps.map((s, idx) => ({ ver: idx + 1, rules: s.rules })),
      uv: 5, projectionMode: 'authorized_ipv4_tcp_udp_projection',
    },
    {
      wid: 'synth_64', cset: CIRCUIT_SETS.N64, d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 402,
      forbidden_boxes: s64Json.forbidden_boxes,
      init_rules: s64Json.init_rules,
      steps: s64Json.steps.map((s, idx) => ({ ver: idx + 1, rules: s.rules })),
      uv: 0, projectionMode: 'strict_fail_closed',
    },
    {
      wid: 'synth_128_k1', cset: CIRCUIT_SETS.N128, d: 7, Q: 2, b: 2, K_cov: 28, scopeId: 403,
      forbidden_boxes: n128Base.forbidden_boxes,
      init_rules: n128k1.init_rules,
      steps: n128k1.steps,
      uv: 0, projectionMode: 'strict_fail_closed',
    },
    {
      wid: 'synth_128_k6', cset: CIRCUIT_SETS.N128, d: 7, Q: 2, b: 2, K_cov: 28, scopeId: 404,
      forbidden_boxes: n128Base.forbidden_boxes,
      init_rules: n128k6.init_rules,
      steps: n128k6.steps,
      uv: 0, projectionMode: 'strict_fail_closed',
    },
  ];

  const anchorSecurityTests = runHybridAnchorSecurityTests();
  console.log('[PASS] Hybrid-FL anchor-retention security tests:', JSON.stringify(anchorSecurityTests));

  const results = [];
  let totalProofs = 0;

  for (const w of workloads) {
    console.log(`\n=== [Batch VIII] Workload: ${w.wid} (N=${1 << w.d}, steps=${w.steps.length}, u_v=${w.uv}) ===`);
    // Pre-load circuits for this tier
    const wl = buildWhitelist(w.cset);
    for (const cname of wl.keys()) loadCircuit(w.cset.baseDir, cname);

    const policyBoxes10 = w.forbidden_boxes.map(E.box9to10);
    const policyHashStr = E.policyHash(policyBoxes10).toString();
    const masterPrfKey = crypto.createHash('sha256').update(`zkfw-m10-${w.wid}-prf-v2`).digest();

    // Shared committed state chain + policy-agnostic v2 signatures across all 4 architectures
    const t0 = 1763960000;
    const states = [];
    const initParsed = w.init_rules.map(E.parseRuleObj);
    const st0 = P2.buildStateWithPrf(w.d, w.scopeId, 0, initParsed, masterPrfKey, null);
    const snap0 = P2.signSnapshotV2(keys.privateKey, {
      scope: w.scopeId, ver: 0, cfg: st0.cfgTree.root.toString(),
      ts_unix_s: t0, unprojected_allow_count: w.uv,
    });
    let prevSt = { ver: 0, rules: initParsed, ...st0, snapshot: snap0, ts: t0 };
    states.push(prevSt);
    for (const stp of w.steps) {
      const parsed = stp.rules.map(E.parseRuleObj);
      const st = P2.buildStateWithPrf(w.d, w.scopeId, stp.ver, parsed, masterPrfKey, prevSt);
      const ts = t0 + stp.ver * 10;
      const snap = P2.signSnapshotV2(keys.privateKey, {
        scope: w.scopeId, ver: stp.ver, cfg: st.cfgTree.root.toString(),
        ts_unix_s: ts, unprojected_allow_count: w.uv,
      });
      prevSt = { ver: stp.ver, rules: parsed, ...st, snapshot: snap, ts };
      states.push(prevSt);
    }

    const runs = {};
    for (const arch of ['freeze', 'lock', 'hybrid_fl', 'adaptive_fl']) {
      runs[arch] = await runArchitecture({
        wid: w.wid, arch, cset: w.cset, d: w.d, Q: w.Q, b: w.b, K_cov: w.K_cov,
        scopeId: w.scopeId, policyBoxes10, policyHashStr, states, keys, pubPem,
        whitelist: wl, projectionMode: w.projectionMode, auxCsprng,
      });
      totalProofs += 1 + w.steps.length;
    }

    const summaryRow = {
      workload: w.wid,
      N: 1 << w.d,
      update_steps: w.steps.length,
      projection_mode: w.projectionMode,
      u_v: w.uv,
      freeze_update_s: runs.freeze.update_s,
      lock_update_s: runs.lock.update_s,
      hybrid_fl_update_s: runs.hybrid_fl.update_s,
      adaptive_fl_update_s: runs.adaptive_fl.update_s,
      freeze_inclusive_s: runs.freeze.inclusive_s,
      lock_inclusive_s: runs.lock.inclusive_s,
      hybrid_fl_inclusive_s: runs.hybrid_fl.inclusive_s,
      adaptive_fl_inclusive_s: runs.adaptive_fl.inclusive_s,
      hybrid_vs_lock_update_speedup: runs.lock.update_s / runs.hybrid_fl.update_s,
      hybrid_vs_freeze_update_speedup: runs.freeze.update_s / runs.hybrid_fl.update_s,
      adaptive_vs_freeze_update_speedup: runs.freeze.update_s / runs.adaptive_fl.update_s,
      adaptive_vs_lock_update_speedup: runs.lock.update_s / runs.adaptive_fl.update_s,
      adaptive_vs_freeze_inc_speedup: runs.freeze.inclusive_s / runs.adaptive_fl.inclusive_s,
      runs,
    };
    console.log(`  => Summary ${w.wid}: Hybrid/Lock=${summaryRow.hybrid_vs_lock_update_speedup.toFixed(3)}x, Hybrid/Freeze=${summaryRow.hybrid_vs_freeze_update_speedup.toFixed(3)}x, Adaptive/Freeze=${summaryRow.adaptive_vs_freeze_update_speedup.toFixed(3)}x (inc=${summaryRow.adaptive_vs_freeze_inc_speedup.toFixed(3)}x), Adaptive/Lock=${summaryRow.adaptive_vs_lock_update_speedup.toFixed(3)}x`);
    results.push(summaryRow);
  }

  const outSummary = {
    schema: 'm10_hybrid_adaptive_fl/v1',
    theta_up: 2,
    w_cool: 12,
    total_verified_proofs: totalProofs,
    anchor_security_tests: anchorSecurityTests,
    workloads: results,
  };
  fs.writeFileSync(path.join(OUT, 'm10_hybrid_fl_summary.json'), JSON.stringify(outSummary, null, 2) + '\n');
  console.log(`\n[PASS] Batch VIII complete: ${totalProofs} verified Groth16 + Ed25519 v2 proofs across 4 workloads x 4 architectures.`);
  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
