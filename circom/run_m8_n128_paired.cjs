'use strict';

/**
 * Compact-capacity sensitivity experiment (N=128, d=7, Q=2, K_cov=28) on the exact
 * high-churn workload (trace_N128_high_deny_churn.json, max active slot index 108).
 *
 * Uses identical experimental controls as Batch V:
 *   - Fixed 4 workers, Windows ProcessorAffinity = 21760
 *   - Three cyclic Latin-square rounds: (Pure, Freeze, Lock), (Freeze, Lock, Pure), (Lock, Pure, Freeze)
 *   - Shared per-round salts, configuration Merkle root chain, and policy hash
 *   - Independent Groth16 + Ed25519 snapshot envelope verification on all 297 proofs
 *   - Exact Equation (6) joint-route cost ledger per round and across the 3-round mean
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

const OUT = path.join(CIRCOM, 'm8_n128_sensitivity');
const BUILD_N128 = path.join(CIRCOM, 'build_n128');
const PROOF_DIR = path.join(OUT, 'proofs');
const RUN_DIR = path.join(OUT, 'runs');
const VK_DIR = path.join(OUT, 'vks');

const CIRCUITS = {
  pure_full: 'fw_full_pure_lookup_N128_Q2_b2_K28',
  ckpt_full: 'fw_full_ckpt_lookup_N128_Q2_b2_K28',
  light_freeze: 'fw_delta_light_freeze_N128_Q2_k4',
  cert_freeze: 'fw_delta_cert_freeze_N128_Q2_k2_b2',
  strong_light: 'fw_delta_light_strong_N128_Q2_k4',
  cert_lock: 'fw_delta_cert_N128_Q2_k2_b2',
};

const host = C.host();

function loadN128Circuit(name) {
  const dir = path.join(BUILD_N128, name);
  const files = {
    r1cs: path.join(dir, name + '.r1cs'),
    zkey: path.join(dir, name + '.zkey'),
    wasm: path.join(dir, name + '_js', name + '.wasm'),
    vk: path.join(dir, 'verification_key.json'),
  };
  const before = performance.now();
  const binary = fs.readFileSync(files.zkey);
  const wasm = fs.readFileSync(files.wasm);
  const vkBytes = fs.readFileSync(files.vk);
  const vk = JSON.parse(vkBytes);
  const loadMs = performance.now() - before;
  return {
    name, files, wasm, vk, loadMs,
    zkey: { type: 'mem', data: binary },
    zkeyBytes: binary.length,
    vkBytes: vkBytes.length,
  };
}

const cache = new Map();
function load(name) {
  if (!cache.has(name)) cache.set(name, loadN128Circuit(name));
  return cache.get(name);
}

function checkEnvelope({ snapshot, publicKey, expectedScope, expectedPolicy, name, whitelist, mode, input, anchor }) {
  if (whitelist.get(name) !== mode) throw new Error('CIRCUIT_ID_NOT_ALLOWED');
  if (!crypto.verify(null, C.msg(snapshot), publicKey, snapshot.signature)) throw new Error('INVALID_CP_SIGNATURE');
  if (String(input.scope_id) !== expectedScope || snapshot.scope !== expectedScope ||
      String(input.policy_hash) !== expectedPolicy || snapshot.policy !== expectedPolicy ||
      String(input.ver ?? input.new_ver) !== snapshot.ver ||
      String(input.cfg_root ?? input.new_cfg_root) !== snapshot.cfg) throw new Error('SNAPSHOT_MISMATCH');
  if (mode === 'strong' || mode === 'cert') {
    if (!anchor || anchor.ver !== input.prev_ver || anchor.cfg !== input.prev_cfg_root || !anchor.aux || anchor.aux !== input.prev_aux_root) {
      throw new Error('LOCK_ANCHOR_MISMATCH');
    }
  }
  if (mode === 'light_freeze' || mode === 'cert_freeze') {
    if (!anchor || anchor.ver !== input.prev_ver || anchor.cfg !== input.prev_cfg_root) {
      throw new Error('FREEZE_ANCHOR_MISMATCH');
    }
  }
  if (anchor && BigInt(snapshot.ver) !== BigInt(anchor.ver) + 1n) throw new Error('VERSION_DISCONTINUITY');
}

function checkSignals(mode, signals, input) {
  const expected = C.LAYOUTS[mode].flatMap(f => input[f]).map(String);
  assert.equal(signals.length, expected.length, `Signal len mismatch for ${mode}`);
  for (let i = 0; i < expected.length; i++) {
    assert.equal(String(signals[i]), expected[i], `Signal[${i}] mismatch for ${mode}`);
  }
}

async function runCheckedProof(tag, scopeIdStr, name, mode, input, auth) {
  const snapshot = {
    scope: scopeIdStr,
    ver: String(input.ver ?? input.new_ver),
    cfg: String(input.cfg_root ?? input.new_cfg_root),
    policy: String(input.policy_hash),
  };
  const signed = { ...snapshot, signature: crypto.sign(null, C.msg(snapshot), auth.privateKey) };
  const t0 = performance.now();
  checkEnvelope({
    snapshot: signed, publicKey: auth.publicKey, expectedScope: scopeIdStr,
    expectedPolicy: auth.expectedPolicy, name,
    whitelist: auth.whitelist, mode, input, anchor: auth.anchor,
  });
  const envelope_ms = performance.now() - t0;
  const res = await M.proveAndVerify(load(name), input, {
    density: false, retain: true, inspect: sig => checkSignals(mode, sig, input),
  });
  const proofEv = res.proof_evidence;
  delete res.proof_evidence;
  const evFile = tag + '.json';
  C.write(path.join(PROOF_DIR, evFile), {
    circuit: name, mode, tag, scope_id: scopeIdStr,
    ...proofEv,
    snapshot: { ...snapshot, signature: signed.signature.toString('base64') },
    snapshot_public_key_pem: auth.publicKey.export({ type: 'spki', format: 'pem' }),
    anchor: auth.anchor,
  });
  return {
    ...res, envelope_ms, verified: true,
    proof_evidence_file: `proofs/${evFile}`,
    actual_workers: globalThis.curve_bn128?.tm?.concurrency ?? null,
  };
}

function median(vals) {
  const s = [...vals].sort((a, b) => a - b);
  return s.length % 2 === 1 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
}
function mean(vals) {
  return vals.reduce((a, b) => a + b, 0) / vals.length;
}

async function replayRound({ round, policyBoxes10, policy_hash, initRaw, stepsRaw }) {
  const d = 7, Q = 2, b = 2, K_cov = 28, scopeId = 100;
  const suiteId = `synth_128_high_deny_churn_r${round}`;
  const archs = C.order(round);
  const seedBase = 720000 + round * 10;

  const cfgRng = E.makeRng(seedBase);
  const initRules = initRaw.map(E.parseRuleObj);
  const s0 = E.buildStateFromRules(d, initRules, cfgRng);
  const states = [{ rules: initRules, ...s0 }];
  let pr = initRules, pt = s0.cfgTree, ps = s0.cfgSalts;
  for (const stp of stepsRaw) {
    const nr = stp.rules.map(E.parseRuleObj);
    const ns = E.buildStateFromRules(d, nr, cfgRng, pt, ps, pr);
    states.push({ rules: nr, meta: stp, ...ns });
    pr = nr; pt = ns.cfgTree; ps = ns.cfgSalts;
  }
  const cfg_root_chain = states.map(s => s.cfgTree.root.toString());

  const expectedPolicy = policy_hash;
  const whitelist = new Map(Object.keys(C.LAYOUTS).map(mode => [C.circuitFor(CIRCUITS, mode), mode]));
  const outArchs = {};
  for (let posIdx = 0; posIdx < archs.length; posIdx++) {
    const arch = archs[posIdx];
    const id = `${suiteId}_${arch}`;
    const runPath = path.join(RUN_DIR, `${id}.json`);
    if (fs.existsSync(runPath)) {
      const saved = C.read(runPath);
      assert(saved.complete && saved.id === id);
      assert.deepEqual(saved.cfg_root_chain, cfg_root_chain);
      outArchs[arch] = saved;
      console.log(`  Resuming saved run ${id}`);
      continue;
    }

    const auxRng = E.makeRng(seedBase + 4000 + C.ARCHITECTURES.indexOf(arch) * 100 + 17);
    const started_utc = new Date().toISOString();
    const isLock = arch === 'delta_lock';
    const isFreeze = arch === 'delta_freeze';
    const startMode = isLock ? 'ckpt_lookup' : 'pure_lookup';
    const startCircuit = isLock ? CIRCUITS.ckpt_full : CIRCUITS.pure_full;

    const prepStarted = performance.now();
    const initBuilt = E.buildFullCircuitInput({
      d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
      rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
      rng: auxRng, backend: startMode,
    });
    const initialInputMs = performance.now() - prepStarted;
    assert(initBuilt.ok, `Bootstrap failed for ${id}: ${initBuilt.reason}`);

    const auxState = isLock
      ? { locks: initBuilt.locks, auxTree: initBuilt.auxTree, auxSalts: initBuilt.auxSalts }
      : { locks: null, auxTree: null, auxSalts: null };

    const keys = crypto.generateKeyPairSync('ed25519');
    const auth = { privateKey: keys.privateKey, publicKey: keys.publicKey, expectedPolicy, whitelist, anchor: null };

    const bootstrap = await runCheckedProof(`${id}_boot`, String(scopeId), startCircuit, startMode, initBuilt.input, auth);
    bootstrap.input_construction_ms = initialInputMs;
    // Historical bootstrap totals start after input construction.
    bootstrap.prep_ms = 0;
    bootstrap.total_ms = C.sumParts(bootstrap);
    bootstrap.new_cfg_root = cfg_root_chain[0];
    bootstrap.mode = startMode;
    bootstrap.circuit = startCircuit;

    auth.anchor = {
      ver: '0',
      cfg: states[0].cfgTree.root.toString(),
      aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
    };

    const rows = [];
    const counts = {};
    const fullReasons = {};

    for (let i = 0; i < stepsRaw.length; i++) {
      const prevSt = states[i];
      const nextSt = states[i + 1];
      const tPrep0 = performance.now();
      let mode, cname, reason, built;

      if (arch === 'pure_full') {
        mode = 'pure_lookup'; cname = CIRCUITS.pure_full; reason = 'ALWAYS_FULL';
        built = E.buildFullCircuitInput({
          d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
          rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
          rng: auxRng, backend: 'pure_lookup',
        });
      } else if (isFreeze) {
        built = F.buildLightFreezeCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
          prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
          newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
        });
        if (built.ok) {
          mode = 'light_freeze'; cname = CIRCUITS.light_freeze; reason = 'OK';
        } else {
          reason = `LIGHT_FREEZE_FALLBACK:${built.reason}`;
          if (built.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            built = F.buildCertFreezeCircuitInput({
              d, Q, b, kMax: 2, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
              prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
              newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
            });
            if (built.ok) {
              mode = 'cert_freeze'; cname = CIRCUITS.cert_freeze; reason = 'OK';
            } else {
              reason = `CERT_FREEZE_FALLBACK:${built.reason}`;
            }
          }
          if (!mode) {
            mode = 'pure_lookup'; cname = CIRCUITS.pure_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
              rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
              rng: auxRng, backend: 'pure_lookup',
            });
          }
        }
      } else {
        built = E.buildLightCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
          prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
          prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
          newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
          rng: auxRng, allowInheritance: true,
        });
        if (built.ok) {
          mode = 'strong'; cname = CIRCUITS.strong_light; reason = 'OK';
        } else {
          reason = `LIGHT_LOCK_FALLBACK:${built.reason}`;
          if (built.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            built = E.buildCertCircuitInput({
              d, Q, b, kMax: 2, maxAuxUpds: 8, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
              prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
              prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
              newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
              rng: auxRng,
            });
            if (built.ok) {
              mode = 'cert'; cname = CIRCUITS.cert_lock; reason = 'OK';
            } else {
              reason = `CERT_LOCK_FALLBACK:${built.reason}`;
            }
          }
          if (!mode) {
            mode = 'ckpt_lookup'; cname = CIRCUITS.ckpt_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
              rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
              rng: auxRng, backend: 'ckpt_lookup',
            });
          }
        }
      }

      assert(built.ok, `Step ${i + 1} build failed in ${id}: ${built.reason}`);
      const prep_ms = performance.now() - tPrep0;
      const measured = await runCheckedProof(`${id}_s${String(i + 1).padStart(2, '0')}`, String(scopeId), cname, mode, built.input, auth);
      const total_ms = prep_ms + measured.envelope_ms + measured.witness_ms + measured.prove_ms + measured.verify_ms;

      rows.push({
        step: i + 1, new_cfg_root: cfg_root_chain[i + 1],
        op_name: nextSt.meta.op_name,
        mode, circuit: cname, reason,
        changed_slots: E.changedSlots(prevSt.rules, nextSt.rules).length,
        prep_ms, ...measured, total_ms,
      });
      counts[mode] = (counts[mode] || 0) + 1;
      if (mode.endsWith('lookup')) fullReasons[reason] = (fullReasons[reason] || 0) + 1;

      if (mode === 'cert') {
        auxState.locks = built.newLocks; auxState.auxTree = built.newAuxTree; auxState.auxSalts = built.newAuxSalts;
      } else if (mode === 'ckpt_lookup') {
        auxState.locks = built.locks; auxState.auxTree = built.auxTree; auxState.auxSalts = built.auxSalts;
      }
      auth.anchor = {
        ver: String(i + 1),
        cfg: nextSt.cfgTree.root.toString(),
        aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
      };
    }

    const updTotal = rows.reduce((a, r) => a + r.total_ms, 0);
    const totBoot = updTotal + bootstrap.total_ms;
    const run = {
      id, workload: 'synth_128_high_deny_churn', round, position: posIdx + 1,
      architecture: arch, seed: seedBase, complete: true,
      policy_hash, scope_id: '100', steps: stepsRaw.length, affinity_mask: 21760,
      counts, full_reasons: fullReasons, bootstrap, rows, cfg_root_chain,
      initial_cfg_root: cfg_root_chain[0], started_utc, finished_utc: new Date().toISOString(),
      probe_pid: process.pid, update_total_ms: updTotal, update_total_with_bootstrap_ms: totBoot,
    };
    for (const row of [run.bootstrap, ...run.rows]) {
      assert.equal(row.actual_workers, 4, 'Groth16 worker count must be 4');
      assert(Math.abs(C.sumParts(row) - row.total_ms) < 1e-6, 'phase timing accounting');
    }
    C.write(runPath, run);
    outArchs[arch] = run;
    console.log(
      `  [${suiteId}][${arch.padEnd(12)}] counts=${JSON.stringify(counts)} | upd=${(updTotal / 1000).toFixed(2)}s (+boot ${(totBoot / 1000).toFixed(2)}s)`
    );
  }

  assert.equal(outArchs.delta_freeze.counts.pure_lookup, 14);
  assert.equal(outArchs.delta_lock.counts.ckpt_lookup, 2);

  // Build per-round joint-route cost ledger
  const af = outArchs.delta_freeze, al = outArchs.delta_lock;
  const buckets = { FL: [], LL: [], CC: [], FF: [] };
  for (let i = 0; i < stepsRaw.length; i++) {
    const key = C.classify(af.rows[i].mode) + C.classify(al.rows[i].mode);
    assert(buckets[key], `Unexpected bucket ${key}`);
    buckets[key].push((al.rows[i].total_ms - af.rows[i].total_ms) / 1000);
  }
  const boot_delta_s = (al.bootstrap.total_ms - af.bootstrap.total_ms) / 1000;
  const obs_s = (al.update_total_with_bootstrap_ms - af.update_total_with_bootstrap_ms) / 1000;
  const sum_b = Object.values(buckets).reduce((acc, arr) => acc + arr.reduce((x, y) => x + y, 0), 0);
  const residual_s = obs_s - (boot_delta_s + sum_b);
  assert(Math.abs(residual_s) < 1e-9, `Ledger residual too large: ${residual_s}`);

  const upd_s = {
    pure_full: outArchs.pure_full.update_total_ms / 1000,
    delta_freeze: af.update_total_ms / 1000,
    delta_lock: al.update_total_ms / 1000,
  };
  const inc_s = {
    pure_full: outArchs.pure_full.update_total_with_bootstrap_ms / 1000,
    delta_freeze: af.update_total_with_bootstrap_ms / 1000,
    delta_lock: al.update_total_with_bootstrap_ms / 1000,
  };
  return {
    round,
    order: archs,
    update_s: upd_s,
    inclusive_s: inc_s,
    paired_ratios: {
      Lock_over_Freeze: { update: upd_s.delta_freeze / upd_s.delta_lock, inclusive: inc_s.delta_freeze / inc_s.delta_lock },
      Freeze_over_Pure: { update: upd_s.pure_full / upd_s.delta_freeze, inclusive: inc_s.pure_full / inc_s.delta_freeze },
      Lock_over_Pure: { update: upd_s.pure_full / upd_s.delta_lock, inclusive: inc_s.pure_full / inc_s.delta_lock },
    },
    boot_delta_s,
    residual_s,
    routes: Object.fromEntries(Object.entries(outArchs).map(([k, v]) => [k, v.counts])),
    buckets: Object.fromEntries(Object.entries(buckets).map(([k, arr]) => [k, {
      n: arr.length,
      sum_delta_s: arr.reduce((x, y) => x + y, 0),
    }])),
  };
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  fs.mkdirSync(VK_DIR, { recursive: true });

  // Copy 6 VKs cleanly into m8_n128_sensitivity/vks for portable archive verification
  const buildManifest = C.read(path.join(BUILD_N128, 'build_manifest_n128.json'));
  const verification_keys = {};
  for (const name of Object.values(CIRCUITS)) {
    const srcVk = path.join(BUILD_N128, name, 'verification_key.json');
    const dstVk = path.join(VK_DIR, `${name}.verification_key.json`);
    fs.copyFileSync(srcVk, dstVk);
    verification_keys[name] = await C.sha(srcVk);
  }

  const tr = C.read(path.join(ROOT, 'trace_N128_high_deny_churn.json'));
  assert.equal(tr.N_tier, 128);
  assert.equal(tr.steps.length, 32);

  await E.initPoseidon();
  const policyBoxes10 = tr.forbidden_boxes.map(E.box9to10);
  const policy_hash = E.policyHash(policyBoxes10).toString();

  C.write(path.join(OUT, 'manifest.json'), {
    schema: 1,
    batch: 'VI-N128',
    workload: 'synth_128_high_deny_churn',
    N_tier: 128, d: 7, Q: 2, b: 2, K_cov: 28, steps: 32,
    host,
    circuits: CIRCUITS,
    circuit_sizes: Object.fromEntries(Object.values(CIRCUITS).map(n => [n, {
      constraints: buildManifest.circuits[n].constraints,
      domain: buildManifest.circuits[n].domain,
      zkey_bytes: buildManifest.circuits[n].zkey_bytes,
      r1cs_sha256: buildManifest.circuits[n].r1cs_sha256,
      vk_sha256: buildManifest.circuits[n].vk_sha256,
    }])),
    verification_keys,
    trace_sha256: await C.sha(path.join(ROOT, 'trace_N128_high_deny_churn.json')),
    expected_proofs: 297,
  });

  const rounds = [];
  for (const round of [1, 2, 3]) {
    console.log(`\n=== N=128 High-Churn Round ${round} (order=${C.order(round).join(' -> ')}) ===`);
    rounds.push(await replayRound({ round, policyBoxes10, policy_hash, initRaw: tr.init_rules, stepsRaw: tr.steps }));
  }

  const stat3 = (vals) => ({ median: median(vals), min: Math.min(...vals), max: Math.max(...vals), mean: mean(vals) });
  const paired_ratio_statistics = {};
  for (const rel of ['Lock_over_Freeze', 'Freeze_over_Pure', 'Lock_over_Pure']) {
    paired_ratio_statistics[rel] = {
      update: stat3(rounds.map(r => r.paired_ratios[rel].update)),
      inclusive: stat3(rounds.map(r => r.paired_ratios[rel].inclusive)),
    };
  }
  const ledger_mean = {
    FL: mean(rounds.map(r => r.buckets.FL.sum_delta_s)),
    LL: mean(rounds.map(r => r.buckets.LL.sum_delta_s)),
    CC: mean(rounds.map(r => r.buckets.CC.sum_delta_s)),
    FF: mean(rounds.map(r => r.buckets.FF.sum_delta_s)),
    boot: mean(rounds.map(r => r.boot_delta_s)),
    total: mean(rounds.map(r => r.inclusive_s.delta_lock - r.inclusive_s.delta_freeze)),
    max_abs_residual_s: Math.max(...rounds.map(r => Math.abs(r.residual_s))),
  };

  const summary = {
    complete: true,
    batch: 'VI-N128',
    workload: 'synth_128_high_deny_churn',
    N_tier: 128, d: 7, Q: 2, b: 2, K_cov: 28, steps: 32,
    rounds,
    paired_ratio_statistics,
    inclusive_median_s: {
      pure_full: median(rounds.map(r => r.inclusive_s.pure_full)),
      delta_freeze: median(rounds.map(r => r.inclusive_s.delta_freeze)),
      delta_lock: median(rounds.map(r => r.inclusive_s.delta_lock)),
    },
    ledger_mean,
  };
  C.write(path.join(OUT, 'm8_summary.json'), summary);
  console.log('\n=== N=128 SUMMARY ===');
  console.log(JSON.stringify({
    inclusive_median_s: summary.inclusive_median_s,
    Lock_over_Freeze: summary.paired_ratio_statistics.Lock_over_Freeze,
    Lock_over_Pure: summary.paired_ratio_statistics.Lock_over_Pure,
    Freeze_over_Pure: summary.paired_ratio_statistics.Freeze_over_Pure,
    ledger_mean: summary.ledger_mean,
  }, null, 2));
  process.exit(0);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
