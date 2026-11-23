'use strict';

/**
 * M6 Conservative Safety-State Abstraction Spectrum Benchmark:
 * Head-to-head real Groth16 evaluation comparing:
 *   - Always FULL-Pure (stateless baseline)
 *   - DELTA-Freeze (Stateless Policy-Scoped DENY Preservation: Light-Freeze + Cert2-Freeze + Pure-FULL)
 *   - DELTA-Lock   (Selective 1-Bit Auxiliary Lock Tree R_aux: Strong-Light + Cert2 + Ckpt-FULL)
 *
 * Modes:
 *   --dry     : verify routing & exact fallback deltas across all 4 regimes (zero proving)
 *   --micro   : 1 warmup + 5 timed runs (median) for all 5 DELTA-Freeze circuits
 *   --replays : real Groth16 head-to-head replays across MoJ N=16 (b=0), N=64, N=256, N=256 High-DENY-Churn
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

const realCpus = os.cpus();
const workers = Number(process.env.ZKFW_WORKERS || 4);
assert(Number.isSafeInteger(workers) && workers > 0 && workers <= realCpus.length);
os.cpus = () => realCpus.slice(0, workers);

const E = require('./fw_zk_engine.cjs');
const F = require('./fw_freeze_engine.cjs');
const M = require('./fw_m4_measure.cjs');

const HERE = __dirname;
const OUT = path.join(HERE, 'm6_spectrum');
const PROOF_DIR = path.join(OUT, 'proofs');

const layouts = {
  pure_lookup: ['scope_id', 'ver', 'cfg_root', 'policy_hash'],
  ckpt_lookup: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  strong: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  cert: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'new_aux_root', 'policy_hash'],
  light_freeze: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'new_cfg_root', 'policy_hash'],
  cert_freeze: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'new_cfg_root', 'policy_hash'],
};

function snapshotMsg(snap) {
  return Buffer.from(JSON.stringify(['zkfw-m6/snapshot/v1', snap.scope, snap.ver, snap.cfg, snap.policy]));
}

function checkM6Envelope({ snapshot, publicKey, expectedScope, expectedPolicy, name, whitelist, mode, input, anchor }) {
  if (whitelist.get(name) !== mode) throw new Error('CIRCUIT_ID_NOT_ALLOWED');
  if (!crypto.verify(null, snapshotMsg(snapshot), publicKey, snapshot.signature)) throw new Error('INVALID_CP_SIGNATURE');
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

function checkM6Signals(mode, signals, input) {
  const expected = layouts[mode].flatMap(f => input[f]).map(String);
  assert.equal(signals.length, expected.length, `Signal len mismatch for ${mode}`);
  for (let i = 0; i < expected.length; i++) {
    assert.equal(String(signals[i]), expected[i], `Signal[${i}] mismatch for ${mode}`);
  }
}

const cache = new Map();
function load(name) {
  if (!cache.has(name)) cache.set(name, M.loadCircuit(name));
  return cache.get(name);
}

let pSeq = 0;
async function runCheckedProof(tag, scopeIdStr, name, mode, input, auth, density = false) {
  const snapshot = {
    scope: scopeIdStr,
    ver: String(input.ver ?? input.new_ver),
    cfg: String(input.cfg_root ?? input.new_cfg_root),
    policy: String(input.policy_hash),
  };
  const signed = { ...snapshot, signature: crypto.sign(null, snapshotMsg(snapshot), auth.privateKey) };
  const t0 = performance.now();
  checkM6Envelope({
    snapshot: signed, publicKey: auth.publicKey, expectedScope: scopeIdStr,
    expectedPolicy: String(input.policy_hash), name,
    whitelist: new Map([[name, mode]]), mode, input, anchor: auth.anchor,
  });
  const envelope_ms = performance.now() - t0;
  const res = await M.proveAndVerify(load(name), input, {
    density, retain: true, inspect: sig => checkM6Signals(mode, sig, input),
  });
  const proofEv = res.proof_evidence;
  delete res.proof_evidence;
  const evFile = `${tag}_${String(++pSeq).padStart(4, '0')}.json`;
  M.writeJson(path.join(PROOF_DIR, evFile), {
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

async function runMicro() {
  const manifest = JSON.parse(fs.readFileSync(path.join(HERE, 'build_manifest.json'), 'utf8'));
  const t64 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N64_Q2.json'), 'utf8'));
  const pol64 = t64.forbidden_boxes.map(E.box9to10);
  const r64 = t64.init_rules.map(E.parseRuleObj);
  const s64 = E.buildStateFromRules(6, r64, E.makeRng(61001));

  const t256 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N256_Q2.json'), 'utf8'));
  const pol256 = t256.forbidden_boxes.map(E.box9to10);
  const r256 = t256.init_rules.map(E.parseRuleObj);
  const s256 = E.buildStateFromRules(8, r256, E.makeRng(61002));

  const moj = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const mTr = moj.traces['cica-production/general-private/ingress'];
  const pol16 = mTr.forbidden_boxes.map(E.box9to10);
  const r16_0 = mTr.init_snapshot.rules.map(E.parseRuleObj);
  const s16_0 = E.buildStateFromRules(4, r16_0, E.makeRng(61003));
  const r16_1 = mTr.steps[0].rules.map(E.parseRuleObj);
  const s16_1 = E.buildStateFromRules(4, r16_1, E.makeRng(61004), s16_0.cfgTree, s16_0.cfgSalts, r16_0);

  const free64 = r64.findIndex(x => x.actionCode === 0);
  const r64_h = r64.map(x => ({ ...x, box10: [...x.box10] }));
  r64_h[free64] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [0, 4294967295, pol64[0][2], pol64[0][2] + 255, 0, 65535, 443, 443, 1, 0] };
  const s64_h = E.buildStateFromRules(6, r64_h, E.makeRng(61005), s64.cfgTree, s64.cfgSalts, r64);

  const r64_rk = r64.map(x => ({ ...x, box10: [...x.box10] }));
  r64_rk[free64] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [pol64[0][0], pol64[0][1], pol64[0][2], pol64[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] };
  const s64_rk = E.buildStateFromRules(6, r64_rk, E.makeRng(61006), s64.cfgTree, s64.cfgSalts, r64);

  const free256 = r256.findIndex(x => x.actionCode === 0);
  const r256_h = r256.map(x => ({ ...x, box10: [...x.box10] }));
  r256_h[free256] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [0, 4294967295, pol256[0][2], pol256[0][2] + 255, 0, 65535, 443, 443, 1, 0] };
  const s256_h = E.buildStateFromRules(8, r256_h, E.makeRng(61007), s256.cfgTree, s256.cfgSalts, r256);

  const r256_rk = r256.map(x => ({ ...x, box10: [...x.box10] }));
  r256_rk[free256] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [pol256[0][0], pol256[0][1], pol256[0][2], pol256[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] };
  const s256_rk = E.buildStateFromRules(8, r256_rk, E.makeRng(61008), s256.cfgTree, s256.cfgSalts, r256);

  const fixtures = [
    {
      id: 'N16_light_freeze', name: 'fw_delta_light_freeze_N16_Q4_k4', mode: 'light_freeze', scopeId: '200',
      anchor: { ver: '0', cfg: s16_0.cfgTree.root.toString() },
      input: F.buildLightFreezeCircuitInput({ d: 4, Q: 4, kMax: 4, scopeId: 200, prevVer: 0, newVer: 1, policyBoxes10: pol16, prevRules: r16_0, prevCfgTree: s16_0.cfgTree, prevCfgSalts: s16_0.cfgSalts, newRules: r16_1, newCfgTree: s16_1.cfgTree, newCfgSalts: s16_1.cfgSalts }).input,
    },
    {
      id: 'N64_light_freeze', name: 'fw_delta_light_freeze_N64_Q2_k4', mode: 'light_freeze', scopeId: '100',
      anchor: { ver: '0', cfg: s64.cfgTree.root.toString() },
      input: F.buildLightFreezeCircuitInput({ d: 6, Q: 2, kMax: 4, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol64, prevRules: r64, prevCfgTree: s64.cfgTree, prevCfgSalts: s64.cfgSalts, newRules: r64_h, newCfgTree: s64_h.cfgTree, newCfgSalts: s64_h.cfgSalts }).input,
    },
    {
      id: 'N64_cert2_freeze', name: 'fw_delta_cert_freeze_N64_Q2_k2_b2', mode: 'cert_freeze', scopeId: '100',
      anchor: { ver: '0', cfg: s64.cfgTree.root.toString() },
      input: F.buildCertFreezeCircuitInput({ d: 6, Q: 2, b: 2, kMax: 2, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol64, prevRules: r64, prevCfgTree: s64.cfgTree, prevCfgSalts: s64.cfgSalts, newRules: r64_rk, newCfgTree: s64_rk.cfgTree, newCfgSalts: s64_rk.cfgSalts }).input,
    },
    {
      id: 'N256_light_freeze', name: 'fw_delta_light_freeze_N256_Q2_k4', mode: 'light_freeze', scopeId: '100',
      anchor: { ver: '0', cfg: s256.cfgTree.root.toString() },
      input: F.buildLightFreezeCircuitInput({ d: 8, Q: 2, kMax: 4, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol256, prevRules: r256, prevCfgTree: s256.cfgTree, prevCfgSalts: s256.cfgSalts, newRules: r256_h, newCfgTree: s256_h.cfgTree, newCfgSalts: s256_h.cfgSalts }).input,
    },
    {
      id: 'N256_cert2_freeze', name: 'fw_delta_cert_freeze_N256_Q2_k2_b2', mode: 'cert_freeze', scopeId: '100',
      anchor: { ver: '0', cfg: s256.cfgTree.root.toString() },
      input: F.buildCertFreezeCircuitInput({ d: 8, Q: 2, b: 2, kMax: 2, scopeId: 100, prevVer: 0, newVer: 1, policyBoxes10: pol256, prevRules: r256, prevCfgTree: s256.cfgTree, prevCfgSalts: s256.cfgSalts, newRules: r256_rk, newCfgTree: s256_rk.cfgTree, newCfgSalts: s256_rk.cfgSalts }).input,
    },
  ];

  const keys = crypto.generateKeyPairSync('ed25519');
  const records = [];
  for (const fx of fixtures) {
    const loaded = load(fx.name);
    const meta = manifest.circuits[fx.name];
    console.log(`\n=== MICRO ${fx.id} (${fx.name}) C=${meta.constraints} dom=${loaded.domainSize} zkey=${(loaded.zkeyBytes/1048576).toFixed(2)} MiB ===`);
    // 1 excluded warmup
    await M.proveAndVerify(loaded, fx.input, { inspect: sig => checkM6Signals(fx.mode, sig, fx.input) });
    const rows = [];
    for (let r = 0; r < 5; r++) {
      const auth = { privateKey: keys.privateKey, publicKey: keys.publicKey, anchor: fx.anchor };
      const res = await runCheckedProof(`micro_${fx.id}_r${r + 1}`, fx.scopeId, fx.name, fx.mode, fx.input, auth, r === 0);
      rows.push(res);
      console.log(`  run ${r + 1}/5: wit=${res.witness_ms.toFixed(1)}ms prove=${res.prove_ms.toFixed(1)}ms ver=${res.verify_ms.toFixed(1)}ms`);
    }
    records.push({
      id: fx.id, circuit: fx.name, mode: fx.mode,
      constraints: meta.constraints, wires: meta.wires, domain: loaded.domainSize,
      zkey_bytes: loaded.zkeyBytes, vk_bytes: loaded.vkBytes, asset_load_ms: loaded.loadMs,
      witness_stats: M.stats(rows.map(x => x.witness_ms)),
      prove_stats: M.stats(rows.map(x => x.prove_ms)),
      verify_stats: M.stats(rows.map(x => x.verify_ms)),
      rows,
    });
  }

  M.writeJson(path.join(OUT, 'freeze_microbenchmarks.json'), {
    complete: true, created_utc: new Date().toISOString(),
    environment: { ...M.environment(), actual_logical_cpus: realCpus.length, worker_limit: workers, affinity_mask: process.env.ZKFW_AFFINITY || null },
    records,
  });
  console.log('\nSaved freeze_microbenchmarks.json');
}

async function replaySuite({ suiteId, d, Q, b, K_cov, scopeId, policyBoxes10, initRaw, stepsRaw, circuits, archs, dry, seedBase }) {
  // Build shared cfg chain across all architectures in this suite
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

  const outArchs = {};
  for (const arch of archs) {
    const auxRng = E.makeRng(seedBase + archs.indexOf(arch) * 100 + 17);
    const isLock = arch === 'delta_lock';
    const isFreeze = arch === 'delta_freeze';
    const startMode = isLock ? 'ckpt_lookup' : 'pure_lookup';
    const startCircuit = isLock ? circuits.ckpt_full : circuits.pure_full;

    const initBuilt = E.buildFullCircuitInput({
      d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
      rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
      rng: auxRng, backend: startMode,
    });
    assert(initBuilt.ok, `Bootstrap failed for ${suiteId}/${arch}: ${initBuilt.reason}`);

    const auxState = isLock
      ? { locks: initBuilt.locks, auxTree: initBuilt.auxTree, auxSalts: initBuilt.auxSalts }
      : { locks: null, auxTree: null, auxSalts: null };

    const keys = crypto.generateKeyPairSync('ed25519');
    const auth = { privateKey: keys.privateKey, publicKey: keys.publicKey, anchor: null };

    let bootstrap = null;
    if (!dry) {
      bootstrap = await runCheckedProof(`${suiteId}_${arch}_boot`, String(scopeId), startCircuit, startMode, initBuilt.input, auth);
      bootstrap.total_ms = bootstrap.envelope_ms + bootstrap.witness_ms + bootstrap.prove_ms + bootstrap.verify_ms;
    }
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
        mode = 'pure_lookup'; cname = circuits.pure_full; reason = 'ALWAYS_FULL';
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
          mode = 'light_freeze'; cname = circuits.light_freeze; reason = 'OK';
        } else {
          reason = `LIGHT_FREEZE_FALLBACK:${built.reason}`;
          if (circuits.cert_freeze && built.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            built = F.buildCertFreezeCircuitInput({
              d, Q, b, kMax: 2, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
              prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
              newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
            });
            if (built.ok) {
              mode = 'cert_freeze'; cname = circuits.cert_freeze; reason = 'OK';
            } else {
              reason = `CERT_FREEZE_FALLBACK:${built.reason}`;
            }
          }
          if (!mode) {
            mode = 'pure_lookup'; cname = circuits.pure_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
              rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
              rng: auxRng, backend: 'pure_lookup',
            });
          }
        }
      } else {
        // delta_lock
        built = E.buildLightCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
          prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
          prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
          newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
          rng: auxRng, allowInheritance: true,
        });
        if (built.ok) {
          mode = 'strong'; cname = circuits.strong_light; reason = 'OK';
        } else {
          reason = `LIGHT_LOCK_FALLBACK:${built.reason}`;
          if (circuits.cert_lock && built.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            built = E.buildCertCircuitInput({
              d, Q, b, kMax: 2, maxAuxUpds: 8, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
              prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
              prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
              newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
              rng: auxRng,
            });
            if (built.ok) {
              mode = 'cert'; cname = circuits.cert_lock; reason = 'OK';
            } else {
              reason = `CERT_LOCK_FALLBACK:${built.reason}`;
            }
          }
          if (!mode) {
            mode = 'ckpt_lookup'; cname = circuits.ckpt_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
              rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
              rng: auxRng, backend: 'ckpt_lookup',
            });
          }
        }
      }

      assert(built.ok, `Step ${i + 1} build failed in ${suiteId}/${arch}: ${built.reason}`);
      const prep_ms = performance.now() - tPrep0;

      let measured = {};
      if (!dry) {
        measured = await runCheckedProof(`${suiteId}_${arch}_s${String(i + 1).padStart(2, '0')}`, String(scopeId), cname, mode, built.input, auth);
      }
      const total_ms = dry ? 0 : (prep_ms + measured.envelope_ms + measured.witness_ms + measured.prove_ms + measured.verify_ms);
      rows.push({
        step: i + 1,
        op_name: nextSt.meta.op_name || nextSt.meta.message || `c#${nextSt.meta.commit_index}`,
        mode, circuit: cname, reason,
        changed_slots: E.changedSlots(prevSt.rules, nextSt.rules).length,
        prep_ms, ...measured, ...(dry ? {} : { total_ms }),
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

    const updTotal = dry ? null : rows.reduce((a, r) => a + r.total_ms, 0);
    const totBoot = dry ? null : updTotal + bootstrap.total_ms;
    outArchs[arch] = {
      architecture: arch, counts, full_reasons: fullReasons, bootstrap, rows,
      update_total_ms: updTotal, update_total_with_bootstrap_ms: totBoot,
    };
    console.log(
      `  [${suiteId}][${arch.padEnd(12)}] counts=${JSON.stringify(counts)} reasons=${JSON.stringify(fullReasons)}` +
      (dry ? '' : ` | upd=${(updTotal/1000).toFixed(2)}s (+boot ${(totBoot/1000).toFixed(2)}s)`)
    );
  }

  return { suite_id: suiteId, N: 1 << d, Q, b, K_cov, steps: stepsRaw.length, archs: outArchs };
}

async function runReplays(dry) {
  const results = {};

  // 1. All 4 real UK MoJ N=16, Q=4, b=0 histories
  const moj = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'moj_pilot', 'moj_stageB_traces.json'), 'utf8'));
  const mojCircs = {
    pure_full: 'fw_full_pure_lookup_N16_Q4_b0_K4',
    ckpt_full: 'fw_full_ckpt_lookup_N16_Q4_b0_K4',
    strong_light: 'fw_delta_light_strong_N16_Q4_k4',
    light_freeze: 'fw_delta_light_freeze_N16_Q4_k4',
  };
  let seed = 81001;
  const savePartial = () => {
    if (!dry) {
      M.writeJson(path.join(OUT, 'spectrum_replays.partial.json'), {
        complete: false, updated_utc: new Date().toISOString(), suites: results,
      });
    }
  };
  for (const [sk, tr] of Object.entries(moj.traces)) {
    const slug = 'moj_' + sk.replace(/[^a-zA-Z0-9]+/g, '_');
    console.log(`\n=== SUITE ${slug} ===`);
    results[slug] = await replaySuite({
      suiteId: slug, d: 4, Q: 4, b: 0, K_cov: 4, scopeId: 200,
      policyBoxes10: tr.forbidden_boxes.map(E.box9to10),
      initRaw: tr.init_snapshot.rules, stepsRaw: tr.steps,
      circuits: mojCircs, archs: ['pure_full', 'delta_freeze', 'delta_lock'], dry, seedBase: seed,
    });
    savePartial();
    seed += 1000;
  }

  // 2. Existing trace_N64_Q2 (34 steps)
  const t64 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N64_Q2.json'), 'utf8'));
  console.log('\n=== SUITE synth_N64_Q2 (34 steps) ===');
  results.synth_N64_Q2 = await replaySuite({
    suiteId: 'synth_N64_Q2', d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 100,
    policyBoxes10: t64.forbidden_boxes.map(E.box9to10),
    initRaw: t64.init_rules, stepsRaw: t64.steps,
    circuits: {
      pure_full: 'fw_full_pure_lookup_N64_Q2_b2_K12',
      ckpt_full: 'fw_full_ckpt_lookup_N64_Q2_b2_K12',
      strong_light: 'fw_delta_light_strong_N64_Q2_k4',
      cert_lock: 'fw_delta_cert_N64_Q2_k2_b2',
      light_freeze: 'fw_delta_light_freeze_N64_Q2_k4',
      cert_freeze: 'fw_delta_cert_freeze_N64_Q2_k2_b2',
    },
    archs: ['pure_full', 'delta_freeze', 'delta_lock'], dry, seedBase: 86001,
  });
  savePartial();

  // 3. Existing trace_N256_Q2 (31 steps)
  const t256 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N256_Q2.json'), 'utf8'));
  const circ256 = {
    pure_full: 'fw_full_pure_lookup_N256_Q2_b2_K28',
    ckpt_full: 'fw_full_ckpt_lookup_N256_Q2_b2_K28',
    strong_light: 'fw_delta_light_strong_N256_Q2_k4',
    cert_lock: 'fw_delta_cert_N256_Q2_k2_b2',
    light_freeze: 'fw_delta_light_freeze_N256_Q2_k4',
    cert_freeze: 'fw_delta_cert_freeze_N256_Q2_k2_b2',
  };
  console.log('\n=== SUITE synth_N256_Q2 (31 steps) ===');
  results.synth_N256_Q2 = await replaySuite({
    suiteId: 'synth_N256_Q2', d: 8, Q: 2, b: 2, K_cov: 28, scopeId: 100,
    policyBoxes10: t256.forbidden_boxes.map(E.box9to10),
    initRaw: t256.init_rules, stepsRaw: t256.steps,
    circuits: circ256, archs: ['pure_full', 'delta_freeze', 'delta_lock'], dry, seedBase: 87001,
  });
  savePartial();

  // 4. High unlocked-risky-DENY churn N=256 (32 steps) — Crossover proof!
  const tChurn = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N256_high_deny_churn.json'), 'utf8'));
  console.log('\n=== SUITE synth_N256_high_deny_churn (32 steps) ===');
  results.synth_N256_high_deny_churn = await replaySuite({
    suiteId: 'synth_N256_high_deny_churn', d: 8, Q: 2, b: 2, K_cov: 28, scopeId: 100,
    policyBoxes10: tChurn.forbidden_boxes.map(E.box9to10),
    initRaw: tChurn.init_rules, stepsRaw: tChurn.steps,
    circuits: circ256, archs: ['pure_full', 'delta_freeze', 'delta_lock'], dry, seedBase: 88001,
  });

  if (!dry) {
    M.writeJson(path.join(OUT, 'spectrum_replays.json'), {
      complete: true, created_utc: new Date().toISOString(),
      environment: { ...M.environment(), actual_logical_cpus: realCpus.length, worker_limit: workers, affinity_mask: process.env.ZKFW_AFFINITY || null },
      suites: results,
    });
    fs.rmSync(path.join(OUT, 'spectrum_replays.partial.json'), { force: true });
    console.log('\nSaved spectrum_replays.json');
  }
}

async function main() {
  await E.initPoseidon();
  const dry = process.argv.includes('--dry');
  const doMicro = process.argv.includes('--micro');
  const doReplays = process.argv.includes('--replays');
  if (!dry && (doMicro || doReplays)) {
    fs.mkdirSync(PROOF_DIR, { recursive: true });
  }
  if (doMicro) await runMicro();
  if (doReplays || dry) await runReplays(dry);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
