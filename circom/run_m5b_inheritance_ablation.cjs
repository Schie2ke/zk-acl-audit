'use strict';

/**
 * M5-3: Short Controlled Inheritance Mechanism Ablation (N=64, Q=2, 11 steps).
 * Runs all 5 architectures on identical cfg_salts/cfg_root/policy under fixed
 * ZKFW_WORKERS=4 and Windows CPU affinity mask 21760.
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
const M = require('./fw_m4_measure.cjs');

const HERE = __dirname;
const OUT = path.join(HERE, 'm5b_supplements');
const PROOF_DIR = path.join(OUT, 'proofs_inheritance');
const TRACE_PATH = path.join(HERE, '..', 'trace_N64_inheritance_ablation.json');

const ARCHS = [
  'pure_full',
  'weak_light_full',
  'strong_light_full',
  'weak_light_cert2_full',
  'strong_light_cert2_full',
];

const circuitName = (mode) => ({
  pure_lookup: 'fw_full_pure_lookup_N64_Q2_b2_K12',
  ckpt_lookup: 'fw_full_ckpt_lookup_N64_Q2_b2_K12',
  light: 'fw_delta_light_N64_Q2_k4',
  strong: 'fw_delta_light_strong_N64_Q2_k4',
  cert: 'fw_delta_cert_N64_Q2_k2_b2',
})[mode];

const cache = new Map();
function load(name) {
  if (!cache.has(name)) cache.set(name, M.loadCircuit(name));
  return cache.get(name);
}

function buildSharedCfgSequence(trace) {
  const d = Math.log2(trace.N_tier);
  const cfgRng = E.makeRng(55001);
  const policyBoxes10 = trace.forbidden_boxes.map(E.box9to10);
  const initRules = trace.init_rules.map(E.parseRuleObj);
  const initState = E.buildStateFromRules(d, initRules, cfgRng);
  const states = [{ rules: initRules, ...initState }];
  let prevRules = initRules;
  let prevTree = initState.cfgTree;
  let prevSalts = initState.cfgSalts;
  for (const op of trace.steps) {
    const nextRules = op.rules.map(E.parseRuleObj);
    const st = E.buildStateFromRules(d, nextRules, cfgRng, prevTree, prevSalts, prevRules);
    states.push({ rules: nextRules, ...st });
    prevRules = nextRules;
    prevTree = st.cfgTree;
    prevSalts = st.cfgSalts;
  }
  return { d, policyBoxes10, states };
}

function makeDeltaArgs(d, policyBoxes10, prevState, nextState, prevLocks, prevAuxTree, prevAuxSalts, auxRng, ver, kMax = 4) {
  return {
    d, Q: 2, b: 2, kMax, maxAuxUpds: kMax === 2 ? 8 : 12,
    scopeId: 100, prevVer: ver, newVer: ver + 1, policyBoxes10,
    prevRules: prevState.rules, prevCfgTree: prevState.cfgTree, prevCfgSalts: prevState.cfgSalts,
    prevLocks, prevAuxTree, prevAuxSalts,
    newRules: nextState.rules, newCfgTree: nextState.cfgTree, newCfgSalts: nextState.cfgSalts,
    rng: auxRng,
  };
}

function chooseStep(arch, d, policyBoxes10, prevState, nextState, auxState, ver) {
  let mode = arch === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
  let reason = 'ALWAYS_FULL';
  let result = null;
  let name = null;

  if (arch !== 'pure_full') {
    const strong = arch.startsWith('strong_');
    const args = makeDeltaArgs(
      d, policyBoxes10, prevState, nextState,
      auxState.locks, auxState.auxTree, auxState.auxSalts, auxState.rng, ver, 4
    );
    result = E.buildLightCircuitInput({ ...args, allowInheritance: strong });
    if (result.ok) {
      mode = strong ? 'strong' : 'light';
      name = circuitName(mode);
      reason = 'OK';
    } else {
      reason = `LIGHT_FALLBACK:${result.reason}`;
      if (arch.includes('cert2') && result.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
        const certArgs = makeDeltaArgs(
          d, policyBoxes10, prevState, nextState,
          auxState.locks, auxState.auxTree, auxState.auxSalts, auxState.rng, ver, 2
        );
        result = E.buildCertCircuitInput(certArgs);
        if (result.ok) {
          mode = 'cert';
          name = circuitName('cert');
          reason = 'OK';
        } else {
          reason = `CERT_FALLBACK:${result.reason}`;
        }
      }
    }
  }

  if (!name) {
    result = E.buildFullCircuitInput({
      d, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: ver + 1,
      policyBoxes10, rules: nextState.rules,
      cfgTree: nextState.cfgTree, cfgSalts: nextState.cfgSalts,
      rng: auxState.rng, backend: mode,
    });
    assert(result.ok, `FULL ${mode} failed at step ${ver + 1}: ${result.reason}`);
    name = circuitName(mode);
  }
  return { mode, name, reason, result };
}

let proofCounter = 0;
async function runCheckedProof(arch, stepLabel, name, mode, input, auth) {
  const snapshot = M.signSnapshot(auth.privateKey, {
    scope: '100',
    ver: String(input.ver ?? input.new_ver),
    cfg: String(input.cfg_root ?? input.new_cfg_root),
    policy: String(input.policy_hash),
  });
  const t0 = performance.now();
  M.checkEnvelope({
    snapshot, publicKey: auth.publicKey, expectedScope: '100',
    expectedPolicy: String(input.policy_hash), name,
    whitelist: new Map([[name, mode]]), mode, input, anchor: auth.anchor,
  });
  const envelope_ms = performance.now() - t0;
  const res = await M.proveAndVerify(load(name), input, {
    retain: true,
    inspect: (signals) => M.checkSignals(mode, signals, input),
  });
  const proofEv = res.proof_evidence;
  delete res.proof_evidence;
  const filename = `${arch}_${String(++proofCounter).padStart(4, '0')}_${stepLabel}.json`;
  M.writeJson(path.join(PROOF_DIR, filename), {
    circuit: name,
    mode,
    architecture: arch,
    step_label: stepLabel,
    ...proofEv,
    snapshot: { ...snapshot, signature: snapshot.signature.toString('base64') },
    snapshot_public_key_pem: auth.publicKey.export({ type: 'spki', format: 'pem' }),
    anchor: auth.anchor,
  });
  return {
    ...res,
    envelope_ms,
    verified: true,
    proof_evidence_file: `proofs_inheritance/${filename}`,
    actual_workers: globalThis.curve_bn128?.tm?.concurrency ?? null,
  };
}

async function runArch(arch, trace, shared, dry) {
  const { d, policyBoxes10, states } = shared;
  const auxRng = E.makeRng(77001 + ARCHS.indexOf(arch) * 100);
  const startMode = arch === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
  const initFull = E.buildFullCircuitInput({
    d, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: 0,
    policyBoxes10, rules: states[0].rules,
    cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
    rng: auxRng, backend: startMode,
  });
  assert(initFull.ok, `Init FULL failed for ${arch}`);

  const auxState = {
    rng: auxRng,
    locks: arch === 'pure_full' ? null : initFull.locks,
    auxTree: arch === 'pure_full' ? null : initFull.auxTree,
    auxSalts: arch === 'pure_full' ? null : initFull.auxSalts,
  };

  const keys = crypto.generateKeyPairSync('ed25519');
  const auth = { privateKey: keys.privateKey, publicKey: keys.publicKey, anchor: null };

  let bootstrap = null;
  if (!dry) {
    bootstrap = await runCheckedProof(arch, 'boot', circuitName(startMode), startMode, initFull.input, auth);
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

  for (let i = 0; i < trace.steps.length; i++) {
    const op = trace.steps[i];
    const prevState = states[i];
    const nextState = states[i + 1];

    const tPrep0 = performance.now();
    const { mode, name, reason, result } = chooseStep(arch, d, policyBoxes10, prevState, nextState, auxState, i);
    const prep_ms = performance.now() - tPrep0;

    // Verify expected inheritance behavior strictly on dry/real runs
    if (arch.startsWith('weak_')) {
      assert.equal(mode === 'light', op.expected_weak_light, `Weak mismatch at step ${op.step} (${op.op_name}): got ${mode}`);
    }
    if (arch.startsWith('strong_')) {
      assert.equal(mode === 'strong', op.expected_strong_light, `Strong mismatch at step ${op.step} (${op.op_name}): got ${mode}`);
    }

    let measured = {};
    if (!dry) {
      measured = await runCheckedProof(arch, `s${String(op.step).padStart(2, '0')}`, name, mode, result.input, auth);
    }

    const row = {
      step: op.step,
      op_name: op.op_name,
      category: op.category,
      mode,
      circuit: name,
      reason,
      changed_slots: E.changedSlots(prevState.rules, nextState.rules).length,
      risky_count: result.riskyCount ?? null,
      newly_locked: result.newlyLockedCount ?? 0,
      prep_ms,
      ...measured,
    };
    if (!dry) {
      row.total_ms = prep_ms + measured.envelope_ms + measured.witness_ms + measured.prove_ms + measured.verify_ms;
      console.log(`  [${arch}] step ${op.step}/${trace.steps.length} (${op.op_name}) -> ${mode} (${Math.round(row.total_ms)} ms)`);
    }
    rows.push(row);
    counts[mode] = (counts[mode] || 0) + 1;
    if (mode.endsWith('lookup')) fullReasons[reason] = (fullReasons[reason] || 0) + 1;

    if (mode === 'cert') {
      auxState.locks = result.newLocks;
      auxState.auxTree = result.newAuxTree;
      auxState.auxSalts = result.newAuxSalts;
    } else if (mode === 'ckpt_lookup') {
      auxState.locks = result.locks;
      auxState.auxTree = result.auxTree;
      auxState.auxSalts = result.auxSalts;
    }
    auth.anchor = {
      ver: String(op.step),
      cfg: nextState.cfgTree.root.toString(),
      aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
    };
  }

  const summary = dry ? null : {};
  if (!dry) {
    for (const k of ['prep_ms', 'envelope_ms', 'witness_ms', 'prove_ms', 'verify_ms', 'total_ms']) {
      const vals = rows.map(r => r[k]);
      summary[k] = { sum: vals.reduce((a, b) => a + b, 0), ...M.stats(vals) };
    }
    summary.update_total_ms = summary.total_ms.sum;
    summary.update_total_with_bootstrap_ms = summary.total_ms.sum + bootstrap.total_ms;
  }

  return { architecture: arch, counts, full_reasons: fullReasons, bootstrap, rows, summary };
}

async function main() {
  const dry = process.argv.includes('--dry');
  await E.initPoseidon();
  const trace = JSON.parse(fs.readFileSync(TRACE_PATH, 'utf8'));
  const shared = buildSharedCfgSequence(trace);

  if (!dry) {
    fs.rmSync(PROOF_DIR, { recursive: true, force: true });
    fs.mkdirSync(PROOF_DIR, { recursive: true });
  }

  const runs = {};
  for (const arch of ARCHS) {
    console.log(`\n=== ${dry ? 'DRY' : 'RUN'} ${arch} ===`);
    runs[arch] = await runArch(arch, trace, shared, dry);
    console.log(`  counts=${JSON.stringify(runs[arch].counts)} full_reasons=${JSON.stringify(runs[arch].full_reasons)}`);
  }

  if (dry) {
    console.log('\nDRY RUN PASSED: All 5 architectures match expected inheritance routing.');
    process.exit(0);
  }

  const comparisons = [];
  const basePure = runs.pure_full.summary.update_total_ms;
  const basePureBoot = runs.pure_full.summary.update_total_with_bootstrap_ms;
  const baseWeakFull = runs.weak_light_full.summary.update_total_ms;
  const baseWeakFullBoot = runs.weak_light_full.summary.update_total_with_bootstrap_ms;
  const baseStrongFull = runs.strong_light_full.summary.update_total_ms;
  const baseStrongFullBoot = runs.strong_light_full.summary.update_total_with_bootstrap_ms;

  for (const arch of ARCHS) {
    const s = runs[arch].summary;
    comparisons.push({
      architecture: arch,
      counts: runs[arch].counts,
      update_total_ms: s.update_total_ms,
      bootstrap_ms: runs[arch].bootstrap.total_ms,
      update_total_with_bootstrap_ms: s.update_total_with_bootstrap_ms,
      p50_ms: s.total_ms.p50,
      p95_ms: s.total_ms.p95,
      max_ms: s.total_ms.max,
      speedup_vs_pure_upd: basePure / s.update_total_ms,
      speedup_vs_pure_with_boot: basePureBoot / s.update_total_with_bootstrap_ms,
      speedup_vs_weak_light_full_upd: baseWeakFull / s.update_total_ms,
      speedup_vs_weak_light_full_with_boot: baseWeakFullBoot / s.update_total_with_bootstrap_ms,
      speedup_vs_strong_light_full_upd: baseStrongFull / s.update_total_ms,
      speedup_vs_strong_light_full_with_boot: baseStrongFullBoot / s.update_total_with_bootstrap_ms,
    });
  }

  const assetLoads = {};
  for (const [k, v] of cache.entries()) {
    assetLoads[k] = { load_ms: v.loadMs, zkey_bytes: v.zkeyBytes, domain: v.domainSize };
  }

  const out = {
    complete: true,
    created_utc: new Date().toISOString(),
    trace: 'trace_N64_inheritance_ablation.json',
    steps: trace.steps.length,
    caveat: trace.caveat,
    environment: {
      ...M.environment(),
      actual_logical_cpus: realCpus.length,
      worker_limit: workers,
      affinity_mask: process.env.ZKFW_AFFINITY || null,
    },
    asset_loads: assetLoads,
    comparisons,
    runs,
  };
  M.writeJson(path.join(OUT, 'inheritance_ablation.json'), out);
  console.log('\n=== INHERITANCE ABLATION SUMMARY ===');
  for (const c of comparisons) {
    console.log(
      `${c.architecture.padEnd(24)} | upd=${(c.update_total_ms/1000).toFixed(2)}s (+boot ${(c.update_total_with_bootstrap_ms/1000).toFixed(2)}s) ` +
      `| vsPure=${c.speedup_vs_pure_upd.toFixed(2)}x | vsWeakLF=${c.speedup_vs_weak_light_full_upd.toFixed(2)}x | vsStrongLF=${c.speedup_vs_strong_light_full_upd.toFixed(2)}x | counts=${JSON.stringify(c.counts)}`
    );
  }
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
