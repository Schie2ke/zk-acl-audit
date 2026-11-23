'use strict';

/**
 * Checkpoint 3 Real Groth16 Benchmark & 3-Way Trace Total-Cost Ablation.
 *
 * Uses REAL compiled Circom 2.2.3 R1CS/WASM + snarkjs 0.7.5 Groth16 proofs (BN254):
 *   Part 1: Single-factor controlled microbenchmarks (warm in-memory zkey, 3 runs median):
 *     - SF-1: Identical k=1 shadowed update in Cert(k_max=2) vs Cert(k_max=4)
 *     - SF-2: Identical N=64 state in FULL(K_cov=8) vs FULL(K_cov=12)
 *     - SF-3: Scaling N=64 -> N=256 on Light and Cert(k_max=2)
 *   Part 2: Exact 3-way trace total-cost ablation on trace_N64_Q2.json (34 steps):
 *     - Always FULL(K_cov=12)
 *     - Light(k_max=4) + FULL(K_cov=12)
 *     - Light(k_max=4) + Cert(k_max=2, b=2) + FULL(K_cov=12)
 *     - (and Light + Cert(k_max=4) + FULL if built)
 *   Separates T_solve_prepare (incl. failed attempts), T_witness, T_prove, T_verify,
 *   cold zkey load vs warm prove, proof/public/evidence bytes, and p50/p95/max latency.
 */

const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(__dirname, '../node_modules');
const snarkjs = require(path.join(DEPS, 'snarkjs'));
const {
  initPoseidon,
  box9to10,
  parseRuleObj,
  makeRng,
  buildStateFromRules,
  buildLightCircuitInput,
  buildCertCircuitInput,
  buildFullCircuitInput,
} = require('./fw_zk_engine.cjs');

const CIRCUIT_CACHE = new Map();

function loadCircuit(name) {
  if (CIRCUIT_CACHE.has(name)) return CIRCUIT_CACHE.get(name);
  const dir = path.join(__dirname, 'build', name);
  const zkeyPath = path.join(dir, `${name}.zkey`);
  const wasmPath = path.join(dir, `${name}_js`, `${name}.wasm`);
  const vkPath = path.join(dir, 'verification_key.json');
  if (!fs.existsSync(zkeyPath)) return null;

  const t0 = performance.now();
  const zkeyBuf = new Uint8Array(fs.readFileSync(zkeyPath));
  const wasmBuf = new Uint8Array(fs.readFileSync(wasmPath));
  const vk = JSON.parse(fs.readFileSync(vkPath, 'utf8'));
  const coldLoadMs = performance.now() - t0;

  const obj = {
    name,
    zkeyMem: { type: 'mem', data: zkeyBuf },
    wasmBuf,
    vk,
    coldLoadMs,
    zkeyBytes: zkeyBuf.length,
    vkBytes: fs.statSync(vkPath).size,
  };
  CIRCUIT_CACHE.set(name, obj);
  return obj;
}

async function runProveAndVerify(circuitObj, input) {
  const wtnsMem = { type: 'mem' };

  const tW0 = performance.now();
  await snarkjs.wtns.calculate(input, circuitObj.wasmBuf, wtnsMem);
  const witnessMs = performance.now() - tW0;

  const tP0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.prove(circuitObj.zkeyMem, wtnsMem);
  const proveMs = performance.now() - tP0;

  const tV0 = performance.now();
  const ok = await snarkjs.groth16.verify(circuitObj.vk, publicSignals, proof);
  const verifyMs = performance.now() - tV0;
  if (!ok) throw new Error(`Groth16 verification FAILED for ${circuitObj.name}!`);

  return {
    witnessMs,
    proveMs,
    verifyMs,
    proofJsonBytes: Buffer.byteLength(JSON.stringify(proof)),
    publicJsonBytes: Buffer.byteLength(JSON.stringify(publicSignals)),
    nPublic: publicSignals.length,
  };
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function percentile(arr, p) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  const idx = Math.min(s.length - 1, Math.floor((p / 100) * s.length));
  return s[idx];
}

async function benchSingleCircuit(circuitName, input, runs = 3) {
  const c = loadCircuit(circuitName);
  if (!c) return { available: false, name: circuitName };
  // 1 warmup run (excluded from warm median)
  await runProveAndVerify(c, input);
  const wArr = [], pArr = [], vArr = [];
  let lastMeta = null;
  for (let r = 0; r < runs; r++) {
    const res = await runProveAndVerify(c, input);
    wArr.push(res.witnessMs);
    pArr.push(res.proveMs);
    vArr.push(res.verifyMs);
    lastMeta = res;
  }
  return {
    available: true,
    name: circuitName,
    cold_zkey_load_ms: Number(c.coldLoadMs.toFixed(1)),
    zkey_mb: Number((c.zkeyBytes / 1e6).toFixed(2)),
    vk_bytes: c.vkBytes,
    n_public: lastMeta.nPublic,
    proof_json_bytes: lastMeta.proofJsonBytes,
    public_json_bytes: lastMeta.publicJsonBytes,
    warm_witness_ms_median: Number(median(wArr).toFixed(1)),
    warm_prove_ms_median: Number(median(pArr).toFixed(1)),
    warm_verify_ms_median: Number(median(vArr).toFixed(2)),
    warm_total_zk_ms_median: Number((median(wArr) + median(pArr) + median(vArr)).toFixed(1)),
  };
}

async function replayGroth16Trace(traceData, archName, fullName, lightName, certName, certKMax, certMaxAux) {
  const d = Math.round(Math.log2(traceData.N_tier));
  const Q = traceData.Q;
  const b = 2;
  const policyBoxes10 = traceData.forbidden_boxes.map(box9to10);
  const initRules = traceData.init_rules.map(parseRuleObj);
  const rng = makeRng(44444);

  const cFull = loadCircuit(fullName);
  const cLight = lightName ? loadCircuit(lightName) : null;
  const cCert = certName ? loadCircuit(certName) : null;
  if (!cFull) throw new Error(`Missing FULL circuit ${fullName}`);

  // Baseline round 0 (excluded from transition trace sum, establishes identical starting anchor)
  let rules = initRules;
  let ver = 0;
  let { cfgTree, cfgSalts } = buildStateFromRules(d, rules, rng);
  const kCov = fullName.endsWith('_K8') ? 8 : 12;
  const f0 = buildFullCircuitInput({
    d, Q, b, K_cov: kCov, scopeId: 100, ver, policyBoxes10, rules, cfgTree, cfgSalts, rng,
  });
  if (!f0.ok) throw new Error(`Baseline FULL failed: ${f0.reason}`);
  // Warm up loaded circuits once before trace timing
  await runProveAndVerify(cFull, f0.input);
  let auxTree = f0.auxTree;
  let auxSalts = f0.auxSalts;
  let locks = f0.locks;

  const counts = { Light: 0, Cert: 0, Full: 0 };
  const fullReasons = {};
  let sumSolvePrepMs = 0;
  let sumWitnessMs = 0;
  let sumProveMs = 0;
  let sumVerifyMs = 0;
  const stepTotalMs = [];
  const stepLogs = [];

  for (const st of traceData.steps) {
    const candRules = st.rules.map(parseRuleObj);
    const verNext = ver + 1;

    const tPrep0 = performance.now();
    const { cfgTree: candCfgTree, cfgSalts: candCfgSalts } = buildStateFromRules(
      d, candRules, rng, cfgTree, cfgSalts, rules
    );

    let modeUsed = null;
    let zkRes = null;
    let nextAuxTree = auxTree;
    let nextAuxSalts = auxSalts;
    let nextLocks = locks;
    let reason = 'OK';

    if (archName === 'ALWAYS_FULL') {
      const fb = buildFullCircuitInput({
        d, Q, b, K_cov: kCov, scopeId: 100, ver: verNext, policyBoxes10,
        rules: candRules, cfgTree: candCfgTree, cfgSalts: candCfgSalts, rng,
      });
      if (!fb.ok) throw new Error(`Step ${st.step} FULL failed: ${fb.reason}`);
      const solvePrepMs = performance.now() - tPrep0;
      zkRes = await runProveAndVerify(cFull, fb.input);
      modeUsed = 'Full';
      reason = 'ALWAYS_FULL';
      nextAuxTree = fb.auxTree; nextAuxSalts = fb.auxSalts; nextLocks = fb.locks;
      sumSolvePrepMs += solvePrepMs;
    } else {
      // Try Light first
      const lb = buildLightCircuitInput({
        d, Q, kMax: 4, scopeId: 100, prevVer: ver, newVer: verNext, policyBoxes10,
        prevRules: rules, prevCfgTree: cfgTree, prevCfgSalts: cfgSalts,
        prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
        newRules: candRules, newCfgTree: candCfgTree, newCfgSalts: candCfgSalts,
      });
      if (lb.ok && cLight) {
        const solvePrepMs = performance.now() - tPrep0;
        zkRes = await runProveAndVerify(cLight, lb.input);
        modeUsed = 'Light';
        sumSolvePrepMs += solvePrepMs;
      } else if (cCert && lb.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
        const cb = buildCertCircuitInput({
          d, Q, kMax: certKMax, b, maxAuxUpds: certMaxAux, scopeId: 100,
          prevVer: ver, newVer: verNext, policyBoxes10,
          prevRules: rules, prevCfgTree: cfgTree, prevCfgSalts: cfgSalts,
          prevLocks: locks, prevAuxTree: auxTree, prevAuxSalts: auxSalts,
          newRules: candRules, newCfgTree: candCfgTree, newCfgSalts: candCfgSalts, rng,
        });
        if (cb.ok) {
          const solvePrepMs = performance.now() - tPrep0;
          zkRes = await runProveAndVerify(cCert, cb.input);
          modeUsed = 'Cert';
          nextAuxTree = cb.newAuxTree; nextAuxSalts = cb.newAuxSalts; nextLocks = cb.newLocks;
          sumSolvePrepMs += solvePrepMs;
        } else {
          reason = `CERT_FALLBACK:${cb.reason}`;
          const fb = buildFullCircuitInput({
            d, Q, b, K_cov: kCov, scopeId: 100, ver: verNext, policyBoxes10,
            rules: candRules, cfgTree: candCfgTree, cfgSalts: candCfgSalts, rng,
          });
          if (!fb.ok) throw new Error(`Step ${st.step} fallback FULL failed: ${fb.reason}`);
          const solvePrepMs = performance.now() - tPrep0;
          zkRes = await runProveAndVerify(cFull, fb.input);
          modeUsed = 'Full';
          nextAuxTree = fb.auxTree; nextAuxSalts = fb.auxSalts; nextLocks = fb.locks;
          sumSolvePrepMs += solvePrepMs;
        }
      } else {
        reason = `LIGHT_FALLBACK:${lb.reason}`;
        const fb = buildFullCircuitInput({
          d, Q, b, K_cov: kCov, scopeId: 100, ver: verNext, policyBoxes10,
          rules: candRules, cfgTree: candCfgTree, cfgSalts: candCfgSalts, rng,
        });
        if (!fb.ok) throw new Error(`Step ${st.step} fallback FULL failed: ${fb.reason}`);
        const solvePrepMs = performance.now() - tPrep0;
        zkRes = await runProveAndVerify(cFull, fb.input);
        modeUsed = 'Full';
        nextAuxTree = fb.auxTree; nextAuxSalts = fb.auxSalts; nextLocks = fb.locks;
        sumSolvePrepMs += solvePrepMs;
      }
    }

    counts[modeUsed]++;
    if (modeUsed === 'Full') fullReasons[reason] = (fullReasons[reason] || 0) + 1;

    sumWitnessMs += zkRes.witnessMs;
    sumProveMs += zkRes.proveMs;
    sumVerifyMs += zkRes.verifyMs;
    const totMs = (sumSolvePrepMs + sumWitnessMs + sumProveMs + sumVerifyMs) - stepTotalMs.reduce((a, x) => a + x, 0);
    stepTotalMs.push(totMs);
    stepLogs.push({
      step: st.step,
      op_name: st.op_name,
      mode: modeUsed,
      reason,
      witness_ms: Number(zkRes.witnessMs.toFixed(1)),
      prove_ms: Number(zkRes.proveMs.toFixed(1)),
      verify_ms: Number(zkRes.verifyMs.toFixed(2)),
      total_ms: Number(totMs.toFixed(1)),
    });

    rules = candRules;
    cfgTree = candCfgTree;
    cfgSalts = candCfgSalts;
    auxTree = nextAuxTree;
    auxSalts = nextAuxSalts;
    locks = nextLocks;
    ver = verNext;
  }

  const grandTotalMs = sumSolvePrepMs + sumWitnessMs + sumProveMs + sumVerifyMs;
  return {
    arch: archName,
    steps: traceData.steps.length,
    counts,
    full_reasons: fullReasons,
    total_solve_prep_ms: Number(sumSolvePrepMs.toFixed(1)),
    total_witness_ms: Number(sumWitnessMs.toFixed(1)),
    total_prove_ms: Number(sumProveMs.toFixed(1)),
    total_verify_ms: Number(sumVerifyMs.toFixed(1)),
    grand_total_ms: Number(grandTotalMs.toFixed(1)),
    p50_step_ms: Number(percentile(stepTotalMs, 50).toFixed(1)),
    p95_step_ms: Number(percentile(stepTotalMs, 95).toFixed(1)),
    max_step_ms: Number(Math.max(...stepTotalMs).toFixed(1)),
  };
}

async function main() {
  await initPoseidon();
  const trace64 = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'trace_N64_Q2.json'), 'utf8'));
  const trace256 = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'trace_N256_Q2.json'), 'utf8'));

  console.log('==============================================================================');
  console.log('Checkpoint 3: Real Groth16 Single-Factor Benchmarks & 3-Way Trace Ablation');
  console.log('==============================================================================');

  // --- Part 1: Single-Factor Microbenchmarks ---
  console.log('\n[Part 1] Running controlled single-factor Groth16 microbenchmarks (3 warm trials)...');
  const rng = makeRng(12345);
  const pol64 = trace64.forbidden_boxes.map(box9to10);
  const rules64_0 = trace64.init_rules.map(parseRuleObj);
  const st64_0 = buildStateFromRules(6, rules64_0, rng);
  const full64_k8 = buildFullCircuitInput({ d: 6, Q: 2, b: 2, K_cov: 8, scopeId: 1, ver: 0, policyBoxes10: pol64, rules: rules64_0, cfgTree: st64_0.cfgTree, cfgSalts: st64_0.cfgSalts, rng });
  const full64_k12 = buildFullCircuitInput({ d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 1, ver: 0, policyBoxes10: pol64, rules: rules64_0, cfgTree: st64_0.cfgTree, cfgSalts: st64_0.cfgSalts, rng });

  // Find a k=1 harmless Light update and a k=1 shadowed Cert update on N=64
  const lightStep64 = trace64.steps.find((s) => s.op_name === 'add_harmless_allow') || trace64.steps[0];
  const certStep64 = trace64.steps.find((s) => s.op_name === 'add_shadowed_subnet_allow');
  // Construct clean k=1 Light & k=1 Cert directly on rules64_0
  const r64_light = rules64_0.slice();
  const free64 = r64_light.findIndex((r) => r.actionCode === 0);
  r64_light[free64] = { prio: 3000, action: 'ALLOW', actionCode: 2, box10: [0, 4294967295, pol64[0][2], pol64[0][3], 0, 65535, 443, 443, 1, 0] };
  const st64_light = buildStateFromRules(6, r64_light, rng, st64_0.cfgTree, st64_0.cfgSalts, rules64_0);
  const in64_light = buildLightCircuitInput({
    d: 6, Q: 2, kMax: 4, scopeId: 1, prevVer: 0, newVer: 1, policyBoxes10: pol64,
    prevRules: rules64_0, prevCfgTree: st64_0.cfgTree, prevCfgSalts: st64_0.cfgSalts,
    prevLocks: full64_k8.locks, prevAuxTree: full64_k8.auxTree, prevAuxSalts: full64_k8.auxSalts,
    newRules: r64_light, newCfgTree: st64_light.cfgTree, newCfgSalts: st64_light.cfgSalts,
  });

  const r64_cert = rules64_0.slice();
  r64_cert[free64] = { prio: 3000, action: 'ALLOW', actionCode: 2, box10: [...pol64[0]] };
  // Narrow to subnet 2 (previously unlocked DENYs!) so it exercises both multi-DENY cert + aux update
  const sub2Rule = parseRuleObj(certStep64.rules.find((r, i) => r.action === 'ALLOW' && i >= 20) || { prio: 3000, action: 'ALLOW', box: [pol64[0][0], pol64[0][1], pol64[0][2], pol64[0][2] + 255, 0, 65535, 3300, 3399, 3] });
  r64_cert[free64] = sub2Rule;
  const st64_cert = buildStateFromRules(6, r64_cert, rng, st64_0.cfgTree, st64_0.cfgSalts, rules64_0);
  const in64_cert_k2 = buildCertCircuitInput({
    d: 6, Q: 2, kMax: 2, b: 2, maxAuxUpds: 8, scopeId: 1, prevVer: 0, newVer: 1, policyBoxes10: pol64,
    prevRules: rules64_0, prevCfgTree: st64_0.cfgTree, prevCfgSalts: st64_0.cfgSalts,
    prevLocks: full64_k8.locks, prevAuxTree: full64_k8.auxTree, prevAuxSalts: full64_k8.auxSalts,
    newRules: r64_cert, newCfgTree: st64_cert.cfgTree, newCfgSalts: st64_cert.cfgSalts, rng,
  });
  const in64_cert_k4 = buildCertCircuitInput({
    d: 6, Q: 2, kMax: 4, b: 2, maxAuxUpds: 12, scopeId: 1, prevVer: 0, newVer: 1, policyBoxes10: pol64,
    prevRules: rules64_0, prevCfgTree: st64_0.cfgTree, prevCfgSalts: st64_0.cfgSalts,
    prevLocks: full64_k8.locks, prevAuxTree: full64_k8.auxTree, prevAuxSalts: full64_k8.auxSalts,
    newRules: r64_cert, newCfgTree: st64_cert.cfgTree, newCfgSalts: st64_cert.cfgSalts, rng,
  });

  // N=256 scaling inputs for Light and Cert(k=2)
  const pol256 = trace256.forbidden_boxes.map(box9to10);
  const rules256_0 = trace256.init_rules.map(parseRuleObj);
  const st256_0 = buildStateFromRules(8, rules256_0, rng);
  // Build baseline locks/aux for N=256 using buildFullCircuitInput (just JS prep, no N=256 FULL circuit needed)
  const f256_prep = buildFullCircuitInput({ d: 8, Q: 2, b: 2, K_cov: 64, scopeId: 2, ver: 0, policyBoxes10: pol256, rules: rules256_0, cfgTree: st256_0.cfgTree, cfgSalts: st256_0.cfgSalts, rng });
  const free256 = rules256_0.findIndex((r) => r.actionCode === 0);
  const r256_light = rules256_0.slice();
  r256_light[free256] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [0, 4294967295, pol256[0][2], pol256[0][2] + 255, 0, 65535, 443, 443, 1, 0] };
  const st256_light = buildStateFromRules(8, r256_light, rng, st256_0.cfgTree, st256_0.cfgSalts, rules256_0);
  const in256_light = buildLightCircuitInput({
    d: 8, Q: 2, kMax: 4, scopeId: 2, prevVer: 0, newVer: 1, policyBoxes10: pol256,
    prevRules: rules256_0, prevCfgTree: st256_0.cfgTree, prevCfgSalts: st256_0.cfgSalts,
    prevLocks: f256_prep.locks, prevAuxTree: f256_prep.auxTree, prevAuxSalts: f256_prep.auxSalts,
    newRules: r256_light, newCfgTree: st256_light.cfgTree, newCfgSalts: st256_light.cfgSalts,
  });

  const r256_cert = rules256_0.slice();
  r256_cert[free256] = { prio: 3500, action: 'ALLOW', actionCode: 2, box10: [pol256[0][0], pol256[0][1], pol256[0][2], pol256[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] };
  const st256_cert = buildStateFromRules(8, r256_cert, rng, st256_0.cfgTree, st256_0.cfgSalts, rules256_0);
  const in256_cert = buildCertCircuitInput({
    d: 8, Q: 2, kMax: 2, b: 2, maxAuxUpds: 8, scopeId: 2, prevVer: 0, newVer: 1, policyBoxes10: pol256,
    prevRules: rules256_0, prevCfgTree: st256_0.cfgTree, prevCfgSalts: st256_0.cfgSalts,
    prevLocks: f256_prep.locks, prevAuxTree: f256_prep.auxTree, prevAuxSalts: f256_prep.auxSalts,
    newRules: r256_cert, newCfgTree: st256_cert.cfgTree, newCfgSalts: st256_cert.cfgSalts, rng,
  });

  const micro = {
    light_N64_k4: await benchSingleCircuit('fw_delta_light_N64_Q2_k4', in64_light.input),
    cert_N64_k2_b2: await benchSingleCircuit('fw_delta_cert_N64_Q2_k2_b2', in64_cert_k2.input),
    cert_N64_k4_b2: await benchSingleCircuit('fw_delta_cert_N64_Q2_k4_b2', in64_cert_k4.input),
    full_N64_b2_K8: await benchSingleCircuit('fw_full_N64_Q2_b2_K8', full64_k8.input),
    full_N64_b2_K12: await benchSingleCircuit('fw_full_N64_Q2_b2_K12', full64_k12.input),
    light_N256_k4: await benchSingleCircuit('fw_delta_light_N256_Q2_k4', in256_light.input),
    cert_N256_k2_b2: await benchSingleCircuit('fw_delta_cert_N256_Q2_k2_b2', in256_cert.input),
  };

  for (const [k, v] of Object.entries(micro)) {
    if (!v.available) {
      console.log(`  [${k.padEnd(18)}] SKIPPED (zkey not built / exceeded ptau)`);
    } else {
      console.log(
        `  [${k.padEnd(18)}] cold=${String(Math.round(v.cold_zkey_load_ms)).padStart(5)}ms | wtns=${v.warm_witness_ms_median.toFixed(1).padStart(6)}ms, ` +
        `prove=${v.warm_prove_ms_median.toFixed(1).padStart(7)}ms, verify=${v.warm_verify_ms_median.toFixed(2).padStart(5)}ms | ` +
        `zkey=${v.zkey_mb.toFixed(1).padStart(5)}MB`
      );
    }
  }

  // --- Part 2: Exact 3-Way End-to-End Groth16 Trace Ablation on trace_N64_Q2.json ---
  const fullCircuitForTrace = loadCircuit('fw_full_N64_Q2_b2_K12') ? 'fw_full_N64_Q2_b2_K12' : 'fw_full_N64_Q2_b2_K8';
  console.log(`\n[Part 2] Replaying exact 34-step trace_N64_Q2.json with REAL Groth16 (${fullCircuitForTrace})...`);

  const ablation = {};
  ablation.always_full = await replayGroth16Trace(
    trace64, 'ALWAYS_FULL', fullCircuitForTrace, null, null, 0, 0
  );
  ablation.light_plus_full = await replayGroth16Trace(
    trace64, 'LIGHT_FULL', fullCircuitForTrace, 'fw_delta_light_N64_Q2_k4', null, 0, 0
  );
  ablation.light_cert_k2_plus_full = await replayGroth16Trace(
    trace64, 'LIGHT_CERT_FULL', fullCircuitForTrace, 'fw_delta_light_N64_Q2_k4', 'fw_delta_cert_N64_Q2_k2_b2', 2, 8
  );
  if (loadCircuit('fw_delta_cert_N64_Q2_k4_b2')) {
    ablation.light_cert_k4_plus_full = await replayGroth16Trace(
      trace64, 'LIGHT_CERT_FULL', fullCircuitForTrace, 'fw_delta_light_N64_Q2_k4', 'fw_delta_cert_N64_Q2_k4_b2', 4, 12
    );
  }

  const baseMs = ablation.always_full.grand_total_ms;
  const lfMs = ablation.light_plus_full.grand_total_ms;
  console.log('\n=== 3-Way Real Groth16 Trace Total-Cost Summary (34 steps, N=64, Q=2, b=2) ===');
  for (const [k, v] of Object.entries(ablation)) {
    const sVsFull = baseMs / v.grand_total_ms;
    const sVsLF = lfMs / v.grand_total_ms;
    v.speedup_vs_always_full = Number(sVsFull.toFixed(2));
    v.speedup_vs_light_plus_full = Number(sVsLF.toFixed(2));
    console.log(
      `  [${k.padEnd(25)}] Light=${String(v.counts.Light).padStart(2)}, Cert=${String(v.counts.Cert).padStart(2)}, Full=${String(v.counts.Full).padStart(2)} | ` +
      `total=${(v.grand_total_ms / 1000).toFixed(2)}s (p50=${v.p50_step_ms}ms, p95=${v.p95_step_ms}ms, max=${v.max_step_ms}ms) | ` +
      `S_trace=${sVsFull.toFixed(2)}x vs FULL, ${sVsLF.toFixed(2)}x vs Light+FULL`
    );
  }

  const outPath = path.join(__dirname, 'checkpoint3_groth16_report.json');
  fs.writeFileSync(outPath, JSON.stringify({
    trace_file: 'trace_N64_Q2.json',
    full_circuit_used: fullCircuitForTrace,
    microbenchmarks: micro,
    trace_ablation: ablation,
  }, null, 2));
  console.log(`\nSaved Checkpoint 3 Groth16 report to: ${outPath}`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
