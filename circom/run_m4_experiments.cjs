'use strict';

// Run with the process affinity recorded in ZKFW_AFFINITY. All proof timings use
// the same worker limit; no timings from Checkpoint 3 enter this report.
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
const OUT = path.join(HERE, 'm4_results');
const cache = new Map();
let evidenceCounter = 0;
const clone = x => JSON.parse(JSON.stringify(x));
const circuitName = (mode, n = 64, k = 12) => ({
  pure_lookup: `fw_full_pure_lookup_N${n}_Q2_b2_K${k}`,
  ckpt_lookup: `fw_full_ckpt_lookup_N${n}_Q2_b2_K${k}`,
  merkle: `fw_full_N${n}_Q2_b2_K${k}`,
  light: `fw_delta_light_N${n}_Q2_k4`,
  strong: `fw_delta_light_strong_N${n}_Q2_k4`,
  cert2: `fw_delta_cert_N${n}_Q2_k2_b2`,
  cert4: `fw_delta_cert_N${n}_Q2_k4_b2`,
})[mode];

function load(name) {
  if (!cache.has(name)) cache.set(name, M.loadCircuit(name));
  return cache.get(name);
}
function trace(n) {
  return JSON.parse(fs.readFileSync(path.join(HERE, '..', `trace_N${n}_Q2.json`)));
}
function initial(n, seed = 4001) {
  const t = trace(n), d = Math.log2(n), rng = E.makeRng(seed);
  const policyBoxes10 = t.forbidden_boxes.map(E.box9to10);
  const rules = t.init_rules.map(E.parseRuleObj);
  return { t, d, rng, rules, policyBoxes10, ...E.buildStateFromRules(d, rules, rng) };
}
function full(s, rules = s.rules, state = s, backend = 'ckpt_lookup', k = 12, ver = 0) {
  const result = E.buildFullCircuitInput({ d: s.d, Q: 2, b: 2, K_cov: k,
    scopeId: 100, ver, policyBoxes10: s.policyBoxes10, rules,
    cfgTree: state.cfgTree, cfgSalts: state.cfgSalts, rng: s.rng, backend });
  assert(result.ok, `FULL ${backend} N=${rules.length} K=${k}: ${result.reason}`);
  return result;
}
function deltaArgs(s, nextRules, state, ver, kMax = 4) {
  return { d: s.d, Q: 2, b: 2, kMax, maxAuxUpds: kMax === 2 ? 8 : 12,
    scopeId: 100, prevVer: ver, newVer: ver + 1, policyBoxes10: s.policyBoxes10,
    prevRules: s.rules, prevCfgTree: s.cfgTree, prevCfgSalts: s.cfgSalts,
    prevLocks: s.locks, prevAuxTree: s.auxTree, prevAuxSalts: s.auxSalts,
    newRules: nextRules, newCfgTree: state.cfgTree, newCfgSalts: state.cfgSalts, rng: s.rng };
}
function advance(s, rules, state, result, mode) {
  if (mode === 'cert') Object.assign(s, {
    locks: result.newLocks, auxTree: result.newAuxTree, auxSalts: result.newAuxSalts });
  if (mode === 'ckpt_lookup') Object.assign(s, {
    locks: result.locks, auxTree: result.auxTree, auxSalts: result.auxSalts });
  Object.assign(s, { rules, ...state });
}

function choose(s, operation, ver, architecture) {
  const rules = operation.rules.map(E.parseRuleObj);
  const state = E.buildStateFromRules(s.d, rules, s.rng, s.cfgTree, s.cfgSalts, s.rules);
  let mode = architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
  let reason = 'ALWAYS_FULL', result, name;
  if (!architecture.endsWith('_full') || architecture.startsWith('weak_') || architecture.startsWith('strong_')) {
    if (!['pure_full', 'checkpoint_full'].includes(architecture)) {
      const strong = architecture.startsWith('strong_');
      const args = deltaArgs(s, rules, state, ver);
      result = E.buildLightCircuitInput({ ...args, allowInheritance: strong });
      if (result.ok) {
        mode = strong ? 'strong' : 'light';
        name = circuitName(mode);
        reason = 'OK';
      } else {
        reason = `LIGHT_FALLBACK:${result.reason}`;
        const ck = architecture.includes('cert2') ? 2 : architecture.includes('cert4') ? 4 : 0;
        if (ck && result.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
          result = E.buildCertCircuitInput(deltaArgs(s, rules, state, ver, ck));
          if (result.ok) {
            mode = 'cert'; name = circuitName(`cert${ck}`); reason = 'OK';
          } else reason = `CERT_FALLBACK:${result.reason}`;
        }
      }
    }
  }
  if (!name) { result = full(s, rules, state, mode, 12, ver + 1); name = circuitName(mode); }
  return { mode, name, reason, result, rules, state };
}

const architectures = ['pure_full', 'checkpoint_full', 'weak_light_full',
  'strong_light_full', 'strong_light_cert2_full', 'strong_light_cert4_full'];

async function checkedProof(name, mode, input, auth, density = false) {
  const snapshot = M.signSnapshot(auth.privateKey, { scope: '100',
    ver: String(input.ver ?? input.new_ver), cfg: String(input.cfg_root ?? input.new_cfg_root),
    policy: String(input.policy_hash) });
  const before = performance.now();
  M.checkEnvelope({ snapshot, publicKey: auth.publicKey, expectedScope: '100',
    expectedPolicy: String(input.policy_hash), name, whitelist: new Map([[name, mode]]),
    mode, input, anchor: auth.anchor });
  const envelope_ms = performance.now() - before;
  const r = await M.proveAndVerify(load(name), input, {
    density, retain: true, inspect: signals => M.checkSignals(mode, signals, input) });
  const proof = r.proof_evidence;
  delete r.proof_evidence;
  const evidence = `${process.pid}_${String(++evidenceCounter).padStart(5, '0')}.json`;
  M.writeJson(path.join(OUT, 'proofs', evidence), { circuit: name, mode, ...proof,
    snapshot: { ...snapshot, signature: snapshot.signature.toString('base64') },
    snapshot_public_key_pem: auth.publicKey.export({ type: 'spki', format: 'pem' }), anchor: auth.anchor });
  return { ...r, envelope_ms, verified: true,
    proof_evidence_file: `proofs/${evidence}`,
    actual_workers: globalThis.curve_bn128?.tm?.concurrency ?? null };
}

async function replay(architecture, auth, dry = false) {
  const s = initial(64, 90001);
  const init = full(s, s.rules, s, architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup');
  if (architecture !== 'pure_full') Object.assign(s, {
    locks: init.locks, auxTree: init.auxTree, auxSalts: init.auxSalts });
  const rows = [], counts = {}, reasons = {};
  const out = { architecture, trace: 'trace_N64_Q2.json', bootstrap_in_update_totals: false,
    bootstrap: null, rows, counts, full_reasons: reasons, complete: false };
  const startMode = architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
  auth = { ...auth, anchor: null };
  if (!dry) out.bootstrap = await checkedProof(circuitName(startMode), startMode, init.input, auth);
  auth.anchor = { ver: '0', cfg: s.cfgTree.root.toString(), aux: s.auxTree?.root.toString() };
  for (const op of s.t.steps) {
    const before = performance.now();
    const picked = choose(s, op, rows.length, architecture);
    const prep_ms = performance.now() - before;
    const { mode, name, reason, result, rules, state } = picked;
    let measured = {};
    if (!dry) measured = await checkedProof(name, mode, result.input, auth);
    const row = { step: op.step, operation: op.op_name, mode, circuit: name, reason,
      changed_slots: E.changedSlots(s.rules, rules).length, risky_count: result.riskyCount ?? null,
      newly_locked: result.newlyLockedCount ?? 0, prep_ms, ...measured };
    if (!dry) row.total_ms = prep_ms + measured.envelope_ms + measured.witness_ms + measured.prove_ms + measured.verify_ms;
    rows.push(row); counts[mode] = (counts[mode] || 0) + 1;
    if (mode.endsWith('lookup')) reasons[reason] = (reasons[reason] || 0) + 1;
    advance(s, rules, state, result, mode);
    auth.anchor = { ver: String(rows.length), cfg: s.cfgTree.root.toString(), aux: s.auxTree?.root.toString() };
    if (!dry) {
      M.writeJson(path.join(OUT, `trace_${architecture}.partial.json`), out);
      console.log(`TRACE ${architecture} ${rows.length}/${s.t.steps.length} ${mode} ${Math.round(row.total_ms)}ms`);
    }
  }
  out.complete = true;
  if (!dry) {
    out.summary = {};
    for (const key of ['prep_ms', 'envelope_ms', 'witness_ms', 'prove_ms', 'verify_ms', 'total_ms']) {
      const values = rows.map(row => row[key]);
      out.summary[key] = { sum: values.reduce((a, b) => a + b, 0), ...M.stats(values) };
    }
    M.writeJson(path.join(OUT, `trace_${architecture}.json`), out);
    fs.unlinkSync(path.join(OUT, `trace_${architecture}.partial.json`));
  }
  return out;
}

function fixtures(n) {
  const s = initial(n), k = n === 64 ? 12 : 28;
  const f = full(s, s.rules, s, 'ckpt_lookup', k);
  Object.assign(s, { locks: f.locks, auxTree: f.auxTree, auxSalts: f.auxSalts });
  const free = s.rules.findIndex(r => r.actionCode === 0);
  const fixtures = [];
  function deltaCase(id, changed, mode, kMax = 4) {
    const rules = s.rules.slice(); changed(rules);
    const state = E.buildStateFromRules(s.d, rules, s.rng, s.cfgTree, s.cfgSalts, s.rules);
    const a = deltaArgs(s, rules, state, 0, kMax);
    const result = mode === 'cert' ? E.buildCertCircuitInput(a)
      : E.buildLightCircuitInput({ ...a, allowInheritance: mode === 'strong' });
    assert(result.ok, `${id}: ${result.reason}`);
    fixtures.push({ id, mode, input: result.input,
      name: circuitName(mode === 'cert' ? `cert${kMax}` : mode, n),
      anchor: { ver: '0', cfg: s.cfgTree.root.toString(), aux: s.auxTree.root.toString() } });
  }
  const harmless = rules => { rules[free] = { prio: 3500, action: 'ALLOW', actionCode: 2,
    box10: [0, 4294967295, s.policyBoxes10[0][2], s.policyBoxes10[0][2] + 255, 0, 65535, 443, 443, 1, 0] }; };
  deltaCase(`N${n}_weak_harmless`, harmless, 'light');
  deltaCase(`N${n}_strong_harmless`, harmless, 'strong');
  const inherited = s.rules.findIndex(r => r.actionCode === 2 && s.policyBoxes10.some(p => !E.boxIsEmpty(E.boxIntersect(r.box10, p))));
  deltaCase(`N${n}_strong_inherited`, rules => {
    const r = rules[inherited]; rules[inherited] = { ...r, prio: r.prio + 1,
      box10: [...r.box10] }; rules[inherited].box10[7]--;
  }, 'strong');
  const risky = rules => { rules[free] = { prio: 3500, action: 'ALLOW', actionCode: 2,
    box10: [s.policyBoxes10[0][0], s.policyBoxes10[0][1], s.policyBoxes10[0][2],
      s.policyBoxes10[0][2] + 255, 0, 65535, 3260, 3440, 1, 1] }; };
  deltaCase(`N${n}_cert2_risky`, risky, 'cert', 2);
  if (n === 64) deltaCase(`N${n}_cert4_risky`, risky, 'cert', 4);
  for (const cap of n === 64 ? [8, 12] : [28]) {
    for (const mode of n === 64 ? ['pure_lookup', 'ckpt_lookup', 'merkle'] : ['pure_lookup', 'ckpt_lookup']) {
      const result = full(s, s.rules, s, mode, cap);
      fixtures.push({ id: `N${n}_${mode}_K${cap}`, mode, name: circuitName(mode, n, cap), input: result.input, anchor: null });
    }
  }
  return fixtures;
}

async function microbench(auth) {
  const all = [...fixtures(64), ...fixtures(256)];
  const records = [], missing = [];
  for (const f of all) {
    if (!fs.existsSync(M.artifacts(f.name).zkey)) { missing.push(f.name); continue; }
    const c = load(f.name);
    const record = { id: f.id, circuit: f.name, mode: f.mode, domain: c.domainSize,
      zkey_bytes: c.zkeyBytes, vk_bytes: c.vkBytes, asset_load_ms: c.loadMs, rows: [], warmup: null };
    record.asset_load_measurement = 'first load of this shared cached circuit, outside proof timing';
    const ctx = { ...auth, anchor: f.anchor };
    record.warmup = await checkedProof(f.name, f.mode, f.input, ctx);
    for (let repeat = 0; repeat < 5; repeat++) {
      record.rows.push(await checkedProof(f.name, f.mode, f.input, ctx, repeat === 0));
      console.log(`MICRO ${f.id} ${repeat + 1}/5`);
    }
    record.summary = {};
    for (const key of ['witness_ms', 'prove_ms', 'verify_ms', 'envelope_ms']) record.summary[key] = M.stats(record.rows.map(r => r[key]));
    record.summary.total_ms = M.stats(record.rows.map(r => r.witness_ms + r.prove_ms + r.verify_ms + r.envelope_ms));
    records.push(record);
    M.writeJson(path.join(OUT, 'microbenchmarks.partial.json'), { records, missing, complete: false });
  }
  const result = { records, missing: [...new Set(missing)], complete: missing.length === 0,
    repetitions: 5, excluded_warmups: 1, execution_order: 'fixed fixture order; sequential repetitions' };
  M.writeJson(path.join(OUT, 'microbenchmarks.json'), result);
  fs.unlinkSync(path.join(OUT, 'microbenchmarks.partial.json'));
  return result;
}

async function main() {
  await E.initPoseidon();
  const auth = crypto.generateKeyPairSync('ed25519');
  const dry = process.argv.includes('--dry');
  const selected = process.argv.find(a => a.startsWith('--architecture='))?.split('=')[1];
  const env = { ...M.environment(), actual_logical_cpus: realCpus.length,
    worker_limit: workers, affinity_mask: process.env.ZKFW_AFFINITY || null,
    started_utc: new Date().toISOString(),
    timing_scope: 'prep + Ed25519 snapshot check + witness + Groth16 prove + verify and signal matching; asset load separate',
    clock_temperature_instrumented: false };
  M.writeJson(path.join(OUT, dry ? 'dry_environment.json' : 'environment.json'), env);
  const hashes = {};
  for (const file of ['../trace_N64_Q2.json', '../trace_N256_Q2.json',
    ...fs.readdirSync(HERE).filter(x => x.endsWith('.cjs')),
    ...fs.readdirSync(path.join(HERE, 'circuits')).filter(x => x.endsWith('.circom')).map(x => `circuits/${x}`)]) {
    hashes[file] = await M.sha256(path.join(HERE, file));
  }
  M.writeJson(path.join(OUT, 'source_hashes.json'), hashes);
  if (dry) {
    const routes = [];
    for (const architecture of architectures) routes.push(await replay(architecture, auth, true));
    const f = [...fixtures(64), ...fixtures(256)].map(({ id, name, mode }) => ({ id, name, mode }));
    M.writeJson(path.join(OUT, 'dry_routes.json'), { routes, fixtures: f, complete: true });
    console.log(JSON.stringify(routes.map(({ architecture, counts, full_reasons }) => ({ architecture, counts, full_reasons })), null, 2));
  } else if (process.argv.includes('--micro')) {
    await microbench(auth);
  } else {
    for (const architecture of selected ? [selected] : architectures) {
      assert(architectures.includes(architecture));
      await replay(architecture, auth);
    }
  }
}
module.exports = { initial, full, fixtures, architectures, replay };
if (require.main === module) main().then(() => process.exit(0)).catch(error => {
  console.error(error); process.exit(1);
});
