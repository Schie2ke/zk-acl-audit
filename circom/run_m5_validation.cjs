'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');
const actualCpus = os.cpus();
const workers = Number(process.env.ZKFW_WORKERS || 4);
assert.equal(workers, 4, 'This registered batch uses four workers');
os.cpus = () => actualCpus.slice(0, workers);
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const HERE = __dirname;
const ROOT = path.join(HERE, 'm5_validation_20261122');
const repetitions = 3;
const scaleArchitectures = {
  64: ['pure_full', 'strong_light_full', 'strong_light_cert2_full', 'strong_light_cert4_full'],
  256: ['pure_full', 'strong_light_full', 'strong_light_cert2_full'],
};
const orders = {
  64: [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2]],
  256: [[0, 1, 2], [1, 2, 0], [2, 0, 1]],
};
const cache = new Map();
const read = p => JSON.parse(fs.readFileSync(p));
const write = (file, value) => M.writeJson(file, value);
function name(mode, n) {
  return ({ pure_lookup: `fw_full_pure_lookup_N${n}_Q2_b2_K${n === 64 ? 12 : 28}`,
    ckpt_lookup: `fw_full_ckpt_lookup_N${n}_Q2_b2_K${n === 64 ? 12 : 28}`,
    strong: `fw_delta_light_strong_N${n}_Q2_k4`,
    cert2: `fw_delta_cert_N${n}_Q2_k2_b2`, cert4: `fw_delta_cert_N${n}_Q2_k4_b2` })[mode];
}
function allowed(n) {
  const m = new Map(['pure_lookup', 'ckpt_lookup', 'strong', 'cert2'].map(mode =>
    [name(mode, n), mode.startsWith('cert') ? 'cert' : mode]));
  if (n === 64) m.set(name('cert4', n), 'cert');
  return m;
}
function load(circuit) {
  if (!cache.has(circuit)) cache.set(circuit, M.loadCircuit(circuit));
  return cache.get(circuit);
}
function initial(n, repeat) {
  const traceFile = path.join(HERE, '..', `trace_N${n}_Q2.json`), trace = read(traceFile);
  const seed = 91000 + repeat;
  const cfgRng = E.makeRng(seed), auxRng = E.makeRng(seed + 1000000);
  const rules = trace.init_rules.map(E.parseRuleObj), policyBoxes10 = trace.forbidden_boxes.map(E.box9to10);
  return { trace, n, d: Math.log2(n), cfgRng, auxRng, rules, policyBoxes10,
    policy: E.policyHash(policyBoxes10).toString(), ...E.buildStateFromRules(Math.log2(n), rules, cfgRng) };
}
function full(s, rules, cfg, mode, ver) {
  const result = E.buildFullCircuitInput({ d: s.d, Q: 2, b: 2, K_cov: s.n === 64 ? 12 : 28,
    scopeId: 100, ver, policyBoxes10: s.policyBoxes10, rules, cfgTree: cfg.cfgTree,
    cfgSalts: cfg.cfgSalts, rng: s.auxRng, backend: mode });
  assert(result.ok, `N${s.n} FULL failed: ${result.reason}`);
  return result;
}
function args(s, rules, cfg, ver, kMax) {
  return { d: s.d, Q: 2, b: 2, kMax, maxAuxUpds: kMax === 2 ? 8 : 12,
    scopeId: 100, prevVer: ver, newVer: ver + 1, policyBoxes10: s.policyBoxes10,
    prevRules: s.rules, prevCfgTree: s.cfgTree, prevCfgSalts: s.cfgSalts,
    prevLocks: s.locks, prevAuxTree: s.auxTree, prevAuxSalts: s.auxSalts,
    newRules: rules, newCfgTree: cfg.cfgTree, newCfgSalts: cfg.cfgSalts, rng: s.auxRng };
}
function choose(s, op, ver, architecture) {
  const rules = op.rules.map(E.parseRuleObj);
  const cfg = E.buildStateFromRules(s.d, rules, s.cfgRng, s.cfgTree, s.cfgSalts, s.rules);
  let mode = architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup', result;
  let circuit, reason = 'ALWAYS_FULL';
  if (architecture !== 'pure_full') {
    result = E.buildLightCircuitInput({ ...args(s, rules, cfg, ver, 4), allowInheritance: true });
    if (result.ok) { mode = 'strong'; circuit = name(mode, s.n); reason = 'OK'; }
    else {
      reason = `LIGHT_FALLBACK:${result.reason}`;
      const k = architecture.includes('cert2') ? 2 : architecture.includes('cert4') ? 4 : 0;
      if (k && result.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
        result = E.buildCertCircuitInput(args(s, rules, cfg, ver, k));
        if (result.ok) { mode = 'cert'; circuit = name(`cert${k}`, s.n); reason = 'OK'; }
        else reason = `CERT_FALLBACK:${result.reason}`;
      }
    }
  }
  if (!circuit) { result = full(s, rules, cfg, mode, ver + 1); circuit = name(mode, s.n); }
  return { rules, cfg, mode, result, circuit, reason };
}
function advance(s, picked) {
  if (picked.mode === 'cert') Object.assign(s, { locks: picked.result.newLocks,
    auxTree: picked.result.newAuxTree, auxSalts: picked.result.newAuxSalts });
  if (picked.mode === 'ckpt_lookup') Object.assign(s, { locks: picked.result.locks,
    auxTree: picked.result.auxTree, auxSalts: picked.result.auxSalts });
  Object.assign(s, { rules: picked.rules, ...picked.cfg });
}
function schedule() {
  const result = [];
  // Whole-trace repeats are paired by scale and repeat number, not by treating
  // heterogeneous update steps as independent statistical observations.
  for (let repeat = 1; repeat <= repetitions; repeat++) {
    for (const n of [64, 256]) for (const index of orders[n][repeat - 1]) {
      const architecture = scaleArchitectures[n][index];
      result.push({ index: result.length, n, repeat, architecture, id: `N${n}_r${repeat}_${architecture}` });
    }
  }
  return result;
}
async function prove(s, run, mode, circuit, input, authority, anchor, version) {
  const signed = M.signSnapshot(authority.privateKey, { scope: '100', ver: String(version),
    cfg: String(input.cfg_root ?? input.new_cfg_root), policy: s.policy });
  const before = performance.now();
  M.checkEnvelope({ snapshot: signed, publicKey: authority.publicKey, expectedScope: '100',
    expectedPolicy: s.policy, name: circuit, whitelist: allowed(s.n), mode, input, anchor });
  const envelope_ms = performance.now() - before;
  const measured = await M.proveAndVerify(load(circuit), input, {
    retain: true, inspect: signals => M.checkSignals(mode, signals, input) });
  const evidence = measured.proof_evidence; delete measured.proof_evidence;
  const actual_workers = globalThis.curve_bn128?.tm?.concurrency;
  assert.equal(actual_workers, workers);
  const relative = `proofs/${run.attempt}_${String(version).padStart(3, '0')}.json`;
  write(path.join(ROOT, relative), { run_id: run.id, attempt: run.attempt, n: s.n, version,
    circuit, mode, ...evidence, snapshot: { ...signed, signature: signed.signature.toString('base64') } });
  return { ...measured, envelope_ms, actual_workers, verified: true, proof_evidence_file: relative };
}
async function replay(item, authority, dry = false) {
  const s = initial(item.n, item.repeat), mode = item.architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
  const init = full(s, s.rules, s, mode, 0);
  if (mode === 'ckpt_lookup') Object.assign(s, { locks: init.locks, auxTree: init.auxTree, auxSalts: init.auxSalts });
  const run = { ...item, attempt: crypto.randomUUID(), complete: false, started_utc: new Date().toISOString(),
    trace: `trace_N${s.n}_Q2.json`, seed: 91000 + item.repeat, bootstrap_in_update_total: false,
    initial_cfg_root: s.cfgTree.root.toString(), initial_aux_root: s.auxTree?.root.toString() ?? null,
    policy: s.policy, counts: {}, full_reasons: {}, rows: [] };
  let anchor = null;
  if (!dry) run.bootstrap = await prove(s, run, mode, name(mode, s.n), init.input, authority, null, 0);
  anchor = { ver: '0', cfg: s.cfgTree.root.toString(), aux: s.auxTree?.root.toString() };
  const checkpoint = path.join(ROOT, 'runs', item.id + '.partial.json');
  for (const op of s.trace.steps) {
    const before = performance.now(), picked = choose(s, op, run.rows.length, item.architecture);
    const prep_ms = performance.now() - before;
    const measured = dry ? {} : await prove(s, run, picked.mode, picked.circuit, picked.result.input,
      authority, anchor, run.rows.length + 1);
    const row = { version: run.rows.length + 1, source_step: op.step, operation: op.op_name,
      mode: picked.mode, circuit: picked.circuit, reason: picked.reason,
      changed_slots: E.changedSlots(s.rules, picked.rules).length,
      previous_cfg_root: s.cfgTree.root.toString(), new_cfg_root: picked.cfg.cfgTree.root.toString(),
      ...measured };
    if (!dry) Object.assign(row, { prep_ms, total_ms: prep_ms + measured.envelope_ms +
      measured.witness_ms + measured.prove_ms + measured.verify_ms });
    run.rows.push(row); run.counts[row.mode] = (run.counts[row.mode] || 0) + 1;
    if (row.mode.endsWith('lookup')) run.full_reasons[row.reason] = (run.full_reasons[row.reason] || 0) + 1;
    advance(s, picked);
    anchor = { ver: String(row.version), cfg: s.cfgTree.root.toString(), aux: s.auxTree?.root.toString() };
    if (!dry) {
      write(checkpoint, run);
      console.log(`${item.id} ${row.version}/${s.trace.steps.length} ${row.mode} ${Math.round(row.total_ms)}ms`);
    }
  }
  run.complete = true;
  if (!dry) {
    run.finished_utc = new Date().toISOString(); run.summary = {};
    for (const key of ['prep_ms', 'envelope_ms', 'witness_ms', 'prove_ms', 'verify_ms', 'total_ms']) {
      const values = run.rows.map(row => row[key]);
      run.summary[key] = { sum: values.reduce((x, y) => x + y, 0), ...M.stats(values) };
    }
    write(path.join(ROOT, 'runs', item.id + '.json'), run);
    if (fs.existsSync(checkpoint)) fs.unlinkSync(checkpoint);
  }
  return run;
}
async function hashes(files) {
  const result = {};
  for (const file of files) result[file] = await M.sha256(path.join(HERE, file));
  return result;
}
async function main() {
  await E.initPoseidon();
  const cases = schedule(), dry = process.argv.includes('--dry');
  if (dry) {
    const results = [];
    for (const item of cases.filter(x => x.repeat === 1)) results.push(await replay(item, null, true));
    for (const n of [64, 256]) {
      const atScale = results.filter(x => x.n === n), reference = atScale[0];
      for (const run of atScale) {
        assert.equal(run.initial_cfg_root, reference.initial_cfg_root);
        assert.deepEqual(run.rows.map(x => x.new_cfg_root), reference.rows.map(x => x.new_cfg_root));
      }
    }
    write(path.join(ROOT, 'preflight.json'), { complete: true, cases: results, schedule: cases });
    console.log(JSON.stringify(results.map(({ n, architecture, counts, full_reasons }) => ({ n, architecture, counts, full_reasons })), null, 2));
    return;
  }
  assert.equal(process.env.ZKFW_AFFINITY, '21760', 'Use the registered processor affinity');
  const manifestFile = path.join(ROOT, 'manifest.json');
  const sourceFiles = ['fw_zk_engine.cjs', 'fw_m4_measure.cjs', 'run_m5_validation.cjs',
    'verify_m5_validation.cjs', 'summarize_m5_validation.cjs', '../trace_N64_Q2.json', '../trace_N256_Q2.json'];
  const sourceHashes = await hashes(sourceFiles);
  let manifest = fs.existsSync(manifestFile) ? read(manifestFile) : null;
  if (manifest) assert.deepEqual(manifest.source_sha256, sourceHashes, 'Sources changed; keep this batch immutable');
  else {
    assert(read(path.join(ROOT, 'preflight.json')).complete);
    manifest = { schema: 1, created_utc: new Date().toISOString(), repetitions, schedule: cases,
      source_sha256: sourceHashes, scale_architectures: scaleArchitectures,
      fixed_workers: workers, fixed_affinity: '21760', actual_logical_cpus: actualCpus.length,
      environment: M.environment(), timing_scope: 'configuration prep + signature check + witness + proof + verification; assets, signing and evidence I/O excluded',
      seeds_paired_by_repeat: true, separate_cfg_and_aux_rng: true, source_changes_after_registration_allowed: false,
      limitation: 'Three whole-trace repeats per architecture; synthetic workloads; temperature and clock not instrumented' };
    manifest.artifacts = {};
    for (const n of [64, 256]) for (const circuit of allowed(n).keys()) {
      manifest.artifacts[circuit] = {};
      for (const [type, file] of Object.entries(M.artifacts(circuit))) {
        manifest.artifacts[circuit][type] = { sha256: await M.sha256(file), bytes: fs.statSync(file).size };
      }
    }
    write(manifestFile, manifest);
  }
  for (const item of cases) {
    const destination = path.join(ROOT, 'runs', item.id + '.json');
    if (fs.existsSync(destination)) {
      const completed = read(destination);
      assert(completed.complete && completed.n === item.n && completed.repeat === item.repeat && completed.architecture === item.architecture);
      console.log(`SKIP completed ${item.id}`); continue;
    }
    const authority = crypto.generateKeyPairSync('ed25519');
    const actualItem = { ...item, authority_file: `authorities/${item.id}_${crypto.randomUUID()}.pem` };
    const publicKeyFile = path.join(ROOT, actualItem.authority_file);
    fs.mkdirSync(path.dirname(publicKeyFile), { recursive: true });
    fs.writeFileSync(publicKeyFile, authority.publicKey.export({ type: 'spki', format: 'pem' }));
    await replay(actualItem, authority);
    write(path.join(ROOT, 'progress.json'), { last_completed: item.id, completed_utc: new Date().toISOString(),
      completed: cases.filter(x => fs.existsSync(path.join(ROOT, 'runs', x.id + '.json'))).length, planned: cases.length });
  }
}
module.exports = { ROOT, schedule, scaleArchitectures, allowed, name };
if (require.main === module) main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
