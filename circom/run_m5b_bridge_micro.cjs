'use strict';

/**
 * M5-5 (Optional Bridge): Single-factor N scaling microbenchmark at fixed K_cov=12
 * (N=64, K=12 -> N=256, K=12) to decouple table size N from risk pool capacity K_cov.
 * Fixture: exact trace_N64_Q2.json initial 64 rules padded with 192 DUMMY rules to N=256
 * (exact same 4 risky instances, exact same policy_boxes Q=2, exact same K_cov=12!).
 * Also measures a 10-risky-instance N=256 fixture (derived by padding trace_N64_Q2 step with 10 risky ALLOWs)
 * or keeps the exact same initial fixture used in M4's N64_pure_lookup_K12 / N64_ckpt_lookup_K12!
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
const PROOF_DIR = path.join(OUT, 'proofs_bridge');
const quiet = { info() {}, debug() {}, warn() {}, error() {} };

function buildPaddedN256FromN64Init() {
  const t64 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N64_Q2.json'), 'utf8'));
  const policyBoxes10 = t64.forbidden_boxes.map(E.box9to10);
  const rules64 = t64.init_rules.map(E.parseRuleObj);
  const rules256 = rules64.slice();
  const dummy = { prio: 0, action: 'DUMMY', actionCode: 0, box10: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
  while (rules256.length < 256) rules256.push({ ...dummy, box10: [...dummy.box10] });
  const rng = E.makeRng(4001);
  const state = E.buildStateFromRules(8, rules256, rng);
  return { policyBoxes10, rules: rules256, rng, ...state };
}

async function main() {
  await E.initPoseidon();
  fs.rmSync(PROOF_DIR, { recursive: true, force: true });
  fs.mkdirSync(PROOF_DIR, { recursive: true });

  const s = buildPaddedN256FromN64Init();
  const manifest = JSON.parse(fs.readFileSync(path.join(HERE, 'build_manifest.json'), 'utf8'));
  const keys = crypto.generateKeyPairSync('ed25519');
  const records = [];

  for (const [id, name, mode] of [
    ['N256_pure_lookup_K12_bridge', 'fw_full_pure_lookup_N256_Q2_b2_K12', 'pure_lookup'],
    ['N256_ckpt_lookup_K12_bridge', 'fw_full_ckpt_lookup_N256_Q2_b2_K12', 'ckpt_lookup'],
  ]) {
    const built = E.buildFullCircuitInput({
      d: 8, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: 0,
      policyBoxes10: s.policyBoxes10, rules: s.rules,
      cfgTree: s.cfgTree, cfgSalts: s.cfgSalts, rng: E.makeRng(4002), backend: mode,
    });
    assert(built.ok, `Bridge FULL build failed for ${id}: ${built.reason}`);

    // Positive R1CS check first
    const wcheck = { type: 'mem' };
    await M.snarkjs.wtns.calculate(built.input, M.artifacts(name).wasm, wcheck);
    assert(await M.snarkjs.wtns.check(M.artifacts(name).r1cs, wcheck, quiet), `R1CS check failed for ${id}`);

    const loaded = M.loadCircuit(name);
    console.log(`\n=== [${id}] C=${manifest.circuits[name].constraints}, dom=${loaded.domainSize}, zkey=${(loaded.zkeyBytes/1048576).toFixed(2)} MiB ===`);
    // 1 excluded warmup
    await M.proveAndVerify(loaded, built.input, { inspect: sig => M.checkSignals(mode, sig, built.input) });
    console.log('  warmup complete');

    const rows = [];
    for (let r = 0; r < 5; r++) {
      const snap = M.signSnapshot(keys.privateKey, {
        scope: '100', ver: '0', cfg: built.input.cfg_root, policy: built.input.policy_hash,
      });
      const tEnv0 = performance.now();
      M.checkEnvelope({
        snapshot: snap, publicKey: keys.publicKey, expectedScope: '100',
        expectedPolicy: built.input.policy_hash, name,
        whitelist: new Map([[name, mode]]), mode, input: built.input, anchor: null,
      });
      const envelope_ms = performance.now() - tEnv0;
      const res = await M.proveAndVerify(loaded, built.input, {
        density: r === 0,
        retain: true,
        inspect: sig => M.checkSignals(mode, sig, built.input),
      });
      const proofEv = res.proof_evidence;
      delete res.proof_evidence;
      const evFile = `${id}_r${r + 1}.json`;
      M.writeJson(path.join(PROOF_DIR, evFile), {
        circuit: name, mode, ...proofEv,
        snapshot: { ...snap, signature: snap.signature.toString('base64') },
        snapshot_public_key_pem: keys.publicKey.export({ type: 'spki', format: 'pem' }),
        anchor: null,
      });
      rows.push({
        ...res, envelope_ms, verified: true,
        proof_evidence_file: `proofs_bridge/${evFile}`,
        actual_workers: globalThis.curve_bn128?.tm?.concurrency ?? null,
      });
      console.log(`  run ${r + 1}/5: wit=${res.witness_ms.toFixed(1)}ms prove=${res.prove_ms.toFixed(1)}ms ver=${res.verify_ms.toFixed(1)}ms`);
    }

    records.push({
      id,
      circuit: name,
      mode,
      constraints: manifest.circuits[name].constraints,
      wires: manifest.circuits[name].wires,
      domain: loaded.domainSize,
      zkey_bytes: loaded.zkeyBytes,
      vk_bytes: loaded.vkBytes,
      asset_load_ms: loaded.loadMs,
      risky_count: built.riskyCount,
      witness_stats: M.stats(rows.map(x => x.witness_ms)),
      prove_stats: M.stats(rows.map(x => x.prove_ms)),
      verify_stats: M.stats(rows.map(x => x.verify_ms)),
      rows,
    });
  }

  const outObj = {
    complete: true,
    created_utc: new Date().toISOString(),
    fixture_description: 'Exact trace_N64_Q2.json initial 64 rules (4 risky instances, Q=2) padded with 192 DUMMY slots to N=256, keeping K_cov=12 fixed to isolate single-factor table-size N scaling.',
    environment: {
      ...M.environment(),
      actual_logical_cpus: realCpus.length,
      worker_limit: workers,
      affinity_mask: process.env.ZKFW_AFFINITY || null,
    },
    records,
  };
  M.writeJson(path.join(OUT, 'n256_k12_bridge_micro.json'), outObj);
  console.log('\nSaved n256_k12_bridge_micro.json');
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
