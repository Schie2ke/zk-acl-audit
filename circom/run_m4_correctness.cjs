'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { fixtures } = require('./run_m4_experiments.cjs');
const clone = x => JSON.parse(JSON.stringify(x));
const out = { positive: [], negative: [], verifier_negative: [], complete: false };
const quiet = { info() {}, debug() {}, warn() {}, error() {} };

function mutate(witness, name, signal, value) {
  const line = fs.readFileSync(path.join(__dirname, 'build', name, name + '.sym'), 'utf8')
    .split(/\r?\n/).find(x => x.split(',')[3] === signal);
  assert(line, `Missing signal ${signal}`);
  const wire = Number(line.split(',')[1]);
  assert(wire > 0, `Optimized out: ${signal}`);
  const bytes = Buffer.from(witness.data);
  let offset = 12, dataStart = null;
  for (let i = 0; i < bytes.readUInt32LE(8); i++) {
    const length = Number(bytes.readBigUInt64LE(offset + 4));
    if (bytes.readUInt32LE(offset) === 2) dataStart = offset + 12;
    offset += 12 + length;
  }
  assert(dataStart !== null);
  let v = BigInt(value);
  for (let i = 0; i < 32; i++) { bytes[dataStart + wire * 32 + i] = Number(v & 255n); v >>= 8n; }
  return { type: 'mem', data: new Uint8Array(bytes) };
}

async function main() {
  await E.initPoseidon();
  const n256 = process.argv.includes('--N256');
  const all = fixtures(n256 ? 256 : 64), positive = new Map();
  for (const f of all) {
    const files = M.artifacts(f.name), witness = { type: 'mem' };
    await M.snarkjs.wtns.calculate(f.input, files.wasm, witness);
    assert(await M.snarkjs.wtns.check(files.r1cs, witness, quiet));
    positive.set(f.id, { ...f, witness });
    out.positive.push({ id: f.id, circuit: f.name, r1cs_satisfied: true });
    console.log(`POSITIVE ${f.id}`);
  }
  if (n256) {
    out.complete = true;
    M.writeJson(path.join(__dirname, 'm4_results', 'correctness_N256.json'), out);
    console.log(JSON.stringify({ positive: out.positive.length, complete: true }));
    return;
  }
  async function inputAttack(id, fixtureId, change) {
    const f = positive.get(fixtureId), input = clone(f.input), witness = { type: 'mem' };
    change(input);
    let rejected = false, detail;
    try {
      await M.snarkjs.wtns.calculate(input, M.artifacts(f.name).wasm, witness);
      rejected = !(await M.snarkjs.wtns.check(M.artifacts(f.name).r1cs, witness, quiet));
      detail = 'R1CS check';
    } catch (error) {
      // A witness-generator assertion alone is not reported as a direct R1CS mutation test.
      rejected = true; detail = String(error.message).slice(0, 400);
    }
    assert(rejected, `Accepted attack: ${id}`);
    out.negative.push({ id, circuit: f.name, method: 'malicious_input', rejected, detail });
  }
  async function wireAttack(id, fixtureId, signal, value) {
    const f = positive.get(fixtureId);
    const witness = mutate(f.witness, f.name, signal, value);
    const rejected = !(await M.snarkjs.wtns.check(M.artifacts(f.name).r1cs, witness, quiet));
    assert(rejected, `Accepted wire attack: ${id}`);
    out.negative.push({ id, circuit: f.name, method: 'direct_witness_wire_mutation', signal, rejected });
  }
  await inputAttack('lookup_forged_cited_slot', 'N64_pure_lookup_K8', x => { x.cert_cite_slot[0][0] = '63'; });
  await inputAttack('lookup_forged_cited_rule_salt', 'N64_pure_lookup_K8', x => { x.cert_deny_cfg_salt[0][0] = '1'; });
  await inputAttack('lookup_duplicate_pool_item', 'N64_pure_lookup_K8', x => {
    for (const k of ['pool_slot', 'pool_q', 'pool_prio', 'pool_box']) x[k][1] = clone(x[k][0]);
  });
  await inputAttack('checkpoint_remove_referenced_lock', 'N64_ckpt_lookup_K8', x => {
    x.aux_locks[Number(x.cert_cite_slot[0][0])] = '0';
  });
  await inputAttack('strong_changed_policy', 'N64_strong_inherited', x => { x.policy_hash = '0'; });
  await inputAttack('strong_version_jump', 'N64_strong_inherited', x => { x.new_ver = '2'; });
  await wireAttack('strong_force_inheritance_false', 'N64_strong_inherited', 'main.inherited[0]', 0);
  await wireAttack('strong_forged_new_root', 'N64_strong_inherited', 'main.new_cfg_root', 0);
  await wireAttack('lookup_forged_public_cfg_root', 'N64_pure_lookup_K8', 'main.cfg_root', 0);
  await wireAttack('checkpoint_forged_public_aux_root', 'N64_ckpt_lookup_K8', 'main.aux_root[0]', 0);

  // These are protocol checks, deliberately separated from circuit assertions.
  const f = positive.get('N64_strong_inherited'), keys = crypto.generateKeyPairSync('ed25519');
  const snapshot = M.signSnapshot(keys.privateKey, { scope: '100', ver: '1',
    cfg: f.input.new_cfg_root, policy: f.input.policy_hash });
  const valid = { snapshot, publicKey: keys.publicKey, expectedScope: '100',
    expectedPolicy: f.input.policy_hash, name: f.name, whitelist: new Map([[f.name, 'strong']]),
    mode: 'strong', input: f.input, anchor: f.anchor };
  M.checkEnvelope(valid);
  const attacks = [
    ['unknown_circuit', { ...valid, name: 'fw_untrusted' }],
    ['wrong_scope', { ...valid, expectedScope: '101' }],
    ['wrong_policy', { ...valid, expectedPolicy: '0' }],
    ['wrong_anchor', { ...valid, anchor: { ...f.anchor, cfg: '0' } }],
    ['invalid_signature', { ...valid, snapshot: { ...snapshot, signature: Buffer.alloc(64) } }],
  ];
  for (const [id, args] of attacks) {
    assert.throws(() => M.checkEnvelope(args));
    out.verifier_negative.push({ id, rejected: true });
  }
  const signals = ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'].map(k => f.input[k]);
  M.checkSignals('strong', signals, f.input);
  signals[0] = '101'; assert.throws(() => M.checkSignals('strong', signals, f.input));
  out.verifier_negative.push({ id: 'proof_signals_differ_from_snapshot', rejected: true });
  out.complete = true;
  M.writeJson(path.join(__dirname, 'm4_results', 'correctness.json'), out);
  console.log(JSON.stringify({ positive: out.positive.length, negative: out.negative.length,
    verifier_negative: out.verifier_negative.length, complete: true }));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
