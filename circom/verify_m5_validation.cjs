'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { ROOT, allowed, name } = require('./run_m5_validation.cjs');
const read = file => JSON.parse(fs.readFileSync(file));
const layouts = {
  pure_lookup: ['scope_id', 'ver', 'cfg_root', 'policy_hash'],
  ckpt_lookup: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  strong: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  cert: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'new_aux_root', 'policy_hash'],
};
function inside(relative) {
  assert(typeof relative === 'string' && !path.isAbsolute(relative));
  const resolved = path.resolve(ROOT, relative);
  assert(resolved.startsWith(path.resolve(ROOT) + path.sep), 'Reference escaped batch directory');
  return resolved;
}
async function main() {
  await E.initPoseidon();
  const manifest = read(path.join(ROOT, 'manifest.json'));
  for (const [file, hash] of Object.entries(manifest.source_sha256)) {
    assert.equal(await M.sha256(path.join(__dirname, file)), hash, `Changed source: ${file}`);
  }
  const vks = new Map(), records = [], seen = new Set(), runs = [];
  for (const item of manifest.schedule) {
    const run = read(path.join(ROOT, 'runs', item.id + '.json'));
    assert(run.complete && run.id === item.id && run.n === item.n && run.repeat === item.repeat && run.architecture === item.architecture);
    const trace = read(path.join(__dirname, '..', run.trace));
    assert.equal(run.rows.length, trace.steps.length);
    const policy = E.policyHash(trace.forbidden_boxes.map(E.box9to10)).toString();
    assert.equal(run.policy, policy);
    const publicKey = crypto.createPublicKey(fs.readFileSync(inside(run.authority_file)));
    let anchor = null;
    for (const [index, row] of [run.bootstrap, ...run.rows].entries()) {
      assert(row.verified && row.actual_workers === 4);
      assert(!seen.has(row.proof_evidence_file), 'Evidence reference reused');
      seen.add(row.proof_evidence_file);
      const file = inside(row.proof_evidence_file), proof = read(file);
      assert.equal(proof.run_id, run.id); assert.equal(proof.attempt, run.attempt);
      assert.equal(proof.n, run.n); assert.equal(proof.version, index);
      assert(allowed(run.n).get(proof.circuit) === proof.mode);
      const permitted = run.architecture === 'pure_full' ? ['pure_lookup'] : ['ckpt_lookup', 'strong', 'cert'];
      assert(permitted.includes(proof.mode));
      if (proof.mode === 'cert') {
        const cap = run.architecture.includes('cert2') ? 2 : run.architecture.includes('cert4') ? 4 : 0;
        assert(cap && proof.circuit === name(`cert${cap}`, run.n));
      }
      if (index === 0) {
        const mode = run.architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
        assert.equal(proof.mode, mode); assert.equal(proof.circuit, name(mode, run.n));
      } else {
        assert.equal(row.mode, proof.mode); assert.equal(row.circuit, proof.circuit);
        assert.equal(row.version, index); assert.equal(row.source_step, trace.steps[index - 1].step);
        assert.equal(row.operation, trace.steps[index - 1].op_name);
        assert.equal(row.previous_cfg_root, anchor.cfg);
        const fields = ['prep_ms', 'envelope_ms', 'witness_ms', 'prove_ms', 'verify_ms'];
        assert(fields.every(key => Number.isFinite(row[key]) && row[key] >= 0));
        assert(Math.abs(fields.reduce((s, key) => s + row[key], 0) - row.total_ms) < 1e-6);
      }
      assert.equal(proof.publicSignals.length, layouts[proof.mode].length);
      const input = Object.fromEntries(layouts[proof.mode].map((key, i) => [key, proof.publicSignals[i]]));
      assert.equal(String(input.ver ?? input.new_ver), String(index));
      const cfg = String(input.cfg_root ?? input.new_cfg_root);
      assert.equal(cfg, index ? row.new_cfg_root : run.initial_cfg_root);
      if (index === 0 && proof.mode === 'ckpt_lookup') assert.equal(input.aux_root, run.initial_aux_root);
      M.checkEnvelope({ snapshot: { ...proof.snapshot, signature: Buffer.from(proof.snapshot.signature, 'base64') },
        publicKey, expectedScope: '100', expectedPolicy: policy, name: proof.circuit,
        whitelist: allowed(run.n), mode: proof.mode, input, anchor });
      if (!vks.has(proof.circuit)) {
        const vkFile = M.artifacts(proof.circuit).vk;
        assert.equal(await M.sha256(vkFile), manifest.artifacts[proof.circuit].vk.sha256);
        vks.set(proof.circuit, read(vkFile));
      }
      assert(await M.snarkjs.groth16.verify(vks.get(proof.circuit), proof.publicSignals, proof.proof));
      anchor = { ver: String(index), cfg, aux: proof.mode === 'cert' ? input.new_aux_root :
        proof.mode === 'ckpt_lookup' ? input.aux_root : anchor?.aux };
      records.push({ run: run.id, version: index, file: row.proof_evidence_file,
        sha256: await M.sha256(file), proof_verified: true, snapshot_verified: true, chain_verified: true });
    }
    const totals = run.rows.reduce((s, row) => s + row.total_ms, 0);
    assert(Math.abs(totals - run.summary.total_ms.sum) < 1e-6);
    runs.push(run);
    console.log(`VERIFIED ${run.id} ${run.rows.length + 1} proofs`);
  }
  const matchedRoots = [];
  for (const n of [64, 256]) for (let repeat = 1; repeat <= manifest.repetitions; repeat++) {
    const pair = runs.filter(run => run.n === n && run.repeat === repeat), reference = pair[0];
    assert.equal(pair.length, manifest.scale_architectures[n].length);
    for (const run of pair) {
      assert.equal(run.initial_cfg_root, reference.initial_cfg_root);
      assert.deepEqual(run.rows.map(row => row.new_cfg_root), reference.rows.map(row => row.new_cfg_root));
    }
    matchedRoots.push({ n, repeat, architectures: pair.length, matched: true });
  }
  const expected = manifest.schedule.reduce((s, item) => s + (item.n === 64 ? 35 : 32), 0);
  assert.equal(records.length, expected);
  M.writeJson(path.join(ROOT, 'verification.json'), { complete: true, run_count: runs.length,
    proofs: records.length, distinct_evidence: seen.size, paired_configuration_roots: matchedRoots, records });
  console.log(JSON.stringify({ complete: true, runs: runs.length, proofs: records.length }));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
