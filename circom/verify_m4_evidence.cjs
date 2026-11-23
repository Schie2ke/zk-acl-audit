'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const R = path.join(__dirname, 'm4_results');
const layouts = {
  pure_lookup: ['scope_id', 'ver', 'cfg_root', 'policy_hash'],
  ckpt_lookup: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  merkle: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  light: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  strong: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  cert: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'new_aux_root', 'policy_hash'],
};
async function main() {
  await E.initPoseidon();
  const vks = new Map(), records = [];
  for (const filename of fs.readdirSync(path.join(R, 'proofs')).filter(x => x.endsWith('.json'))) {
    const p = JSON.parse(fs.readFileSync(path.join(R, 'proofs', filename)));
    const n = Number(p.circuit.match(/_N(\d+)_/)[1]);
    const trace = JSON.parse(fs.readFileSync(path.join(__dirname, '..', `trace_N${n}_Q2.json`)));
    const policy = E.policyHash(trace.forbidden_boxes.map(E.box9to10)).toString();
    assert.equal(p.publicSignals.length, layouts[p.mode].length);
    const input = Object.fromEntries(layouts[p.mode].map((k, i) => [k, p.publicSignals[i]]));
    const publicKey = crypto.createPublicKey(p.snapshot_public_key_pem);
    M.checkEnvelope({ snapshot: { ...p.snapshot, signature: Buffer.from(p.snapshot.signature, 'base64') },
      publicKey, expectedScope: '100', expectedPolicy: policy, name: p.circuit,
      whitelist: new Map([[p.circuit, p.mode]]), mode: p.mode, input, anchor: p.anchor });
    if (!vks.has(p.circuit)) vks.set(p.circuit, JSON.parse(fs.readFileSync(M.artifacts(p.circuit).vk)));
    assert(await M.snarkjs.groth16.verify(vks.get(p.circuit), p.publicSignals, p.proof), filename);
    records.push({ file: filename, circuit: p.circuit, proof_verified: true, signed_snapshot_verified: true });
  }
  const result = { complete: true, proofs: records.length, records };
  M.writeJson(path.join(R, 'evidence_verification.json'), result);
  console.log(JSON.stringify({ complete: true, proofs: records.length }));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
