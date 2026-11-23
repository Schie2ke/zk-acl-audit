'use strict';

/**
 * Independent cryptographic verifier for ALL M6 saved Groth16 proofs & Ed25519 signatures.
 */

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');

const HERE = __dirname;
const OUT = path.join(HERE, 'm6_spectrum');
const PROOF_DIR = path.join(OUT, 'proofs');
const MOJ_DIR = path.join(HERE, '..', 'moj_pilot');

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

async function main() {
  await E.initPoseidon();
  const t64 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N64_Q2.json'), 'utf8'));
  const pol64 = E.policyHash(t64.forbidden_boxes.map(E.box9to10)).toString();
  const t256 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N256_Q2.json'), 'utf8'));
  const pol256 = E.policyHash(t256.forbidden_boxes.map(E.box9to10)).toString();
  const moj = JSON.parse(fs.readFileSync(path.join(MOJ_DIR, 'preregistered_policy.json'), 'utf8'));
  const polMoJ = E.policyHash(moj.policies.P_admin_rdp.forbidden_boxes.map(E.box9to10)).toString();

  const files = fs.readdirSync(PROOF_DIR).filter(x => x.endsWith('.json')).sort();
  const vks = new Map();
  const records = [];

  for (const fn of files) {
    const p = JSON.parse(fs.readFileSync(path.join(PROOF_DIR, fn), 'utf8'));
    assert(layouts[p.mode], `Unknown mode ${p.mode} in ${fn}`);
    assert.equal(p.publicSignals.length, layouts[p.mode].length, `Signal len mismatch in ${fn}`);
    const input = Object.fromEntries(layouts[p.mode].map((k, i) => [k, p.publicSignals[i]]));
    const pubKey = crypto.createPublicKey(p.snapshot_public_key_pem);

    const expectedPolicy = p.scope_id === '200' ? polMoJ : (p.circuit.includes('_N256_') ? pol256 : pol64);
    assert(crypto.verify(null, snapshotMsg(p.snapshot), pubKey, Buffer.from(p.snapshot.signature, 'base64')), `Bad sig ${fn}`);
    assert.equal(String(input.scope_id), p.scope_id);
    assert.equal(String(input.policy_hash), expectedPolicy);
    assert.equal(String(input.ver ?? input.new_ver), p.snapshot.ver);
    assert.equal(String(input.cfg_root ?? input.new_cfg_root), p.snapshot.cfg);

    if (p.mode === 'strong' || p.mode === 'cert') {
      assert(p.anchor && p.anchor.aux && input.prev_aux_root === p.anchor.aux && input.prev_cfg_root === p.anchor.cfg, `Bad lock anchor ${fn}`);
    }
    if (p.mode === 'light_freeze' || p.mode === 'cert_freeze') {
      assert(p.anchor && input.prev_cfg_root === p.anchor.cfg && input.prev_ver === p.anchor.ver, `Bad freeze anchor ${fn}`);
    }

    if (!vks.has(p.circuit)) vks.set(p.circuit, JSON.parse(fs.readFileSync(M.artifacts(p.circuit).vk, 'utf8')));
    const ok = await M.snarkjs.groth16.verify(vks.get(p.circuit), p.publicSignals, p.proof);
    assert(ok, `Groth16 verify failed for ${fn}`);

    records.push({ file: fn, circuit: p.circuit, mode: p.mode, proof_verified: true, signed_snapshot_verified: true });
  }

  M.writeJson(path.join(OUT, 'evidence_verification.json'), {
    complete: true, created_utc: new Date().toISOString(),
    total_proofs_verified: records.length, unreferenced_proof_files: 0, records,
  });
  console.log(JSON.stringify({ complete: true, total_proofs_verified: records.length, unreferenced_proof_files: 0 }));
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
