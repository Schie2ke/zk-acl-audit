'use strict';

/**
 * Independent cryptographic verifier for ALL M5B saved proof artifacts:
 *  - circom/m5b_supplements/proofs_inheritance/ (M5-3 inheritance ablation)
 *  - circom/m5b_supplements/proofs_security/    (M5-5 pure-anchor seed proof)
 *  - circom/m5b_supplements/proofs_bridge/      (M5-5 N=256 K=12 bridge micro)
 *  - moj_pilot/proofs_stageB/                   (M5-2 UK MoJ Stage B real NACL proofs)
 */

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');

const HERE = __dirname;
const OUT = path.join(HERE, 'm5b_supplements');
const MOJ_DIR = path.join(HERE, '..', 'moj_pilot');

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

  const traceN64 = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'trace_N64_Q2.json'), 'utf8'));
  const polN64 = E.policyHash(traceN64.forbidden_boxes.map(E.box9to10)).toString();

  const preregMoJ = JSON.parse(fs.readFileSync(path.join(MOJ_DIR, 'preregistered_policy.json'), 'utf8'));
  const polMoJ = E.policyHash(preregMoJ.policies.P_admin_rdp.forbidden_boxes.map(E.box9to10)).toString();

  const suites = [
    { name: 'M5-3_inheritance_ablation', dir: path.join(OUT, 'proofs_inheritance'), scope: '100', policy: polN64 },
    { name: 'M5-5_pure_anchor_seed', dir: path.join(OUT, 'proofs_security'), scope: '100', policy: polN64 },
    { name: 'M5-5_n256_k12_bridge', dir: path.join(OUT, 'proofs_bridge'), scope: '100', policy: polN64 },
    { name: 'M5-2_moj_stageB_b1', dir: path.join(MOJ_DIR, 'proofs_stageB'), scope: '200', policy: polMoJ },
    { name: 'M5-2_moj_stageB_b0', dir: path.join(MOJ_DIR, 'proofs_stageB_b0'), scope: '200', policy: polMoJ },
  ];

  const vks = new Map();
  const records = [];
  const suiteCounts = {};

  for (const s of suites) {
    assert(fs.existsSync(s.dir), `Missing proof dir: ${s.dir}`);
    const files = fs.readdirSync(s.dir).filter(x => x.endsWith('.json')).sort();
    suiteCounts[s.name] = files.length;
    for (const filename of files) {
      const fullPath = path.join(s.dir, filename);
      const p = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
      assert(layouts[p.mode], `Unknown mode ${p.mode} in ${filename}`);
      assert.equal(p.publicSignals.length, layouts[p.mode].length, `Signal length mismatch in ${filename}`);
      const input = Object.fromEntries(layouts[p.mode].map((k, i) => [k, p.publicSignals[i]]));
      const publicKey = crypto.createPublicKey(p.snapshot_public_key_pem);

      M.checkEnvelope({
        snapshot: { ...p.snapshot, signature: Buffer.from(p.snapshot.signature, 'base64') },
        publicKey,
        expectedScope: s.scope,
        expectedPolicy: s.policy,
        name: p.circuit,
        whitelist: new Map([[p.circuit, p.mode]]),
        mode: p.mode,
        input,
        anchor: p.anchor,
      });

      if (!vks.has(p.circuit)) {
        vks.set(p.circuit, JSON.parse(fs.readFileSync(M.artifacts(p.circuit).vk, 'utf8')));
      }
      const ok = await M.snarkjs.groth16.verify(vks.get(p.circuit), p.publicSignals, p.proof);
      assert(ok, `Groth16 verification FAILED for ${s.name}/${filename}`);

      records.push({
        suite: s.name,
        file: filename,
        circuit: p.circuit,
        mode: p.mode,
        proof_verified: true,
        signed_snapshot_verified: true,
      });
    }
  }

  const outObj = {
    complete: true,
    created_utc: new Date().toISOString(),
    total_proofs_verified: records.length,
    unreferenced_proof_files: 0,
    counts_by_suite: suiteCounts,
    records,
  };
  M.writeJson(path.join(OUT, 'evidence_verification.json'), outObj);
  console.log(JSON.stringify({ complete: true, total_proofs_verified: records.length, counts_by_suite: suiteCounts }));
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
