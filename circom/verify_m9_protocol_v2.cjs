'use strict';

/**
 * Independent cryptographic verifier for Batch VII (circom/m9_protocol_v2/).
 * Re-verifies EVERY stored Groth16 proof + policy-agnostic Ed25519 v2 snapshot signature
 * + fail-closed unprojected_allow_count == 0 + mode-differentiated anchor & version checks!
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');

const CIRCOM = __dirname;
const C = require('./m7_adoption_validation/common.cjs');
const M = require('./fw_m4_measure.cjs');
const P2 = require('./protocol_v2.cjs');

const OUT = path.join(CIRCOM, 'm9_protocol_v2');
const PROOF_DIR = path.join(OUT, 'proofs');

function loadVk(circuitDir, circuitName) {
  const candidates = [
    path.join(CIRCOM, circuitDir, circuitName, 'verification_key.json'),
    path.join(CIRCOM, 'build', circuitName, 'verification_key.json'),
    path.join(CIRCOM, 'm8_n128_sensitivity', 'vks', `${circuitName}.verification_key.json`),
    path.join(CIRCOM, 'm8_n128_sensitivity', 'vks', `${circuitName}.vk.json`),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
  }
  throw new Error(`Missing VK for ${circuitName}`);
}

async function main() {
  const vkCache = new Map();
  const files = fs.readdirSync(PROOF_DIR).filter((f) => f.endsWith('.json')).sort();
  assert(files.length > 0, 'No Batch VII proof files found');

  let verifiedProofs = 0;
  let verifiedSigs = 0;
  const partCounts = { partA: 0, partB: 0, partC: 0 };

  for (const f of files) {
    const rec = JSON.parse(fs.readFileSync(path.join(PROOF_DIR, f), 'utf8'));
    assert.equal(rec.schema, 'zkfw_protocol_v2_proof/v1', f);
    assert.equal(rec.snapshot.schema, 'zkfw/snapshot/v2', f);
    const projMode = rec.projection_mode || 'strict_fail_closed';
    if (projMode === 'strict_fail_closed') {
      assert.equal(rec.snapshot.unprojected_allow_count, 0, `Strict fail-closed check failed in ${f}`);
    } else if (projMode === 'authorized_ipv4_tcp_udp_projection') {
      assert.equal(rec.snapshot.unprojected_allow_count, 5, `Expected honest MoJ u_v=5 in ${f}`);
    } else {
      throw new Error(`Unknown projection_mode ${projMode} in ${f}`);
    }
    assert(!('policy' in rec.snapshot), `Exporter snapshot must be policy-agnostic in ${f}`);

    // 1. Re-verify Ed25519 policy-agnostic v2 snapshot signature
    const pubKey = crypto.createPublicKey(rec.exporter_public_key_pem);
    const sigBuf = Buffer.from(rec.snapshot.signature_b64, 'base64');
    const sigOk = crypto.verify(null, P2.snapshotMessageV2(rec.snapshot), pubKey, sigBuf);
    assert.equal(sigOk, true, `Ed25519 v2 signature failed in ${f}`);
    verifiedSigs++;

    // 2. Re-verify publicSignals binding to snapshot & prev_anchor
    const layout = C.LAYOUTS[rec.mode];
    assert(layout, `Unknown mode ${rec.mode} in ${f}`);
    assert.equal(rec.publicSignals.length, layout.length, `Signal count mismatch in ${f}`);
    const sigMap = {};
    layout.forEach((field, idx) => { sigMap[field] = String(rec.publicSignals[idx]); });

    assert.equal(sigMap.scope_id, String(rec.snapshot.scope), f);
    assert.equal(sigMap.policy_hash, String(rec.policy_hash), f);
    assert.equal(sigMap.ver ?? sigMap.new_ver, String(rec.snapshot.ver), f);
    assert.equal(sigMap.cfg_root ?? sigMap.new_cfg_root, String(rec.snapshot.cfg), f);

    if (rec.mode === 'pure_lookup' || rec.mode === 'ckpt_lookup') {
      if (rec.prev_anchor) {
        assert(BigInt(rec.snapshot.ver) > BigInt(rec.prev_anchor.ver), `Full rollback in ${f}`);
      }
    } else {
      assert(rec.prev_anchor, `Incremental missing anchor in ${f}`);
      assert.equal(sigMap.prev_ver, String(rec.prev_anchor.ver), f);
      assert.equal(sigMap.prev_cfg_root, String(rec.prev_anchor.cfg), f);
      assert.equal(BigInt(rec.snapshot.ver), BigInt(rec.prev_anchor.ver) + 1n, f);
      if (rec.mode === 'light' || rec.mode === 'strong' || rec.mode === 'cert') {
        assert.equal(sigMap.prev_aux_root, String(rec.prev_anchor.aux), f);
      }
    }

    // 3. Re-verify Groth16 proof
    const vkKey = `${rec.circuit_dir}|${rec.circuit}`;
    if (!vkCache.has(vkKey)) vkCache.set(vkKey, loadVk(rec.circuit_dir, rec.circuit));
    const ok = await M.snarkjs.groth16.verify(vkCache.get(vkKey), rec.publicSignals, rec.proof);
    assert.equal(ok, true, `Groth16 proof failed in ${f}`);
    verifiedProofs++;

    if (f.startsWith('partA_')) partCounts.partA++;
    else if (f.startsWith('partB_')) partCounts.partB++;
    else if (f.startsWith('partC_')) partCounts.partC++;
  }

  // Verify Part B signature reuse: all 4 policies share exact 3 identical snapshot signatures!
  const partBJson = path.join(OUT, 'exp_b_multi_policy_retroactive.json');
  if (fs.existsSync(partBJson)) {
    const bSummary = JSON.parse(fs.readFileSync(partBJson, 'utf8'));
    const uniqueSigs = new Set();
    for (const pol of bSummary.policies) {
      for (const st of pol.steps) {
        const rec = JSON.parse(fs.readFileSync(path.join(OUT, st.proof_rel), 'utf8'));
        uniqueSigs.add(rec.snapshot.signature_b64);
      }
    }
    assert.equal(uniqueSigs.size, 3, `Expected exactly 3 reused Exporter signatures across 4 policies, got ${uniqueSigs.size}`);
  }

  console.log(JSON.stringify({
    complete: true,
    total_proofs_verified: verifiedProofs,
    total_signatures_verified: verifiedSigs,
    part_counts: partCounts,
    verified_utc: new Date().toISOString(),
  }));

  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
