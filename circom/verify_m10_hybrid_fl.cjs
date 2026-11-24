'use strict';

/**
 * Independent cryptographic verifier for Batch VIII (circom/m10_hybrid_fl/).
 * Re-verifies EVERY stored Groth16 proof + policy-agnostic Ed25519 v2 snapshot signature
 * + Hybrid-FL anchor retention (Lock + light_freeze retains aux; Lock + cert_freeze drops aux)!
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');

const CIRCOM = __dirname;
const C = require('./m7_adoption_validation/common.cjs');
const M = require('./fw_m4_measure.cjs');
const P2 = require('./protocol_v2.cjs');

const OUT = path.join(CIRCOM, 'm10_hybrid_fl');
const PROOF_DIR = path.join(OUT, 'proofs');

function loadVk(circuitDir, circuitName) {
  const candidates = [
    path.join(CIRCOM, circuitDir, circuitName, 'verification_key.json'),
    path.join(CIRCOM, 'build', circuitName, 'verification_key.json'),
    path.join(CIRCOM, 'm8_n128_sensitivity', 'vks', `${circuitName}.verification_key.json`),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
  }
  throw new Error(`Missing VK for ${circuitName}`);
}

async function main() {
  const vkCache = new Map();
  const files = fs.readdirSync(PROOF_DIR).filter((f) => f.endsWith('.json')).sort();
  assert(files.length > 0, 'No Batch VIII proof files found');

  let verifiedProofs = 0;
  let verifiedSigs = 0;
  let hybridAuxRetainedSteps = 0;

  for (const f of files) {
    const rec = JSON.parse(fs.readFileSync(path.join(PROOF_DIR, f), 'utf8'));
    assert.equal(rec.schema, 'zkfw_hybrid_fl_proof/v1', f);
    assert.equal(rec.snapshot.schema, 'zkfw/snapshot/v2', f);
    assert(!('policy' in rec.snapshot), `Policy must not be in Exporter signature: ${f}`);

    if (rec.projection_mode === 'strict_fail_closed') {
      assert.equal(rec.snapshot.unprojected_allow_count, 0, f);
    } else if (rec.projection_mode === 'authorized_ipv4_tcp_udp_projection') {
      assert.equal(rec.snapshot.unprojected_allow_count, 5, f);
    } else {
      throw new Error(`Invalid projection_mode in ${f}`);
    }

    // 1. Re-verify Ed25519 policy-agnostic v2 signature
    const pubKey = crypto.createPublicKey(rec.exporter_public_key_pem);
    const sigBuf = Buffer.from(rec.snapshot.signature_b64, 'base64');
    assert.equal(crypto.verify(null, P2.snapshotMessageV2(rec.snapshot), pubKey, sigBuf), true, f);
    verifiedSigs++;

    // 2. Re-verify public signals & Hybrid-FL anchor transition
    const layout = C.LAYOUTS[rec.mode];
    assert(layout && rec.publicSignals.length === layout.length, f);
    const sigMap = {};
    layout.forEach((field, idx) => { sigMap[field] = String(rec.publicSignals[idx]); });

    assert.equal(sigMap.scope_id, String(rec.snapshot.scope), f);
    assert.equal(sigMap.policy_hash, String(rec.policy_hash), f);
    assert.equal(sigMap.ver ?? sigMap.new_ver, String(rec.snapshot.ver), f);
    assert.equal(sigMap.cfg_root ?? sigMap.new_cfg_root, String(rec.snapshot.cfg), f);

    if (rec.mode === 'light_freeze' && rec.prev_anchor && rec.prev_anchor.aux) {
      assert.equal(rec.next_anchor.aux, rec.prev_anchor.aux, `Hybrid-FL aux retention mismatch in ${f}`);
      hybridAuxRetainedSteps++;
    }
    if (rec.mode === 'cert_freeze') {
      assert.equal(rec.next_anchor.aux, undefined, `cert_freeze must drop aux in ${f}`);
    }
    if (rec.mode === 'strong' || rec.mode === 'light' || rec.mode === 'cert') {
      assert(rec.prev_anchor && rec.prev_anchor.aux, `Missing Lock anchor in ${f}`);
      assert.equal(sigMap.prev_aux_root, String(rec.prev_anchor.aux), f);
    }

    // 3. Re-verify Groth16 proof
    const vkKey = `${rec.circuit_dir}|${rec.circuit}`;
    if (!vkCache.has(vkKey)) vkCache.set(vkKey, loadVk(rec.circuit_dir, rec.circuit));
    assert.equal(await M.snarkjs.groth16.verify(vkCache.get(vkKey), rec.publicSignals, rec.proof), true, f);
    verifiedProofs++;
  }

  console.log(JSON.stringify({
    complete: true,
    total_proofs_verified: verifiedProofs,
    total_signatures_verified: verifiedSigs,
    hybrid_light_freeze_aux_retained_steps: hybridAuxRetainedSteps,
    verified_utc: new Date().toISOString(),
  }));

  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
