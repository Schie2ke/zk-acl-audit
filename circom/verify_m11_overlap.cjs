'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const C = require('./m7_adoption_validation/common.cjs');
const M = require('./fw_m4_measure.cjs');
const P2 = require('./protocol_v2.cjs');
const OUT = path.join(__dirname, 'm11_overlap');
const WHITELIST = new Map([
  ['fw_full_pure_lookup_N128_Q2_b2_K28', 'pure_lookup'],
  ['fw_full_ckpt_lookup_N128_Q2_b2_K28', 'ckpt_lookup'],
  ['fw_delta_light_freeze_N128_Q2_k4', 'light_freeze'],
  ['fw_delta_cert_freeze_N128_Q2_k2_b2', 'cert_freeze'],
  ['fw_delta_light_strong_N128_Q2_k4', 'strong'],
  ['fw_delta_cert_N128_Q2_k2_b2', 'cert'],
]);

async function main() {
  const files = fs.readdirSync(path.join(OUT, 'proofs')).filter(f => f.endsWith('.json')).sort();
  assert.equal(files.length, 66);
  let verified = 0;
  for (const architecture of ['freeze', 'lock']) {
    let anchor = null;
    let pinnedKey = null;
    let pinnedPolicy = null;
    for (let version = 0; version <= 32; version++) {
      const id = 'overlap_' + architecture + '_v' + String(version).padStart(2, '0');
      const rec = JSON.parse(fs.readFileSync(path.join(OUT, 'proofs', id + '.json')));
      assert.equal(rec.proof_id, id);
      pinnedKey ??= rec.exporter_public_key_pem;
      pinnedPolicy ??= rec.policy_hash;
      assert.equal(rec.exporter_public_key_pem, pinnedKey);
      assert.equal(rec.policy_hash, pinnedPolicy);
      assert.equal(WHITELIST.get(rec.circuit), rec.mode);
      assert((architecture === 'freeze'
        ? ['pure_lookup', 'light_freeze', 'cert_freeze']
        : ['ckpt_lookup', 'strong', 'cert']).includes(rec.mode));
      assert.deepEqual(rec.prev_anchor, anchor);
      const layout = C.LAYOUTS[rec.mode];
      assert(layout && layout.length === rec.publicSignals.length);
      const input = Object.fromEntries(layout.map((field, i) => [field, String(rec.publicSignals[i])]));
      const vk = JSON.parse(fs.readFileSync(path.join(__dirname, 'm8_n128_sensitivity', 'vks',
        rec.circuit + '.verification_key.json')));
      const publicKey = crypto.createPublicKey(rec.exporter_public_key_pem);
      assert(crypto.verify(null, P2.snapshotMessageV2(rec.snapshot), publicKey,
        Buffer.from(rec.snapshot.signature_b64, 'base64')));
      P2.checkEnvelopeV2({
        snapshot: rec.snapshot, publicKey, expectedScope: '100', expectedPolicy: rec.policy_hash,
        name: rec.circuit, whitelist: WHITELIST, mode: rec.mode, input,
        anchor, nowUnixS: rec.snapshot.ts_unix_s + 2, maxAgeS: 3600,
        projectionMode: 'strict_fail_closed',
      });
      assert(await M.snarkjs.groth16.verify(vk, rec.publicSignals, rec.proof), id);
      anchor = P2.advanceAnchorV2(anchor, rec.mode, rec.snapshot, input);
      assert.deepEqual(rec.next_anchor, anchor);
      verified++;
    }
  }
  for (let version = 0; version <= 32; version++) {
    const suffix = '_v' + String(version).padStart(2, '0') + '.json';
    const freeze = JSON.parse(fs.readFileSync(path.join(OUT, 'proofs', 'overlap_freeze' + suffix)));
    const lock = JSON.parse(fs.readFileSync(path.join(OUT, 'proofs', 'overlap_lock' + suffix)));
    assert.deepEqual(freeze.snapshot, lock.snapshot);
  }
  console.log(JSON.stringify({complete: true, total_proofs_verified: verified,
    total_snapshot_signatures_verified: verified, paired_roots_matched: 33}));
  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
}
main().then(() => process.exit(0)).catch(err => { console.error(err); process.exit(1); });
