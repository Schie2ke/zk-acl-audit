'use strict';

/**
 * Protocol v2: Policy-Agnostic Exporter Envelope, Stateless PRF Salt Derivation,
 * Fail-Closed Domain Projection, Freshness Timestamps, and Liveness-Safe Full Re-Anchoring.
 *
 * Addresses key protocol-layer requirements without altering the 33 frozen R1CS/VK circuits:
 *   1. Policy-agnostic Exporter signature: omits policy_hash so one control-plane signature
 *      serves M heterogeneous/private/retroactive tenant policies.
 *   2. Stateless PRF salt derivation: rho_i = PRF_{k_salt}(scope, i, mod_ver_i) truncated to
 *      252 bits (< BN254_R), eliminating a per-slot secret salt database at the Exporter.
 *   3. Fail-Closed projection guard: unprojected_allow_count must equal 0 (blocking silent
 *      IPv6 / ICMP / non-TCP-UDP ALLOW drops).
 *   4. Freshness & anti-withholding guard: signed export timestamp ts_unix_s with maxAgeS
 *      bound and non-decreasing timestamp check.
 *   5. Liveness-safe version progression:
 *        - Incremental modes (light/strong/cert/light_freeze/cert_freeze) require exact
 *          predecessor anchor binding AND contiguous ver == anchor.ver + 1.
 *        - Full re-anchoring modes (pure_lookup/ckpt_lookup) require strictly increasing
 *          ver > anchor.ver, allowing clean recovery after rejecting an unsafe version
 *          while still preventing rollback/replay.
 */

const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const E = require('./fw_zk_engine.cjs');
const C = require('./m7_adoption_validation/common.cjs');

const MASK_252 = (1n << 252n) - 1n;

const INCREMENTAL_LOCK_MODES = new Set(['light', 'strong', 'cert']);
const INCREMENTAL_FREEZE_MODES = new Set(['light_freeze', 'cert_freeze']);
const FULL_MODES = new Set(['pure_lookup', 'ckpt_lookup']);

function derivePrfSalt252(masterKeyBuf, scopeId, slotIdx, modVer) {
  assert(Buffer.isBuffer(masterKeyBuf) && masterKeyBuf.length >= 32, 'masterKeyBuf must be >= 32 bytes');
  const h = crypto.createHmac('sha256', masterKeyBuf)
    .update(`zkfw/cfg-salt/v2|${String(scopeId)}|${Number(slotIdx)}|${String(modVer)}`)
    .digest();
  return BigInt('0x' + h.toString('hex')) & MASK_252;
}

function csprngSalt252() {
  const b = crypto.randomBytes(32);
  return BigInt('0x' + b.toString('hex')) & MASK_252;
}

function makeCsprng252() {
  return () => csprngSalt252();
}

/**
 * Build committed ACL state using stateless PRF salt derivation.
 * Only non-secret modVers[i] (slot last-modified version counter) is carried forward;
 * a fresh stateless Exporter restart with (masterKeyBuf, modVers) reproduces the exact same R_cfg.
 */
function buildStateWithPrf(d, scopeId, ver, rules, masterKeyBuf, prevState = null) {
  const n = 1 << d;
  const modVers = new Array(n);
  const cfgSalts = new Array(n);

  if (!prevState) {
    const leaves = new Array(n);
    for (let i = 0; i < n; i++) {
      modVers[i] = String(ver);
      cfgSalts[i] = derivePrfSalt252(masterKeyBuf, scopeId, i, modVers[i]);
      leaves[i] = E.cfgLeafHash(i, rules[i], cfgSalts[i]);
    }
    return {
      cfgTree: new E.PoseidonMerkleTree(d, leaves),
      cfgSalts,
      modVers,
    };
  }

  const tree = prevState.cfgTree.clone();
  for (let i = 0; i < n; i++) {
    if (!E.ruleEquals(prevState.rules[i], rules[i])) {
      modVers[i] = String(ver);
      cfgSalts[i] = derivePrfSalt252(masterKeyBuf, scopeId, i, modVers[i]);
      tree.updateLeaf(i, E.cfgLeafHash(i, rules[i], cfgSalts[i]));
    } else {
      modVers[i] = prevState.modVers[i];
      cfgSalts[i] = derivePrfSalt252(masterKeyBuf, scopeId, i, modVers[i]);
    }
  }
  return { cfgTree: tree, cfgSalts, modVers };
}

/**
 * Stateless reconstruction check: given ONLY masterKeyBuf, rules, and public modVers,
 * recompute all salts and Merkle root from scratch (proving zero per-slot secret storage).
 */
function statelessRecomputeRoot(d, scopeId, rules, modVers, masterKeyBuf) {
  const n = 1 << d;
  const leaves = new Array(n);
  for (let i = 0; i < n; i++) {
    const salt = derivePrfSalt252(masterKeyBuf, scopeId, i, modVers[i]);
    leaves[i] = E.cfgLeafHash(i, rules[i], salt);
  }
  return new E.PoseidonMerkleTree(d, leaves).root;
}

/**
 * Policy-agnostic snapshot envelope v2: intentionally omits policy_hash.
 */
function snapshotMessageV2(snapshot) {
  return Buffer.from(JSON.stringify([
    'zkfw/snapshot/v2',
    String(snapshot.scope),
    String(snapshot.ver),
    String(snapshot.cfg),
    String(snapshot.ts_unix_s),
    Number(snapshot.unprojected_allow_count),
  ]));
}

function signSnapshotV2(privateKey, { scope, ver, cfg, ts_unix_s, unprojected_allow_count = 0 }) {
  const payload = {
    schema: 'zkfw/snapshot/v2',
    scope: String(scope),
    ver: String(ver),
    cfg: String(cfg),
    ts_unix_s: Number(ts_unix_s),
    unprojected_allow_count: Number(unprojected_allow_count),
  };
  const signature = crypto.sign(null, snapshotMessageV2(payload), privateKey);
  return { ...payload, signature };
}

const VALID_PROJECTION_MODES = new Set([
  'strict_fail_closed',
  'authorized_ipv4_tcp_udp_projection',
]);

/**
 * Evaluate continuous compliance status freshness at query/use time (RFC 9334):
 * returns VALID iff nowUnixS - anchor.ts_unix_s <= maxAgeS, else EXPIRED_UNKNOWN
 * (anchor is retained locally for subsequent recovery).
 */
function checkStatusFreshness(anchor, nowUnixS, maxAgeS = 3600) {
  if (!anchor || !Number.isInteger(anchor.ts_unix_s)) {
    return { status: 'UNINITIALIZED', age_s: null, max_age_s: maxAgeS };
  }
  const age = Number(nowUnixS) - Number(anchor.ts_unix_s);
  if (age < 0) return { status: 'CLOCK_SKEW', age_s: age, max_age_s: maxAgeS };
  if (age > maxAgeS) return { status: 'EXPIRED_UNKNOWN', age_s: age, max_age_s: maxAgeS };
  return { status: 'VALID', age_s: age, max_age_s: maxAgeS };
}

function checkEnvelopeV2({
  snapshot,
  publicKey,
  expectedScope,
  expectedPolicy,
  name,
  whitelist,
  mode,
  input,
  anchor,
  nowUnixS,
  maxAgeS = 3600,
  projectionMode = 'strict_fail_closed',
  allowUnprojected = false,
}) {
  if (!VALID_PROJECTION_MODES.has(projectionMode)) {
    throw new Error(`INVALID_PROJECTION_MODE:${projectionMode}`);
  }
  if (whitelist.get(name) !== mode) throw new Error('CIRCUIT_ID_NOT_ALLOWED');
  const sigBuf = Buffer.isBuffer(snapshot.signature)
    ? snapshot.signature
    : Buffer.from(snapshot.signature_b64, 'base64');
  if (!crypto.verify(null, snapshotMessageV2(snapshot), publicKey, sigBuf)) {
    throw new Error('INVALID_CP_SIGNATURE');
  }

  // Fail-Closed domain projection check (blocks silent IPv6 / ICMP / protocol=-1 ALLOW drops
  // unless verifier explicitly pre-registers authorized_ipv4_tcp_udp_projection mode)
  if (!Number.isInteger(snapshot.unprojected_allow_count) || snapshot.unprojected_allow_count < 0) {
    throw new Error('INVALID_UNPROJECTED_ALLOW_COUNT');
  }
  const permitUnprojected = allowUnprojected || projectionMode === 'authorized_ipv4_tcp_udp_projection';
  if (!permitUnprojected && snapshot.unprojected_allow_count !== 0) {
    throw new Error('UNPROJECTED_ALLOW_PRESENT');
  }

  // Freshness & monotonic timestamp check (bounds withholding attacks)
  if (!Number.isInteger(snapshot.ts_unix_s) || snapshot.ts_unix_s <= 0) {
    throw new Error('INVALID_SNAPSHOT_TIMESTAMP');
  }
  if (nowUnixS !== undefined) {
    if (nowUnixS - snapshot.ts_unix_s > maxAgeS) throw new Error('STALE_SNAPSHOT_TIMESTAMP');
    if (snapshot.ts_unix_s > nowUnixS + 60) throw new Error('FUTURE_SNAPSHOT_TIMESTAMP');
  }
  if (anchor && anchor.ts_unix_s !== undefined && snapshot.ts_unix_s < anchor.ts_unix_s) {
    throw new Error('TIMESTAMP_ROLLBACK');
  }

  // Scope, policy (bound via Groth16 input/public signals, NOT Exporter signature!), version, cfg_root
  if (String(input.scope_id) !== String(expectedScope) || String(snapshot.scope) !== String(expectedScope)) {
    throw new Error('SCOPE_MISMATCH');
  }
  if (String(input.policy_hash) !== String(expectedPolicy)) {
    throw new Error('POLICY_MISMATCH');
  }
  const inputVer = String(input.ver ?? input.new_ver);
  const inputCfg = String(input.cfg_root ?? input.new_cfg_root);
  if (inputVer !== String(snapshot.ver) || inputCfg !== String(snapshot.cfg)) {
    throw new Error('SNAPSHOT_MISMATCH');
  }

  // Mode-differentiated predecessor anchor & version progression check
  if (INCREMENTAL_LOCK_MODES.has(mode)) {
    if (!anchor || String(anchor.ver) !== String(input.prev_ver) ||
        String(anchor.cfg) !== String(input.prev_cfg_root) ||
        !anchor.aux || String(anchor.aux) !== String(input.prev_aux_root)) {
      throw new Error('LOCK_ANCHOR_MISMATCH');
    }
    if (BigInt(snapshot.ver) !== BigInt(anchor.ver) + 1n) {
      throw new Error('INCREMENTAL_VERSION_DISCONTINUITY');
    }
  } else if (INCREMENTAL_FREEZE_MODES.has(mode)) {
    if (!anchor || String(anchor.ver) !== String(input.prev_ver) ||
        String(anchor.cfg) !== String(input.prev_cfg_root)) {
      throw new Error('FREEZE_ANCHOR_MISMATCH');
    }
    if (BigInt(snapshot.ver) !== BigInt(anchor.ver) + 1n) {
      throw new Error('INCREMENTAL_VERSION_DISCONTINUITY');
    }
  } else if (FULL_MODES.has(mode)) {
    // Full re-anchoring allows strictly monotonic ver > anchor.ver so the protocol
    // recovers cleanly after rejecting an unsafe intermediate version (preventing deadlock).
    if (anchor && BigInt(snapshot.ver) <= BigInt(anchor.ver)) {
      throw new Error('VERSION_ROLLBACK_OR_REPLAY');
    }
  } else {
    throw new Error(`UNKNOWN_MODE:${mode}`);
  }
}

function checkSignalsV2(mode, signals, input) {
  const expected = C.LAYOUTS[mode].flatMap((f) => input[f]).map(String);
  assert.equal(signals.length, expected.length, `Signal length mismatch for ${mode}`);
  for (let i = 0; i < expected.length; i++) {
    assert.equal(String(signals[i]), expected[i], `Signal[${i}] mismatch for ${mode}`);
  }
}

/**
 * Advance verifier anchor state after checkEnvelopeV2 + checkSignalsV2 + Groth16 verify pass.
 *
 * Hybrid-FL Sound Anchor Rule (Theorem thm:hybrid-fl):
 *   - Checkpoint/Lock + light_freeze  ==> RETAINS anchor.aux (Freeze-Light preserves J(C', S_Lock(C', L), P)!)
 *   - Checkpoint/Lock + cert_freeze   ==> DROPS anchor.aux (downgrades to Pure/Freeze, since Freeze-Cert may cite unlocked DENYs)
 *   - Checkpoint/Lock + light/strong  ==> RETAINS anchor.aux
 *   - Checkpoint/Lock + cert          ==> UPDATES anchor.aux = new_aux_root
 *   - pure_lookup                     ==> SETS Pure/Freeze anchor (no aux)
 *   - ckpt_lookup                     ==> SETS Checkpoint/Lock anchor (aux = aux_root)
 */
function advanceAnchorV2(prevAnchor, mode, snapshot, input) {
  const base = {
    ver: String(snapshot.ver),
    cfg: String(snapshot.cfg),
    ts_unix_s: Number(snapshot.ts_unix_s),
  };
  if (mode === 'pure_lookup' || mode === 'cert_freeze') {
    return base; // Pure/Freeze anchor (drops aux if downgrading from Lock)
  }
  if (mode === 'ckpt_lookup') {
    const auxVal = Array.isArray(input.aux_root) ? input.aux_root[0] : input.aux_root;
    assert(auxVal, 'ckpt_lookup missing aux_root');
    return { ...base, aux: String(auxVal) };
  }
  if (mode === 'cert') {
    assert(input.new_aux_root, 'cert missing new_aux_root');
    return { ...base, aux: String(input.new_aux_root) };
  }
  if (mode === 'light' || mode === 'strong') {
    assert(prevAnchor && prevAnchor.aux, `${mode} requires Lock anchor`);
    return { ...base, aux: String(prevAnchor.aux) };
  }
  if (mode === 'light_freeze') {
    // Hybrid-FL Route 1: if prevAnchor is Checkpoint/Lock, RETAIN prevAnchor.aux!
    if (prevAnchor && prevAnchor.aux) {
      return { ...base, aux: String(prevAnchor.aux) };
    }
    return base;
  }
  throw new Error(`UNKNOWN_MODE:${mode}`);
}

module.exports = {
  MASK_252,
  VALID_PROJECTION_MODES,
  derivePrfSalt252,
  csprngSalt252,
  makeCsprng252,
  buildStateWithPrf,
  statelessRecomputeRoot,
  snapshotMessageV2,
  signSnapshotV2,
  checkStatusFreshness,
  checkEnvelopeV2,
  checkSignalsV2,
  advanceAnchorV2,
};
