'use strict';

/**
 * Standalone portable independent cryptographic verifier for the N=128
 * compact-capacity sensitivity batch (circom/m8_n128_sensitivity, 297 proofs).
 *
 * Re-verifies every stored Groth16 proof against its VK, every Ed25519 snapshot
 * signature against its recorded exporter public key, public signal layout bindings,
 * anchor continuity, exact 0 unreferenced proof files, and Equation (6) ledger residuals.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');

const CIRCOM = __dirname;
const ROOT = path.dirname(CIRCOM);
const OUT = path.join(CIRCOM, 'm8_n128_sensitivity');
const deps = process.env.ZKFW_NODE_MODULES || path.resolve(CIRCOM, '../node_modules');
const snarkjs = require(path.join(deps, 'snarkjs'));

const LAYOUTS = {
  pure_lookup: ['scope_id', 'ver', 'cfg_root', 'policy_hash'],
  ckpt_lookup: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  strong: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  cert: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'new_aux_root', 'policy_hash'],
  light_freeze: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'new_cfg_root', 'policy_hash'],
  cert_freeze: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'new_cfg_root', 'policy_hash'],
};

function read(p) { return JSON.parse(fs.readFileSync(p, 'utf8')); }
function msg(snapshot) {
  return Buffer.from(JSON.stringify(['zkfw-m7/snapshot/v1',
    snapshot.scope, snapshot.ver, snapshot.cfg, snapshot.policy]), 'utf8');
}
function classify(mode) {
  assert(LAYOUTS[mode], mode);
  return mode.endsWith('lookup') ? 'F' : mode.startsWith('cert') ? 'C' : 'L';
}

async function main() {
  const manifest = read(path.join(OUT, 'manifest.json'));
  const summary = read(path.join(OUT, 'm8_summary.json'));
  assert.equal(manifest.expected_proofs, 297);
  assert.equal(manifest.host.affinity_mask, 21760);
  assert.equal(manifest.host.worker_limit, 4);

  const vks = new Map();
  for (const [key, cname] of Object.entries(manifest.circuits)) {
    const vkPath = path.join(OUT, 'vks', `${cname}.verification_key.json`);
    const raw = fs.readFileSync(vkPath);
    const sha = crypto.createHash('sha256').update(raw).digest('hex');
    assert.equal(sha, manifest.verification_keys[cname], `VK digest mismatch for ${cname}`);
    vks.set(cname, JSON.parse(raw));
  }

  const expectedProofFiles = new Set();
  let proofsVerified = 0;
  let sigsVerified = 0;
  let rootMismatches = 0;
  const rounds = [];

  for (const round of [1, 2, 3]) {
    const archRuns = {};
    for (const arch of ['pure_full', 'delta_freeze', 'delta_lock']) {
      const runId = `synth_128_high_deny_churn_r${round}_${arch}`;
      const run = read(path.join(OUT, 'runs', `${runId}.json`));
      assert(run.complete && run.round === round && run.architecture === arch);
      assert.equal(run.rows.length, 32);
      archRuns[arch] = run;

      let prevAnchor = null;
      for (const [idx, row] of [run.bootstrap, ...run.rows].entries()) {
        const pfRel = row.proof_evidence_file;
        assert(pfRel, `Missing proof file in ${runId}[${idx}]`);
        expectedProofFiles.add(path.basename(pfRel));
        const ev = read(path.join(OUT, pfRel));
        assert.equal(ev.circuit, row.circuit);
        assert.equal(ev.mode, row.mode);

        // Verify Ed25519 snapshot signature against exporter public key
        const pubKey = crypto.createPublicKey(ev.snapshot_public_key_pem);
        const sigOk = crypto.verify(null, msg(ev.snapshot), pubKey, Buffer.from(ev.snapshot.signature, 'base64'));
        assert(sigOk, `Invalid Ed25519 signature in ${pfRel}`);
        sigsVerified++;

        // Verify Groth16 proof against VK
        const vk = vks.get(ev.circuit);
        assert(vk, `Unknown circuit ${ev.circuit}`);
        const zkOk = await snarkjs.groth16.verify(vk, ev.publicSignals, ev.proof);
        assert(zkOk, `Invalid Groth16 proof in ${pfRel}`);
        proofsVerified++;

        // Check public signal bindings & anchor continuity
        const layout = LAYOUTS[ev.mode];
        assert.equal(ev.publicSignals.length, layout.length);
        const sigMap = Object.fromEntries(layout.map((k, i) => [k, String(ev.publicSignals[i])]));
        assert.equal(sigMap.scope_id, ev.snapshot.scope);
        assert.equal(sigMap.policy_hash, ev.snapshot.policy);
        const curVer = sigMap.ver ?? sigMap.new_ver;
        const curCfg = sigMap.cfg_root ?? sigMap.new_cfg_root;
        assert.equal(curVer, ev.snapshot.ver);
        assert.equal(curCfg, ev.snapshot.cfg);
        if (curCfg !== run.cfg_root_chain[idx]) rootMismatches++;

        if (idx > 0) {
          assert.equal(BigInt(curVer), BigInt(prevAnchor.ver) + 1n);
          if (ev.mode === 'strong' || ev.mode === 'cert') {
            assert.equal(sigMap.prev_ver, prevAnchor.ver);
            assert.equal(sigMap.prev_cfg_root, prevAnchor.cfg);
            assert(prevAnchor.aux && sigMap.prev_aux_root === prevAnchor.aux);
          } else if (ev.mode === 'light_freeze' || ev.mode === 'cert_freeze') {
            assert.equal(sigMap.prev_ver, prevAnchor.ver);
            assert.equal(sigMap.prev_cfg_root, prevAnchor.cfg);
          }
        }
        prevAnchor = {
          ver: curVer,
          cfg: curCfg,
          aux: ev.mode === 'ckpt_lookup' ? sigMap.aux_root
            : ev.mode === 'cert' ? sigMap.new_aux_root
            : ev.mode === 'strong' ? prevAnchor.aux
            : undefined,
        };
      }
    }

    // Check identical cfg_root_chain across all 3 architectures in this round
    const roots = archRuns.pure_full.cfg_root_chain;
    assert.deepEqual(archRuns.delta_freeze.cfg_root_chain, roots);
    assert.deepEqual(archRuns.delta_lock.cfg_root_chain, roots);

    // Check exact Equation (6) residual
    const af = archRuns.delta_freeze, al = archRuns.delta_lock;
    let sumB = 0;
    for (let i = 0; i < 32; i++) {
      classify(af.rows[i].mode);
      classify(al.rows[i].mode);
      sumB += (al.rows[i].total_ms - af.rows[i].total_ms) / 1000;
    }
    const bootD = (al.bootstrap.total_ms - af.bootstrap.total_ms) / 1000;
    const obsD = (al.update_total_with_bootstrap_ms - af.update_total_with_bootstrap_ms) / 1000;
    const res = obsD - (bootD + sumB);
    assert(Math.abs(res) < 1e-9);
    rounds.push({ round, residual_s: res });
  }

  const diskProofFiles = fs.readdirSync(path.join(OUT, 'proofs')).filter(f => f.endsWith('.json'));
  const unreferenced = diskProofFiles.filter(f => !expectedProofFiles.has(f)).length;
  assert.equal(unreferenced, 0, `Found ${unreferenced} unreferenced proof files`);
  assert.equal(proofsVerified, 297);
  assert.equal(sigsVerified, 297);
  assert.equal(rootMismatches, 0);

  const report = {
    complete: true,
    total_proofs_verified: proofsVerified,
    total_snapshot_signatures_verified: sigsVerified,
    unreferenced_proof_files: unreferenced,
    root_mismatches: rootMismatches,
    max_ledger_residual_s: Math.max(...rounds.map(r => Math.abs(r.residual_s))),
    verified_utc: new Date().toISOString(),
  };
  if (fs.existsSync(path.join(CIRCOM, 'build_n128'))) {
    fs.writeFileSync(path.join(OUT, 'verification.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  console.log(JSON.stringify(report));
  process.exit(0);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
