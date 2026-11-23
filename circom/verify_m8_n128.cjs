'use strict';

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { rootsFor, verifyRun, pairedLedger } = require('./paired_evidence.cjs');
const C = require('./m7_adoption_validation/common.cjs');
const E = require('./fw_zk_engine.cjs');

const OUT = path.join(__dirname, 'm8_n128_sensitivity');
const workload = { id: 'synth_128_high_deny_churn', d: 7, K_cov: 28, steps: 32 };

async function main() {
  const manifest = C.read(path.join(OUT, 'manifest.json'));
  const summary = C.read(path.join(OUT, 'm8_summary.json'));
  const traceFile = path.join(C.ROOT, 'trace_N128_high_deny_churn.json');
  const trace = C.read(traceFile);
  assert.equal(await C.sha(traceFile), manifest.trace_sha256);
  assert.equal(manifest.N_tier, 128);
  assert.equal(trace.N_tier, manifest.N_tier);
  assert.equal(trace.steps.length, workload.steps);
  assert.equal(manifest.expected_proofs, 297);
  assert.equal(manifest.host.affinity_mask, 21760);
  assert.equal(manifest.host.worker_limit, 4);
  const circuits = C.circuits(workload);
  assert.deepEqual(manifest.circuits, circuits);
  const vks = {};
  for (const name of Object.values(circuits)) {
    const file = path.join(OUT, 'vks', name + '.verification_key.json');
    assert.equal(await C.sha(file), manifest.verification_keys[name], name);
    vks[name] = C.read(file);
  }

  await E.initPoseidon();
  const policyHash = E.policyHash(trace.forbidden_boxes.map(E.box9to10)).toString();
  const seen = new Set();
  const records = [];
  const runFiles = [];
  const residuals = [];
  for (const round of [1, 2, 3]) {
    const seed = 720000 + round * 10;
    const roots = rootsFor(trace, workload, seed);
    const runs = {};
    const recorded = summary.rounds[round - 1];
    assert.equal(recorded.round, round);
    assert.deepEqual(recorded.order, C.order(round));
    for (const [index, architecture] of C.order(round).entries()) {
      const id = workload.id + '_r' + round + '_' + architecture;
      const plan = { id, workload: workload.id, architecture, round, seed, position: index + 1 };
      const run = C.read(path.join(OUT, 'runs', id + '.json'));
      await verifyRun({ plan, run, w: workload, vks, roots, h: policyHash, evidenceDir: OUT, seen, records });
      assert.deepEqual(run.counts, recorded.routes[architecture]);
      assert(Math.abs(run.update_total_ms / 1000 - recorded.update_s[architecture]) < 1e-9);
      assert(Math.abs(run.update_total_with_bootstrap_ms / 1000 - recorded.inclusive_s[architecture]) < 1e-9);
      runs[architecture] = run;
      runFiles.push(id + '.json');
    }
    const ledger = pairedLedger(runs.delta_freeze, runs.delta_lock);
    assert.equal(runs.delta_freeze.counts.pure_lookup, 14);
    assert.equal(runs.delta_lock.counts.ckpt_lookup, 2);
    assert.deepEqual(Object.keys(ledger.groups).sort(), Object.keys(recorded.buckets).sort());
    for (const [route, group] of Object.entries(ledger.groups)) {
      assert.equal(group.steps, recorded.buckets[route].n);
      assert(Math.abs(group.delta_s - recorded.buckets[route].sum_delta_s) < 1e-9);
    }
    residuals.push(Math.abs(ledger.residual_s));
  }
  assert.deepEqual(fs.readdirSync(path.join(OUT, 'runs')).sort(), runFiles.sort());
  const diskFiles = fs.readdirSync(path.join(OUT, 'proofs')).map(name => 'proofs/' + name);
  assert.deepEqual(diskFiles.sort(), [...seen].sort());
  assert.equal(records.length, manifest.expected_proofs);
  console.log(JSON.stringify({
    complete: true,
    total_proofs_verified: records.length,
    total_snapshot_signatures_verified: records.length,
    unreferenced_proof_files: 0,
    root_mismatches: 0,
    max_ledger_residual_s: Math.max(...residuals),
    verified_utc: new Date().toISOString(),
  }));
}

main().then(() => process.exit(0)).catch(err => {
  console.error(err);
  process.exit(1);
});
