'use strict';

// Independent artifact verifier. It does not load or invoke the Batch V runner.
const fs=require('node:fs');
const path=require('node:path');
const { rootsFor, verifyRun, pairedLedger } = require('./paired_evidence.cjs');
const assert=require('node:assert/strict');
const C=require('./m7_adoption_validation/common.cjs');
// Verification host can differ from the measured host.
const provenance=C.read(path.join(C.ROOT,'ARCHIVE_PROVENANCE.json'));
const E=require('./fw_zk_engine.cjs');
const M=require('./fw_m4_measure.cjs');
const proofDir=path.join(C.OUT,'proofs');
const runDir=path.join(C.OUT,'runs');

function sameSet(actual, expected) {
  assert.deepEqual([...actual].sort(),[...expected].sort());
}
async function checkBindings(manifest) {
  assert.deepEqual(await C.hashLock(),manifest.m5);
  for (const [rel,hash] of Object.entries(manifest.source_sha256)) {
    const receipt=provenance.batch_v_sources[rel];
    assert.equal(receipt.original_sha256,hash,rel);
    assert.equal(await C.sha(path.join(C.ROOT,rel)),receipt.archive_sha256,rel);
  }
  const vks={};
  for (const [id,hash] of Object.entries(manifest.verification_keys)) {
    const vkFile=M.artifacts(id).vk;
    assert.equal(await C.sha(vkFile),hash,id);
    vks[id]=C.read(vkFile);
  }
  return vks;
}

async function main() {
  assert(C.read(path.join(C.OUT,'replay_completion.json')).complete);
  const manifest=C.read(path.join(C.OUT,'manifest.json'));
  assert.equal(manifest.schedule.length,27);
  assert.equal(manifest.expected_proofs,900);
  assert.equal(manifest.host.affinity_mask,21760);
  assert.equal(manifest.host.worker_limit,4);
  const vks=await checkBindings(manifest);
  const iv=C.read(path.join(C.CIRCOM,'m6_spectrum','spectrum_replays.json'));
  const seen=new Set(), records=[], rounds=[], sessionPids=new Set();
  sameSet(fs.readdirSync(runDir).filter(s=>s.endsWith('.json')),manifest.schedule.map(s=>s.id+'.json'));
  let lastFinish='0';
  await E.initPoseidon();
  for (const w of C.WORKLOADS) {
    const trace=C.read(path.join(C.ROOT,w.trace));
    assert.equal(trace.steps.length,w.steps);
    const h=E.policyHash(trace.forbidden_boxes.map(E.box9to10)).toString();
    for (const r of [1,2,3]) {
      const items=manifest.schedule.filter(x=>x.workload===w.id && x.round===r);
      assert.deepEqual(items.map(x=>x.architecture),C.order(r));
      assert.deepEqual(items.map(x=>x.position),[1,2,3]);
      assert.equal(new Set(items.map(x=>x.seed)).size,1);
      const roots=rootsFor(trace,w,items[0].seed), runs={};
      for (const plan of items) {
        const run=C.read(path.join(runDir,plan.id+'.json'));
        assert(run.started_utc>=lastFinish && run.finished_utc>=run.started_utc);
        lastFinish=run.finished_utc;
        sessionPids.add(run.probe_pid);
        C.assertRoutes(run,iv.suites[w.batchIV].archs[plan.architecture]);
        await verifyRun({plan,run,w,vks,roots,h,evidenceDir:C.OUT,seen,records});
        runs[plan.architecture]=run;
        console.log('Verified',plan.id,'cumulative',records.length);
      }
      assert.equal(new Set(Object.values(runs).map(item=>item.probe_pid)).size,1,'Round was interrupted between architectures');
      const freeze=runs.delta_freeze, lock=runs.delta_lock;
      if (w.id==='synth_256_high_deny_churn') {
        assert.equal(freeze.counts.pure_lookup,14);
        assert.equal(lock.counts.ckpt_lookup,2);
      }
      rounds.push({workload:w.id,round:r,order:C.order(r),policy_hash:h,roots_identical:true,
        batch_iv_routes_identical:true,freeze_full:freeze.counts.pure_lookup,lock_full:lock.counts.ckpt_lookup,
        ledger:pairedLedger(freeze,lock)});
    }
  }
  assert.equal(records.length,900);assert.equal(seen.size,900);
  sameSet(fs.readdirSync(proofDir).filter(s=>s.endsWith('.json')).map(s=>'proofs/'+s),seen);
  const before=C.read(path.join(C.OUT,'frozen_before.json'));
  const reference=C.read(path.join(C.OUT,'verification.json'));
  assert(reference.complete && reference.frozen_unchanged && reference.m5_hash_lock_intact);
  assert.equal(Object.keys(before.files).length,reference.frozen_inventory_files);
  assert.deepEqual(records,reference.records);
  assert.deepEqual(rounds,reference.rounds);
  assert.equal(sessionPids.size,1);
  console.log(JSON.stringify({complete:true,total_proofs_verified:records.length,
    total_snapshot_signatures_verified:records.length,unreferenced_proof_files:0,
    root_mismatches:0,max_ledger_residual_s:Math.max(...rounds.map(r=>Math.abs(r.ledger.residual_s)))}));
  process.exit(0);
}
main().catch(err=>{
  console.error(err);
  process.exit(1);
});
