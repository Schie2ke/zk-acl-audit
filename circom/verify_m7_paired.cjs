'use strict';

// Independent artifact verifier. It does not load or invoke the Batch V runner.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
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
function timing(row) {
  assert.equal(row.actual_workers,4);
  assert(Number.isFinite(row.total_ms));
  assert(Math.abs(C.sumParts(row)-row.total_ms)<1e-6);
  return row.total_ms;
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

function rootsFor(trace,w,seed) {
  const rng=E.makeRng(seed);
  let rules=trace.init_rules.map(E.parseRuleObj);
  let {cfgTree,cfgSalts}=E.buildStateFromRules(w.d,rules,rng);
  const roots=[cfgTree.root.toString()];
  for (const step of trace.steps) {
    const next=step.rules.map(E.parseRuleObj);
    ({cfgTree,cfgSalts}=E.buildStateFromRules(w.d,next,rng,cfgTree,cfgSalts,rules));
    roots.push(cfgTree.root.toString());
    rules=next;
  }
  return roots;
}

async function verifyRun({plan,run,w,vks,roots,h,previousBatch,seen,records}) {
  for (const [key,value] of Object.entries(plan)) assert.deepEqual(run[key],value,key);
  assert(run.complete && run.affinity_mask===21760 && run.scope_id==='100');
  assert.equal(run.policy_hash,h);
  assert.deepEqual(run.cfg_root_chain,roots);
  assert.equal(run.initial_cfg_root,roots[0]);
  assert.equal(run.rows.length,w.steps);
  C.assertRoutes(run,previousBatch);
  const counts={};
  let anchor=null, pem=null, pub=null, update=0;
  const currentCircuits=C.circuits(w);
  for (const [i,row] of [run.bootstrap,...run.rows].entries()) {
    const mt=timing(row);
    if (i===0) {
      const expected=run.architecture==='delta_lock'?'ckpt_lookup':'pure_lookup';
      assert.equal(row.mode,expected);
    } else {
      assert.equal(row.step,i);
      update+=mt;
      counts[row.mode]=(counts[row.mode]??0)+1;
    }
    assert.equal(row.circuit,C.circuitFor(currentCircuits,row.mode));
    assert.equal(row.new_cfg_root,roots[i]);
    const stem=plan.workload+'_r'+plan.round+'_'+plan.architecture;
    const rel='proofs/'+stem+(i===0?'_boot':'_s'+String(i).padStart(2,'0'))+'.json';
    assert.equal(row.proof_evidence_file,rel);
    assert(!seen.has(rel),rel);seen.add(rel);
    const p=C.read(path.join(C.OUT,rel));
    assert.equal(p.tag,path.basename(rel,'.json'));
    assert.equal(p.scope_id,'100');
    assert.equal(p.mode,row.mode);
    assert.equal(p.circuit,row.circuit);
    const list=C.LAYOUTS[p.mode];
    assert.equal(p.publicSignals.length,list.length);
    assert(p.publicSignals.every(s=>typeof s==='string' && /^\d+$/.test(s)));
    const s=Object.fromEntries(list.map((key,j)=>[key,p.publicSignals[j]]));
    assert.equal(s.scope_id,'100');
    assert.equal(s.policy_hash,h);
    assert.equal(s.ver??s.new_ver,String(i));
    assert.equal(s.cfg_root??s.new_cfg_root,roots[i]);
    assert.deepEqual(p.anchor,anchor);
    if (s.prev_ver!==undefined) {
      assert(anchor && s.prev_ver===anchor.ver && s.prev_cfg_root===anchor.cfg);
      if (p.mode==='strong' || p.mode==='cert') assert(anchor.aux && s.prev_aux_root===anchor.aux);
    }
    const {snapshot}=p;
    assert.equal(snapshot.scope,'100'); assert.equal(snapshot.ver,String(i));
    assert.equal(snapshot.cfg,roots[i]); assert.equal(snapshot.policy,h);
    if (i===0) {
      pem=p.snapshot_public_key_pem; pub=crypto.createPublicKey(pem);
      assert.equal(pub.asymmetricKeyType,'ed25519');
    } else assert.equal(p.snapshot_public_key_pem,pem);
    const signature=Buffer.from(snapshot.signature,'base64');
    assert.equal(signature.length,64);
    assert(crypto.verify(null,C.msg(snapshot),pub,signature),rel);
    assert(await M.snarkjs.groth16.verify(vks[p.circuit],p.publicSignals,p.proof),rel);
    const nextAux=p.mode==='ckpt_lookup'?s.aux_root:p.mode==='cert'?s.new_aux_root:p.mode==='strong'?anchor.aux:undefined;
    anchor={ver:String(i),cfg:roots[i],...(nextAux===undefined?{}:{aux:nextAux})};
    records.push({run:plan.id,version:i,file:rel,proof_verified:true,signed_snapshot_verified:true,circuit:p.circuit,mode:p.mode});
  }
  assert.deepEqual(run.counts,counts);
  assert(Math.abs(update-run.update_total_ms)<1e-6);
  assert(Math.abs(run.bootstrap.total_ms+update-run.update_total_with_bootstrap_ms)<1e-6);
}
function pairedLedger(freeze,lock) {
  const groups={};
  for (const [i,row] of freeze.rows.entries()) {
    const other=lock.rows[i];
    const key=C.classify(row.mode)+C.classify(other.mode);
    groups[key]??={steps:0,delta_s:0};
    groups[key].steps++;
    groups[key].delta_s+=(other.total_ms-row.total_ms)/1000;
  }
  const bootstrap_s=(lock.bootstrap.total_ms-freeze.bootstrap.total_ms)/1000;
  const actual_s=(lock.update_total_with_bootstrap_ms-freeze.update_total_with_bootstrap_ms)/1000;
  const accounted_s=Object.values(groups).reduce((sum,g)=>sum+g.delta_s,bootstrap_s);
  const residual_s=actual_s-accounted_s;
  assert(Math.abs(residual_s)<1e-6);
  return {groups,bootstrap_s,actual_s,accounted_s,residual_s};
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
        await verifyRun({plan,run,w,vks,roots,h,previousBatch:iv.suites[w.batchIV].archs[plan.architecture],seen,records});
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
