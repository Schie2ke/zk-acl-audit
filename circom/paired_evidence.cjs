'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const C = require('./m7_adoption_validation/common.cjs');
// The historical engines also support an external dependency installation.
process.env.ZKFW_NODE_MODULES ||= path.resolve(__dirname, '../node_modules');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');

const ALLOWED_MODES = {
  pure_full: ['pure_lookup'],
  delta_freeze: ['pure_lookup', 'light_freeze', 'cert_freeze'],
  delta_lock: ['ckpt_lookup', 'strong', 'cert'],
};

function timing(row) {
  assert.equal(row.actual_workers,4);
  assert(Number.isFinite(row.total_ms));
  assert(Math.abs(C.sumParts(row)-row.total_ms)<1e-6);
  return row.total_ms;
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

async function verifyRun({plan,run,w,vks,roots,h,evidenceDir,seen,records}) {
  for (const [key,value] of Object.entries(plan)) assert.deepEqual(run[key],value,key);
  assert(run.complete && run.affinity_mask===21760 && run.scope_id==='100');
  assert.equal(run.policy_hash,h);
  assert.deepEqual(run.cfg_root_chain,roots);
  assert.equal(run.initial_cfg_root,roots[0]);
  assert.equal(run.rows.length,w.steps);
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
    assert(ALLOWED_MODES[run.architecture].includes(row.mode), row.mode);
    assert.equal(row.circuit,C.circuitFor(currentCircuits,row.mode));
    assert.equal(row.new_cfg_root,roots[i]);
    const stem=plan.workload+'_r'+plan.round+'_'+plan.architecture;
    const rel='proofs/'+stem+(i===0?'_boot':'_s'+String(i).padStart(2,'0'))+'.json';
    assert.equal(row.proof_evidence_file,rel);
    assert(!seen.has(rel),rel);seen.add(rel);
    const p=C.read(path.join(evidenceDir,rel));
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

module.exports = { rootsFor, verifyRun, pairedLedger };
