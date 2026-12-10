'use strict';
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const os=require('node:os');
const assert=require('node:assert/strict');
const {performance}=require('node:perf_hooks');
require('../project_dependencies.cjs');
const E=require('../fw_zk_engine.cjs'), F=require('../fw_freeze_engine.cjs');
const M=require('../fw_m4_measure.cjs'), P=require('../protocol_v2.cjs');
const R=require('./replacement.cjs');
const common=require('../m7_adoption_validation/common.cjs');
const layout=common.LAYOUTS;
const circ={
  light_freeze:'fw_delta_light_freeze_N128_Q2_k4',replace:'fw_replace1_N128_Q2_k4',
  strong:'fw_delta_light_strong_N128_Q2_k4',cert_freeze:'fw_delta_cert_freeze_N128_Q2_k2_b2',
  cert:'fw_delta_cert_N128_Q2_k2_b2',pure_lookup:'fw_full_pure_lookup_N128_Q2_b2_K28',
  ckpt_lookup:'fw_full_ckpt_lookup_N128_Q2_b2_K28'};
const allowed={freeze:['light_freeze','cert_freeze','pure_lookup'],replacement:['light_freeze','cert_freeze','pure_lookup','replace'],
  lock:['strong','cert','ckpt_lookup']};
const traces={nonoverlap:'../../trace_N128_high_deny_churn.json',overlap:'../m11_overlap/trace_N128_overlap_redundant_deny.json'};
const scopeId=100;
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
function write(f,v) {
  fs.mkdirSync(path.dirname(f),{recursive:true});
  const tmp=f+'.tmp';
  fs.writeFileSync(tmp,JSON.stringify(v,null,2)+'\n');
  fs.renameSync(tmp,f);
}
const digest=v=>crypto.createHash('sha256').update(v).digest('hex');
const paramMode=m=>m==='replace'?'cert_freeze':m;
const pubFields=(mode,input)=>Object.fromEntries(layout[paramMode(mode)].map(k=>[k,input[k]]));
const out=path.resolve(process.env.M12_OUT||'m12-output');
const build=path.resolve(process.env.M12_BUILD||'m12-build');
const old=path.resolve(process.env.ZKFW_BUILD_N128||path.join(__dirname,'../build_n128'));
function files(mode){
  const name=circ[mode],dir=path.join(mode==='replace'?build:old,name);
  return {r1cs:path.join(dir,name+'.r1cs'),vk:path.join(dir,'verification_key.json'),wasm:path.join(dir,name+'_js',name+'.wasm'),zkey:path.join(dir,name+'.zkey')};
}
const arts={};
function load(mode){
  if(!arts[mode]){
    const f=files(mode);
    arts[mode]={name:circ[mode],vk:read(f.vk),wasm:fs.readFileSync(f.wasm),zkey:{type:'mem',data:fs.readFileSync(f.zkey)}};
  }
  return arts[mode];
}
function seed(s){return crypto.createHash('sha256').update('M12 synthetic fixture v1/'+s).digest();}
function makeTrace(work,round){
  const trace=read(path.join(__dirname,traces[work]));
  const policyBoxes10=trace.forbidden_boxes.map(E.box9to10), policy=String(E.policyHash(policyBoxes10));
  const traceSeed=work+'/'+round;
  const privateKey=crypto.createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed('sign/'+traceSeed)]),format:'der',type:'pkcs8'});
  const publicKey=crypto.createPublicKey(privateKey);
  const states=[];
  for(const [v,raw] of [trace.init_rules,...trace.steps.map(s=>s.rules)].entries()){
    const rules=raw.map(E.parseRuleObj), built=P.buildStateWithPrf(7,scopeId,v,rules,seed('cfg/'+traceSeed),states[v-1]);
    const snapshot=P.signSnapshotV2(privateKey,{scope:scopeId,ver:v,cfg:String(built.cfgTree.root),ts_unix_s:1770000000+10*v,unprojected_allow_count:0});
    states.push({...built,rules,ver:v,snapshot,category:v?trace.steps[v-1].category:'initialization'});
  }
  return {states,policy,policyBoxes10,publicKey};
}
function argsFor(ctx,v) {
  const prev=ctx.states[v-1],next=ctx.states[v];
  return {scopeId,d:7,Q:2,kMax:4,prevVer:v-1,newVer:v,policyBoxes10:ctx.policyBoxes10,
    prevRules:prev.rules,newRules:next.rules,prevCfgTree:prev.cfgTree,newCfgTree:next.cfgTree,
    prevCfgSalts:prev.cfgSalts,newCfgSalts:next.cfgSalts};
}
function select(arch,ctx,v,aux,rng){
  const isLock=arch==='lock',s=ctx.states[v];
  const reasons=[];
  let examined=0,citations=[];
  if(v){
    const a=argsFor(ctx,v);
    if(isLock) Object.assign(a,{prevAuxTree:aux.tree,prevAuxSalts:aux.salts,prevLocks:aux.locks,rng});
    const light=isLock?E.buildLightCircuitInput({...a,allowInheritance:true}):F.buildLightFreezeCircuitInput(a);
    if(light.ok) return {mode:isLock?'strong':'light_freeze',built:light,reasons};
    reasons.push(light.reason);
    if(light.reason==='REQUIRES_CERT_RISKY_ALLOW'){
      const ca={...a,kMax:2,b:2,maxAuxUpds:8,strategy:'lock_reuse_first'};
      const cert=isLock?E.buildCertCircuitInput(ca):F.buildCertFreezeCircuitInput(ca);
      if(cert.ok) return {mode:isLock?'cert':'cert_freeze',built:cert,reasons};
      reasons.push(cert.reason);
    }
    if(arch==='replacement'){
      const replacement=R.replace(a);
      examined=replacement.examined??0; citations=replacement.citations??[];
      if(replacement.ok) return {mode:'replace',built:replacement,reasons,examined,citations};
      reasons.push(replacement.reason);
    }
  }
  const mode=isLock?'ckpt_lookup':'pure_lookup';
  const built=E.buildFullCircuitInput({d:7,Q:2,b:2,K_cov:28,scopeId,ver:v,policyBoxes10:ctx.policyBoxes10,
    rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng,backend:mode});
  assert.ok(built.ok,built.reason);
  return {mode,built,reasons,citations,examined};
}
function nextAux(mode,built,aux){
  if(mode==='ckpt_lookup') return {locks:built.locks,tree:built.auxTree,salts:built.auxSalts};
  if(mode==='cert') return {locks:built.newLocks,tree:built.newAuxTree,salts:built.newAuxSalts};
  return aux;
}
function check(arch,mode,name,ctx,snapshot,input,anchor){
  assert.ok(allowed[arch].includes(mode) && name===circ[mode],'UNREGISTERED_CIRCUIT');
  if(mode==='replace') assert.ok(anchor && !anchor.aux,'PURE_ANCHOR_REQUIRED');
  const family=paramMode(mode);
  P.checkEnvelopeV2({snapshot,publicKey:ctx.publicKey,expectedScope:scopeId,expectedPolicy:ctx.policy,
    whitelist:new Map([[name,family]]),name,mode:family,input,anchor,nowUnixS:snapshot.ts_unix_s+2,projectionMode:'strict_fail_closed'});
}
async function measure(arch,selection,ctx,s,anchor){
  const {mode,built}=selection, {input}=built;
  const art=load(mode);
  const start=performance.now();
  check(arch,mode,art.name,ctx,s.snapshot,input,anchor);
  const envelope_ms=performance.now()-start;
  const stages=await M.proveAndVerify(art,input,{retain:true,inspect:sig=>P.checkSignalsV2(paramMode(mode),sig,input)});
  const {proof_evidence,...timings}=stages;
  const next=P.advanceAnchorV2(anchor,paramMode(mode),s.snapshot,input);
  const {signature,...snap}=s.snapshot;
  return {timings:{envelope_ms,...timings},next,evidence:{mode,circuit:art.name,snapshot:{...snap,signature_b64:signature.toString('base64')},
    public_input:pubFields(mode,input),...proof_evidence,prior_anchor:anchor,next_anchor:next}};
}
function configure(){
  const host=common.host();
  return {...host,system_logical_processors:host.logical_cpus,total_mem_GiB:os.totalmem()/2**30};
}
module.exports={E,F,M,P,R,crypto,path,fs,assert,performance,configure,common,read,write,out,build,files,digest,load,circ,
  traces,scopeId,layout,paramMode,pubFields,argsFor,makeTrace,select,nextAux,check,measure};
