'use strict';
require('./threads.cjs');
const path=require('path'),fs=require('fs'),crypto=require('crypto'),assert=require('assert/strict');
const src=process.env.ZKFW_SOURCE;
const load=f=>require(path.join(src,f+'.cjs'));
const E=load('fw_zk_engine'),F=load('fw_freeze_engine'),P=load('protocol_v2'),R=load('m12_replacement/replacement');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8')), hash=v=>crypto.createHash('sha256').update(v).digest();
const data=read('data/cases.json'),boxes=data.policy.map(E.box9to10);
const key=crypto.createPrivateKey({format:'der',type:'pkcs8',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hash('MoJ 32 local experiments ONLY signed test material')])});
const pub=crypto.createPublicKey(key);
const modes={pure:'pure_lookup',ckpt:'ckpt_lookup',lock:'strong',freeze:'light_freeze',replace:'light_freeze'};
const whitelist=new Map(Object.entries(modes)); // REPLACE has separate key and same 6 public fields, only pure anchors.
const layouts=load('m7_adoption_validation/common').LAYOUTS;
function config(c){
 const scopeId=810000+c.id;
 return {d:5,Q:4,kMax:4,b:0,K_cov:8,scopeId,policyBoxes10:boxes,policy:String(E.policyHash(boxes)),seed:hash('Lab test scope salt'+scopeId),allowInheritance:true};
}
function decode(b){
 const x=JSON.parse(b);assert(x.length<=32);
 const a=x.map(E.parseRuleObj);
 while(a.length<32)a.push(E.parseRuleObj({action:'DUMMY'}));
 return a;
}
function commit(a,rules,ver,prev){
 const o=P.buildStateWithPrf(5,a.scopeId,ver,rules,a.seed,prev);
 return {rules,ver,...o};
}
function sign(a,s){
 const n=s.rules.filter(x=>x.action==='ALLOW'&&x.box10[8]===1&&x.box10[9]===1).length;
 const sh=P.signSnapshotV2(key,{scope:a.scopeId,ver:s.ver,cfg:s.cfgTree.root,ts_unix_s:Math.floor(Date.now()/1000),unprojected_allow_count:n});
 sh.signature_b64=sh.signature.toString('base64');delete sh.signature;return sh;
}
function route(a,method,prev,s,aux,force=false){
 const locked=['Lock','Hybrid-FL'].includes(method);
 function full(){
  const type=locked?'ckpt':'pure';
  const r=E.buildFullCircuitInput({...a,ver:s.ver,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(32109+a.scopeId+s.ver),backend:modes[type]});
  assert(r.ok,r.reason); return {type,r,aux:locked?r:null};
 }
 if(!prev||force)return full();
 const opts={...a,prevVer:prev.ver,newVer:s.ver,prevRules:prev.rules,prevCfgTree:prev.cfgTree,prevCfgSalts:prev.cfgSalts,prevLocks:aux?.locks,prevAuxTree:aux?.auxTree,prevAuxSalts:aux?.auxSalts,newRules:s.rules,newCfgTree:s.cfgTree,newCfgSalts:s.cfgSalts};
 if(method!=='Lock'){
  const r=F.buildLightFreezeCircuitInput(opts);if(r.ok)return {type:'freeze',r,aux};
  assert(['RISKY_DENY_ACTION','RISKY_DENY_NARROW'].includes(r.reason),r.reason);
  if(method==='Freeze-Replace'){
   const z=R.replace(opts);
   if(z.ok)return {type:'replace',r:z,aux:null};
   assert.equal(z.reason,'NO_EARLIER_SINGLE_LEAF');
  }
  if(!locked)return full();
 }
 const r=E.buildLightCircuitInput(opts);assert(r.ok,r.reason);return {type:'lock',r,aux};
}
function fields(type,arr){
 const l=layouts[modes[type]];assert(l&&l.length===arr.length);
 return Object.fromEntries(l.map((f,j)=>[f,arr[j]]));
}
async function verify(a,anchor,b,vks,clock){
 const {snapshot,type,proof,publicSignals}=b,mode=modes[type],x=fields(type,publicSignals);
 if(type==='replace')assert(anchor&&!anchor.aux);
 P.checkEnvelopeV2({snapshot,publicKey:pub,expectedScope:a.scopeId,expectedPolicy:a.policy,name:type,whitelist,mode,input:x,anchor,nowUnixS:clock,projectionMode:'authorized_ipv4_tcp_udp_projection'});
 const v=await snark.groth16.verify(vks[type],publicSignals,proof);assert(v);
 return P.advanceAnchorV2(anchor,mode,snapshot,x);
}
module.exports={pub,fs,path,assert,read,hash,E,P,snark,data,modes,config,decode,commit,sign,route,verify,fields};
