'use strict';
const fs=require('fs'),path=require('path'),assert=require('assert/strict'),crypto=require('crypto');
process.chdir(__dirname);
const src=process.env.ZKFW_SOURCE, E=require(path.join(src,'fw_zk_engine.cjs')), F=require(path.join(src,'fw_freeze_engine.cjs')),P=require(path.join(src,'protocol_v2.cjs'));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8')), save=(f,x)=>fs.writeFileSync(f,JSON.stringify(x)+'\n');
const {policyBoxes10}=read('seed/base.json');
const rates=[0,1,2,5,10,20];
const names={pure:'pure_lookup',ckpt:'ckpt_lookup',freeze:'light_freeze',lock:'strong'};
const hash=x=>crypto.createHash("sha256").update(x).digest();
const now=()=>performance.now();
const key=crypto.createPrivateKey({format:'der',type:'pkcs8',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),hash('public test signer only: ACL matched / 20261212')])});
const tester=crypto.createPublicKey(key).export({type:'spki',format:'pem'});
// Use a public test fixture. The deterministic signing key and salts must not be deployed.
function time3(fn){
 const raw=[];let r;
 for(let i=0;i<3;i++){const s=now();r=fn();raw.push(now()-s)}
 return {r,raw,ms:raw.slice().sort((a,b)=>a-b)[1]};
}
async function build(N){
 const dir='inputs/'+N;fs.mkdirSync(dir,{recursive:true});
 const d=Math.log2(N),scopeId=401000+N,seed=hash('lab salt-'+N);
 const start=read('seed/'+N+'.json');
 const args={d,Q:2,kMax:4,K_cov:28,b:2,scopeId,policyBoxes10,allowInheritance:true};
 const targets=[6,32,33,34,8,35,36,37,18,38,39,40,20,41,42,43,30,44,45,46];
 const cfg={N,scopeId,policyBoxes10,policy:String(E.policyHash(policyBoxes10)),active:start.filter(r=>r.action!=='DUMMY').length,
            targets,rates,publicKey:tester,names,events:[],traces:{},d,b:2,K_cov:28,Q:2,kMax:4};
 assert.equal(cfg.active,N*7/16);
 function state(prev,rules,ver){
  const obj=P.buildStateWithPrf(d,scopeId,ver,rules,seed,prev);
  const shot=P.signSnapshotV2(key,{scope:scopeId,ver,cfg:obj.cfgTree.root,ts_unix_s:1797000000+ver*5});
  shot.signature_b64=shot.signature.toString('base64');delete shot.signature;
  return {rules,...obj,ver,snapshot:shot};
 }
 const initial=state(null,start,0);
 function full(s,type){
  const r=E.buildFullCircuitInput({...args,ver:s.ver,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(71000+N),backend:names[type]});
  assert(r.ok,r.reason);assert.equal(r.riskyCount,16);return r;
 }
 const ck=full(initial,'ckpt'),aux=String(ck.auxTree.root);
 cfg.aux=aux;cfg.locks=ck.locks;cfg.lockCount=ck.locks.reduce((x,y)=>x+y,0);
 assert.equal(cfg.lockCount,27);
 const hits=(r,b)=>!E.boxIsEmpty(E.boxIntersect(r.box10,b));
 for(const j of targets){
  assert.equal(start[j].action,'DENY');assert.equal(start[j].box10[4],0);assert.equal(ck.locks[j],0);
  assert(policyBoxes10.some(q=>hits(start[j],q)));
 }
 function add(id,prev,s,slot,kind){
  const event={id,kind,ver:s.ver,snapshot:s.snapshot,slot,prev:prev?.snapshot.cfg||null,
    edit:slot===null?null:s.rules[slot],routes:{},digests:{}};
  if(prev)assert.deepEqual(E.changedSlots(prev.rules,s.rules),[slot]);
  const a=prev?{...args,prevVer:prev.ver,newVer:s.ver,prevRules:prev.rules,prevCfgTree:prev.cfgTree,prevCfgSalts:prev.cfgSalts,
       prevLocks:ck.locks,prevAuxTree:ck.auxTree,prevAuxSalts:ck.auxSalts,newRules:s.rules,newCfgTree:s.cfgTree,newCfgSalts:s.cfgSalts}:null;
  function route(method){
   if(!prev){let type=method==='Freeze'?'pure':'ckpt';return {type,result:full(s,type),reason:''}}
   let reason='';
   if(method!=='Lock'){
     const r=F.buildLightFreezeCircuitInput(a);
     if(r.ok)return {type:'freeze',result:r,reason};
     assert.equal(r.reason,'RISKY_DENY_NARROW');reason=r.reason;
     if(method==='Freeze')return {type:'pure',result:full(s,'pure'),reason};
   }
   const r=E.buildLightCircuitInput(a);assert(r.ok,r.reason);
   return {type:'lock',result:r,reason};
  }
  const methods=['Freeze','Lock','Hybrid'];if(s.ver%2)methods.reverse();
  for(const method of methods){
   const {r:{type,result,reason},raw,ms}=time3(()=>route(method));
   const b=JSON.stringify(result.input)+'\n',digest=hash(b).toString('hex');
   if(type in event.digests){assert.equal(event.digests[type],digest)}
   else {fs.writeFileSync(dir+'/'+type+'_'+id+'.json',b);event.digests[type]=digest}
   event.routes[method]={type,reason,prep_ms:ms,three:raw};
  }
  if(prev){
   assert.equal(event.routes.Freeze.type,kind==='weaken'?'pure':'freeze');
   assert.equal(event.routes.Lock.type,'lock');
   assert.equal(event.routes.Hybrid.type,kind==='weaken'?'lock':'freeze');
  }
  cfg.events.push(event);return s;
 }
 add('init',null,initial,null,'init');
 function modify(prev,j,box10,kind,suffix){
   const rules=prev.rules.slice();rules[j]={...rules[j],box10};
   const s=state(prev,rules,prev.ver+1);
   return add('v'+String(s.ver).padStart(3,'0')+suffix,prev,s,j,kind);
 }
 let cur=initial;
 for(let block=0;block<20;block++){
   for(let i=0;i<3;i++){
     let j=64+(block*3+i)%16,box=cur.rules[j].box10.slice();
     box[6]++;assert(box[6]<3300);
     cur=modify(cur,j,box,'tighten','');
   }
   const j=targets[block],bb=cur.rules[j].box10.slice();
   const a=bb.slice(),b=bb.slice(),c=bb.slice();
   a[7]+=1;b[4]=1024;c[7]+=2;
   const base=modify(cur,j,a,'extend','A'),risk=modify(cur,j,b,'weaken','B');
   const x=modify(base,j,c,'join','A'),y=modify(risk,j,c,'join','B');
   assert.deepEqual(x.snapshot,y.snapshot);assert.deepEqual(x.rules,y.rules);assert.deepEqual(x.cfgSalts,y.cfgSalts);
   cur=x;
 }
 for(const rate of rates){
   const selected=Array.from({length:rate},(_,i)=>Math.floor((i+0.5)*20/rate));
   const ids=cfg.events.filter(e=>e.ver===0||!/[AB]$/.test(e.id)||e.id.endsWith(selected.includes(Math.floor((e.ver-1)/5))?'B':'A'));
   assert.equal(ids.length,101);assert.equal(ids.filter(e=>e.kind==='weaken').length,rate);
   for(let i=1;i<=100;i++){assert.equal(ids[i].ver,i);assert.equal(ids[i-1].snapshot.cfg,ids[i].prev)}
   cfg.traces[rate]=ids.map(e=>e.id);
 }
 assert.equal(cfg.events.length,141);
 save(dir+'/manifest.json',cfg);
 console.log(N, cfg.active, cfg.lockCount, 'signed edges',cfg.events.length,'distinct proofs',cfg.events.reduce((x,e)=>x+Object.keys(e.digests).length,0));
}
async function main(){
 await E.initPoseidon();
 for(const N of (process.argv.length>2?process.argv.slice(2).map(Number):[256,512,1024,2048]))await build(N);
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
