// Stateful envelope replay and signal linkage. Call the independent Go verifier for the proof files first.
// Optional --verify runs the snarkjs cryptographic checks again in this process, outside all timers.
'use strict';
require('./threads.cjs');const path=require('path'),assert=require('assert/strict'),crypto=require('crypto'),fs=require('fs');
process.chdir(__dirname);
const P=require(path.join(process.env.ZKFW_SOURCE,'protocol_v2.cjs'));
const checkZK=process.argv.includes('--verify'),checkOnly=process.argv.includes('--check-only');
const snark=checkZK?require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs')):null;
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
const sizes=process.argv.slice(2).filter(x=>!x.startsWith('--')).map(Number);
const methods=['Freeze','Lock','Hybrid'];
async function check(N){
 const dir='inputs/'+N+'/',m=read(dir+'manifest.json'),es=new Map(m.events.map(e=>[e.id,e])),certs=new Map();
 const publicKey=crypto.createPublicKey(m.publicKey),whitelist=new Map(),cNames={};
 let files=0,negative=0;
 for(const k of ['ckpt','pure','freeze','lock']){
   const folder='proofs/'+k+'_'+N+'/',meta=read(folder+'meta.json'),vk=read(folder+'vk.json');
   assert.equal(meta.N,N);assert.equal(m.names[k],meta.mode);whitelist.set(meta.name,meta.mode);cNames[k]=meta.name;
   const chosen=m.events.filter(e=>k in e.digests);
   for(const e of chosen){
     const b=fs.readFileSync(dir+k+'_'+e.id+'.json'),raw=crypto.createHash('sha256').update(b).digest('hex');
     assert.equal(raw,e.digests[k]);const input=JSON.parse(b);
     const rows=[];
     for(let j=0;j<=3;j++){
       if(j===0&&chosen[0]!==e)continue;
       const z=read(folder+'step_'+e.id+'_'+j+'.json');
       assert.equal(z.digest,raw);assert.equal(z.constraints,meta.constraints);assert.equal(z.trial,j);assert.equal(z.k,k);
       assert.equal(z.id,e.id);assert.equal(z.mode,meta.mode);assert.equal(z.ver,e.ver);
       if(checkZK)assert(await snark.groth16.verify(vk,z.publicSignals,z.proof));
       P.checkSignalsV2(z.mode,z.publicSignals,input);files++;
       if(j>0)rows[j]=z;
     }
     certs.set(k+'_'+e.id,{input,rows});
   }
 }
 assert.equal(files,850);
 const lines=[];
 for(let trial=1;trial<=3;trial++){
  for(const rate of m.rates){
   const seq=m.traces[rate];
   const order=methods.slice(trial-1).concat(methods.slice(0,trial-1));
   for(const method of order){
    let anchor=null,falls=0;
    for(const [i,id] of seq.entries()){
     const e=es.get(id),route=e.routes[method],k=route.type,mode=m.names[k],name=cNames[k];
     const {input,rows}=certs.get(k+'_'+id),z=rows[trial],snapshot=e.snapshot;
     assert.equal(e.ver,i);
     const envelope={snapshot,publicKey,expectedScope:m.scopeId,expectedPolicy:m.policy,name,whitelist,mode,input,anchor,nowUnixS:snapshot.ts_unix_s+2};
     const t0=performance.now();P.checkEnvelopeV2(envelope);const envelope_ms=performance.now()-t0;
     P.checkSignalsV2(mode,z.publicSignals,input);
     if(i===1){
       const bad={...snapshot,cfg:String(BigInt(snapshot.cfg)^1n)};
       assert.throws(()=>P.checkEnvelopeV2({...envelope,snapshot:bad}),/INVALID_CP_SIGNATURE/);negative++;
       assert.throws(()=>P.checkEnvelopeV2({...envelope,anchor:{...anchor,cfg:'0'}}),/ANCHOR_MISMATCH/);negative++;
     }
     if(i&&k==='pure')falls++;
     if(i&&method==='Hybrid'&&k==='lock')assert.equal(route.reason,'RISKY_DENY_NARROW');
     anchor=P.advanceAnchorV2(anchor,mode,snapshot,input);
     assert.equal(anchor.cfg,snapshot.cfg);assert.equal(anchor.ver,String(i));
     if(method==='Freeze')assert.equal(anchor.aux,undefined);else assert.equal(anchor.aux,m.aux);
     lines.push([N,rate,trial,method,i,id,k,envelope_ms].join(','));
    }
    assert.equal(falls,method==='Freeze'?rate:0);assert.equal(anchor.ver,'100');
   }
  }
 }
 assert.equal(lines.length,5454);assert.equal(negative,108);
 if(!checkOnly){
  fs.mkdirSync('results',{recursive:true});
  fs.writeFileSync('results/envelope_'+N+'.csv','N,rate,trial,method,ver,id,type,envelope_ms\n'+lines.join('\n')+'\n');
 }
 console.log(N,files,'proof artifacts,',lines.length,'signed states checked,',negative,'negative tests passed, snarkjs recheck',checkZK);
}
async function main(){for(const N of (sizes.length?sizes:[256,512,1024,2048]))await check(N)}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
