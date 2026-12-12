'use strict';
require('./threads.cjs');
const fs=require('fs'),path=require('path'),{spawn}=require('child_process'),assert=require('assert/strict'),crypto=require('crypto');
const readline=require('readline');process.chdir(__dirname);
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs')),P=require(path.join(process.env.ZKFW_SOURCE,'protocol_v2.cjs'));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8')),save=(f,v)=>fs.writeFileSync(f,JSON.stringify(v)+'\n');
const [N,stage,out='proofs',reps='3']=process.argv.slice(2);
const desc=read('inputs/'+N+'/manifest.json'),finished=new Set();
const now=()=>performance.now();
async function open(k){
 const job=k+'_'+N+(['lock','freeze'].includes(k)?'_28':'');
 const dir=path.join(k==='ckpt'?__dirname:process.env.BENCH_OLD,'build',job);
 const meta=read(path.join(dir,'compiled.json')),vk=read(path.join(dir,'benchvk.json'));
 const dst=out+'/'+k+'_'+N;
 fs.mkdirSync(dst,{recursive:true});
 const key=path.join(dir,'bench.zkey'),r1cs=path.join(dir,meta.name+'.r1cs');
 const wasm=fs.readFileSync(path.join(dir,meta.name+'_js',meta.name+'.wasm'));
 const p=spawn(path.resolve('prove.exe'),[key,r1cs],{stdio:['pipe','pipe','inherit'],windowsHide:true});
 const lines=readline.createInterface({input:p.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 async function receive(){
   const l=await lines.next();if(l.done)throw Error('prover stopped: '+job);return JSON.parse(l.value)
 }
 const hello=await receive();assert(hello.ready&&hello.d===2**meta.power&&hello.n===meta.wires&&hello.p===meta.public);
 const name=meta.name,mode=desc.names[k];
 if(fs.existsSync(dst+'/vk.json'))assert.deepEqual(read(dst+'/vk.json'),vk);
 save(dst+'/vk.json',vk);save(dst+'/meta.json',{...meta,mode,...hello,node:process.version,date:new Date().toISOString(),key_bytes:fs.statSync(key).size});
 const witness=path.resolve('tmp_'+out+'_'+job+'.wtns');
 async function prove(e,r){
  const tag='step_'+e.id+'_'+r,base=dst+'/'+tag+'.json';
  if(r>0 && fs.existsSync(base)){
    const old=read(base);assert.equal(old.digest,e.digests[k]);assert(await snark.groth16.verify(vk,old.publicSignals,old.proof));return;
  }
  const b=fs.readFileSync('inputs/'+N+'/'+k+'_'+e.id+'.json');
  const digest=crypto.createHash('sha256').update(b).digest('hex');assert.equal(digest,e.digests[k]);
  const x=JSON.parse(b),w={type:'mem'};
  const t0=now();await snark.wtns.calculate(x,wasm,w);const witness_ms=now()-t0;
  fs.writeFileSync(witness,w.data);
  p.stdin.write(witness+'\n');
  const z=await receive();
  const t1=now();const good=await snark.groth16.verify(vk,z.publicSignals,z.proof);
  P.checkSignalsV2(mode,z.publicSignals,x);const verify_ms=now()-t1;
  assert(good);assert.equal(z.constraints,meta.constraints);
  const crypto_ms=witness_ms+z.prove_ms+verify_ms;
  save(base,{N:+N,id:e.id,k,mode,ver:e.ver,kind:e.kind,trial:r,digest,witness_ms,...z,verify_ms,crypto_ms,time:new Date().toISOString()});
  if(k==='pure'||k==='ckpt'||e.ver%20===0||r===0)console.log(new Date().toISOString(),job,e.id,r,Math.round(crypto_ms));
 }
 return {prove,close:()=>p.stdin.end()};
}
async function main(){
 const types=stage==='small'?['freeze','lock']:[stage];
 const svc={};const es=desc.events.filter(e=>types.some(k=>k in e.digests));
 assert.equal(es.length,{small:140,pure:21,ckpt:1}[stage]);
 for(const k of types)svc[k]=await open(k);
 // One untimed-for-summary, checked warmup per circuit.
 for(const k of types)await svc[k].prove(es.find(e=>k in e.digests),0);
 const tasks=[];
 for(let r=1;r<=+reps;r++){
  const order=es.slice();
  if(r===2)order.reverse();
  if(r===3)order.push(...order.splice(0,Math.floor(es.length/2)));
  for(const [j,e] of order.entries()){
   const selected=types.filter(k=>k in e.digests);
   if((j+r)%2)selected.reverse();
   for(const k of selected)tasks.push({k,e,r});
  }
 }
 for(const {k,e,r} of tasks)await svc[k].prove(e,r);
 for(const k of types)svc[k].close();
 console.log('OK',N,stage,tasks.length,new Date().toISOString());
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
