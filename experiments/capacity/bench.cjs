'use strict';
require('./threads.cjs');
const os=require('os'),fs=require('fs'),path=require('path'),assert=require('assert/strict');
process.chdir(__dirname);
const {performance}=require('perf_hooks'), {execFileSync}=require('child_process');
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const get=f=>JSON.parse(fs.readFileSync(f,'utf8')),write=(p,j)=>fs.writeFileSync(p,JSON.stringify(j,null,2)+'\n');
const [job,mode='run',reps='3']=process.argv.slice(2);
const [what,slot]=job.split('_'),dir='build/'+job, cfg=get(dir+'/compiled.json'),stem=dir+'/'+cfg.name,inputs='input/'+slot;
const out=mode+'/'+job;
const plan=get(inputs+'/plan.json');
const key=dir+'/bench.zkey',vk=get(dir+'/benchvk.json');
function expected(i){
 const t=plan.steps[i],prev=i===0?plan.initial:plan.steps[i-1].root;
 const s=[plan.scopeId,i,i+1,prev];
 if(what==='lock')s.push(plan.aux);
 return (what==='pure'?[plan.scopeId,i+1,t.root,t.policy]:what==='ckpt'?[plan.scopeId,0,plan.initial,plan.aux,t.policy]:s.concat([t.root,t.policy])).map(String)
}
async function main(){
 fs.mkdirSync(out,{recursive:true});
 const wasm=fs.readFileSync(stem+'_js/'+cfg.name+'.wasm');
 const usingMemory=true;
 // Preload with bounded reads so the 2048 case also excludes file I/O.
 const data=Buffer.allocUnsafe(fs.statSync(key).size);
 const fd=fs.openSync(key,'r');
 for(let pos=0;pos<data.length;){
  const n=fs.readSync(fd,data,pos,Math.min(data.length-pos,16*1024*1024),pos);
  if(!n)throw Error('Short zkey read');pos+=n;
 }
 fs.closeSync(fd);
 const z={type:'mem',data};
 const env={...cfg,measure_start:new Date().toISOString(),N:+slot,active:plan.active,risks:plan.risks,locks:plan.locks,mode,workers:os.cpus().length,node:process.version,cpu:os.cpus()[0].model,os:os.version(),key_bytes:fs.statSync(key).size,memory_key:usingMemory,available_GiB:os.freemem()/2**30};
 console.log('begin',job,env.measure_start,env.available_GiB);write(out+'/meta.json',env);
 write(out+'/vk.json',vk);
 const times=[];
 for(let i=0;i<=+reps;i++){
  const inp=get(inputs+'/'+what+'_'+i+'.json'),wtns={type:'mem'};
  if(global.gc)global.gc();
  let t0=performance.now();await snark.wtns.calculate(inp,wasm,wtns);let t1=performance.now();
  const r=await snark.groth16.prove(z,wtns);let t2=performance.now();
  const ok=await snark.groth16.verify(vk,r.publicSignals,r.proof);let t3=performance.now();
  assert(ok);assert.deepEqual(r.publicSignals,expected(i));
  const time={job,step:i,warmup:i===0,witness_ms:t1-t0,prove_ms:t2-t1,verify_ms:t3-t2,total_ms:t3-t0,peak_rss_MiB:process.resourceUsage().maxRSS/1024};
  console.log(new Date(),time);write(out+'/step'+i+'.json',{time,...r});times.push(time);
  if(i===0){
   const wrong=r.publicSignals.slice();wrong[0]=(BigInt(wrong[0])+1n).toString();assert.equal(await snark.groth16.verify(vk,wrong,r.proof),false);
   }
  {
   const name=dir+'/witness_'+mode+'.wtns'; fs.writeFileSync(name,wtns.data);
   const checked=execFileSync(path.resolve('benchkey.exe'),['check',stem+'.r1cs',name],{encoding:'utf8',windowsHide:true});
   write(out+'/check'+i+'.json',{wrong_scope_rejected:i===0?true:null,checked:checked.trim()});console.log(checked.trim());
  }
 }
 write(out+'/done.json',times);
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
