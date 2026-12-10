'use strict';
const X=require('./experiment.cjs');
const {E,M,fs,path,assert,performance,out,read,write}=X;
const ids=['freeze','replacement','lock'];
const categories=['unlocked_risky_deny_weaken','locked_deny_break'];
const targetGroup = category => categories.includes(category)?category:'routine';
function binSection(data,id){
  let p=12;
  for(let i=0;i<data.readUInt32LE(8);i++){
    const size=Number(data.readBigUInt64LE(p+4));
    if(data.readUInt32LE(p)===id)return data.subarray(p+12,p+12+size);
    p+=12+size;
  }
  throw Error('Missing section '+id);
}
function describe(mode){
  const f=X.files(mode), bin=fs.readFileSync(f.r1cs),h=binSection(bin,1),width=h.readUInt32LE(0);
  const z=X.load(mode).zkey.data,zh=binSection(z,2),r=4+zh.readUInt32LE(0),c=r+4+zh.readUInt32LE(r);
  return {circuit:X.circ[mode],constraints:h.readUInt32LE(4+width+4*4+8),domain:zh.readUInt32LE(c+8),
    r1cs_sha256:X.digest(bin),vk_sha256:X.digest(fs.readFileSync(f.vk)),zkey_sha256:X.digest(z),wasm_sha256:X.digest(X.load(mode).wasm)};
}
function collectInputs(ctx){
  const inputs={};
  for(const arch of ids){
    let aux=null;
    const rng=E.makeRng(1300001);
    for(let v=0;v<ctx.states.length;v++){
      const sel=X.select(arch,ctx,v,aux,rng), {mode,built}=sel;
      aux=X.nextAux(mode,built,aux);
      if(!inputs[mode] || (mode==='strong' && v===2)) inputs[mode]={input:built.input,ver:v};
    }
  }
  return inputs;
}
async function replay(work,round,pos,arch,ctx) {
  const id=[work,'r'+round,arch].join('_');
  let aux=null,anchor=null;
  const rng=E.makeRng(1300000+round);
  const rows=[];
  for(let v=0;v<ctx.states.length;v++){
    const s=ctx.states[v],start=performance.now();
    const sel=X.select(arch,ctx,v,aux,rng);
    const next=X.nextAux(sel.mode,sel.built,aux);
    const prep_ms=performance.now()-start;
    const m=await X.measure(arch,sel,ctx,s,anchor);
    const row={ver:v,category:s.category,group:v?targetGroup(s.category):'init',mode:sel.mode,
      reasons:sel.reasons,examined:sel.examined??0,citations:sel.citations??[],prep_ms,...m.timings};
    row.total_ms=prep_ms+Object.values(m.timings).reduce((a,b)=>a+b,0);
    rows.push(row);
    write(path.join(out,'proofs',id,'v'+String(v).padStart(2,'0')+'.json'),m.evidence);
    aux=next;anchor=m.next;
    if(!(v%8)) console.log(new Date().toISOString(),id,'v'+v,sel.mode,Math.round(row.total_ms)+'ms');
  }
  write(path.join(out,'runs',id+'.json'),{work,round,pos,arch,rows});
  console.log('COMPLETED',id,(rows.reduce((s,x)=>s+x.total_ms,0)/1000).toFixed(2)+'s');
}
async function main(){
  const host=X.configure();await E.initPoseidon();
  assert.ok(fs.existsSync(path.join(out,'tests','checks.json')),'Correctness checks must pass first');
  const circuits=Object.fromEntries(Object.keys(X.circ).map(m=>[m,describe(m)]));
  for(const field of ['vk_alpha_1','vk_beta_2','vk_gamma_2','vk_delta_2']) {
    for(const m of ['light_freeze','strong']) assert.deepEqual(X.load('replace').vk[field],X.load(m).vk[field],field+' setup family');
  }
  assert.equal(circuits.light_freeze.constraints,28008);
  assert.equal(circuits.replace.constraints,49888);
  const hashes=Object.fromEntries(Object.entries(X.traces).map(([w,p])=>[w,X.digest(fs.readFileSync(path.join(__dirname,p)))]));
  const manifest={host,circuits,hashes,circom:'2.2.3',optimization:'--O2',snarkjs:require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs/package.json')).version,
    affinity:21760,workers:4,phase2:'public benchmark setup',replace_srs:'pot17_research_final.ptau',
    replace_srs_sha256:X.digest(fs.readFileSync(process.env.M12_PTAU)),start:new Date().toISOString()};
  const mf=path.join(out,'manifest.json');
  if(fs.existsSync(mf)){ const prev=read(mf);assert.deepEqual(prev.circuits,circuits);assert.deepEqual(prev.hashes,hashes); }
  else write(mf,manifest);
  const inputs=collectInputs(X.makeTrace('overlap',0));
  for(const m of Object.keys(circuits)) await M.proveAndVerify(X.load(m),inputs[m].input);
  const micro=path.join(out,'micro.json');
  if(!fs.existsSync(micro)){
    const modes=['light_freeze','replace','strong'],rows=[];
    for(let r=0;r<5;r++) for(let k=0;k<3;k++){
      const m=modes[(r+k)%3], item=inputs[m];
      assert.equal(item.ver,m==='light_freeze'?1:2);
      rows.push({run:r+1,mode:m,version:item.ver,...await M.proveAndVerify(X.load(m),item.input)});
    }
    write(micro,rows);
  }
  for(let r=1;r<=3;r++){
    for(const work of Object.keys(X.traces)){
      const ctx=X.makeTrace(work,r);
      for(let pos=0;pos<3;pos++){
        const arch=ids[(r-1+pos)%3], id=work+'_r'+r+'_'+arch;
        if(fs.existsSync(path.join(out,'runs',id+'.json'))){console.log('Checkpoint',id);continue;}
        await replay(work,r,pos+1,arch,ctx);
      }
    }
  }
  console.log('FINISHED ALL 18 REPLAYS');
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1);});
