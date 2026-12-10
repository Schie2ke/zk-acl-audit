'use strict';
const X=require('./experiment.cjs');
const {E,P,M,fs,path,assert,read,write,out}=X;
async function main(){
  const os=require('node:os'), logical=os.cpus();
  os.cpus=()=>logical.slice(0,4);
  await E.initPoseidon();
  const manifest=read(path.join(out,'manifest.json'));
  const vks={};
  for(const m of Object.keys(X.circ)){
    const file=process.env.M12_VK_DIR?path.join(process.env.M12_VK_DIR,X.circ[m]+'.json'):X.files(m).vk;
    assert.equal(X.digest(fs.readFileSync(file)),manifest.circuits[m].vk_sha256);
    vks[m]=read(file);
  }
  const counts={};let checked=0;
  for(const work of Object.keys(X.traces))for(let r=1;r<=3;r++){
    const ctx=X.makeTrace(work,r),roots=ctx.states.map(s=>String(s.cfgTree.root));
    const group=work+'_r'+r;
    const names=['freeze','replacement','lock'];
    for(const [index,arch] of names.entries()){
      const id=group+'_'+arch,run=read(path.join(out,'runs',id+'.json'));
      assert.deepEqual([run.work,run.round,run.arch,run.pos],[work,r,arch,(index-r+4)%3+1]);
      assert.equal(run.rows.length,33);
      const dir=path.join(out,'proofs',id);
      assert.equal(fs.readdirSync(dir).length,33);
      let anchor=null;counts[id]={};
      for(let v=0;v<33;v++){
        const row=run.rows[v],e=read(path.join(dir,'v'+String(v).padStart(2,'0')+'.json'));
        const {snapshot,public_input:input,mode}=e,family=X.paramMode(mode);
        assert.equal(row.ver,v);assert.equal(row.mode,mode);assert.deepEqual(anchor,e.prior_anchor);
        assert.equal(snapshot.cfg,roots[v]);assert.equal(snapshot.ver,String(v));
        const {signature,...expectedSnapshot}=ctx.states[v].snapshot;
        assert.deepEqual(snapshot,{...expectedSnapshot,signature_b64:signature.toString('base64')});
        assert.equal(e.circuit,manifest.circuits[mode].circuit);
        X.check(arch,mode,e.circuit,ctx,snapshot,input,anchor);
        P.checkSignalsV2(family,e.publicSignals,input);
        assert.ok(await M.snarkjs.groth16.verify(vks[mode],e.publicSignals,e.proof),id+':'+v);
        anchor=P.advanceAnchorV2(anchor,family,snapshot,input);assert.deepEqual(anchor,e.next_anchor);
        assert.equal(row.category,ctx.states[v].category);
        assert.ok(Math.abs(row.total_ms-['prep_ms','envelope_ms','witness_ms','prove_ms','verify_ms'].reduce((a,k)=>a+row[k],0))<1e-6);
        if(v)counts[id][mode]=(counts[id][mode]||0)+1;
        checked++;
      }
      console.log('verified',id,JSON.stringify(counts[id]));
    }
  }
  assert.equal(checked,594);
  write(path.join(out,'independent-verification.json'),{checked,initializations:18,updates:576,matched_snapshot_chains:6,counts});
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1);});
