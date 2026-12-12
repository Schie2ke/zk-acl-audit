// Independent replay of PRF-salted commitments from the starting rules and each single edit.
'use strict';
const fs=require('fs'),crypto=require('crypto'),assert=require('assert/strict'),path=require('path');
process.chdir(__dirname);
const E=require(path.join(process.env.ZKFW_SOURCE,'fw_zk_engine.cjs')),P=require(path.join(process.env.ZKFW_SOURCE,'protocol_v2.cjs'));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
async function check(N){
 const dir='inputs/'+N+'/',m=read(dir+'manifest.json'),es=new Map(m.events.map(e=>[e.id,e])),x=read(dir+'ckpt_init.json');
 const seed=crypto.createHash('sha256').update('lab salt-'+N).digest();
 const salt=(j,i)=>P.derivePrfSalt252(seed,m.scopeId,j,i);
 const start=read('seed/'+N+'.json');
 assert.equal(E.policyHash(m.policyBoxes10).toString(),m.policy);
 const bits=x.aux_locks.map(Number);assert.deepEqual(bits,m.locks);
 const aux=new E.PoseidonMerkleTree(m.d,bits.map((v,j)=>E.auxLeafHash(j,v,x.aux_salts[j])));
 assert.equal(aux.root.toString(),m.aux);
 const init=start.map((r,j)=>E.cfgLeafHash(j,r,salt(j,0)));
 let count=0;
 for(const rate of m.rates){
  const t=new E.PoseidonMerkleTree(m.d,init);const ids=m.traces[rate];
  for(const [i,id] of ids.entries()){
    const e=es.get(id);
    if(i){
      assert.equal(t.root.toString(),e.prev);
      t.updateLeaf(e.slot,E.cfgLeafHash(e.slot,e.edit,salt(e.slot,i)));
    }
    assert.equal(t.root.toString(),e.snapshot.cfg);
    count++;
  }
 }
 console.log(N,count,'snapshot roots matched. Auxiliary and policy commitments matched.');
}
async function main(){
 await E.initPoseidon();
 for(const N of (process.argv.length>2?process.argv.slice(2).map(Number):[256,512,1024,2048]))await check(N);
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
