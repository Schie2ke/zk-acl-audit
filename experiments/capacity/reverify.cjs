// Verify public values against the exact input to each circuit, then check tampered roots.
'use strict';
require('./threads.cjs');
const path=require('path'),fs=require('fs'),assert=require('assert/strict');
const zk=require(path.join(process.env.ZKFW_NODE_MODULES || path.join(__dirname,'node_modules'),'snarkjs'));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
process.chdir(__dirname);
async function check(){
 let count=0;
 for(const n of [256,512,1024,2048]){
  for(const kind of ['pure','freeze','lock']){
   const dir='run/'+kind+'_'+n+(kind==='pure'?'':'_28');
   const vk=read(dir+'/vk.json');
   for(let i=0;i<=3;i++){
    const x=read('input/'+n+'/'+kind+'_'+i+'.json');
    const keys=kind==='pure'?['scope_id','ver','cfg_root','policy_hash']:
        ['scope_id','prev_ver','new_ver','prev_cfg_root',...(kind==='lock'?['prev_aux_root']:[]),'new_cfg_root','policy_hash'];
    const expected=keys.map(k=>String(x[k]));
    const {publicSignals,proof}=read(dir+'/step'+i+'.json');
    assert.deepEqual(publicSignals,expected);
    assert(await zk.groth16.verify(vk,expected,proof));
    let bad=[...expected];
    bad[bad.length-2]=(BigInt(bad[bad.length-2])^1n).toString();
    assert.equal(await zk.groth16.verify(vk,bad,proof),false);
    count++;
   }
  }
 }
 assert.equal(count,48);
 console.log(count+' snarkjs proofs verified, '+count+' changed final configuration roots rejected, public values match inputs.');
}
check().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
