'use strict';
// A test-only observer records failed predicates as residuals. Its witness is
// projected onto the released circuit's wire ordering for an independent R1CS check.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
require('../project_dependencies.cjs');
const deps=process.env.ZKFW_NODE_MODULES,name='fw_replace1_N128_Q2_k4';
async function compile(build){
  const {CircomRunner,bindings}=require(path.join(deps,'circom2'));
  const origin=fs.readFileSync(path.join(__dirname,name+'.circom'),'utf8');
  const predicates=['active * (membership.root - final_root)','active * (1 - rule.is_deny)',
    'active * (1 - contains.out)','active * (1 - earlier.out)','active * same.out'];
  let observer=origin;
  for(const [i,p] of predicates.entries()){
    assert.ok(observer.includes(p+' === 0;'));
    observer=observer.replace(p+' === 0;', 'signal observed_'+i+' <== '+p+';');
  }
  const allow='need_empty[u] * (1 - inters[u][q].is_empty)';
  assert.ok(observer.includes(allow+' === 0;'));
  observer=observer.replace('signal need_empty[k_max];','signal need_empty[k_max];\n    signal observed_allow[k_max][Q];')
    .replace(allow+' === 0;','observed_allow[u][q] <== '+allow+';');
  process.chdir(build);
  for(const [folder,source,opt] of [['reference',origin,'--O2'],['observer',observer,'--O0']]){
    fs.mkdirSync(folder,{recursive:true});
    fs.writeFileSync(path.join(folder,name+'.circom'),source);
    const runner=new CircomRunner({args:[folder+'/'+name+'.circom','-l','circuits','-l','circomlib',opt,'--sym','--r1cs','--wasm','-o',folder],
      env:process.env,preopens:{'.':'.'},bindings:{...bindings,fs,path:path.posix}});
    await runner.execute(fs.readFileSync(path.join(deps,'circom2/circom.wasm')));
  }
  const hash=p=>require('node:crypto').createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  assert.equal(hash(path.join('reference',name+'.r1cs')),hash(path.join(name,name+'.r1cs')));
}
function names(dir){
  return fs.readFileSync(path.join(dir,name+'.sym'),'utf8').trim().split(/\r?\n/).map(row=>{
    const [label,wire,component,signal]=row.split(',');return [Number(wire),signal];
  });
}
function projector(build){
  const origin=names(path.join(build,'reference')), observed=new Map(names(path.join(build,'observer')).map(([w,n])=>[n,w]));
  const mapping=[0];
  for(const [w,n] of origin) if(w>0 && mapping[w]===undefined){const obs=observed.get(n);assert.ok(obs>0,n);mapping[w]=obs;}
  for(let i=0;i<mapping.length;i++)assert.ok(Number.isInteger(mapping[i]));
  return function project(input){
    const src=Buffer.from(input.data);
    assert.equal(src.readUInt32LE(8),2);
    const headerSize=Number(src.readBigUInt64LE(16)),n8=src.readUInt32LE(24);
    const headEnd=24+headerSize, dataOffset=headEnd+12;
    const out=Buffer.alloc(dataOffset+mapping.length*n8);
    src.copy(out,0,0,dataOffset);
    out.writeUInt32LE(mapping.length,24+4+n8);
    out.writeBigUInt64LE(BigInt(mapping.length*n8),headEnd+4);
    mapping.forEach((obs,i)=>src.copy(out,dataOffset+i*n8,dataOffset+obs*n8,dataOffset+(obs+1)*n8));
    return {type:'mem',data:new Uint8Array(out)};
  };
}
if(require.main===module)compile(path.resolve(process.argv[2])).catch(e=>{console.error(e);process.exit(1);});
module.exports={projector};
