'use strict';
const X=require('./experiment.cjs');
const {E,P,R,M,fs,path,assert,write,out,build,files,circ}=X;
function fixture(changes, policies){
  const box=(lo,hi,mask=3)=>[lo,hi,0,100,0,65535,100,110,mask];
  const rule=(prio,action,region)=>E.parseRuleObj({prio,action,box:region});
  const all=box(0,99);
  const oldRules=Array.from({length:128},()=>E.DUMMY_RULE);
  for(const [i,prio,action,region] of [[0,1,'DENY',all],[1,2,'DENY',box(0,48)],[2,2,'DENY',box(0,99,1)],
    [3,10,'DENY',all],[4,10,'DENY',all],[5,10,'ALLOW',all],[10,10,'DENY',all],[11,10,'DENY',all],[12,20,'DENY',all]]) {
    oldRules[i]=rule(prio,action,region);
  }
  const newRules=oldRules.slice();
  for(const [idx,value] of changes) newRules[idx]=value==='demote'?rule(30,'DENY',all):value==='allow'?rule(11,'ALLOW',all):E.DUMMY_RULE;
  const master=Buffer.alloc(32,61);
  const prev=P.buildStateWithPrf(7,100,0,oldRules,master),next=P.buildStateWithPrf(7,100,1,newRules,master,{...prev,rules:oldRules});
  return {d:7,Q:2,kMax:4,scopeId:100,prevVer:0,newVer:1,prevRules:oldRules,newRules,prevCfgTree:prev.cfgTree,newCfgTree:next.cfgTree,
    prevCfgSalts:prev.cfgSalts,newCfgSalts:next.cfgSalts,policyBoxes10:(policies||[box(0,49),box(50,99)]).map(E.box9to10)};
}
async function main(){
  X.configure(); await E.initPoseidon();
  const art=X.load('replace'),name=circ.replace,f=files('replace');
  const diagnostic=fs.readFileSync(path.join(build,'observer',name+'_js',name+'.wasm'));
  const project=require('./test_witnesses.cjs').projector(build);
  const args=fixture([[10,'delete']]);
  const standard=()=>R.buildInput(args,[10],[[3,4]]);
  const cases=[
    ['tie-earlier-two-policy-boxes',standard(),true],
    ['two-edits',R.buildInput(fixture([[3,'delete'],[10,'delete']]),[3,10],[[0,0],[4,4]]),true],
    ['four-edits',R.buildInput(fixture([[3,'delete'],[4,'delete'],[10,'delete'],[11,'delete']]),[3,4,10,11],[[0,0],[0,0],[0,0],[0,0]]),true],
    ['partial-address',R.buildInput(args,[10],[[1,4]]),false],
    ['partial-protocol',R.buildInput(args,[10],[[2,4]]),false],
    ['allow-instead-of-deny',R.buildInput(args,[10],[[5,4]]),false],
    ['tie-later',R.buildInput(args,[10],[[11,4]]),false],
    ['before-new-but-after-old',R.buildInput(fixture([[10,'demote']]),[10],[[12,4]]),false],
    ['omitted-second-intersection',R.buildInput(args,[10],[[3,null]]),false],
    ['changed-allow-needs-cert',R.buildInput(fixture([[10,'delete'],[16,'allow']]),[10,16],[[3,4],[]]),false],
  ];
  const stale=standard(); stale.cite_sibs[0][0]=args.prevCfgTree.getProof(3).map(String);
  cases.push(['old-root-path',stale,false]);
  const a=fixture([[3,'delete'],[10,'delete']]);
  const gone=R.buildInput(a,[3,10],[[0,0],[4,4]]);
  const before=standard();
  for(const field of ['slot','prio','action','box','salt','sibs']) gone['cite_'+field][1][0]=before['cite_'+field][0][0];
  cases.push(['candidate-removed-in-batch',gone,false]);
  const report=[];
  for(const [label,input,expected] of cases){
    let normal=true,detail;
    const productionWitness={type:'mem'};
    try{await M.snarkjs.wtns.calculate(input,art.wasm,productionWitness);}catch(e){normal=false;detail=String(e.message).slice(0,180);}
    assert.equal(normal,expected,label+' witness');
    const w={type:'mem'};
    await M.snarkjs.wtns.calculate(input,diagnostic,w);
    let constraint=null;
    const logger={info(){},warn(s){if(s.includes('constraint '))constraint=s;}};
    const mapped=project(w);
    if(expected) assert.ok(Buffer.from(productionWitness.data).equals(Buffer.from(mapped.data)),'positive projection');
    const valid=await M.snarkjs.wtns.check(f.r1cs,mapped,logger);
    assert.equal(valid,expected,label+' optimized R1CS');
    let verify=null;
    if(expected){
      const result=await M.proveAndVerify(art,input,{retain:true});
      verify=true;write(path.join(out,'tests',label+'-proof.json'),{...result.proof_evidence,public_input:X.pubFields('replace',input)});
    }
    report.push({label,expected,witness:normal,r1cs:valid,groth16:verify,constraint,witness_message:detail});
    console.log(label,normal,valid,verify);
  }
  const ctx=X.makeTrace('overlap',1),s=ctx.states[2],r=R.replace(X.argsFor(ctx,2));
  const anchor={cfg:String(ctx.states[1].cfgTree.root),ver:'1',ts_unix_s:ctx.states[1].snapshot.ts_unix_s};
  const m=await X.measure('replacement',{mode:'replace',built:r},ctx,s,anchor);
  const negatives=[
    ['wrong-circuit',()=>X.check('replacement','replace',circ.strong,ctx,s.snapshot,r.input,anchor)],
    ['foreign-anchor',()=>X.check('replacement','replace',circ.replace,ctx,s.snapshot,r.input,{...anchor,cfg:'0'})],
    ['signature-mismatch',()=>X.check('replacement','replace',circ.replace,ctx,{...s.snapshot,signature:Buffer.alloc(64)},r.input,anchor)],
    ['lock-anchor',()=>X.check('replacement','replace',circ.replace,ctx,s.snapshot,r.input,{...anchor,aux:'1'})],
  ];
  for(const [label,fn] of negatives){assert.throws(fn);report.push({label,protocol_accepted:false});}
  assert.equal(await M.snarkjs.groth16.verify(X.load('light_freeze').vk,m.evidence.publicSignals,m.evidence.proof),false);
  report.push({label:'wrong-verification-key',protocol_accepted:false});
  write(path.join(out,'tests','protocol-positive.json'),m.evidence);
  write(path.join(out,'tests','checks.json'),{target_r1cs_sha256:X.digest(fs.readFileSync(f.r1cs)),cases:report});
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1);});
