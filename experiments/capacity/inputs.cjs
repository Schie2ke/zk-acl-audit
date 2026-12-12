const fs=require('fs'),path=require('path'),assert=require('assert/strict'),crypto=require('crypto');
process.chdir(__dirname);
const src=process.env.ZKFW_SOURCE, E=require(path.join(src,'fw_zk_engine.cjs')), F=require(path.join(src,'fw_freeze_engine.cjs'));
const t=JSON.parse(fs.readFileSync(path.resolve(src,'../trace_N256_Q2.json'),'utf8'));
const policyBoxes10=t.forbidden_boxes.map(E.box9to10);
const write=(file,value)=>fs.writeFileSync(file,JSON.stringify(value));
const hit=r=>policyBoxes10.some(p=>!E.boxIsEmpty(E.boxIntersect(p,r.box10)));
async function main(){
 await E.initPoseidon();
 for(const N of [256,512,1024,2048]){
  const dir='input/'+N;fs.mkdirSync(dir,{recursive:true});
  const d=Math.log2(N),scopeId=20261212+N;
  const rules=t.init_rules.map(E.parseRuleObj);
  while(rules.length<N)rules.push(E.parseRuleObj({action:'DUMMY'}));
  const targets=rules.map((r,i)=>r.action==='ALLOW'&&hit(r)?i:-1).filter(i=>i>=0);
  const available=rules.map((r,i)=>r.action==='DUMMY'?i:-1).filter(i=>i>=0);
  const extra=(N*7/16)-(N-available.length);
  // Disjoint /24 destination subnets, ordinary service ports, varied actions.
  for(let i=0;i<extra;i++){
   const slot=available[Math.floor((i+1)*available.length/extra)-1];
   const subnet=0x0b000000+256*i,port=[53,80,443,8443,8080,123][i%6];
   rules[slot]=E.parseRuleObj({action:i%3?'ALLOW':'DENY',prio:10000+i,box:[0,4294967295,subnet,subnet+255,0,65535,port,port,(i%6===0||i%6===5)?2:1]});
   assert(!hit(rules[slot]));
  }
  const active=rules.filter(r=>r.action!=='DUMMY').length;
  assert.equal(active,N*7/16);
  const common={d,Q:2,b:2,K_cov:28,scopeId,policyBoxes10};
  const desc={N,active,policyBoxes10,targets,base:t.policy_name,scopeId,steps:[],Q:2,kMax:4,K_cov:28,b:2};
  const rng=E.makeRng(1212+N);
  let current=rules,state=E.buildStateFromRules(d,current,rng);
  const ck=E.buildFullCircuitInput({...common,ver:0,rules,...state,rng:E.makeRng(70000+N),backend:'ckpt_lookup'});
  assert(ck.ok,ck.reason);desc.risks=ck.riskyCount;desc.locks=ck.locks.reduce((a,b)=>a+b,0);
  desc.aux=ck.auxTree.root.toString();desc.initial=state.cfgTree.root.toString();
  write(dir+'/start.json',current);
  const save=(tag,num,result)=>{assert(result.ok,result.reason);write(dir+'/'+tag+'_'+num+'.json',result.input)};
  save("ckpt",0,ck);
  for(let j=0;j<6;j++){
   const slot=targets[j],r=current[slot],box10=r.box10.slice();
   assert.equal(box10[6],3250); box10[6]=3275;
   const next=current.slice(); next[slot]={...r,box10};assert(hit(next[slot]));
   const after=E.buildStateFromRules(d,next,rng,state.cfgTree,state.cfgSalts,current);
   const a={...common,kMax:4,prevVer:j,newVer:j+1,prevRules:current,prevCfgTree:state.cfgTree,prevCfgSalts:state.cfgSalts,prevLocks:ck.locks,prevAuxTree:ck.auxTree,prevAuxSalts:ck.auxSalts,newRules:next,newCfgTree:after.cfgTree,newCfgSalts:after.cfgSalts,allowInheritance:true};
   save('freeze',j,F.buildLightFreezeCircuitInput(a));save('lock',j,E.buildLightCircuitInput(a));
   const full=E.buildFullCircuitInput({...common,ver:j+1,rules:next,...after,backend:'pure_lookup'});
   save('pure',j,full);assert.equal(full.riskyCount,desc.risks);
   desc.steps.push({j,slot,root:after.cfgTree.root.toString(),policy:full.input.policy_hash,edits:1});
   current=next;state=after;
  }
  write(dir+'/plan.json',desc);console.log(N,active,desc.risks,desc.locks,targets.slice(0,6));
 }
}
main().catch(e=>{console.error(e);process.exit(1)});
