// Rebuild Poseidon commitments from raw rule arrays without importing either circuit input builder.
'use strict';
const path=require('path'),fs=require('fs'),assert=require('assert/strict');
const lib=require(path.join(process.env.ZKFW_NODE_MODULES || path.join(__dirname,'node_modules'),'circomlibjs'));
process.chdir(__dirname);
function pack(fields,widths){
 let res=0n,pos=0n;
 assert.equal(fields.length,widths.length);
 for(let i=0;i<fields.length;i++){
  let x=BigInt(fields[i]),w=BigInt(widths[i]);
  assert(x>=0 && x<(1n<<w));
  res|=(x<<pos);pos+=w;
 }
 return res;
}
const word0=b=>pack(b.slice(0,4),[32,32,32,32]);
const word1=(b,p=0,a=0)=>pack([...b.slice(4),p,a],[16,16,16,16,1,1,32,2]);
async function check(){
 const poseidon=await lib.buildPoseidon();
 const h=(...args)=>poseidon.F.toString(poseidon(args.map(BigInt)));
 function merkle(level) {
   while(level.length>1){
     assert.equal(level.length%2,0);
     const next=[];
     for(let i=0;i<level.length;i+=2) next.push(h(level[i],level[i+1]));
     level=next;
   }
   return level[0];
 }
 let count=0;
 for(const n of [256,512,1024,2048]){
   const get=k=>JSON.parse(fs.readFileSync('input/'+n+'/'+k+'.json','utf8'));
   const start=get('start'),plan=get('plan'),ckpt=get('ckpt_0');
   const policy=h(1005,...plan.policyBoxes10.map(b=>h(1004,word0(b),word1(b))));
   const aux=merkle(ckpt.aux_locks.map((v,j)=>h(1002,j,v,ckpt.aux_salts[j])));
   assert.equal(ckpt.aux_locks.length,n);
   assert(ckpt.aux_locks.every(x=>x==='0'||x==='1'));
   assert.equal(ckpt.aux_locks.filter(x=>x==='1').length,plan.locks);
   assert.equal(aux,plan.aux);
   assert.equal(aux,String(ckpt.aux_root));
   let last;
   for(let i=-1;i<6;i++){
     const x=i<0?ckpt:get('pure_'+i);
     const cfg=merkle(x.rules_box.map((b,j)=>h(1001,j,word0(b),word1(b,x.rules_prio[j],x.rules_action[j]),x.rules_cfg_salt[j])));
     assert.equal(x.rules_box.length,n);
     assert.equal(x.cfg_root,cfg);
     assert.equal(x.policy_hash,policy);
     assert.equal(+x.ver,i+1);
     assert.equal(+x.scope_id,plan.scopeId);
     assert.deepEqual(x.policy_boxes.map(b=>b.map(Number)),plan.policyBoxes10);
     if(i<0) {
       assert.equal(cfg,plan.initial);
       assert.equal(start.length,n);
       for(const [j,r] of start.entries()){
         assert.equal(['DUMMY','DENY','ALLOW'][+x.rules_action[j]],r.action);
         assert.equal(+x.rules_prio[j],r.prio);
         assert.deepEqual(x.rules_box[j].map(Number),r.box10);
       }
     }else{
       const t=plan.steps[i],j=t.slot;
       assert.equal(cfg,t.root);assert.equal(policy,t.policy);
       assert.equal(+last.rules_box[j][6],3250);
       assert.equal(+x.rules_box[j][6],3275);
       const edit=last.rules_box[j].slice();edit[6]='3275';assert.deepEqual(x.rules_box[j],edit);
       for(const k of ['lock','freeze']){
         const l=get(k+'_'+i);
         assert.equal(l.prev_cfg_root,last.cfg_root);
         assert.equal(l.new_cfg_root,cfg);assert.equal(l.policy_hash,policy);
         assert.equal(+l.prev_ver,i); assert.equal(+l.new_ver,i+1);
         assert.equal(+l.scope_id,plan.scopeId);
         assert.deepEqual(l.edit_active.map(Number),[1,0,0,0]);
         assert.equal(+l.edit_slot[0],j);
         assert.equal(l.old_cfg_salt[0],last.rules_cfg_salt[j]);
         assert.equal(l.new_cfg_salt[0],x.rules_cfg_salt[j]);
         assert.deepEqual(l.old_box[0],last.rules_box[j]);assert.deepEqual(l.new_box[0],x.rules_box[j]);
         if(k==='lock')assert.equal(l.prev_aux_root,aux);
       }
     }
     last=x;count++;
   }
 }
 console.log(count+' configuration roots rebuilt, 4 lock roots and all policy hashes matched. All 24 single-slot transitions checked.');
}
check().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
