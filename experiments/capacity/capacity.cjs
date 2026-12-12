// Separate, untimed K_cov boundary test. Reuse the existing K=28 circuits only.
'use strict';
require('./threads.cjs');
const fs=require('fs'),path=require('path'),assert=require('assert/strict'),{execFileSync}=require('child_process');
process.chdir(__dirname);
const E=require(path.join(process.env.ZKFW_SOURCE,'fw_zk_engine.cjs'));
const snark=require(path.join(process.env.ZKFW_NODE_MODULES,'snarkjs'));
const read=name=>JSON.parse(fs.readFileSync(name,'utf8'));
const write=(name,x)=>fs.writeFileSync(name,JSON.stringify(x)+'\n');
async function main(){
 await E.initPoseidon();
 fs.mkdirSync('capacity',{recursive:true});
 const summary=[];
 for(const N of [256,512,1024,2048]){
  const d=Math.log2(N),p=read('input/'+N+'/plan.json'),policyBoxes10=p.policyBoxes10;
  for(const count of [28,29]){
    const rules=read('input/'+N+'/start.json');
    // Keep the original slot, action and priority. Change benign ALLOWs to narrower,
    // covered intersections with the forbidden traffic boxes.
    for(let i=0;i<count-16;i++){
      assert.equal(rules[80+i].action,'ALLOW');
      const b=rules[64+i].box10.slice();
      b[4]=1000+i*100;
      b[5]=b[4]+99;
      rules[80+i].box10=b;
    }
    const active=rules.filter(r=>r.action!=='DUMMY').length;
    assert.equal(active,p.active);
    const intersections=rules.filter(r=>r.action==='ALLOW').reduce((n,r)=>n+policyBoxes10.filter(b=>!E.boxIsEmpty(E.boxIntersect(b,r.box10))).length,0);
    assert.equal(intersections,count);
    const stem='capacity/'+N+'_'+count;
    write(stem+'_rules.json',rules);
    const state=E.buildStateFromRules(d,rules,E.makeRng(999000+N+count));
    const input=k=>E.buildFullCircuitInput({d,Q:2,b:2,K_cov:k,scopeId:30300000+N+count,ver:0,policyBoxes10,rules,...state,rng:E.makeRng(70900+N),backend:'pure_lookup'});
    const test=input(28);
    const row={N,active,intersections,budget:28,generator:test.reason,relaxed_generator:null,checked:null};
    if(count===28){
      assert(test.ok && test.riskyCount===28);
      write(stem+'_input.json',test.input);
      const dir='build/pure_'+N,meta=read(dir+'/compiled.json');
      const wasm=fs.readFileSync(dir+'/'+meta.name+'_js/'+meta.name+'.wasm');
      const wtns={type:'mem'};
      await snark.wtns.calculate(test.input,wasm,wtns);
      const tmp=dir+'/capacity.wtns';
      fs.writeFileSync(tmp,wtns.data);
      row.checked=execFileSync(path.resolve('benchkey.exe'),['check',dir+'/'+meta.name+'.r1cs',tmp],{encoding:'utf8',windowsHide:true}).trim();
      assert.equal(row.checked,'witness passed '+meta.constraints+' constraints');
    }else{
      assert(!test.ok && test.reason==='K_COV_EXCEEDED');
      const relaxed=input(29);
      assert(relaxed.ok && relaxed.riskyCount===29);
      row.relaxed_generator=relaxed.reason;
    }
    console.log(row);summary.push(row);
    if(global.gc)global.gc();
  }
 }
 write('capacity/checks.json',summary);
}
main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
