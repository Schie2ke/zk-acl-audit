'use strict';
const {fs,path,assert,read,hash,E,P,data,modes,config,decode,commit,route,fields,sign,verify}=require('./core.cjs');
const crypto=require('crypto');
const methods=['Freeze','Freeze-Replace','Lock','Hybrid-FL'];
const jsonl=f=>fs.readFileSync(f,'utf8').trim().split(/\r?\n/).map(JSON.parse);
const deep=process.argv.includes('--snarkjs');
async function check(base,isExport){
 const cases=isExport?read('data/export_cases.json').cases:data.cases;
 const rows=jsonl(base+'/raw.jsonl'),fail=isExport?jsonl(base+'/failure.jsonl'):[];
 const vks={};
 for(const k in modes)vks[k]=read(base+'/'+k+'/vk.json');
 const idx=row=>[row.case,row.trial,row.method,row.ver].join('.'),db=new Map(rows.map(r=>[idx(r),r]));
 const fl=new Map(fail.map(r=>[idx(r),r]));
 let checked=0,hits=0,roots=0;
 assert.equal(db.size,isExport?216:2844);assert.equal(db.size,rows.length);
 assert.equal(fl.size,isExport?12:0);assert.equal(fl.size,fail.length);
 for(const c of cases){
  const a=config(c),states=[];let prv=null;
  for(const [v,[op,raw]] of c.stages.entries()){
   const s=commit(a,decode(JSON.stringify(raw)),v,prv);
   const clean=P.statelessRecomputeRoot(5,a.scopeId,s.rules,s.modVers,a.seed);
   assert.equal(String(clean),String(s.cfgTree.root));roots++;
   states.push(s);prv=s;
  }
  for(const [j,method] of methods.entries()){
   let aux=null;
   const anch=[null,null,null,null];
   for(const [v,[op,raw]] of c.stages.entries()){
    const s=states[v],prev=states[v-1];
    if(op==='unsafe'){
     const failr=E.buildFullCircuitInput({...a,ver:v,rules:s.rules,cfgTree:s.cfgTree,cfgSalts:s.cfgSalts,rng:E.makeRng(32109+a.scopeId+s.ver),backend:['Lock','Hybrid-FL'].includes(method)?'ckpt_lookup':'pure_lookup'});
     assert(!failr.ok&&failr.reason==='NO_CERT_AT_DEPTH_B');
     for(let t=1;t<=3;t++){
      const b=fl.get([c.id,t,method,v].join('.'));assert.equal(b.reason,failr.reason);
      assert.deepEqual(anch[t],b.prior_anchor);assert.equal(anch[t].ver,'0');
      assert.equal(String(s.cfgTree.root),b.snapshot.cfg);
      assert(crypto.verify(null,P.snapshotMessageV2(b.snapshot),require('./core.cjs').pub,Buffer.from(b.snapshot.signature_b64,'base64')));
     }
     continue
    }
    const z=route(a,method,prev,s,aux,op==='recover');aux=z.aux;
    for(let trial=1;trial<=3;trial++){
     const r=db.get([c.id,trial,method,v].join('.'));
     assert.equal(z.type,r.type);assert.equal(op,r.op);
     const fn=base+'/'+z.type+'/step_'+c.id+'_'+trial+'_'+j+'_'+v+'.json',b=read(fn);
     assert.equal(b.type,z.type);assert.equal(b.method,method);assert.equal(b.clock,r.clock);
     assert.equal(b.snapshot.cfg,String(s.cfgTree.root));assert.equal(r.cfg,b.snapshot.cfg);
     assert.equal(b.digest,hash(JSON.stringify(z.r.input)).toString('hex'));
     const count=s.rules.filter(r=>r.action==='ALLOW'&&r.box10[8]&&r.box10[9]).length;
     assert.equal(b.snapshot.unprojected_allow_count,count);
     P.checkSignalsV2(modes[z.type],b.publicSignals,z.r.input);
     const x=fields(b.type,b.publicSignals);
     if(deep)anch[trial]=await verify(a,anch[trial],b,vks,b.clock);
     else {
      // Pairing verification done by ./verify.exe independently of the protocol checks.
      const mode=modes[b.type];if(b.type==='replace')assert(anch[trial]&&!anch[trial].aux);
      P.checkEnvelopeV2({snapshot:b.snapshot,publicKey:require('./core.cjs').pub,expectedScope:a.scopeId,expectedPolicy:a.policy,name:b.type,whitelist:new Map(Object.entries(modes)),mode,input:x,anchor:anch[trial],nowUnixS:b.clock,projectionMode:'authorized_ipv4_tcp_udp_projection'});
      anch[trial]=P.advanceAnchorV2(anch[trial],mode,b.snapshot,x);
     }
     if(aux){assert.equal(anch[trial].aux,String(aux.auxTree.root));if(z.type==='freeze')hits++}
     else assert(!anch[trial].aux);
     const used=['parse','commit','sign','prep','witness','prover_wall','encode','tcp','decode','verify'].reduce((x,n)=>x+r[n+'_ms'],r.export_ms||0);
     assert(Math.abs(used-r.total_ms)<1e-6);
     assert.equal(r.bytes,Buffer.byteLength(JSON.stringify({type:b.type,snapshot:b.snapshot,proof:b.proof,publicSignals:b.publicSignals})+'\n'));
     checked++;
    }
   }
  }
 }
 assert.equal(checked,rows.length);console.log({base,checked,roots,hybridRetained:hits,failed:fail.length,deep});
}
(async()=>{await E.initPoseidon();for(const b of ['evidence','fullpipe'])await check(b,b==='fullpipe')})().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1)});
