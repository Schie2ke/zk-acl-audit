'use strict';

// Isolated bridge runner. A concurrent writer replaced the root-level entry;
// this file deliberately does not modify that entry or any frozen output.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),os=require('node:os');
const assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),{performance}=require('node:perf_hooks');
const rawCpus=os.cpus();os.cpus=()=>rawCpus.slice(0,4);
const HERE=path.resolve(__dirname,'..'),OUT=__dirname,BUILD=path.join(OUT,'build_bridge'),WRAPPERS=path.join(OUT,'bridge_wrappers');
const E=require(path.join(HERE,'fw_zk_engine.cjs')),M=require(path.join(HERE,'fw_m4_measure.cjs'));
const DEPS=process.env.ZKFW_NODE_MODULES||path.resolve(HERE,'../../issuer-hiding-recruitment/node_modules');
const MANIFEST=path.join(OUT,'bridge_build_manifest.json');
const names=['fw_full_pure_lookup_N256_Q2_b2_K12','fw_full_ckpt_lookup_N256_Q2_b2_K12'];
const read=p=>JSON.parse(fs.readFileSync(p));
const write=(p,x)=>{fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,JSON.stringify(x,null,2)+'\n');};
const objectHash=x=>crypto.createHash('sha256').update(JSON.stringify(x)).digest('hex');
function artifacts(name){
  assert(names.includes(name));const d=path.resolve(BUILD,name);assert(d.startsWith(path.resolve(BUILD)+path.sep));
  return {r1cs:path.join(d,name+'.r1cs'),wasm:path.join(d,name+'_js',name+'.wasm'),zkey:path.join(d,name+'.zkey'),vk:path.join(d,'verification_key.json')};
}
function header(file,wanted){
  const fd=fs.openSync(file,'r');
  try{const h=Buffer.alloc(12);assert.equal(fs.readSync(fd,h,0,12,0),12);let p=12;
    for(let i=0;i<h.readUInt32LE(8);i++){const s=Buffer.alloc(12);assert.equal(fs.readSync(fd,s,0,12,p),12);
      const n=Number(s.readBigUInt64LE(4));assert(Number.isSafeInteger(n));
      if(s.readUInt32LE(0)===wanted){const b=Buffer.alloc(Math.min(n,256));assert.equal(fs.readSync(fd,b,0,b.length,p+12),b.length);return b;}p+=12+n;}
    throw Error('Missing binary header '+wanted);
  }finally{fs.closeSync(fd);}
}
function metrics(f){
  const h=header(f.r1cs,1),o=4+h.readUInt32LE(0),z=header(f.zkey,2),r=4+z.readUInt32LE(0),c=r+4+z.readUInt32LE(r);
  return {wires:h.readUInt32LE(o),constraints:h.readUInt32LE(o+24),public_inputs:h.readUInt32LE(o+4)+h.readUInt32LE(o+8),
    domain:z.readUInt32LE(c+8),zkey_bytes:fs.statSync(f.zkey).size,vk_bytes:fs.statSync(f.vk).size};
}
function localProofApi(){
  const project=path.resolve(HERE,'..'),cache=new Map();
  const relative=p=>path.relative(project,p).replaceAll('\\','/');
  const layouts={pure_lookup:['scope_id','ver','cfg_root','policy_hash'],ckpt_lookup:['scope_id','ver','cfg_root','aux_root','policy_hash']};
  return {
    provider:'self_contained_bridge',
    init:()=>E.initPoseidon(),
    circuit:(name,af)=>{
      assert(/^fw_full_(pure|ckpt)_lookup_N(64|256)_Q2_b2_K12$/.test(name));
      if(!cache.has(name))cache.set(name,{name,files:af,wasm:fs.readFileSync(af.wasm),vk:read(af.vk),zkey:{type:'mem',data:fs.readFileSync(af.zkey)},...metrics(af)});
      return cache.get(name);
    },
    authority:(id,outRoot)=>{
      const pair=crypto.generateKeyPairSync('ed25519'),file=path.join(outRoot,'authorities',`bridge_${crypto.randomUUID()}.pem`);
      fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,pair.publicKey.export({type:'spki',format:'pem'}));
      return {...pair,id,file};
    },
    prove:async({id,kind,circuit,mode,input,authority,anchor,policy,scope,outRoot})=>{
      assert(layouts[mode]);assert.equal(scope,'100');assert.equal(String(input.policy_hash),policy);assert.equal(anchor,null);
      const expectedMode=circuit.name.includes('_ckpt_')?'ckpt_lookup':'pure_lookup';assert.equal(mode,expectedMode);
      const snapshot=M.signSnapshot(authority.privateKey,{scope,ver:String(input.ver),cfg:String(input.cfg_root),policy});
      const before=performance.now();
      M.checkEnvelope({snapshot,publicKey:authority.publicKey,expectedScope:scope,expectedPolicy:policy,name:circuit.name,
        whitelist:new Map([[circuit.name,mode]]),mode,input,anchor});
      const envelope_ms=performance.now()-before;
      const result=await M.proveAndVerify(circuit,input,{retain:true,inspect:signals=>M.checkSignals(mode,signals,input)});
      const proof=result.proof_evidence;delete result.proof_evidence;
      const file=path.join(outRoot,'proofs',`bridge_${crypto.randomUUID()}.json`),expectedPublic=Object.fromEntries(layouts[mode].map(key=>[key,input[key]]));
      write(file,{id,kind,circuit:circuit.name,mode,...proof,snapshot:{...snapshot,signature:snapshot.signature.toString('base64')}});
      const record={id,kind,circuit:circuit.name,mode,proof_file:relative(file),authority_file:relative(authority.file),
        verification_key_file:relative(circuit.files.vk),verification_key_sha256:await M.sha256(circuit.files.vk),
        expected_scope:scope,expected_policy:policy,expected_public:expectedPublic,anchor:null,proof_api:'self_contained_bridge_v1'};
      return {timings:{...result,envelope_ms,verified:true},record};
    },
  };
}
function run(label,args){
  const t=performance.now(),p=spawnSync(process.execPath,['--max-old-space-size=8192','--require',path.join(OUT,'bridge_cap_workers.cjs'),path.join(DEPS,'snarkjs/build/cli.cjs'),...args],
    {cwd:HERE,encoding:'utf8',windowsHide:true,maxBuffer:128*1024*1024,env:{...process.env,ZKFW_WORKERS:'4'}});
  fs.mkdirSync(path.join(OUT,'bridge_logs'),{recursive:true});fs.writeFileSync(path.join(OUT,'bridge_logs',label+'.log'),(p.stdout||'')+(p.stderr||''));
  if(p.status!==0)throw Error(label+' failed: '+p.status+'\n'+p.stdout+'\n'+p.stderr);
  return {ms:performance.now()-t,stdout:(p.stdout||'').replace(/\x1b\[[0-9;]*m/g,'')};
}
function info(s){const v=p=>{const m=s.match(p);assert(m);return Number(m[1]);};return {
  wires:v(/#\s*of\s*Wires:\s*(\d+)/i),constraints:v(/#\s*of\s*Constraints:\s*(\d+)/i),
  public_inputs:v(/#\s*of\s*Public\s*Inputs:\s*(\d+)/i),private_inputs:v(/#\s*of\s*Private\s*Inputs:\s*(\d+)/i),outputs:v(/#\s*of\s*Outputs:\s*(\d+)/i)};}
function selectPtau(bound){const candidates=[
  [17,process.env.ZKFW_PTAU17||path.resolve(HERE,'../../work/jisa-v7-final/build/pot17_research_final.ptau')],
  [18,process.env.ZKFW_PTAU18||path.resolve(HERE,'../../work/jisa-v9-revision/build/power18.ptau')],
  [19,path.join(HERE,'build/pot19_research_final.ptau')],[20,path.join(HERE,'build/pot20_research_final.ptau')]];
  const p=candidates.find(([power,file])=>bound<=2**power&&fs.existsSync(file));assert(p,'No sufficient existing ptau');return {power:p[0],file:p[1]};}
function fixtures(){
  const trace=read(path.join(HERE,'../trace_N64_Q2.json'));assert.equal(trace.init_rules.length,64);
  const policyBoxes10=trace.forbidden_boxes.map(E.box9to10),result=[];
  for(const n of [64,256])for(const mode of ['pure_lookup','ckpt_lookup']){
    const rules=trace.init_rules.map(E.parseRuleObj);while(rules.length<n)rules.push({...E.DUMMY_RULE,box10:[...E.EMPTY_BOX10]});
    const d=Math.log2(n),state=E.buildStateFromRules(d,rules,E.makeRng(551212));
    const risk=rules.reduce((s,r)=>s+(r.actionCode===2?policyBoxes10.filter(p=>!E.boxIsEmpty(E.boxIntersect(p,r.box10))).length:0),0);
    assert.equal(risk,4);assert(risk<=12);
    const built=E.buildFullCircuitInput({d,Q:2,b:2,K_cov:12,scopeId:100,ver:0,policyBoxes10,rules,cfgTree:state.cfgTree,cfgSalts:state.cfgSalts,rng:E.makeRng(651212),backend:mode});
    assert(built.ok,built.reason);assert.equal(built.riskyCount,risk);
    result.push({id:`bridge_N${n}_${mode}_K12`,n,mode,name:`fw_full_${mode}_N${n}_Q2_b2_K12`,result:built,rules,policyBoxes10,
      sourceRulesHash:objectHash(trace.init_rules),prefixSaltHash:objectHash(state.cfgSalts.slice(0,64).map(String))});
  }
  assert(result.every(f=>f.prefixSaltHash===result[0].prefixSaltHash));return result;
}
async function describe(){
  await E.initPoseidon();const description={schema:1,source_trace_file:'../trace_N64_Q2.json',
    source_trace_sha256:await M.sha256(path.join(HERE,'../trace_N64_Q2.json')),cfg_seed:551212,aux_seed:651212,
    single_factor_between_N:'N only; same backend, K_cov=12, Q=2, b=2, active rules, policy, solver strategy and first64 salts',
    descriptions:fixtures().map(f=>({id:f.id,n:f.n,mode:f.mode,K_cov:12,Q:2,b:2,risky_instances:f.result.riskyCount,
      total_slots:f.rules.length,active_rules:f.rules.filter(r=>r.actionCode!==0).length,dummy_slots:f.rules.filter(r=>r.actionCode===0).length,
      source_rules_sha256:f.sourceRulesHash,first_64_cfg_salts_sha256:f.prefixSaltHash,policy_boxes_sha256:objectHash(f.policyBoxes10),
      construction:f.n===64?'Exact original trace_N64_Q2 initial 64 slots':'Exact same original first 64 slots, append 192 canonical DUMMY slots; no active rule or policy changes'}))};
  write(path.join(OUT,'bridge_fixture_description.json'),description);return description;
}
async function prepare(){
  fs.mkdirSync(BUILD,{recursive:true});fs.mkdirSync(WRAPPERS,{recursive:true});
  const sources={};for(const f of ['fw_common.circom','fw_full_lookup_tpl.circom','fw_full_risk_pool.circom','fw_full_pure_lookup_tpl.circom','fw_full_ckpt_lookup_tpl.circom'])sources[f]=await M.sha256(path.join(HERE,'circuits',f));
  const manifest=fs.existsSync(MANIFEST)?read(MANIFEST):{schema:1,created_utc:new Date().toISOString(),purpose:'N-only fixed-Kcov=12 bridge',core_source_sha256:sources,circom_opt:'--O2',node:process.version,
    circom2:read(path.join(DEPS,'circom2/package.json')).version,circomlib:read(path.join(DEPS,'circomlib/package.json')).version,snarkjs:read(path.join(DEPS,'snarkjs/package.json')).version,circuits:{}};
  assert.deepEqual(manifest.core_source_sha256,sources);
  const {CircomRunner,bindings}=require(path.join(DEPS,'circom2')),compiler=fs.readFileSync(path.join(DEPS,'circom2/circom.wasm'));
  process.chdir(HERE);
  for(const name of names){const f=artifacts(name),directory=path.dirname(f.r1cs),checkpoint=name.includes('_ckpt_');
    const source=path.join(WRAPPERS,name+'.circom'),wrapper=`pragma circom 2.0.0;\ninclude "fw_full_${checkpoint?'ckpt':'pure'}_lookup_tpl.circom";\ncomponent main {public [scope_id, ver, cfg_root, ${checkpoint?'aux_root, ':''}policy_hash]} = FullAuditLookup(8, 2, 2, 12, ${checkpoint?1:0});\n`;
    if(fs.existsSync(source))assert.equal(fs.readFileSync(source,'utf8'),wrapper);else fs.writeFileSync(source,wrapper);
    if(manifest.circuits[name]?.setup_done){for(const [type,file]of Object.entries(f))assert.equal(await M.sha256(file),manifest.circuits[name].artifacts[type].sha256);console.log('BRIDGE SETUP EXISTS '+name);continue;}
    fs.mkdirSync(directory,{recursive:true});const started=performance.now();console.log('BRIDGE COMPILE '+name);
    const runner=new CircomRunner({args:[path.relative(HERE,source).replaceAll('\\','/'),'-l','circuits','-l','circomlib','--r1cs','--wasm','--sym','--O2','-o',path.relative(HERE,directory).replaceAll('\\','/')],env:process.env,preopens:{'.':'.'},bindings:{...bindings,fs,path:path.posix}});
    await runner.execute(compiler);const compile_ms=performance.now()-started,counts=info(run(name+'.r1cs_info',['r1cs','info',f.r1cs]).stdout),ptau=selectPtau(counts.constraints+counts.public_inputs+16);
    console.log(`BRIDGE SETUP ${name} constraints=${counts.constraints} ptau=${ptau.power}`);
    const setup=run(name+'.setup',['groth16','setup',f.r1cs,ptau.file,f.zkey]);run(name+'.export_vk',['zkey','export','verificationkey',f.zkey,f.vk]);
    const a={};for(const [type,file]of Object.entries(f))a[type]={file:path.relative(HERE,file).replaceAll('\\','/'),bytes:fs.statSync(file).size,sha256:await M.sha256(file)};
    manifest.circuits[name]={name,...counts,compile_ms,setup_ms:setup.ms,setup_done:true,ptau_power:ptau.power,ptau_file:ptau.file,wrapper_sha256:await M.sha256(source),artifacts:a};write(MANIFEST,manifest);
  }
  console.log(JSON.stringify(await describe(),null,2));
}
async function measure(){
  assert.equal(process.env.ZKFW_WORKERS,'4');assert.equal(process.env.ZKFW_AFFINITY,'21760');
  const commonFile=path.join(HERE,'m5b_common.cjs'),C=fs.existsSync(commonFile)&&!process.argv.includes('--self-contained')?require(commonFile):localProofApi();await C.init();
  const description=read(path.join(OUT,'bridge_fixture_description.json'));
  assert.equal(description.source_trace_sha256,await M.sha256(path.join(HERE,'../trace_N64_Q2.json')));
  const list=fixtures(),records=[],evidence=[];
  for(const f of list){const af=f.n===64?M.artifacts(f.name):artifacts(f.name),circuit=await C.circuit(f.name,af),authority=await C.authority(f.id,OUT);
    const record={id:f.id,n:f.n,mode:f.mode,circuit:f.name,K_cov:12,Q:2,b:2,risky_instances:f.result.riskyCount,...metrics(af),excluded_warmups:1,measured_repetitions:5,rows:[]};
    for(let repeat=-1;repeat<5;repeat++){
      const measured=await C.prove({id:`${f.id}_${repeat<0?'warmup':'r'+(repeat+1)}`,kind:'n256_k12_bridge_micro',circuit,mode:f.mode,input:f.result.input,authority,anchor:null,policy:String(f.result.input.policy_hash),scope:'100',outRoot:OUT});
      const t=measured.timings||measured;for(const key of ['witness_ms','prove_ms','verify_ms','envelope_ms'])assert(Number.isFinite(t[key])&&t[key]>=0,key);
      assert.equal(globalThis.curve_bn128?.tm?.concurrency,4);assert(measured.record&&typeof measured.record==='object','Common API must return evidence record');
      const row={...t,total_ms:t.witness_ms+t.prove_ms+t.verify_ms+t.envelope_ms,actual_workers:4};evidence.push(measured.record);
      if(repeat<0)record.warmup=row;else record.rows.push(row);write(path.join(OUT,'bridge_evidence_index.json'),{records:evidence});
      console.log(`BRIDGE MICRO ${f.id} ${repeat<0?'warmup':repeat+1}`);
    }
    record.summary={};for(const key of ['witness_ms','prove_ms','verify_ms','envelope_ms','total_ms'])record.summary[key]=M.stats(record.rows.map(r=>r[key]));
    records.push(record);write(path.join(OUT,'n256_k12_bridge_micro.partial.json'),{complete:false,records,fixture_description:description});
  }
  write(path.join(OUT,'n256_k12_bridge_micro.json'),{complete:true,records,fixture_description:description,
    resources:{workers:4,affinity:'21760',actual_logical_cpus:rawCpus.length},measurement_order:list.map(f=>f.id),proof_api:C.provider||'root_common',
    interpretation:'Same-batch fixed-Kcov=12 N-only bridge; no old M4/M5A timings are imported',
    limitations:['Five repeats per fixed static fixture; fixed fixture order, not a production-frequency estimate.',
      'Old N256 K28 experiments use a different active-rule fixture; their difference alone does not identify a pure Kcov effect.',
      'Padding N64 to N256 is a controlled mechanism fixture, not a claim that a real ACL requires N256.']});
}
async function verify(){
  await E.initPoseidon();const project=path.resolve(HERE,'..'),index=read(path.join(OUT,'bridge_evidence_index.json')),
    description=read(path.join(OUT,'bridge_fixture_description.json')),list=fixtures(),seen=new Set(),keys=new Map(),authorityByFixture=new Map(),records=[];
  assert.equal(description.source_trace_sha256,await M.sha256(path.join(HERE,'../trace_N64_Q2.json')));
  assert.equal(index.records.length,24,'Expected four static fixtures with one warmup and five trials each');
  const inside=(relative,directory)=>{assert(typeof relative==='string'&&!path.isAbsolute(relative));const f=path.resolve(project,relative);assert(f.startsWith(path.resolve(OUT,directory)+path.sep));return f;};
  for(const record of index.records){
    const fixture=list.find(f=>record.id?.startsWith(f.id+'_'));assert(fixture,'Unknown bridge fixture');
    assert(['warmup','r1','r2','r3','r4','r5'].includes(record.id.slice(fixture.id.length+1)));
    assert(!seen.has(record.id),'Duplicate trial ID');seen.add(record.id);
    assert.equal(record.circuit,fixture.name);assert.equal(record.mode,fixture.mode);
    const proofFile=inside(record.proof_file,'proofs'),proof=read(proofFile),authorityFile=inside(record.authority_file,'authorities');
    if(authorityByFixture.has(fixture.id))assert.equal(authorityByFixture.get(fixture.id),authorityFile);else authorityByFixture.set(fixture.id,authorityFile);
    const publicKey=crypto.createPublicKey(fs.readFileSync(authorityFile));
    assert.equal(proof.circuit,fixture.name);assert.equal(proof.mode,fixture.mode);
    M.checkSignals(fixture.mode,proof.publicSignals,fixture.result.input);
    M.checkEnvelope({snapshot:{...proof.snapshot,signature:Buffer.from(proof.snapshot.signature,'base64')},publicKey,
      expectedScope:'100',expectedPolicy:fixture.result.input.policy_hash,name:fixture.name,whitelist:new Map([[fixture.name,fixture.mode]]),
      mode:fixture.mode,input:fixture.result.input,anchor:null});
    const af=fixture.n===64?M.artifacts(fixture.name):artifacts(fixture.name);
    if(!keys.has(fixture.name))keys.set(fixture.name,read(af.vk));
    assert.equal(await M.sha256(af.vk),record.verification_key_sha256);
    assert(await M.snarkjs.groth16.verify(keys.get(fixture.name),proof.publicSignals,proof.proof));
    records.push({id:record.id,proof_file:record.proof_file,sha256:await M.sha256(proofFile),proof_verified:true,
      snapshot_verified:true,canonical_fixture_public_signals_verified:true,authority_file:record.authority_file});
  }
  const references=new Set(records.map(r=>path.resolve(project,r.proof_file))),unreferenced=[];
  for(const entry of fs.readdirSync(path.join(OUT,'proofs'),{withFileTypes:true})){
    if(!entry.isFile()||!entry.name.endsWith('.json'))continue;const f=path.join(OUT,'proofs',entry.name),data=read(f);
    if((entry.name.startsWith('bridge_')||data.kind==='n256_k12_bridge_micro')&&!references.has(path.resolve(f)))unreferenced.push(path.relative(project,f).replaceAll('\\','/'));
  }
  assert.equal(unreferenced.length,0,'Unreferenced bridge proof files');
  write(path.join(OUT,'bridge_evidence_verification.json'),{complete:true,proofs:records.length,bridge_namespace_unreferenced_proof_files:unreferenced,
    source_trace_sha256:description.source_trace_sha256,independently_recomputed_static_fixtures:true,records,
    boundary:'This receipt covers bridge proofs only; the root M5B verifier must cover all supplement and MoJ Stage B namespaces.'});
  console.log(JSON.stringify({complete:true,bridge_proofs:records.length,unreferenced:unreferenced.length}));
}
async function main(){if(process.argv.includes('--prepare'))await prepare();else if(process.argv.includes('--measure'))await measure();else if(process.argv.includes('--verify'))await verify();else throw Error('Use --prepare, --measure or --verify');}
module.exports={fixtures,artifacts,metrics};
if(require.main===module)main().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1);});
