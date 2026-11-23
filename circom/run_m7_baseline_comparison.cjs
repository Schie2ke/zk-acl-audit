'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const C = require('./m7_adoption_validation/common.cjs');
const host = C.host();
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const relative = name => path.relative(C.ROOT,name).split(path.sep).join('/');
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest();
const canonicalJson = value => Buffer.from(JSON.stringify(value),'utf8');
const domain = 'zkfw-m7/trusted-signer/v1';
const scope = 100;

// Independent of the certificate solver. Remove disjoint slabs that lie outside the cut.
function subtract(box, cut) {
  const hit = E.boxIntersect(box,cut);
  if (E.boxIsEmpty(hit)) return [box];
  const current = [...box], result = [];
  const restTcp = current[8] & (1^hit[8]), restUdp = current[9] & (1^hit[9]);
  if (restTcp || restUdp) result.push([...current.slice(0,8),restTcp,restUdp]);
  current[8]=hit[8]; current[9]=hit[9];
  for (let i=0; i<8; i+=2) {
    if (current[i]<hit[i]) {
      const piece=[...current]; piece[i+1]=hit[i]-1; result.push(piece); current[i]=hit[i];
    }
    if (current[i+1]>hit[i+1]) {
      const piece=[...current]; piece[i]=hit[i+1]+1; result.push(piece); current[i+1]=hit[i+1];
    }
  }
  return result;
}
function exactCheck(rules, policy) {
  const ordered = rules.map((rule,slot)=>({rule,slot})).filter(x=>x.rule.actionCode && !E.boxIsEmpty(x.rule.box10))
    .sort((a,b)=>a.rule.prio-b.rule.prio || a.slot-b.slot);
  for (const forb of policy) {
    let pending=[forb];
    for (const {rule} of ordered) {
      if (!pending.length) break;
      if (rule.action==='ALLOW') {
        if (pending.some(box=>!E.boxIsEmpty(E.boxIntersect(box,rule.box10)))) return false;
      } else {
        assert.equal(rule.action,'DENY');
        pending=pending.flatMap(box=>subtract(box,rule.box10));
      }
    }
  }
  return true;
}
function box9(box) { return [...box.slice(0,8), box[8] | (box[9]<<1)]; }
function boxBinary(box) {
  const bytes=Buffer.alloc(25);
  for (let i=0; i<4; i++) bytes.writeUInt32BE(box[i],i*4);
  for (let i=4; i<8; i++) bytes.writeUInt16BE(box[i],16+(i-4)*2);
  bytes[24]=box[8];
  return bytes;
}
function serializeACL(rules) {
  const rows=rules.map(rule=>({prio:rule.prio,action:rule.action,box:box9(rule.box10)}));
  const head=Buffer.alloc(3);
  head[0]=1; head.writeUInt16BE(rows.length,1);
  const items = rows.map(row=>{
    const prefix=Buffer.alloc(5);
    prefix.writeUInt32BE(row.prio,0); prefix[4]=E.ACTION_CODE[row.action];
    return Buffer.concat([prefix,boxBinary(row.box)]);
  });
  return { rows,binary:Buffer.concat([head,...items]),json:canonicalJson({version:1,rules:rows}) };
}
function u64(value) {
  const buf=Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(value)); return buf;
}
function field(value) {
  const n=BigInt(value); assert(n>=0n && n<(1n<<256n));
  return Buffer.from(n.toString(16).padStart(64,'0'),'hex');
}
function compactMsg(ver,cfg,policy,verdict) {
  return Buffer.concat([Buffer.from(domain+'\0'),u64(scope),u64(ver),cfg,policy,Buffer.from([Number(verdict)])]);
}
function measure(fixture,key) {
  const {rules,boxes}=fixture;
  const acl=serializeACL(rules);
  const canonicalPolicy=boxes.map(box9);
  const policyDigest=sha256(canonicalJson(canonicalPolicy));
  const sign_ms=[], verify_ms=[];
  const representations = {};
  let actualVerdict;
  for (let i=0;i<=50;i++) {
    const begin=performance.now();
    const verdict=exactCheck(rules,boxes), cfg=sha256(acl.binary);
    const message=compactMsg(i,cfg,policyDigest,verdict);
    const signature=crypto.sign(null,message,key.privateKey);
    const issued=performance.now();
    const verified=crypto.verify(null,message,key.publicKey,signature);
    const done=performance.now();
    assert(verified);
    assert.equal(verdict,fixture.oracle_verdict);
    if (i>0) {
      sign_ms.push(issued-begin); verify_ms.push(done-issued);
    }
    if (i===1) {
      const payload={domain,scope,ver:i,config_sha256:cfg.toString('hex'),
        policy_sha256:policyDigest.toString('hex'),verdict};
      const jsonSignature=crypto.sign(null,canonicalJson(payload),key.privateKey);
      assert(crypto.verify(null,canonicalJson(payload),key.publicKey,jsonSignature));
      Object.assign(representations,{
        acl:{binary_bytes:acl.binary.length,json_utf8_bytes:acl.json.length},
        trusted_signer:{binary_bytes:message.length+signature.length,
          json_utf8_bytes:canonicalJson({...payload,signature:jsonSignature.toString('base64')}).length},
      });
    }
    actualVerdict=verdict;
  }
  return { id:fixture.id,N:rules.length,Q:boxes.length,fixture_source:fixture.source,
    fixture_source_sha256:fixture.sha256, policy_sha256:policyDigest.toString('hex'),
    verdict:actualVerdict, warmups_excluded:1,samples:50,issuance_ms:M.stats(sign_ms),verification_ms:M.stats(verify_ms),
    raw_issuance_ms:sign_ms,raw_verification_ms:verify_ms,exact_oracle_cross_check:true,...representations };
}
function unpackProof(proof) {
  const {pi_a:a,pi_b:b,pi_c:c}=proof;
  assert.equal(proof.protocol,'groth16');
  assert.equal(proof.curve,'bn128');
  assert.equal(String(a[2]),'1'); assert.deepEqual(b[2].map(String),['1','0']);
  assert.equal(String(c[2]),'1');
  return [...a.slice(0,2),...b[0],...b[1],...c.slice(0,2)].map(field);
}

async function proofSizes() {
  const dir=path.join(C.CIRCOM,'m6_spectrum','proofs');
  const evidence=C.read(path.join(C.CIRCOM,'m6_spectrum','evidence_verification.json'));
  const verified=new Set(evidence.records.filter(r=>r.proof_verified && r.signed_snapshot_verified).map(r=>r.file));
  const bins={};
  for (const fn of fs.readdirSync(dir).sort()) {
    if (!verified.has(fn)) continue;
    const file=path.join(dir,fn), p=C.read(file);
    const n=Number(p.circuit.match(/_N(\d+)_/)[1]);
    const key=n+'/'+p.mode;
    if (bins[key]) continue;
    const s=p.snapshot, sig=Buffer.from(s.signature,'base64');
    assert.equal(sig.length,64);
    const packed=Buffer.concat([Buffer.from([1,Object.keys(C.LAYOUTS).indexOf(p.mode)]),
      ...unpackProof(p.proof),Buffer.from([p.publicSignals.length]),...p.publicSignals.map(field),
      u64(s.scope),u64(s.ver),field(s.cfg),field(s.policy),sig]);
    const json=canonicalJson({relation:p.mode,proof:p.proof,publicSignals:p.publicSignals,signed_snapshot:s});
    const vk=M.artifacts(p.circuit).vk;
    const publicKey=crypto.createPublicKey(p.snapshot_public_key_pem);
    bins[key]={source:relative(file),source_sha256:await C.sha(file),circuit:p.circuit,
      binary_bytes:packed.length,json_utf8_bytes:json.length,public_signal_count:p.publicSignals.length,
      reusable_ed25519_spki_der_bytes:publicKey.export({type:'spki',format:'der'}).length,
      reusable_vk_json_utf8_bytes:fs.statSync(vk).size,vk_sha256:await C.sha(vk)};
  }
  return [16,64,256].flatMap(n=>Object.keys(C.LAYOUTS).map(mode=>{
    const sample=bins[n+'/'+mode];
    return sample ? {N:n,mode,status:'observed_serialization',...sample} :
      {N:n,mode,status:'unavailable',reason:'No verified sample of this capacity and relation in sealed Batch IV'};
  }));
}

async function main() {
  assert.equal(M.environment().snarkjs,'0.7.5');
  const files = [
    ['moj_16',path.join(C.ROOT,'moj_pilot','moj_stageB_traces.json'),data=>{
      const t=data.traces['cica-production/general-private/ingress'];
      return [t.init_snapshot.rules,t.forbidden_boxes];
    }],
    ...C.WORKLOADS.slice(0,2).map(w=>[w.id,path.join(C.ROOT,w.trace), t=>[t.init_rules,t.forbidden_boxes]]),
  ];
  const fixtures = [];
  for (const [id,file,extract] of files) {
    const [raw,policy]=extract(C.read(file));
    fixtures.push({id,source:relative(file),sha256:await C.sha(file),
      rules:raw.map(E.parseRuleObj),boxes:policy.map(E.box9to10)});
  }
  // Cross-check both admitted fixtures and a synthetic failing control, outside timing.
  const unsafeControl = {rules:[{prio:1,action:'ALLOW',box:box9(fixtures[0].boxes[0])}],
    boxes:[box9(fixtures[0].boxes[0])]};
  const input=fixtures.map(f=>({rules:serializeACL(f.rules).rows,boxes:f.boxes.map(box9)}));
  const oracle=spawnSync('python', [path.join(C.OUT,'baseline_oracle.py')], {
    cwd:C.ROOT,input:JSON.stringify([...input,unsafeControl]),
    encoding:'utf8',timeout:30000,windowsHide:true});
  assert.equal(oracle.status,0,oracle.stderr);
  const results=JSON.parse(oracle.stdout);
  assert.equal(results.length,4); assert.equal(results[3],false);
  assert.equal(exactCheck(unsafeControl.rules.map(E.parseRuleObj),unsafeControl.boxes.map(E.box9to10)),false);
  fixtures.forEach((f,i)=>{f.oracle_verdict=results[i]; assert.equal(f.oracle_verdict,true);});
  const key=crypto.generateKeyPairSync('ed25519');
  const samples=fixtures.map(f=>measure(f,key));
  const sizes=await proofSizes();
  assert.equal(sizes.length,18);
  C.write(path.join(C.OUT,'trusted_signer_baseline.json'),{
    complete:true,batch:'V',created_utc:new Date().toISOString(),host,samples,
    timing_scope:'SHA-256 of compact canonical configuration bytes; cached policy digest; exact first match, message construction and Ed25519 sign; standalone verify. Serialization and key generation are outside timing.',
    p95_definition:'nearest rank ceil(0.95*n)',
    binary_acl:'v1 u8, N u16 BE, then per slot priority u32, action u8, 4 IPv4 bounds each u32, 4 port bounds each u16, mask u8',
    binary_attestation:'NUL-terminated UTF-8 domain, scope and version u64 BE, 32-byte configuration and policy SHA-256 digests, Boolean byte, raw signature 64 bytes',
    binary_groth16:'v1 and relation u8, eight big-endian 32-byte affine coordinates in snarkjs order, signal count u8 and 32-byte fields, snapshot scope/version u64 BE, root/policy 32 bytes each, raw signature 64 bytes; fixed snapshot domain inferred from session',
    byte_scope:'Each representation counts the stated per-message data only. No compression, file indent, certificate files or private key. JSON uses JSON.stringify UTF-8. Public assets listed separately.',
    reusable_trusted_signer_spki_der_bytes:key.publicKey.export({type:'spki',format:'der'}).length,
    groth16_size_samples:sizes,
    sealed_evidence_usage:'Batch IV serialized specimens supply sizes only. No prior timings are used.',
  });
  console.log(JSON.stringify(samples.map(s=>({id:s.id,N:s.N,issue_p50_ms:s.issuance_ms.p50,
    issue_p95_ms:s.issuance_ms.p95,verify_p50_ms:s.verification_ms.p50}))));
  process.exit(0);
}
main().catch(err=>{console.error(err);process.exit(1);});
