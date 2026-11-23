'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');

const OUT = __dirname;
const CIRCOM = path.dirname(OUT);
const ROOT = path.dirname(CIRCOM);
const LOCKED = 'circom/m5_validation_20261122/manifest.json';
const FROZEN = [
  'circom/m4_results', 'circom/m5_validation_20261122', 'circom/m5b_supplements',
  'circom/m6_spectrum', 'moj_pilot', 'circom/build', 'review_artifact_v1.0-anon',
  'zk_acl_audit_artifact_v1.0-anon.zip',
];
const WORKLOADS = [
  ['synth_64', 'synth_N64_Q2', 'trace_N64_Q2.json', 6, 12, 34],
  ['synth_256', 'synth_N256_Q2', 'trace_N256_Q2.json', 8, 28, 31],
  ['synth_256_high_deny_churn', 'synth_N256_high_deny_churn', 'trace_N256_high_deny_churn.json', 8, 28, 32],
].map(([id, batchIV, trace, d, K_cov, steps]) => ({ id, batchIV, trace, d, K_cov, steps }));
const ARCHITECTURES = ['pure_full', 'delta_freeze', 'delta_lock'];
const LAYOUTS = {
  pure_lookup: ['scope_id','ver','cfg_root','policy_hash'],
  ckpt_lookup: ['scope_id','ver','cfg_root','aux_root','policy_hash'],
  strong: ['scope_id','prev_ver','new_ver','prev_cfg_root','prev_aux_root','new_cfg_root','policy_hash'],
  cert: ['scope_id','prev_ver','new_ver','prev_cfg_root','prev_aux_root','new_cfg_root','new_aux_root','policy_hash'],
  light_freeze: ['scope_id','prev_ver','new_ver','prev_cfg_root','new_cfg_root','policy_hash'],
  cert_freeze: ['scope_id','prev_ver','new_ver','prev_cfg_root','new_cfg_root','policy_hash'],
};
const PARTS = ['prep_ms', 'envelope_ms', 'witness_ms', 'prove_ms', 'verify_ms'];

function read(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = file + '.' + process.pid + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(data, null, 2) + '\n');
  fs.renameSync(temp, file);
}
function sha(file) {
  return new Promise((resolve,reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('data', x => h.update(x)).on('error', reject).on('end', () => resolve(h.digest('hex')));
  });
}

async function hashLock() {
  const locked = read(path.join(ROOT, LOCKED)).source_sha256;
  assert.equal(Object.keys(locked).length,7);
  const result = {};
  for (const [rel, expected] of Object.entries(locked)) {
    const actual = await sha(path.resolve(CIRCOM, rel));
    assert.equal(actual, expected, rel);
    result[rel] = actual;
  }
  return result;
}

function files(rel) {
  const file = path.join(ROOT, rel);
  if (fs.lstatSync(file).isSymbolicLink()) throw new Error('Unexpected symlink in sealed tree: ' + rel);
  if (!fs.statSync(file).isDirectory()) return [rel];
  return fs.readdirSync(file).sort().flatMap(name => files(rel + '/' + name));
}
async function frozenInventory() {
  const records = {};
  for (const entry of FROZEN) {
    for (const rel of files(entry)) {
      const file = path.join(ROOT, rel);
      records[rel] = { bytes: fs.statSync(file).size, sha256: await sha(file) };
    }
  }
  return records;
}

function host() {
  assert.equal(process.platform,'win32');
  assert.equal(process.version,'v24.21.0');
  assert.equal(process.env.ZKFW_WORKERS,'4');
  assert.equal(process.env.ZKFW_AFFINITY,'21760');
  const ifr = spawnSync('powershell.exe', ['-NoProfile','-Command',
    '(Get-Process -Id ' + process.pid + ').ProcessorAffinity.ToInt64()'],
    { encoding:'utf8', timeout:15000, windowsHide:true });
  assert.equal(ifr.status,0,ifr.stderr);
  assert.equal(ifr.stdout.trim(),'21760','The actual Windows process mask differs from the registered mask');
  const logical = os.cpus();
  assert.match(logical[0]?.model ?? '', /i7-12800HX/);
  assert(logical.length >= 4);
  const host = { node:process.version, cpu:logical[0].model, logical_cpus:logical.length,
    windows:os.version(), ram_bytes:os.totalmem(), affinity_mask:21760, worker_limit:4,
    node_flags:process.execArgv, frequency_and_temperature_recorded:false };
  os.cpus = () => logical.slice(0,4);
  return host;
}
function order(round) { return ARCHITECTURES.map((_, i) => ARCHITECTURES[(i+round-1)%3]); }
function circuits({d,K_cov}) {
  const tag = 'N' + (1<<d) + '_Q2';
  return { pure_full:'fw_full_pure_lookup_'+tag+'_b2_K'+K_cov,
    ckpt_full:'fw_full_ckpt_lookup_'+tag+'_b2_K'+K_cov,
    light_freeze:'fw_delta_light_freeze_'+tag+'_k4', cert_freeze:'fw_delta_cert_freeze_'+tag+'_k2_b2',
    strong_light:'fw_delta_light_strong_'+tag+'_k4', cert_lock:'fw_delta_cert_'+tag+'_k2_b2' };
}
function circuitFor(c,mode) {
  const key = {pure_lookup:'pure_full', ckpt_lookup:'ckpt_full', light_freeze:'light_freeze',
    cert_freeze:'cert_freeze', strong:'strong_light', cert:'cert_lock'}[mode];
  assert(key && c[key],mode);
  return c[key];
}
function msg(snapshot) {
  return Buffer.from(JSON.stringify(['zkfw-m7/snapshot/v1',
    snapshot.scope,snapshot.ver,snapshot.cfg,snapshot.policy]),'utf8');
}
function classify(mode) {
  assert(LAYOUTS[mode],mode);
  return mode.endsWith('lookup') ? 'F' : mode.startsWith('cert') ? 'C' : 'L';
}
function sumParts(row) {
  return PARTS.reduce((sum,key) => {
    assert(Number.isFinite(row[key]) && row[key] >= 0,key);
    return sum+row[key];
  },0);
}
function assertRoutes(run, iv) {
  assert.equal(run.rows.length,iv.rows.length);
  for (let i=0; i<iv.rows.length; i++) {
    const old = iv.rows[i], row = run.rows[i];
    if (row.mode!==old.mode || row.circuit!==old.circuit || row.changed_slots!==old.changed_slots) {
      throw new Error(JSON.stringify({id:run.id, step:i+1, expected:{
        mode:old.mode,circuit:old.circuit,changed_slots:old.changed_slots,reason:old.reason}, actual:row}));
    }
  }
}
module.exports = {OUT,CIRCOM,ROOT,LOCKED,FROZEN,WORKLOADS,ARCHITECTURES,LAYOUTS,PARTS,
  read,write,sha,hashLock,frozenInventory,host,order,circuits,circuitFor,msg,classify,sumParts,assertRoutes};
