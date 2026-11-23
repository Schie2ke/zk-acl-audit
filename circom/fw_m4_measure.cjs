'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const deps = process.env.ZKFW_NODE_MODULES || path.resolve(__dirname, '../../issuer-hiding-recruitment/node_modules');
const snarkjs = require(path.join(deps, 'snarkjs'));

function artifacts(name) {
  if (!/^fw_[a-zA-Z0-9_]+$/.test(name)) throw new Error('Invalid circuit name');
  const dir = path.join(__dirname, 'build', name);
  return {
    r1cs: path.join(dir, name + '.r1cs'),
    zkey: path.join(dir, name + '.zkey'),
    wasm: path.join(dir, name + '_js', name + '.wasm'),
    vk: path.join(dir, 'verification_key.json'),
  };
}

function section(bytes, id) {
  if (bytes.length < 12) throw new Error('Truncated binary container');
  const count = bytes.readUInt32LE(8);
  let offset = 12;
  for (let i = 0; i < count; i++) {
    const type = bytes.readUInt32LE(offset);
    const size = Number(bytes.readBigUInt64LE(offset + 4));
    const end = offset + 12 + size;
    if (!Number.isSafeInteger(end) || end > bytes.length) throw new Error('Invalid binary section size');
    if (type === id) return bytes.subarray(offset + 12, end);
    offset = end;
  }
  throw new Error('Missing binary section ' + id);
}

function domainSize(zkey) {
  const header = section(zkey, 2);
  const rOffset = 4 + header.readUInt32LE(0);
  const counts = rOffset + 4 + header.readUInt32LE(rOffset);
  return header.readUInt32LE(counts + 8);
}

function loadCircuit(name) {
  const files = artifacts(name);
  const before = performance.now();
  const binary = fs.readFileSync(files.zkey);
  const wasm = fs.readFileSync(files.wasm);
  const vkBytes = fs.readFileSync(files.vk);
  const vk = JSON.parse(vkBytes);
  const loadMs = performance.now() - before;
  return {
    name, files, wasm, vk, loadMs, domainSize: domainSize(binary),
    zkey: { type: 'mem', data: binary },
    zkeyBytes: binary.length,
    vkBytes: vkBytes.length,
  };
}

function witnessDensity(witness) {
  const bytes = Buffer.from(witness.data.buffer, witness.data.byteOffset, witness.data.byteLength);
  const header = section(bytes, 1);
  const fieldBytes = header.readUInt32LE(0);
  const wires = header.readUInt32LE(4 + fieldBytes);
  const values = section(bytes, 2);
  if (values.length !== fieldBytes * wires) throw new Error('Unexpected witness format');
  let nonzero = 0;
  for (let offset = 0; offset < values.length; offset += fieldBytes) {
    if (values.subarray(offset, offset + fieldBytes).some(byte => byte !== 0)) nonzero++;
  }
  return { wires, nonzero, fraction: nonzero / wires };
}

async function proveAndVerify(circuit, input, { density = false, inspect = null, retain = false } = {}) {
  const wtns = { type: 'mem' };
  const start = performance.now();
  await snarkjs.wtns.calculate(input, circuit.wasm, wtns);
  const afterWitness = performance.now();
  const result = await snarkjs.groth16.prove(circuit.zkey, wtns);
  const afterProve = performance.now();
  const ok = await snarkjs.groth16.verify(circuit.vk, result.publicSignals, result.proof);
  if (!ok) throw new Error('Groth16 verification failed for ' + circuit.name);
  if (inspect) inspect(result.publicSignals);
  const afterVerify = performance.now();
  return {
    witness_ms: afterWitness - start,
    prove_ms: afterProve - afterWitness,
    verify_ms: afterVerify - afterProve,
    ...(retain ? { proof_evidence: result } : {}),
    ...(density ? { witness_density: witnessDensity(wtns) } : {}),
  };
}

function sha256(file) {
  const hash = crypto.createHash('sha256');
  return new Promise((resolve, reject) => {
    fs.createReadStream(file).on('data', data => hash.update(data)).on('error', reject)
      .on('end', () => resolve(hash.digest('hex')));
  });
}

function stats(values) {
  if (!values.length) return null;
  const s = [...values].sort((a, b) => a - b);
  const p = percentile => s[Math.max(0, Math.ceil(percentile * s.length) - 1)];
  return {
    n: s.length, mean: s.reduce((sum, value) => sum + value, 0) / s.length,
    p50: (s[Math.floor((s.length - 1) / 2)] + s[Math.floor(s.length / 2)]) / 2,
    p95: p(0.95), max: s[s.length - 1],
  };
}

function environment() {
  const { spawnSync } = require('node:child_process');
  const probe = os.platform() === 'win32'
    ? spawnSync('powershell.exe', ['-NoProfile', '-Command',
      '(Get-CimInstance Win32_Processor | Measure-Object NumberOfCores -Sum).Sum'], { encoding: 'utf8' })
    : spawnSync('lscpu', ['-p=CORE,SOCKET'], { encoding: 'utf8' });
  const cpu = os.cpus();
  const physical = probe.status === 0 && (os.platform() === 'win32' ? Number(probe.stdout.trim())
    : new Set(probe.stdout.trim().split('\n').filter(line => !line.startsWith('#'))).size);
  return {
    cpu: cpu[0]?.model, logical_cpus: cpu.length, available_parallelism: os.availableParallelism(),
    physical_cores: physical || null, ram_bytes: os.totalmem(),
    os: os.version(), os_release: os.release(), arch: os.arch(), node: process.version,
    snarkjs: JSON.parse(fs.readFileSync(path.join(deps, 'snarkjs/package.json'))).version,
    ffjavascript: JSON.parse(fs.readFileSync(path.join(deps, 'ffjavascript/package.json'))).version,
  };
}

function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
}

const layouts = {
  pure_lookup: ['scope_id', 'ver', 'cfg_root', 'policy_hash'],
  ckpt_lookup: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  merkle: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  light: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  strong: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  cert: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'new_aux_root', 'policy_hash'],
};

function snapshotMessage(snapshot) {
  return Buffer.from(JSON.stringify(['zkfw-m4/snapshot/v1', snapshot.scope, snapshot.ver,
    snapshot.cfg, snapshot.policy]));
}

function signSnapshot(privateKey, snapshot) {
  return { ...snapshot, signature: crypto.sign(null, snapshotMessage(snapshot), privateKey) };
}

function checkEnvelope({ snapshot, publicKey, expectedScope, expectedPolicy, name, whitelist, mode, input, anchor }) {
  if (whitelist.get(name) !== mode) throw new Error('CIRCUIT_ID_NOT_ALLOWED');
  if (!crypto.verify(null, snapshotMessage(snapshot), publicKey, snapshot.signature)) throw new Error('INVALID_CP_SIGNATURE');
  if (String(input.scope_id) !== expectedScope || snapshot.scope !== expectedScope ||
      String(input.policy_hash) !== expectedPolicy || snapshot.policy !== expectedPolicy ||
      String(input.ver ?? input.new_ver) !== snapshot.ver ||
      String(input.cfg_root ?? input.new_cfg_root) !== snapshot.cfg) throw new Error('SNAPSHOT_MISMATCH');
  if (input.prev_ver !== undefined && (!anchor || input.prev_ver !== anchor.ver ||
      input.prev_cfg_root !== anchor.cfg || input.prev_aux_root !== anchor.aux)) throw new Error('ANCHOR_MISMATCH');
  if (anchor && BigInt(snapshot.ver) !== BigInt(anchor.ver) + 1n) throw new Error('VERSION_DISCONTINUITY');
}

function checkSignals(mode, proofSignals, input) {
  const expected = layouts[mode].flatMap(field => input[field]).map(String);
  if (proofSignals.length !== expected.length ||
      expected.some((value, index) => String(proofSignals[index]) !== value)) {
    throw new Error('PROOF_PUBLIC_SIGNALS_MISMATCH');
  }
}

module.exports = { snarkjs, artifacts, loadCircuit, proveAndVerify, sha256, stats, environment, writeJson,
  signSnapshot, checkEnvelope, checkSignals };
