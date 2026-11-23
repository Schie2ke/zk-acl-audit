'use strict';

if (require('./build_workspace.cjs').startBuild(__filename)) return;
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');

const HERE = __dirname;
const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(HERE, '../node_modules');
const SNARKJS_CLI = path.join(DEPS, 'snarkjs', 'build', 'cli.cjs');
const { CircomRunner, bindings } = require(path.join(DEPS, 'circom2'));
const CIRCOM_WASM = fs.readFileSync(path.join(DEPS, 'circom2', 'circom.wasm'));

const PTAU_17 = process.env.ZKFW_PTAU17 || path.resolve(HERE, 'build/pot17_research_final.ptau');
const PTAU_18 = process.env.ZKFW_PTAU18 || path.resolve(HERE, 'build/power18.ptau');
const PTAU_19 = process.env.ZKFW_PTAU19 || path.join(HERE, 'build', 'pot19_research_final.ptau');
const PTAU_20 = process.env.ZKFW_PTAU20 || path.join(HERE, 'build', 'pot20_research_final.ptau');

const CIRCUITS = [
  'fw_delta_light_freeze_N128_Q2_k4',
  'fw_delta_light_strong_N128_Q2_k4',
  'fw_delta_cert_freeze_N128_Q2_k2_b2',
  'fw_delta_cert_N128_Q2_k2_b2',
  'fw_full_pure_lookup_N128_Q2_b2_K28',
  'fw_full_ckpt_lookup_N128_Q2_b2_K28',
];

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

function runSnark(label, cmdArgs) {
  const t0 = performance.now();
  const r = spawnSync(process.execPath, ['--max-old-space-size=8192', SNARKJS_CLI, ...cmdArgs], {
    cwd: HERE,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
  });
  const ms = performance.now() - t0;
  if (r.status !== 0) {
    console.error(`[FAIL] ${label}\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`);
    throw new Error(`${label} failed with status ${r.status}`);
  }
  const cleanOut = (r.stdout || '').replace(/\x1b\[[0-9;]*m/g, '');
  return { ms, stdout: cleanOut };
}

function parseR1csInfo(text) {
  const getNum = (re) => {
    const m = text.match(re);
    return m ? Number(m[1]) : null;
  };
  return {
    wires: getNum(/#\s*of\s*Wires:\s*(\d+)/i),
    constraints: getNum(/#\s*of\s*Constraints:\s*(\d+)/i),
    private_inputs: getNum(/#\s*of\s*Private\s*Inputs:\s*(\d+)/i),
    public_inputs: getNum(/#\s*of\s*Public\s*Inputs:\s*(\d+)/i),
    outputs: getNum(/#\s*of\s*Outputs:\s*(\d+)/i),
  };
}

function zkeyDomain(zkeyPath) {
  const bytes = fs.readFileSync(zkeyPath);
  const count = bytes.readUInt32LE(8);
  let offset = 12;
  for (let i = 0; i < count; i++) {
    const type = bytes.readUInt32LE(offset);
    const size = Number(bytes.readBigUInt64LE(offset + 4));
    const end = offset + 12 + size;
    if (type === 2) {
      const header = bytes.subarray(offset + 12, end);
      const rOffset = 4 + header.readUInt32LE(0);
      const counts = rOffset + 4 + header.readUInt32LE(rOffset);
      return header.readUInt32LE(counts + 8);
    }
    offset = end;
  }
  throw new Error('Missing zkey header section');
}

async function compileCircuit(name, outDir) {
  process.chdir(HERE);
  fs.mkdirSync(path.dirname(outDir), { recursive: true });
  fs.mkdirSync(outDir);
  const t0 = performance.now();
  const runner = new CircomRunner({
    args: [
      `circuits_n128/${name}.circom`,
      '-l', 'circuits',
      '-l', 'circomlib',
      '--r1cs', '--wasm', '--sym', '--O2',
      '-o', `build_n128/${name}`,
    ],
    env: process.env,
    preopens: { '.': '.' },
    bindings: { ...bindings, fs, path: path.posix },
  });
  await runner.execute(CIRCOM_WASM);
  return performance.now() - t0;
}

async function main() {
  const buildRoot = path.join(HERE, 'build_n128');
  fs.mkdirSync(buildRoot, { recursive: true });
  const manifestPath = path.join(buildRoot, 'build_manifest_n128.json');
  const manifest = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')) : {
    node_version: process.version,
    circom_opt: '--O2',
    circom2_version: JSON.parse(fs.readFileSync(path.join(DEPS, 'circom2', 'package.json'), 'utf8')).version,
    circomlib_version: JSON.parse(fs.readFileSync(path.join(DEPS, 'circomlib', 'package.json'), 'utf8')).version,
    snarkjs_version: JSON.parse(fs.readFileSync(path.join(DEPS, 'snarkjs', 'package.json'), 'utf8')).version,
    circuits: {},
  };

  const args = process.argv.slice(2);
  const compileOnly = args.includes('--compile-only');
  const selected = args.filter(arg => arg !== '--compile-only');
  const targets = selected.length ? selected : CIRCUITS;
  for (const name of targets) {
    if (!CIRCUITS.includes(name)) throw new Error('Unknown N=128 circuit: ' + name);
    const outDir = path.join(buildRoot, name);
    const r1csFile = path.join(outDir, `${name}.r1cs`);
    const wasmFile = path.join(outDir, `${name}_js`, `${name}.wasm`);
    const zkeyFile = path.join(outDir, `${name}.zkey`);
    const vkFile = path.join(outDir, 'verification_key.json');

    console.log(`\n=== [${name}] Compiling (--O2) ===`);
    const compileMs = await compileCircuit(name, outDir);
    const infoRes = runSnark(`${name}:info`, ['r1cs', 'info', r1csFile]);
    const info = parseR1csInfo(infoRes.stdout);
    console.log(`  Compiled in ${(compileMs / 1000).toFixed(2)}s | constraints=${info.constraints}, wires=${info.wires}, pub=${info.public_inputs}`);

    const entry = {
      name, ...info, compile_ms: Math.round(compileMs),
      r1cs_bytes: fs.statSync(r1csFile).size, r1cs_sha256: sha256File(r1csFile),
      wasm_bytes: fs.statSync(wasmFile).size, setup_done: false,
    };
    if (!compileOnly) {
      const totalBound = (info.constraints || 0) + (info.public_inputs || 0) + 16;
      let ptau;
      if (totalBound <= (1 << 17)) ptau = PTAU_17;
      else if (totalBound <= (1 << 18)) ptau = PTAU_18;
      else if (totalBound <= (1 << 19)) ptau = PTAU_19;
      else if (totalBound <= (1 << 20)) ptau = PTAU_20;
      else throw new Error(`${name} exceeds 2^20 bound (${totalBound})`);

      console.log(`  Groth16 setup using ${path.basename(ptau)}...`);
      const t0 = performance.now();
      runSnark(`${name}:setup`, ['groth16', 'setup', r1csFile, ptau, zkeyFile]);
      runSnark(`${name}:exportvk`, ['zkey', 'export', 'verificationkey', zkeyFile, vkFile]);
      const setupMs = performance.now() - t0;
      const dom = zkeyDomain(zkeyFile);
      Object.assign(entry, {
        domain: dom, setup_ms: Math.round(setupMs), ptau_used: path.basename(ptau),
        zkey_bytes: fs.statSync(zkeyFile).size, vk_bytes: fs.statSync(vkFile).size,
        vk_sha256: sha256File(vkFile), setup_done: true,
      });
    }
    manifest.circuits[name] = entry;
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  }
  console.log('Saved build manifest to ' + manifestPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
