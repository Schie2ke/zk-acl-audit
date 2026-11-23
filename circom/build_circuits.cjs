'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');

const HERE = __dirname;
const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(HERE, '../node_modules');
const CIRCOMLIB_DIR = path.join(DEPS, 'circomlib', 'circuits');
const SNARKJS_CLI = path.join(DEPS, 'snarkjs', 'build', 'cli.cjs');
const { CircomRunner, bindings } = require(path.join(DEPS, 'circom2'));
const CIRCOM_WASM = fs.readFileSync(path.join(DEPS, 'circom2', 'circom.wasm'));

const PTAU_17 = process.env.ZKFW_PTAU17 || path.resolve(HERE, 'build/pot17_research_final.ptau');
const PTAU_18 = process.env.ZKFW_PTAU18 || path.resolve(HERE, 'build/power18.ptau');

const ALL_CIRCUITS = [
  'fw_delta_light_N64_Q2_k4',
  'fw_delta_cert_N64_Q2_k2_b2',
  'fw_delta_cert_N64_Q2_k4_b2',
  'fw_full_N64_Q2_b2_K8',
  'fw_full_N64_Q2_b2_K12',
  'fw_delta_light_N256_Q2_k4',
  'fw_delta_cert_N256_Q2_k2_b2',
];

const args = process.argv.slice(2);
const compileOnly = args.includes('--compile-only');
const selected = args.filter(a => !a.startsWith('--'));
const targets = selected.length ? selected : ALL_CIRCUITS;

function runNode(label, cmdArgs) {
  const t0 = performance.now();
  const r = spawnSync(process.execPath, cmdArgs, {
    cwd: HERE,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
  });
  const ms = performance.now() - t0;
  if (r.status !== 0) {
    console.error(`[FAIL] ${label}:\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`);
    throw new Error(`${label} failed with status ${r.status}`);
  }
  const cleanOut = (r.stdout || '').replace(/\x1b\[[0-9;]*m/g, '');
  return { ms, stdout: cleanOut, stderr: r.stderr || '' };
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

async function compileCircuit(name, outDir) {
  if (!/^fw_[a-zA-Z0-9_]+$/.test(name) || path.resolve(outDir) !== path.join(HERE, 'build', name)) {
    throw new Error('Invalid circuit output directory');
  }
  process.chdir(HERE);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });
  const t0 = performance.now();
  const runner = new CircomRunner({
    args: [
      `circuits/${name}.circom`,
      '-l', 'circuits',
      '-l', 'circomlib',
      '--r1cs', '--wasm', '--sym', '--O2',
      '-o', `build/${name}`,
    ],
    env: process.env,
    preopens: { '.': '.' },
    bindings: {
      ...bindings,
      fs,
      path: path.posix,
    },
  });
  await runner.execute(CIRCOM_WASM);
  return performance.now() - t0;
}

async function main() {
  const manifestPath = path.join(HERE, 'build_manifest.json');
  const manifest = fs.existsSync(manifestPath)
    ? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    : {
        node_version: process.version,
        circom_opt: '--O2',
        circom2_version: JSON.parse(fs.readFileSync(path.join(DEPS, 'circom2', 'package.json'), 'utf8')).version,
        circomlib_version: JSON.parse(fs.readFileSync(path.join(DEPS, 'circomlib', 'package.json'), 'utf8')).version,
        snarkjs_version: JSON.parse(fs.readFileSync(path.join(DEPS, 'snarkjs', 'package.json'), 'utf8')).version,
        circuits: {},
      };

  for (const name of targets) {
    const outDir = path.join(HERE, 'build', name);
    const r1csFile = path.join(outDir, `${name}.r1cs`);
    const wasmFile = path.join(outDir, `${name}_js`, `${name}.wasm`);
    const zkeyFile = path.join(outDir, `${name}.zkey`);
    const vkFile = path.join(outDir, 'verification_key.json');

    console.log(`\n=== [${name}] Compiling (--O2) ===`);
    const compileMs = await compileCircuit(name, outDir);
    const infoRes = runNode(`${name}:info`, [SNARKJS_CLI, 'r1cs', 'info', r1csFile]);
    const info = parseR1csInfo(infoRes.stdout);
    console.log(
      `  Compiled in ${(compileMs / 1000).toFixed(2)}s | constraints=${info.constraints}, ` +
      `wires=${info.wires}, pub=${info.public_inputs}, priv=${info.private_inputs}`
    );

    const entry = {
      name,
      ...info,
      compile_ms: Math.round(compileMs),
      r1cs_bytes: fs.statSync(r1csFile).size,
      wasm_bytes: fs.statSync(wasmFile).size,
      setup_done: false,
      ptau_used: null,
      setup_ms: null,
      zkey_bytes: null,
      vk_bytes: null,
    };

    if (!compileOnly) {
      const totalBound = (info.constraints || 0) + (info.public_inputs || 0) + 16;
      let ptau = null;
      if (totalBound <= (1 << 17)) {
        ptau = PTAU_17;
      } else if (totalBound <= (1 << 18)) {
        ptau = PTAU_18;
      } else {
        console.log(`  [SKIP SETUP] totalBound=${totalBound} > 2^18 (${1 << 18}); needs pot19.`);
      }
      if (ptau) {
        console.log(`  Running groth16 setup using ${path.basename(ptau)}...`);
        const setup0 = performance.now();
        runNode(`${name}:setup`, [SNARKJS_CLI, 'groth16', 'setup', r1csFile, ptau, zkeyFile]);
        runNode(`${name}:exportvk`, [SNARKJS_CLI, 'zkey', 'export', 'verificationkey', zkeyFile, vkFile]);
        const setupMs = performance.now() - setup0;
        entry.setup_done = true;
        entry.ptau_used = path.basename(ptau);
        entry.setup_ms = Math.round(setupMs);
        entry.zkey_bytes = fs.statSync(zkeyFile).size;
        entry.vk_bytes = fs.statSync(vkFile).size;
        console.log(
          `  Setup done in ${(setupMs / 1000).toFixed(2)}s | zkey=${(entry.zkey_bytes / 1e6).toFixed(2)} MB`
        );
      }
    }

    manifest.circuits[name] = entry;
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  }

  console.log(`\nSaved manifest to ${manifestPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
