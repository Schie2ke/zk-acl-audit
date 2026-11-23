'use strict';

if (require('./build_workspace.cjs').startBuild(__filename)) return;

/**
 * Runs Groth16 setup + verificationkey export for all 7 already-compiled Checkpoint 3 circuits.
 * Uses existing pot17/power18 for circuits <= 2^18 constraints, and generates a local experimental
 * pot19_research_final.ptau for FULL(N=64, K_cov=8/12) (303k / 391k constraints).
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');

const HERE = __dirname;
const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(HERE, '../node_modules');
const SNARKJS_CLI = path.join(DEPS, 'snarkjs', 'build', 'cli.cjs');

const PTAU_17 = process.env.ZKFW_PTAU17 || path.resolve(HERE, 'build/pot17_research_final.ptau');
const PTAU_18 = process.env.ZKFW_PTAU18 || path.resolve(HERE, 'build/power18.ptau');
const PTAU_19_RAW = path.join(HERE, 'build', 'pot19_0000.ptau');
const PTAU_19_FINAL = path.join(HERE, 'build', 'pot19_research_final.ptau');
const PTAU_20_RAW = path.join(HERE, 'build', 'pot20_0000.ptau');
const PTAU_20_FINAL = path.join(HERE, 'build', 'pot20_research_final.ptau');

function runSnark(label, args) {
  console.log(`  [${label}] running...`);
  const t0 = performance.now();
  const r = spawnSync(process.execPath, ['--max-old-space-size=8192', SNARKJS_CLI, ...args], {
    cwd: HERE,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
  });
  const ms = performance.now() - t0;
  if (r.status !== 0) {
    console.error(`[FAIL] ${label}\nSTDOUT:\n${r.stdout}\nSTDERR:\n${r.stderr}`);
    throw new Error(`${label} failed with status ${r.status}`);
  }
  console.log(`  [${label}] done in ${(ms / 1000).toFixed(2)}s`);
  return ms;
}

function ensurePot19() {
  if (fs.existsSync(PTAU_19_FINAL)) {
    console.log(`Using existing ${PTAU_19_FINAL}`);
    return;
  }
  console.log('\n=== Generating local experimental pot19 (2^19 = 524,288) for FULL(N=64, K=8/12) ===');
  runSnark('pot19:new', ['powersoftau', 'new', 'bn128', '19', PTAU_19_RAW]);
  runSnark('pot19:prepare_phase2', ['powersoftau', 'prepare', 'phase2', PTAU_19_RAW, PTAU_19_FINAL]);
  fs.rmSync(PTAU_19_RAW, { force: true });
}

function ensurePot20() {
  if (fs.existsSync(PTAU_20_FINAL)) return;
  console.log('\n=== Generating local experimental pot20 for N=256 lookup FULL ===');
  if (!fs.existsSync(PTAU_20_RAW)) runSnark('pot20:new', ['powersoftau', 'new', 'bn128', '20', PTAU_20_RAW]);
  runSnark('pot20:prepare_phase2', ['powersoftau', 'prepare', 'phase2', PTAU_20_RAW, PTAU_20_FINAL]);
}

function main() {
  const manifestPath = path.join(HERE, 'build_manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  const targets = process.argv.slice(2);
  const names = targets.length ? targets : Object.keys(manifest.circuits);

  for (const name of names) {
    const entry = manifest.circuits[name];
    if (!entry) throw new Error(`Unknown circuit in manifest: ${name}`);
    const outDir = path.join(HERE, 'build', name);
    const r1csFile = path.join(outDir, `${name}.r1cs`);
    const zkeyFile = path.join(outDir, `${name}.zkey`);
    const vkFile = path.join(outDir, 'verification_key.json');

    if (entry.setup_done && fs.existsSync(zkeyFile) && fs.existsSync(vkFile)) {
      console.log(`=== [${name}] Setup already done, skipping ===`);
      continue;
    }

    const totalBound = (entry.constraints || 0) + (entry.public_inputs || 0) + 16;
    let ptau;
    if (totalBound <= (1 << 17)) {
      ptau = PTAU_17;
    } else if (totalBound <= (1 << 18)) {
      ptau = PTAU_18;
    } else if (totalBound <= (1 << 19)) {
      ptau = process.env.ZKFW_PTAU19 || PTAU_19_FINAL;
      if (process.env.ZKFW_PTAU19) fs.accessSync(ptau, fs.constants.R_OK);
      else ensurePot19();
    } else if (totalBound <= (1 << 20)) {
      ptau = process.env.ZKFW_PTAU20 || PTAU_20_FINAL;
      if (process.env.ZKFW_PTAU20) fs.accessSync(ptau, fs.constants.R_OK);
      else ensurePot20();
    } else {
      throw new Error(`${name} exceeds the supported 2^20 ceremony bound (${totalBound})`);
    }

    console.log(`\n=== [${name}] Groth16 Setup (constraints=${entry.constraints}, ptau=${path.basename(ptau)}) ===`);
    const t0 = performance.now();
    runSnark(`${name}:setup`, ['groth16', 'setup', r1csFile, ptau, zkeyFile]);
    runSnark(`${name}:exportvk`, ['zkey', 'export', 'verificationkey', zkeyFile, vkFile]);
    const setupMs = performance.now() - t0;

    entry.setup_done = true;
    entry.ptau_used = path.basename(ptau);
    entry.setup_ms = Math.round(setupMs);
    entry.zkey_bytes = fs.statSync(zkeyFile).size;
    entry.vk_bytes = fs.statSync(vkFile).size;
    const latest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    latest.circuits[name] = entry;
    fs.writeFileSync(manifestPath, JSON.stringify(latest, null, 2));
    console.log(`  Saved zkey (${(entry.zkey_bytes / 1e6).toFixed(2)} MB) + vk (${entry.vk_bytes} B)`);
  }

  console.log('\nAll Groth16 setups complete!');
  process.exit(0);
}

main();
