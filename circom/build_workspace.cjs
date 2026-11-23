'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// The compiler and setup scripts share this layout in the isolated build tree.
function startBuild(script) {
  const root = path.dirname(__dirname);
  const manifest = path.join(root, 'ARTIFACT_MANIFEST.json');
  const marker = '.zk-acl-rebuild.json';
  if (!fs.existsSync(manifest)) {
    const workspace = JSON.parse(fs.readFileSync(path.join(root, marker), 'utf8'));
    for (const [key, value] of Object.entries(workspace.environment)) {
      process.env[key] ||= value;
    }
    return false;
  }
  if (path.basename(script) === 'setup_all_groth16.cjs') {
    throw new Error('Run the setup script in the rebuild workspace printed by build_circuits.cjs --compile-only.');
  }

  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'zk-acl-rebuild-'));
  const dependencies = path.resolve(process.env.ZKFW_NODE_MODULES || path.join(root, 'node_modules'));
  const buildScripts = path.join(work, 'circom');
  fs.mkdirSync(buildScripts);
  for (const name of ['circuits', 'circuits_n128', 'circomlib']) {
    fs.cpSync(path.join(__dirname, name), path.join(buildScripts, name), { recursive: true });
  }
  for (const name of ['build_workspace.cjs', 'build_circuits.cjs', 'build_setup_n128.cjs', 'setup_all_groth16.cjs']) {
    fs.copyFileSync(path.join(__dirname, name), path.join(buildScripts, name));
  }
  const environment = { ZKFW_NODE_MODULES: dependencies };
  const ptau = { 17: 'pot17_research_final.ptau', 18: 'power18.ptau',
    19: 'pot19_research_final.ptau', 20: 'pot20_research_final.ptau' };
  for (const [power, name] of Object.entries(ptau)) {
    const key = 'ZKFW_PTAU' + power;
    const fallback = path.join(__dirname, 'build', name);
    if (process.env[key]) environment[key] = path.resolve(process.env[key]);
    else if (fs.existsSync(fallback)) environment[key] = fallback;
  }
  fs.writeFileSync(path.join(work, marker), JSON.stringify({ environment }));
  console.log('Rebuild workspace: ' + work);
  const child = spawnSync(process.execPath, [...process.execArgv,
    path.join(work, 'circom', path.basename(script)), ...process.argv.slice(2)],
    { cwd: work, stdio: 'inherit', env: { ...process.env, ...environment } });
  if (child.error) throw child.error;
  process.exitCode = child.status ?? 1;
  return true;
}

module.exports = { startBuild };
