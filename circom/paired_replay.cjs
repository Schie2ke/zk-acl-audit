'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { parseArgs } = require('node:util');
const C = require('./m7_adoption_validation/common.cjs');

// The historical engines are hash-locked. Set their supported override before loading them.
require('./project_dependencies.cjs');

function openReplay(batch) {
  const { values } = parseArgs({ options: {
    smoke: { type: 'boolean' }, dry: { type: 'boolean' }, replays: { type: 'boolean' }, preflight: { type: 'boolean' },
    'historical-host': { type: 'boolean' }, out: { type: 'string' }, build: { type: 'string' },
  } });
  assert.equal([values.dry, values.smoke, values.replays, values.preflight].filter(Boolean).length, 1,
    'Choose one mode: --dry or --smoke (Batch V), --preflight, or --replays');
  assert(!(values.dry || values.smoke) || batch === 'V', 'Batch VI supports --preflight and --replays');
  const strict = Boolean(values['historical-host']);
  const logical = os.cpus();
  let host;
  if (strict) {
    process.env.ZKFW_WORKERS ||= '4';
    process.env.ZKFW_AFFINITY ||= '21760';
    host = C.host();
  } else {
    const workers = Math.min(4, logical.length, os.availableParallelism());
    assert(workers > 0, 'Cannot determine the available CPU count');
    host = { node: process.version, platform: process.platform, os_release: os.release(),
      cpu: logical[0].model, logical_cpus: logical.length, ram_bytes: os.totalmem(),
      worker_limit: workers, affinity_mask: null, node_flags: process.execArgv };
    os.cpus = () => logical.slice(0, workers);
  }
  host.profile = strict ? 'historical-host' : 'portable';
  const archive = batch === 'V' ? C.OUT : path.join(C.CIRCOM, 'm8_n128_sensitivity');
  const build = path.resolve(values.build || path.join(C.CIRCOM, batch === 'V' ? 'build' : 'build_n128'));
  // Resolve the parent physically so a symlink cannot redirect writes into the archive.
  const parent = fs.realpathSync(values.out ? path.dirname(path.resolve(values.out)) : os.tmpdir());
  const rel = path.relative(fs.realpathSync(C.ROOT), parent);
  assert(path.isAbsolute(rel) || rel === '..' || rel.startsWith('..' + path.sep),
    'Choose an output directory outside the checkout');
  const out = values.out ? path.join(parent, path.basename(path.resolve(values.out))) :
    fs.mkdtempSync(path.join(parent, 'zk-acl-batch-' + batch + '-'));
  if (values.out) fs.mkdirSync(out); // Exclusive creation also prevents mixing simultaneous runs.
  console.log('Replay output: ' + out);
  return { host, archive, out, build, dry: Boolean(values.dry), smoke: Boolean(values.smoke), preflight: Boolean(values.preflight) };
}

async function sourceDigests(files) {
  const published = C.read(path.join(C.ROOT, 'ARTIFACT_MANIFEST.json')).files;
  const result = {};
  for (const rel of new Set(files)) {
    const hash = await C.sha(path.join(C.ROOT, rel));
    assert.equal(hash, published[rel]?.sha256, 'Published input changed: ' + rel);
    result[rel] = hash;
  }
  return result;
}

function circuitFiles(build, name) {
  const dir = path.join(build, name);
  return { r1cs: path.join(dir, name + '.r1cs'), zkey: path.join(dir, name + '.zkey'),
    wasm: path.join(dir, name + '_js', name + '.wasm'), vk: path.join(dir, 'verification_key.json') };
}

async function checkCircuits(names, session) {
  const reference = C.read(path.join(C.ROOT, 'PRODUCTION_R1CS_VK_DIGESTS.json')).circuits;
  const checked = {};
  for (const name of names) {
    const ref = reference.find(c => c.circuit === name);
    assert(ref, name);
    const files = circuitFiles(session.build, name);
    const digests = {};
    for (const [kind, file] of Object.entries(files)) {
      assert(fs.existsSync(file) && fs.statSync(file).isFile(), 'Missing ' + file + '. Supply the rebuilt circuit directory with --build.');
      digests[kind] = await C.sha(file);
    }
    assert.equal(digests.r1cs, ref.production_r1cs_sha256, 'R1CS differs from the published circuit: ' + name);
    const sameKey = digests.vk === ref.verification_key_sha256;
    if (session.host.profile === 'historical-host') assert(sameKey, 'Archived verification key required: ' + name);
    checked[name] = { sha256: digests, archived_verification_key: sameKey };
    const out = path.join(session.out, 'vks');
    fs.mkdirSync(out, { recursive: true });
    fs.copyFileSync(files.vk, path.join(out, name + '.verification_key.json'));
  }
  return checked;
}

function loadCircuit(build, name) {
  const files = circuitFiles(build, name);
  return { name, wasm: fs.readFileSync(files.wasm), vk: C.read(files.vk),
    zkey: { type: 'mem', data: fs.readFileSync(files.zkey) } };
}

module.exports = { openReplay, sourceDigests, checkCircuits, loadCircuit };
