'use strict';
// Additional read-only semantic check. It does not change the registered
// measurement code, schedule, seeds, or any timings.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { ROOT, allowed, name } = require('./run_m5_validation.cjs');
const read = file => JSON.parse(fs.readFileSync(file));
const layouts = {
  pure_lookup: ['scope_id', 'ver', 'cfg_root', 'policy_hash'],
  ckpt_lookup: ['scope_id', 'ver', 'cfg_root', 'aux_root', 'policy_hash'],
  strong: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'policy_hash'],
  cert: ['scope_id', 'prev_ver', 'new_ver', 'prev_cfg_root', 'prev_aux_root', 'new_cfg_root', 'new_aux_root', 'policy_hash'],
};
function inside(relative, directory) {
  assert(typeof relative === 'string' && !path.isAbsolute(relative), 'Expected a relative batch reference');
  const resolved = path.resolve(ROOT, relative), base = path.resolve(ROOT, directory);
  assert(resolved.startsWith(base + path.sep), `Reference escaped ${directory}`);
  return resolved;
}
function normalized(relative, directory) {
  return path.relative(ROOT, inside(relative, directory)).split(path.sep).join('/');
}
function histogramEqual(actual, expected, label) {
  assert(actual && typeof actual === 'object' && !Array.isArray(actual), label);
  assert.deepEqual(Object.entries(actual).sort(), Object.entries(expected).sort(), label);
}
async function checkArtifacts(manifest) {
  const records = [], expectedTypes = ['r1cs', 'vk', 'wasm', 'zkey'];
  const expectedCircuits = new Set([64, 256].flatMap(n => [...allowed(n).keys()]));
  assert.deepEqual(Object.keys(manifest.artifacts).sort(), [...expectedCircuits].sort(), 'Registered circuit set differs');
  for (const [circuit, registered] of Object.entries(manifest.artifacts)) {
    const files = M.artifacts(circuit);
    assert.deepEqual(Object.keys(registered).sort(), expectedTypes, `Artifact type set: ${circuit}`);
    for (const type of expectedTypes) {
      const entry = registered[type], file = files[type], stat = fs.statSync(file);
      assert(stat.isFile(), `Missing artifact: ${circuit}/${type}`);
      assert(Number.isSafeInteger(entry.bytes) && entry.bytes >= 0);
      assert.match(entry.sha256, /^[a-f0-9]{64}$/);
      assert.equal(stat.size, entry.bytes, `Artifact size changed: ${circuit}/${type}`);
      const sha256 = await M.sha256(file);
      assert.equal(sha256, entry.sha256, `Artifact hash changed: ${circuit}/${type}`);
      records.push({ circuit, type, bytes: stat.size, sha256, matches_registration: true });
    }
  }
  return { complete: true, circuits: expectedCircuits.size, files: records.length, records };
}
async function main() {
  await E.initPoseidon();
  const manifestFile = path.join(ROOT, 'manifest.json'), manifest = read(manifestFile);
  const primaryFile = path.join(ROOT, 'verification.json'), primary = read(primaryFile);
  assert(primary.complete && primary.run_count === manifest.schedule.length, 'Run primary proof verification first');
  const primaryByFile = new Map();
  for (const entry of primary.records) {
    const file = normalized(entry.file, 'proofs');
    assert(!primaryByFile.has(file), 'Duplicate primary verification reference');
    assert(entry.proof_verified && entry.snapshot_verified && entry.chain_verified);
    assert.match(entry.sha256, /^[a-f0-9]{64}$/);
    primaryByFile.set(file, entry);
  }
  // This stream-hashes every registered binary only when this post-check is
  // explicitly executed, after the timing batch has stopped.
  const artifactVerification = await checkArtifacts(manifest);
  const records = [], expected = new Map(), canonical = new Map(), referenced = new Set(), authorities = [];
  for (const item of manifest.schedule) {
    assert([64, 256].includes(item.n) && Number.isInteger(item.repeat) && item.repeat >= 1 && item.repeat <= manifest.repetitions);
    const canonicalTrace = `trace_N${item.n}_Q2.json`;
    if (!canonical.has(item.n)) {
      const file = path.join(__dirname, '..', canonicalTrace), sha256 = await M.sha256(file);
      assert.equal(sha256, manifest.source_sha256[`../${canonicalTrace}`], 'Canonical trace changed');
      const trace = read(file), policy = E.policyHash(trace.forbidden_boxes.map(E.box9to10)).toString();
      canonical.set(item.n, { trace, policy, sha256 });
    }
    const { trace, policy, sha256: traceSha256 } = canonical.get(item.n);
    const group = `${item.n}/${item.repeat}`;
    if (!expected.has(group)) {
      const seed = 91000 + item.repeat, rng = E.makeRng(seed), d = Math.log2(item.n);
      let rules = trace.init_rules.map(E.parseRuleObj), state = E.buildStateFromRules(d, rules, rng);
      const roots = [state.cfgTree.root.toString()], changedSlots = [];
      for (const op of trace.steps) {
        const next = op.rules.map(E.parseRuleObj);
        changedSlots.push(E.changedSlots(rules, next).length);
        state = E.buildStateFromRules(d, next, rng, state.cfgTree, state.cfgSalts, rules);
        rules = next; roots.push(state.cfgTree.root.toString());
      }
      expected.set(group, { seed, roots, changedSlots });
    }
    const runFile = path.join(ROOT, 'runs', item.id + '.json'), run = read(runFile);
    assert(run.complete && run.id === item.id && run.n === item.n && run.repeat === item.repeat && run.architecture === item.architecture);
    assert.equal(run.trace, canonicalTrace, `Non-canonical trace metadata: ${run.id}`);
    assert.equal(run.policy, policy, `Non-canonical run policy: ${run.id}`);
    assert.equal(run.seed, expected.get(group).seed);
    assert.equal(run.rows.length, trace.steps.length);
    const { roots, changedSlots } = expected.get(group);
    assert.equal(run.initial_cfg_root, roots[0]);
    const authorityFile = inside(run.authority_file, 'authorities'), authorityBytes = fs.readFileSync(authorityFile);
    const publicPem = authorityBytes.toString('utf8'), publicKey = crypto.createPublicKey(authorityBytes);
    assert(publicPem.startsWith('-----BEGIN PUBLIC KEY-----') && !publicPem.includes('PRIVATE KEY'));
    authorities.push({ run: run.id, file: normalized(run.authority_file, 'authorities'),
      sha256: crypto.createHash('sha256').update(authorityBytes).digest('hex'),
      snapshot_envelopes_rechecked_with_current_authority: true,
      trust_scope: 'run-local experimental authority file' });
    const counts = {}, fullReasons = {};
    let anchor = null;
    for (const [version, row] of [run.bootstrap, ...run.rows].entries()) {
      const reference = normalized(row.proof_evidence_file, 'proofs');
      assert(!referenced.has(reference), 'Proof reference reused after path normalization');
      referenced.add(reference);
      const file = inside(row.proof_evidence_file, 'proofs'), evidence = read(file), priorCheck = primaryByFile.get(reference);
      assert(priorCheck && priorCheck.run === item.id && priorCheck.version === version, 'Missing or mismatched primary verification');
      assert.equal(await M.sha256(file), priorCheck.sha256, 'Proof changed after primary verification');
      assert.equal(evidence.run_id, run.id); assert.equal(evidence.attempt, run.attempt);
      assert.equal(evidence.n, item.n); assert.equal(evidence.version, version);
      assert.equal(path.basename(file), `${run.attempt}_${String(version).padStart(3, '0')}.json`);
      assert.equal(allowed(item.n).get(evidence.circuit), evidence.mode);
      const layout = layouts[evidence.mode]; assert(layout && evidence.publicSignals.length === layout.length);
      const input = Object.fromEntries(layout.map((key, index) => [key, evidence.publicSignals[index]]));
      assert.equal(evidence.publicSignals.at(-1), policy, `${run.id}/${version}: canonical public policy`);
      assert.equal(evidence.snapshot.policy, policy, `${run.id}/${version}: canonical signed policy`);
      assert.equal(input.scope_id, '100'); assert.equal(evidence.snapshot.scope, '100');
      assert.equal(String(input.ver ?? input.new_ver), String(version));
      assert.equal(evidence.snapshot.ver, String(version));
      assert.equal(String(input.cfg_root ?? input.new_cfg_root), roots[version], `${run.id}/${version}: canonical configuration`);
      assert.equal(evidence.snapshot.cfg, roots[version]);
      M.checkEnvelope({ snapshot: { ...evidence.snapshot, signature: Buffer.from(evidence.snapshot.signature, 'base64') },
        publicKey, expectedScope: '100', expectedPolicy: policy, name: evidence.circuit,
        whitelist: allowed(item.n), mode: evidence.mode, input, anchor });
      if (version === 0) {
        const mode = item.architecture === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
        assert.equal(evidence.mode, mode); assert.equal(evidence.circuit, name(mode, item.n));
      } else {
        const op = trace.steps[version - 1];
        assert.equal(row.version, version); assert.equal(row.source_step, op.step);
        assert.equal(row.operation, op.op_name); assert.equal(row.changed_slots, changedSlots[version - 1]);
        assert.equal(row.previous_cfg_root, roots[version - 1]); assert.equal(row.new_cfg_root, roots[version]);
        assert.equal(row.mode, evidence.mode); assert.equal(row.circuit, evidence.circuit);
        if (input.prev_cfg_root !== undefined) assert.equal(input.prev_cfg_root, roots[version - 1]);
        counts[row.mode] = (counts[row.mode] || 0) + 1;
        if (row.mode.endsWith('lookup')) {
          assert(typeof row.reason === 'string');
          fullReasons[row.reason] = (fullReasons[row.reason] || 0) + 1;
        }
      }
      anchor = { ver: String(version), cfg: roots[version], aux: evidence.mode === 'cert' ? input.new_aux_root :
        evidence.mode === 'ckpt_lookup' ? input.aux_root : evidence.mode === 'strong' ? anchor?.aux : undefined };
    }
    histogramEqual(run.counts, counts, `${run.id}: mode histogram`);
    histogramEqual(run.full_reasons, fullReasons, `${run.id}: FULL-reason histogram`);
    records.push({ run: run.id, run_sha256: await M.sha256(runFile), n: item.n, repeat: item.repeat, trace: canonicalTrace, trace_sha256: traceSha256,
      canonical_policy: policy, roots_checked: roots.length, source_steps_checked: trace.steps.length,
      mode_counts_recomputed: counts, full_reasons_recomputed: fullReasons,
      matched_original_trace_and_seed: true, canonical_policy_and_metadata_matched: true,
      primary_verified_evidence_unchanged: true, snapshot_envelopes_rechecked_with_current_authority: true });
  }
  assert.equal(referenced.size, primaryByFile.size, 'Primary evidence index contains extra or missing references');
  const proofDirectory = path.join(ROOT, 'proofs'), unreferenced = [], unexpectedEntries = [];
  let savedProofFiles = 0;
  for (const entry of fs.readdirSync(proofDirectory, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) {
      unexpectedEntries.push({ name: entry.name, kind: entry.isDirectory() ? 'directory' : entry.isSymbolicLink() ? 'symbolic_link' : 'other' });
      continue;
    }
    savedProofFiles++;
    const relative = `proofs/${entry.name}`;
    if (!referenced.has(relative)) {
      const file = path.join(proofDirectory, entry.name), abandoned = { file: relative, bytes: fs.statSync(file).size };
      try {
        const data = read(file);
        abandoned.run_id = data.run_id ?? null; abandoned.attempt = data.attempt ?? null; abandoned.version = data.version ?? null;
      } catch { abandoned.json_parse_failed = true; }
      unreferenced.push(abandoned);
    }
  }
  const rootChecks = records.reduce((s, x) => s + x.roots_checked, 0);
  M.writeJson(path.join(ROOT, 'trace_root_verification.json'), {
    complete: true, generated_utc: new Date().toISOString(), verifier_sha256: await M.sha256(__filename),
    manifest_sha256: await M.sha256(manifestFile), groups: expected.size, root_checks: rootChecks,
    snapshot_envelopes_rechecked_with_current_authority: true,
    canonical_policy_checks: rootChecks, source_step_checks: records.reduce((s, x) => s + x.source_steps_checked, 0),
    primary_verification: { file: 'verification.json', sha256: await M.sha256(primaryFile),
      proofs: primary.proofs, evidence_sha256_rechecked: referenced.size, groth16_pairing_verification_repeated_here: false,
      groth16_verification_source: 'SHA-bound primary verification results' },
    artifact_verification: artifactVerification, authority_files: authorities,
    proof_directory_audit: { saved_json_files: savedProofFiles, referenced_verified_files: referenced.size,
      unreferenced_count: unreferenced.length, unreferenced_attempt_files: unreferenced,
      unexpected_entries: unexpectedEntries, unreferenced_files_cryptographically_verified: false },
    limitations: ['Authority keys are local experimental files, not externally certified controller identities.',
      'Fallback-reason histograms are recomputed from recorded rows; reason labels are not independently rerun through the router.',
      'Post-run artifact hashes establish agreement with registration at this check, not continuous monitoring during measurement.'], records });
  console.log(JSON.stringify({ complete: true, groups: expected.size, runs: records.length,
    root_checks: rootChecks, artifact_files: artifactVerification.files, unreferenced_proof_files: unreferenced.length }));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
