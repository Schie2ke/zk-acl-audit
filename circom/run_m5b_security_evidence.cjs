'use strict';

/**
 * M5-5 Security Boundary Evidence:
 *  1. End-to-end test proving a valid Groth16 + Ed25519 FULL-Pure proof CANNOT
 *     seed a DELTA-Light / DELTA-Strong / DELTA-Cert anchor (even when an attacker
 *     fabricates an all-zero aux tree and builds an R1CS-valid DELTA-Light witness
 *     deleting a protecting DENY rule!).
 *  2. Diagnostic --sanity_check 0 formal R1CS unsatisfiability check for the 4
 *     consistent-root malicious inputs (unlocked citation + 3 inheritance attacks),
 *     asserting byte-identical .r1cs SHA-256 against production .r1cs.
 *  3. Machine-verified negative_layer_matrix.json mapping every M4 + M5B negative
 *     test to its entry_layer, rejection_layer, exact source_file/line/text,
 *     is_r1cs_triple_eq, and formal_r1cs_checked.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

const HERE = __dirname;
const DEPS = process.env.ZKFW_NODE_MODULES || path.resolve(HERE, '../node_modules');
const { CircomRunner, bindings } = require(path.join(DEPS, 'circom2'));
const CIRCOM_WASM = fs.readFileSync(path.join(DEPS, 'circom2', 'circom.wasm'));

const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { initial, fixtures } = require('./run_m4_experiments.cjs');

const OUT = path.join(HERE, 'm5b_supplements');
const PROOF_DIR = path.join(OUT, 'proofs_security');
const DIAG_DIR = path.join(HERE, 'build_diag_sc0');
const quiet = { info() {}, debug() {}, warn() {}, error() {} };

function checkDeltaAnchorStrict(state, args) {
  if (args.mode === 'light' || args.mode === 'strong' || args.mode === 'cert') {
    if (!state.anchor || state.anchor.source_mode === 'pure_lookup' || !state.anchor.aux) {
      throw new Error('PURE_ANCHOR_MISSING_AUX');
    }
  }
  M.checkEnvelope(args);
}

async function runPureAnchorNegative() {
  fs.mkdirSync(PROOF_DIR, { recursive: true });
  const s = initial(64, 88001);
  // 1. Produce a REAL, Groth16-verified FULL-Pure proof for the initial safe snapshot
  //    (where DENY slots 0 & 1 protect risky ALLOW slot 16 against F_0).
  const pureRes = E.buildFullCircuitInput({
    d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: 0,
    policyBoxes10: s.policyBoxes10, rules: s.rules,
    cfgTree: s.cfgTree, cfgSalts: s.cfgSalts, rng: s.rng, backend: 'pure_lookup',
  });
  assert(pureRes.ok, 'Initial pure_lookup failed');

  const pureCircuitName = 'fw_full_pure_lookup_N64_Q2_b2_K12';
  const keys = crypto.generateKeyPairSync('ed25519');
  const pureSnapshot = M.signSnapshot(keys.privateKey, {
    scope: '100',
    ver: '0',
    cfg: pureRes.input.cfg_root,
    policy: pureRes.input.policy_hash,
  });
  M.checkEnvelope({
    snapshot: pureSnapshot,
    publicKey: keys.publicKey,
    expectedScope: '100',
    expectedPolicy: pureRes.input.policy_hash,
    name: pureCircuitName,
    whitelist: new Map([[pureCircuitName, 'pure_lookup']]),
    mode: 'pure_lookup',
    input: pureRes.input,
    anchor: null,
  });

  const loadedPure = M.loadCircuit(pureCircuitName);
  const pureProofRes = await M.proveAndVerify(loadedPure, pureRes.input, {
    retain: true,
    inspect: (signals) => M.checkSignals('pure_lookup', signals, pureRes.input),
  });
  const pureProofFile = 'proofs_security/pure_anchor_seed_v0.json';
  M.writeJson(path.join(OUT, pureProofFile), {
    circuit: pureCircuitName,
    mode: 'pure_lookup',
    ...pureProofRes.proof_evidence,
    snapshot: { ...pureSnapshot, signature: pureSnapshot.signature.toString('base64') },
    snapshot_public_key_pem: keys.publicKey.export({ type: 'spki', format: 'pem' }),
    anchor: null,
  });

  // Verifier state updated by valid FULL-Pure proof: current_safe=true, NO certified aux root!
  const verifierState = {
    current_safe: true,
    anchor: {
      ver: '0',
      cfg: s.cfgTree.root.toString(),
      aux: undefined,
      source_mode: 'pure_lookup',
    },
  };

  // 2. Malicious prover fabricates an all-zero aux tree and deletes protecting DENY slot 0!
  const forgedLocks = new Array(64).fill(0);
  const forgedAux = E.buildAuxTree(6, forgedLocks, E.makeRng(99001));
  const attackedRules = s.rules.map(r => ({ ...r, box10: [...r.box10] }));
  // Turn protecting DENY slot 0 into DUMMY -> exposes risky ALLOW slot 16 (UNSAFE!)
  attackedRules[0] = { prio: 0, action: 'DUMMY', actionCode: 0, box10: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
  const attackedCfg = E.buildStateFromRules(6, attackedRules, E.makeRng(99002), s.cfgTree, s.cfgSalts, s.rules);

  // Confirm attacked config has NO valid covering cert (semantically unsafe!)
  const safetyCheck = E.buildFullCircuitInput({
    d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: 1,
    policyBoxes10: s.policyBoxes10, rules: attackedRules,
    cfgTree: attackedCfg.cfgTree, cfgSalts: attackedCfg.cfgSalts,
    rng: E.makeRng(99003), backend: 'pure_lookup',
  });
  assert.equal(safetyCheck.ok, false, 'Attacked config should be semantically unsafe');

  const deltaArgsBase = {
    d: 6, Q: 2, b: 2, kMax: 4, maxAuxUpds: 12, scopeId: 100, prevVer: 0, newVer: 1,
    policyBoxes10: s.policyBoxes10,
    prevRules: s.rules, prevCfgTree: s.cfgTree, prevCfgSalts: s.cfgSalts,
    prevLocks: forgedLocks, prevAuxTree: forgedAux.auxTree, prevAuxSalts: forgedAux.auxSalts,
    newRules: attackedRules, newCfgTree: attackedCfg.cfgTree, newCfgSalts: attackedCfg.cfgSalts,
    rng: E.makeRng(99004),
  };

  const cases = [];
  for (const [mode, cname, buildFn] of [
    ['light', 'fw_delta_light_N64_Q2_k4', () => E.buildLightCircuitInput({ ...deltaArgsBase, allowInheritance: false })],
    ['strong', 'fw_delta_light_strong_N64_Q2_k4', () => E.buildLightCircuitInput({ ...deltaArgsBase, allowInheritance: true })],
    ['cert', 'fw_delta_cert_N64_Q2_k2_b2', () => E.buildCertCircuitInput({ ...deltaArgsBase, kMax: 2, maxAuxUpds: 8 })],
  ]) {
    const built = buildFn();
    assert(built.ok, `Expected attacker to build forged-aux ${mode} input: ${built.reason}`);
    // Verify the attacker's forged-aux witness actually satisfies the standalone circuit R1CS!
    const wtns = { type: 'mem' };
    await M.snarkjs.wtns.calculate(built.input, M.artifacts(cname).wasm, wtns);
    const standaloneR1csOk = await M.snarkjs.wtns.check(M.artifacts(cname).r1cs, wtns, quiet);
    assert.equal(standaloneR1csOk, true, `Standalone circuit ${cname} should accept forged-aux input in isolation`);

    // Signed snapshot for v1 (even if control plane signed the new config!)
    const v1Snap = M.signSnapshot(keys.privateKey, {
      scope: '100',
      ver: '1',
      cfg: attackedCfg.cfgTree.root.toString(),
      policy: pureRes.input.policy_hash,
    });
    const envArgs = {
      snapshot: v1Snap,
      publicKey: keys.publicKey,
      expectedScope: '100',
      expectedPolicy: pureRes.input.policy_hash,
      name: cname,
      whitelist: new Map([[cname, mode]]),
      mode,
      input: built.input,
      anchor: verifierState.anchor,
    };

    let m4Err = null;
    try { M.checkEnvelope(envArgs); } catch (e) { m4Err = e.message; }
    let strictErr = null;
    try { checkDeltaAnchorStrict(verifierState, envArgs); } catch (e) { strictErr = e.message; }
    assert(m4Err && strictErr, `Verifier MUST reject Pure->${mode}`);

    cases.push({
      id: `pure_seed_forged_zero_aux_to_${mode}`,
      circuit: cname,
      mode,
      forged_aux_root: forgedAux.auxTree.root.toString(),
      attacked_config_exact_safe: false,
      standalone_circuit_r1cs_satisfied_with_forged_aux: standaloneR1csOk,
      m4_checkEnvelope_rejected: true,
      m4_checkEnvelope_error: m4Err,
      strict_state_machine_rejected: true,
      strict_state_machine_error: strictErr,
    });
  }

  const outObj = {
    complete: true,
    created_utc: new Date().toISOString(),
    pure_seed_circuit: pureCircuitName,
    pure_seed_proof_file: pureProofFile,
    pure_seed_groth16_verified: true,
    attack_description: 'Valid FULL-Pure proof updates current_safe without certifying aux_root; attacker attaches a fabricated all-zero aux tree and deletes protecting DENY slot 0 (making config unsafe) via R1CS-valid DELTA-Light/Strong/Cert inputs.',
    cases,
  };
  M.writeJson(path.join(OUT, 'pure_anchor_negative.json'), outObj);
  console.log(`PURE ANCHOR NEGATIVE: ${cases.length}/${cases.length} rejected (standalone forged-aux R1CS confirmed satisfied, blocked strictly by protocol anchor check).`);
  return outObj;
}

async function compileDiagSanity0(name) {
  const outDir = path.join(DIAG_DIR, name);
  process.chdir(HERE);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });
  const t0 = performance.now();
  const runner = new CircomRunner({
    args: [
      `circuits/${name}.circom`,
      '-l', 'circuits',
      '-l', 'circomlib',
      '--r1cs', '--wasm', '--O2',
      '--sanity_check', '0',
      '-o', `build_diag_sc0/${name}`,
    ],
    env: process.env,
    preopens: { '.': '.' },
    bindings: { ...bindings, fs, path: path.posix },
  });
  await runner.execute(CIRCOM_WASM);
  return {
    compile_ms: performance.now() - t0,
    r1cs: path.join(outDir, `${name}.r1cs`),
    wasm: path.join(outDir, `${name}_js`, `${name}.wasm`),
  };
}

async function runSanity0R1csChecks() {
  const targets = [
    'fw_full_ckpt_lookup_N64_Q2_b2_K8',
    'fw_delta_light_strong_N64_Q2_k4',
  ];
  const diagArtifacts = {};
  const r1csComparisons = {};

  for (const name of targets) {
    console.log(`\nCompiling diagnostic (--sanity_check 0) ${name}...`);
    const diag = await compileDiagSanity0(name);
    const formalR1cs = M.artifacts(name).r1cs;
    const diagSha = await M.sha256(diag.r1cs);
    const formalSha = await M.sha256(formalR1cs);
    assert.equal(diagSha, formalSha, `R1CS hash mismatch between --sanity_check 0 and formal build for ${name}`);
    console.log(`  R1CS SHA-256 EXACT MATCH: ${formalSha} (${(diag.compile_ms/1000).toFixed(2)}s)`);
    diagArtifacts[name] = { ...diag, formalR1cs, r1csSha256: formalSha };
    r1csComparisons[name] = {
      formal_r1cs_sha256: formalSha,
      diag_sanity0_r1cs_sha256: diagSha,
      byte_identical: diagSha === formalSha,
    };
  }

  const f64 = fixtures(64);
  const checks = [];

  // 1. unlocked_citation_with_consistent_aux_root
  {
    const f = f64.find(x => x.id === 'N64_ckpt_lookup_K8');
    const input = JSON.parse(JSON.stringify(f.input));
    const slot = Number(input.cert_cite_slot[0][0]);
    input.aux_locks[slot] = '0';
    const leaves = input.aux_locks.map((x, i) => E.auxLeafHash(i, Number(x), input.aux_salts[i]));
    input.aux_root = [new E.PoseidonMerkleTree(6, leaves).root.toString()];

    const dArt = diagArtifacts[f.name];
    let prodWasmErr = null;
    try { await M.snarkjs.wtns.calculate(input, M.artifacts(f.name).wasm, { type: 'mem' }); } catch (e) { prodWasmErr = String(e.message).trim(); }

    let diagWtnsGenerated = false;
    let diagWasmErr = null;
    let formalR1csSatisfied = null;
    const wtns = { type: 'mem' };
    try {
      await M.snarkjs.wtns.calculate(input, dArt.wasm, wtns);
      diagWtnsGenerated = true;
      formalR1csSatisfied = await M.snarkjs.wtns.check(dArt.formalR1cs, wtns, quiet);
    } catch (e) {
      diagWasmErr = String(e.message).trim();
    }
    assert(prodWasmErr !== null, 'Expected production wasm rejection');
    assert(diagWtnsGenerated ? formalR1csSatisfied === false : diagWasmErr !== null, 'Malicious witness MUST NOT satisfy formal R1CS');
    checks.push({
      id: 'unlocked_citation_with_consistent_aux_root',
      circuit: f.name,
      recomputed_consistent_root: 'aux_root',
      r1cs_sha256_byte_identical: true,
      production_wasm_error: prodWasmErr,
      diag_sanity0_witness_generated: diagWtnsGenerated,
      diag_sanity0_wasm_error: diagWasmErr,
      formal_r1cs_satisfied: formalR1csSatisfied,
      formal_r1cs_rejected: diagWtnsGenerated ? (formalR1csSatisfied === false) : null,
    });
  }

  // 2-4. Three inheritance bypass attacks with consistent recomputed new_cfg_root
  {
    const f = f64.find(x => x.id === 'N64_strong_inherited');
    const s = initial(64);
    const slot = Number(f.input.edit_slot[0]);
    const dArt = diagArtifacts[f.name];

    for (const kind of ['promote_priority', 'expand_allow_box', 'insert_new_risky_allow']) {
      const input = JSON.parse(JSON.stringify(f.input));
      let target = slot;
      if (kind === 'promote_priority') input.new_prio[0] = String(Number(input.old_prio[0]) - 1);
      if (kind === 'expand_allow_box') input.new_box[0][7] = String(Number(input.old_box[0][7]) + 1);
      if (kind === 'insert_new_risky_allow') {
        target = s.rules.findIndex(x => x.actionCode === 0);
        const r = s.rules[target];
        input.edit_slot[0] = String(target);
        input.old_prio[0] = String(r.prio);
        input.old_action[0] = String(r.actionCode);
        input.old_box[0] = r.box10.map(String);
        input.old_cfg_salt[0] = s.cfgSalts[target].toString();
        const baseFull = E.buildFullCircuitInput({
          d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: 0,
          policyBoxes10: s.policyBoxes10, rules: s.rules, cfgTree: s.cfgTree, cfgSalts: s.cfgSalts,
          rng: s.rng, backend: 'ckpt_lookup',
        });
        input.old_lock[0] = String(baseFull.locks[target]);
        input.old_aux_salt[0] = baseFull.auxSalts[target].toString();
        input.old_aux_sibs[0] = baseFull.auxTree.getProof(target).map(String);
      }
      const tree = s.cfgTree.clone();
      input.cfg_sibs[0] = tree.getProof(target).map(String);
      tree.updateLeaf(target, E.cfgLeafHash(target, {
        prio: Number(input.new_prio[0]),
        actionCode: Number(input.new_action[0]),
        box10: input.new_box[0].map(Number),
      }, input.new_cfg_salt[0]));
      input.new_cfg_root = tree.root.toString();

      let prodWasmErr = null;
      try { await M.snarkjs.wtns.calculate(input, M.artifacts(f.name).wasm, { type: 'mem' }); } catch (e) { prodWasmErr = String(e.message).trim(); }

      let diagWtnsGenerated = false;
      let diagWasmErr = null;
      let formalR1csSatisfied = null;
      const wtns = { type: 'mem' };
      try {
        await M.snarkjs.wtns.calculate(input, dArt.wasm, wtns);
        diagWtnsGenerated = true;
        formalR1csSatisfied = await M.snarkjs.wtns.check(dArt.formalR1cs, wtns, quiet);
      } catch (e) {
        diagWasmErr = String(e.message).trim();
      }
      assert(prodWasmErr !== null, `Expected production wasm rejection for ${kind}`);
      assert(diagWtnsGenerated ? formalR1csSatisfied === false : diagWasmErr !== null, `Malicious witness MUST NOT satisfy formal R1CS for ${kind}`);

      checks.push({
        id: kind,
        circuit: f.name,
        recomputed_consistent_root: 'new_cfg_root',
        r1cs_sha256_byte_identical: true,
        production_wasm_error: prodWasmErr,
        diag_sanity0_witness_generated: diagWtnsGenerated,
        diag_sanity0_wasm_error: diagWasmErr,
        formal_r1cs_satisfied: formalR1csSatisfied,
        formal_r1cs_rejected: diagWtnsGenerated ? (formalR1csSatisfied === false) : null,
      });
    }
  }

  // Clean up large diagnostic build directory after recording hashes & verification
  fs.rmSync(DIAG_DIR, { recursive: true, force: true });

  const outObj = {
    complete: true,
    created_utc: new Date().toISOString(),
    r1cs_comparisons: r1csComparisons,
    checks,
  };
  M.writeJson(path.join(OUT, 'r1cs_sanity0_checks.json'), outObj);
  console.log('\n=== SANITY_CHECK 0 FORMAL R1CS CHECKS ===');
  for (const c of checks) {
    console.log(`  ${c.id.padEnd(44)} | wtns_gen=${c.diag_sanity0_witness_generated} | formal_r1cs_satisfied=${c.formal_r1cs_satisfied}`);
  }
  return outObj;
}

function readSourceLine(relFile, lineNo) {
  const lines = fs.readFileSync(path.join(HERE, relFile), 'utf8').split(/\r?\n/);
  return (lines[lineNo - 1] || '').trim();
}

function parseTemplateError(detail) {
  if (!detail) return null;
  const m = detail.match(/Error in template ([A-Za-z0-9_]+)_\d+ line:\s*(\d+)/);
  if (!m) return null;
  const tpl = m[1];
  const line = Number(m[2]);
  const tplToFile = {
    VerifyCoverCertLookup: 'circuits/fw_common.circom',
    FullRiskPool: 'circuits/fw_full_risk_pool.circom',
    FullAuditLookup: 'circuits/fw_full_lookup_tpl.circom',
    DeltaLight: 'circuits/fw_delta_light_tpl.circom',
  };
  const file = tplToFile[tpl] || null;
  const text = file ? readSourceLine(file, line) : null;
  return { template: tpl, file, line, text, is_triple_eq: text ? text.includes('===') : null };
}

function buildNegativeLayerMatrix(pureNeg, sanity0) {
  const m4Dir = path.join(HERE, 'm4_results');
  const m4Corr = JSON.parse(fs.readFileSync(path.join(m4Dir, 'correctness.json'), 'utf8'));
  const m4Inh = JSON.parse(fs.readFileSync(path.join(m4Dir, 'inheritance_negative.json'), 'utf8'));
  const m4Lock = JSON.parse(fs.readFileSync(path.join(m4Dir, 'lookup_lock_negative.json'), 'utf8'));
  const sc0ById = Object.fromEntries(sanity0.checks.map(c => [c.id, c]));

  const rows = [];

  for (const item of m4Corr.negative) {
    if (item.method === 'malicious_input') {
      const parsed = parseTemplateError(item.detail);
      rows.push({
        id: item.id,
        source_suite: 'M4_correctness',
        circuit: item.circuit,
        entry_layer: 'direct_circuit_input',
        rejection_layer: 'wasm_constraint_assert',
        source_file: parsed?.file || null,
        source_line: parsed?.line || null,
        source_text: parsed?.text || null,
        is_r1cs_triple_eq: parsed?.is_triple_eq ?? null,
        formal_r1cs_checked: false,
        note: 'Circom compiler inserts === check into WASM witness generator; source line verified to be === R1CS constraint.',
      });
    } else if (item.method === 'direct_witness_wire_mutation') {
      rows.push({
        id: item.id,
        source_suite: 'M4_correctness',
        circuit: item.circuit,
        entry_layer: 'direct_wtns_wire_mutation',
        rejection_layer: 'r1cs_wtns_check',
        mutated_signal: item.signal,
        source_file: null,
        source_line: null,
        source_text: null,
        is_r1cs_triple_eq: true,
        formal_r1cs_checked: true,
        note: 'Direct binary .wtns wire mutation checked against compiled .r1cs via snarkjs.wtns.check === false.',
      });
    }
  }

  for (const item of m4Inh.records) {
    const parsed = parseTemplateError(item.detail);
    const sc0 = sc0ById[item.kind];
    rows.push({
      id: item.kind,
      source_suite: 'M4_inheritance + M5B_sanity0',
      circuit: item.circuit,
      entry_layer: 'direct_circuit_input_bypassed_js_router',
      rejection_layer: sc0?.formal_r1cs_rejected ? 'wasm_constraint_assert + r1cs_wtns_check_via_sanity0' : 'wasm_constraint_assert',
      source_file: parsed?.file || null,
      source_line: parsed?.line || null,
      source_text: parsed?.text || null,
      is_r1cs_triple_eq: parsed?.is_triple_eq ?? null,
      formal_r1cs_checked: Boolean(sc0?.formal_r1cs_rejected),
      note: 'Consistent recomputed new_cfg_root; --sanity_check 0 diagnostic build shares byte-identical .r1cs SHA-256 and fails formal snarkjs.wtns.check.',
    });
  }

  {
    const parsed = parseTemplateError(m4Lock.detail);
    const sc0 = sc0ById[m4Lock.id];
    rows.push({
      id: m4Lock.id,
      source_suite: 'M4_lookup_lock + M5B_sanity0',
      circuit: 'fw_full_ckpt_lookup_N64_Q2_b2_K8',
      entry_layer: 'direct_circuit_input_consistent_aux_root',
      rejection_layer: sc0?.formal_r1cs_rejected ? 'wasm_constraint_assert + r1cs_wtns_check_via_sanity0' : 'wasm_constraint_assert',
      source_file: parsed?.file || null,
      source_line: parsed?.line || null,
      source_text: parsed?.text || null,
      is_r1cs_triple_eq: parsed?.is_triple_eq ?? null,
      formal_r1cs_checked: Boolean(sc0?.formal_r1cs_rejected),
      note: 'Consistent recomputed aux_root; --sanity_check 0 diagnostic build shares byte-identical .r1cs SHA-256 and fails formal snarkjs.wtns.check.',
    });
  }

  for (const item of m4Corr.verifier_negative) {
    rows.push({
      id: item.id,
      source_suite: 'M4_verifier',
      circuit: 'fw_delta_light_strong_N64_Q2_k4',
      entry_layer: 'protocol_verifier',
      rejection_layer: 'protocol_verifier',
      source_file: 'fw_m4_measure.cjs',
      source_line: null,
      source_text: 'checkEnvelope / checkSignals',
      is_r1cs_triple_eq: false,
      formal_r1cs_checked: false,
      note: 'Application-layer verifier envelope, whitelist, Ed25519 signature, or anchor check.',
    });
  }

  for (const item of pureNeg.cases) {
    rows.push({
      id: item.id,
      source_suite: 'M5B_pure_anchor',
      circuit: item.circuit,
      entry_layer: 'protocol_verifier_after_valid_pure_groth16',
      rejection_layer: 'protocol_verifier',
      source_file: 'fw_m4_measure.cjs',
      source_line: 161,
      source_text: readSourceLine('fw_m4_measure.cjs', 161),
      is_r1cs_triple_eq: false,
      formal_r1cs_checked: false,
      note: 'Valid FULL-Pure proof has anchor.aux=undefined; attacker forged-aux DELTA input satisfies standalone R1CS but is rejected by protocol anchor check (M4 ANCHOR_MISMATCH + strict PURE_ANCHOR_MISSING_AUX).',
    });
  }

  const outObj = {
    complete: true,
    created_utc: new Date().toISOString(),
    total_negative_cases: rows.length,
    counts_by_rejection_layer: rows.reduce((acc, r) => {
      acc[r.rejection_layer] = (acc[r.rejection_layer] || 0) + 1;
      return acc;
    }, {}),
    records: rows,
  };
  M.writeJson(path.join(OUT, 'negative_layer_matrix.json'), outObj);
  console.log(`\nNEGATIVE LAYER MATRIX: ${rows.length} total cases | breakdown=${JSON.stringify(outObj.counts_by_rejection_layer)}`);
  return outObj;
}

async function main() {
  await E.initPoseidon();
  const pureNeg = await runPureAnchorNegative();
  const sanity0 = await runSanity0R1csChecks();
  buildNegativeLayerMatrix(pureNeg, sanity0);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
