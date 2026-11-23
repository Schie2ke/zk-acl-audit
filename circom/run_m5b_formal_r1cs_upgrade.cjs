'use strict';

/**
 * M5-5 Formal R1CS Unsatisfiability Upgrade for the 4 consistent-root malicious inputs.
 *
 * Background: Circom 2.2.3 always emits runtime assertions for `===` inside `.wasm`
 * even under `--sanity_check 0` (which only disables compile-time static checks).
 * To prove formal R1CS unsatisfiability directly against the UNMODIFIED production
 * `.r1cs` binary via `snarkjs.wtns.check`, we compile a temporary `--O0` diagnostic
 * witness calculator omitting ONLY the single targeted `===` line so every other
 * hash, Merkle root, comparator, and geometry signal is computed honestly for the
 * exact consistent-root malicious input; we then map every surviving wire of the
 * UNMODIFIED production `.r1cs` by exact signal name from `formal.sym` <- `diag.sym`,
 * verify all public inputs match the malicious input, and confirm:
 *     snarkjs.wtns.check(PRODUCTION_FORMAL_R1CS, mapped_witness) === false.
 */

const fs = require('node:fs');
const path = require('node:path');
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
const TMP_CIR = path.join(HERE, 'circuits_diag_tmp');
const TMP_BLD = path.join(HERE, 'build_diag_tmp');
const quiet = { info() {}, debug() {}, warn() {}, error() {} };

function parseSymToMap(symPath) {
  // Returns { wireIdx -> signalName, nameToWire: Map<signalName, wireIdx>, maxWire }
  const text = fs.readFileSync(symPath, 'utf8');
  const nameToWire = new Map();
  const wireToName = new Map();
  let maxWire = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const parts = line.split(',');
    const wire = Number(parts[1]);
    const name = parts[3];
    if (wire >= 0) {
      nameToWire.set(name, wire);
      if (!wireToName.has(wire)) wireToName.set(wire, name);
      if (wire > maxWire) maxWire = wire;
    }
  }
  return { nameToWire, wireToName, maxWire };
}

function parseWtnsBytes(wtnsMem) {
  const bytes = Buffer.from(wtnsMem.data.buffer, wtnsMem.data.byteOffset, wtnsMem.data.byteLength);
  let offset = 12, hdr = null, vals = null;
  const count = bytes.readUInt32LE(8);
  for (let i = 0; i < count; i++) {
    const id = bytes.readUInt32LE(offset);
    const sz = Number(bytes.readBigUInt64LE(offset + 4));
    const slice = bytes.subarray(offset + 12, offset + 12 + sz);
    if (id === 1) hdr = slice;
    if (id === 2) vals = slice;
    offset += 12 + sz;
  }
  assert(hdr && vals);
  const fieldBytes = hdr.readUInt32LE(0);
  const nWires = hdr.readUInt32LE(4 + fieldBytes);
  return { bytes, hdr, vals, fieldBytes, nWires };
}

function buildMappedFormalWitness(formalName, diagWtnsMem, diagSymPath) {
  const formalSymPath = path.join(HERE, 'build', formalName, `${formalName}.sym`);
  const formalSym = parseSymToMap(formalSymPath);
  const diagSym = parseSymToMap(diagSymPath);
  const diagParsed = parseWtnsBytes(diagWtnsMem);

  // Read formal .r1cs header to get exact nWires of production .r1cs
  const r1csBytes = fs.readFileSync(M.artifacts(formalName).r1cs);
  let off = 12, r1csHdr = null;
  const cnt = r1csBytes.readUInt32LE(8);
  for (let i = 0; i < cnt; i++) {
    const id = r1csBytes.readUInt32LE(off);
    const sz = Number(r1csBytes.readBigUInt64LE(off + 4));
    if (id === 1) r1csHdr = r1csBytes.subarray(off + 12, off + 12 + sz);
    off += 12 + sz;
  }
  const fieldBytes = r1csHdr.readUInt32LE(0);
  const formalNWires = r1csHdr.readUInt32LE(4 + fieldBytes);
  assert.equal(fieldBytes, diagParsed.fieldBytes);

  // Construct new binary .wtns buffer with exact formalNWires
  const headerPayload = Buffer.from(diagParsed.hdr);
  headerPayload.writeUInt32LE(formalNWires, 4 + fieldBytes);
  const valsPayload = Buffer.alloc(formalNWires * fieldBytes);
  // Wire 0 is always constant 1
  valsPayload[0] = 1;

  let mappedCount = 1;
  let unmapped = 0;
  for (let w = 1; w < formalNWires; w++) {
    const sname = formalSym.wireToName.get(w);
    if (!sname) { unmapped++; continue; }
    const dw = diagSym.nameToWire.get(sname);
    if (dw === undefined) { unmapped++; continue; }
    diagParsed.vals.copy(valsPayload, w * fieldBytes, dw * fieldBytes, (dw + 1) * fieldBytes);
    mappedCount++;
  }

  // Assemble wtns binary container (magic "wtns", version 2, 2 sections)
  const totalLen = 12 + 12 + headerPayload.length + 12 + valsPayload.length;
  const out = Buffer.alloc(totalLen);
  out.write('wtns', 0, 'ascii');
  out.writeUInt32LE(2, 4);
  out.writeUInt32LE(2, 8);
  let p = 12;
  out.writeUInt32LE(1, p); out.writeBigUInt64LE(BigInt(headerPayload.length), p + 4); p += 12;
  headerPayload.copy(out, p); p += headerPayload.length;
  out.writeUInt32LE(2, p); out.writeBigUInt64LE(BigInt(valsPayload.length), p + 4); p += 12;
  valsPayload.copy(out, p);

  return {
    wtns: { type: 'mem', data: new Uint8Array(out) },
    formalNWires,
    mappedCount,
    unmapped,
  };
}

async function compileDiagRelaxed(name, patchFn) {
  fs.rmSync(TMP_CIR, { recursive: true, force: true });
  fs.mkdirSync(TMP_CIR, { recursive: true });
  for (const f of fs.readdirSync(path.join(HERE, 'circuits'))) {
    const src = fs.readFileSync(path.join(HERE, 'circuits', f), 'utf8');
    fs.writeFileSync(path.join(TMP_CIR, f), patchFn(f, src));
  }
  const outDir = path.join(TMP_BLD, name);
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });
  process.chdir(HERE);
  const t0 = performance.now();
  const runner = new CircomRunner({
    args: [
      `circuits_diag_tmp/${name}.circom`,
      '-l', 'circuits_diag_tmp',
      '-l', 'circomlib',
      '--r1cs', '--wasm', '--sym', '--O0',
      '-o', `build_diag_tmp/${name}`,
    ],
    env: process.env,
    preopens: { '.': '.' },
    bindings: { ...bindings, fs, path: path.posix },
  });
  await runner.execute(CIRCOM_WASM);
  return {
    compile_ms: performance.now() - t0,
    wasm: path.join(outDir, `${name}_js`, `${name}.wasm`),
    sym: path.join(outDir, `${name}.sym`),
  };
}

async function main() {
  await E.initPoseidon();
  const f64 = fixtures(64);
  const results = [];
  const positiveControls = [];

  // 1. unlocked_citation_with_consistent_aux_root on fw_full_ckpt_lookup_N64_Q2_b2_K8
  {
    const cname = 'fw_full_ckpt_lookup_N64_Q2_b2_K8';
    console.log(`\n[1] Building relaxed --O0 diagnostic witness generator for ${cname} (omitting ONLY line 810 lock check)...`);
    const diag = await compileDiagRelaxed(cname, (file, src) => {
      if (file !== 'fw_common.circom') return src;
      const target = 'geometry.need_leaf[l] * (1 - lockAcc[l][N]) === 0;';
      assert(src.includes(target), 'Target lock constraint not found');
      return src.replace(target, '// DIAG_RELAXED: ' + target);
    });
    const f = f64.find(x => x.id === 'N64_ckpt_lookup_K8');

    // Positive control: VALID input through exact same --O0 diag generator + signal-name mapper MUST pass formal .r1cs!
    {
      const posDiagWtns = { type: 'mem' };
      await M.snarkjs.wtns.calculate(f.input, diag.wasm, posDiagWtns);
      const posMapped = buildMappedFormalWitness(cname, posDiagWtns, diag.sym);
      assert.equal(posMapped.unmapped, 0, `Positive control unmapped wires: ${posMapped.unmapped}`);
      const posFormalOk = await M.snarkjs.wtns.check(M.artifacts(cname).r1cs, posMapped.wtns, quiet);
      assert.equal(posFormalOk, true, `Positive control MUST satisfy formal production .r1cs for ${cname}!`);
      console.log(`  POSITIVE CONTROL PASS: ${f.id} -> mapped ${posMapped.mappedCount}/${posMapped.formalNWires} wires (0 unmapped), formal production .r1cs wtns.check === true!`);
      positiveControls.push({
        id: `positive_control_${f.id}`,
        circuit: cname,
        mapped_wires: posMapped.mappedCount,
        formal_wires: posMapped.formalNWires,
        unmapped_wires: posMapped.unmapped,
        formal_r1cs_satisfied: posFormalOk,
      });
    }

    const input = JSON.parse(JSON.stringify(f.input));
    const slot = Number(input.cert_cite_slot[0][0]);
    input.aux_locks[slot] = '0';
    const leaves = input.aux_locks.map((x, i) => E.auxLeafHash(i, Number(x), input.aux_salts[i]));
    input.aux_root = [new E.PoseidonMerkleTree(6, leaves).root.toString()];

    const diagWtns = { type: 'mem' };
    await M.snarkjs.wtns.calculate(input, diag.wasm, diagWtns);
    const mapped = buildMappedFormalWitness(cname, diagWtns, diag.sym);
    assert.equal(mapped.unmapped, 0, `Expected 100% wire mapping, got ${mapped.unmapped} unmapped`);
    const formalOk = await M.snarkjs.wtns.check(M.artifacts(cname).r1cs, mapped.wtns, quiet);
    assert.equal(formalOk, false, 'Production formal .r1cs MUST reject mapped malicious witness!');
    console.log(`  PASS: unlocked_citation_with_consistent_aux_root -> mapped ${mapped.mappedCount}/${mapped.formalNWires} wires (0 unmapped), formal production .r1cs wtns.check === false!`);
    results.push({
      id: 'unlocked_citation_with_consistent_aux_root',
      circuit: cname,
      omitted_in_diag_only: 'circuits/fw_common.circom:810 (geometry.need_leaf[l] * (1 - lockAcc[l][N]) === 0)',
      formal_r1cs_sha256: await M.sha256(M.artifacts(cname).r1cs),
      mapped_wires: mapped.mappedCount,
      formal_wires: mapped.formalNWires,
      unmapped_wires: mapped.unmapped,
      formal_r1cs_satisfied: formalOk,
      formal_r1cs_rejected: formalOk === false,
    });
  }

  // 2-4. Three consistent-root inheritance attacks on fw_delta_light_strong_N64_Q2_k4
  {
    const cname = 'fw_delta_light_strong_N64_Q2_k4';
    console.log(`\n[2] Building relaxed --O0 diagnostic witness generator for ${cname} (omitting ONLY line 183 empty-risk check)...`);
    const diag = await compileDiagRelaxed(cname, (file, src) => {
      if (file !== 'fw_delta_light_tpl.circom') return src;
      const target = 'need_empty[u] * (1 - inters[u][q].is_empty) === 0;';
      assert(src.includes(target), 'Target inheritance constraint not found');
      return src.replace(target, '// DIAG_RELAXED: ' + target);
    });
    const f = f64.find(x => x.id === 'N64_strong_inherited');

    // Positive control: VALID inherited ALLOW input through exact same --O0 diag generator + mapper MUST pass formal .r1cs!
    {
      const posDiagWtns = { type: 'mem' };
      await M.snarkjs.wtns.calculate(f.input, diag.wasm, posDiagWtns);
      const posMapped = buildMappedFormalWitness(cname, posDiagWtns, diag.sym);
      assert.equal(posMapped.unmapped, 0, `Positive control unmapped wires: ${posMapped.unmapped}`);
      const posFormalOk = await M.snarkjs.wtns.check(M.artifacts(cname).r1cs, posMapped.wtns, quiet);
      assert.equal(posFormalOk, true, `Positive control MUST satisfy formal production .r1cs for ${cname}!`);
      console.log(`  POSITIVE CONTROL PASS: ${f.id} -> mapped ${posMapped.mappedCount}/${posMapped.formalNWires} wires (0 unmapped), formal production .r1cs wtns.check === true!`);
      positiveControls.push({
        id: `positive_control_${f.id}`,
        circuit: cname,
        mapped_wires: posMapped.mappedCount,
        formal_wires: posMapped.formalNWires,
        unmapped_wires: posMapped.unmapped,
        formal_r1cs_satisfied: posFormalOk,
      });
    }

    const s = initial(64);
    const slot = Number(f.input.edit_slot[0]);
    const formalSha = await M.sha256(M.artifacts(cname).r1cs);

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

      const diagWtns = { type: 'mem' };
      await M.snarkjs.wtns.calculate(input, diag.wasm, diagWtns);
      const mapped = buildMappedFormalWitness(cname, diagWtns, diag.sym);
      assert.equal(mapped.unmapped, 0, `Expected 100% wire mapping, got ${mapped.unmapped} unmapped`);
      const formalOk = await M.snarkjs.wtns.check(M.artifacts(cname).r1cs, mapped.wtns, quiet);
      assert.equal(formalOk, false, `Production formal .r1cs MUST reject ${kind}!`);
      console.log(`  PASS: ${kind.padEnd(24)} -> mapped ${mapped.mappedCount}/${mapped.formalNWires} wires (0 unmapped), formal production .r1cs wtns.check === false!`);
      results.push({
        id: kind,
        circuit: cname,
        omitted_in_diag_only: 'circuits/fw_delta_light_tpl.circom:183 (need_empty[u] * (1 - inters[u][q].is_empty) === 0)',
        formal_r1cs_sha256: formalSha,
        mapped_wires: mapped.mappedCount,
        formal_wires: mapped.formalNWires,
        unmapped_wires: mapped.unmapped,
        formal_r1cs_satisfied: formalOk,
        formal_r1cs_rejected: formalOk === false,
      });
    }
  }

  // Clean up temporary diagnostic build dirs
  fs.rmSync(TMP_CIR, { recursive: true, force: true });
  fs.rmSync(TMP_BLD, { recursive: true, force: true });

  // Merge into r1cs_sanity0_checks.json and upgrade negative_layer_matrix.json
  const sc0Path = path.join(OUT, 'r1cs_sanity0_checks.json');
  const sc0 = JSON.parse(fs.readFileSync(sc0Path, 'utf8'));
  sc0.circom2_sanity_check_0_note = 'Empirically observed on circom2@0.2.23 WASM in Node WASI: illegal inputs triggered === runtime assertions under both --sanity_check 0 and 2 while preserving byte-identical .r1cs. We therefore generated consistent witnesses via a relaxed --O0 diagnostic build, validated the exact mapping pipeline with valid positive controls (wtns.check === true), and verified all 4 malicious witnesses against the unmodified production .r1cs (wtns.check === false).';
  sc0.positive_mapping_controls = positiveControls;
  sc0.formal_r1cs_mapped_checks = results;
  M.writeJson(sc0Path, sc0);

  const matPath = path.join(OUT, 'negative_layer_matrix.json');
  const mat = JSON.parse(fs.readFileSync(matPath, 'utf8'));
  const byId = Object.fromEntries(results.map(r => [r.id, r]));
  for (const row of mat.records) {
    if (byId[row.id] && byId[row.id].formal_r1cs_rejected) {
      row.rejection_layer = 'wasm_constraint_assert + formal_r1cs_wtns_check';
      row.formal_r1cs_checked = true;
      row.note = `Production WASM rejects on === line; additionally verified directly against unmodified production .r1cs (${byId[row.id].mapped_wires}/${byId[row.id].formal_wires} wires mapped, 0 unmapped -> snarkjs.wtns.check === false).`;
    }
  }
  mat.counts_by_rejection_layer = mat.records.reduce((acc, r) => {
    acc[r.rejection_layer] = (acc[r.rejection_layer] || 0) + 1;
    return acc;
  }, {});
  M.writeJson(matPath, mat);
  console.log('\nUPDATED negative_layer_matrix.json:', mat.counts_by_rejection_layer);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
