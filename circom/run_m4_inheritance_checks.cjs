'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { initial, fixtures } = require('./run_m4_experiments.cjs');
async function main() {
  await E.initPoseidon();
  const f = fixtures(64).find(x => x.id === 'N64_strong_inherited');
  const s = initial(64), slot = Number(f.input.edit_slot[0]);
  assert.equal(s.cfgTree.root.toString(), f.input.prev_cfg_root);
  const records = [];
  for (const kind of ['promote_priority', 'expand_allow_box', 'insert_new_risky_allow']) {
    const input = JSON.parse(JSON.stringify(f.input));
    let target = slot;
    if (kind === 'promote_priority') input.new_prio[0] = String(Number(input.old_prio[0]) - 1);
    if (kind === 'expand_allow_box') input.new_box[0][7] = String(Number(input.old_box[0][7]) + 1);
    if (kind === 'insert_new_risky_allow') {
      target = s.rules.findIndex(x => x.actionCode === 0);
      const r = s.rules[target];
      input.edit_slot[0] = String(target);
      input.old_prio[0] = String(r.prio); input.old_action[0] = String(r.actionCode);
      input.old_box[0] = r.box10.map(String); input.old_cfg_salt[0] = s.cfgSalts[target].toString();
      const baseFull = E.buildFullCircuitInput({ d: 6, Q: 2, b: 2, K_cov: 12, scopeId: 100, ver: 0,
        policyBoxes10: s.policyBoxes10, rules: s.rules, cfgTree: s.cfgTree, cfgSalts: s.cfgSalts,
        rng: s.rng, backend: 'ckpt_lookup' });
      input.old_lock[0] = String(baseFull.locks[target]);
      input.old_aux_salt[0] = baseFull.auxSalts[target].toString();
      input.old_aux_sibs[0] = baseFull.auxTree.getProof(target).map(String);
    }
    const tree = s.cfgTree.clone();
    input.cfg_sibs[0] = tree.getProof(target).map(String);
    tree.updateLeaf(target, E.cfgLeafHash(target, { prio: Number(input.new_prio[0]),
      actionCode: Number(input.new_action[0]), box10: input.new_box[0].map(Number) }, input.new_cfg_salt[0]));
    input.new_cfg_root = tree.root.toString();
    let rejected = false, detail;
    try {
      const witness = { type: 'mem' };
      await M.snarkjs.wtns.calculate(input, M.artifacts(f.name).wasm, witness);
      rejected = !(await M.snarkjs.wtns.check(M.artifacts(f.name).r1cs, witness));
      detail = 'R1CS check';
    } catch (error) { rejected = true; detail = String(error.message); }
    assert(rejected, kind);
    records.push({ kind, circuit: f.name, bypassed_js_router: true,
      recomputed_configuration_root: true, method: 'malicious_input', rejected, detail });
  }
  M.writeJson(path.join(__dirname, 'm4_results', 'inheritance_negative.json'), { records, complete: true });
  console.log(JSON.stringify({ rejected: records.length, complete: true }));
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
