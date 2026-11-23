'use strict';
const path = require('node:path');
const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { fixtures } = require('./run_m4_experiments.cjs');
async function main() {
  await E.initPoseidon();
  const f = fixtures(64).find(x => x.id === 'N64_ckpt_lookup_K8');
  const input = f.input, slot = Number(input.cert_cite_slot[0][0]);
  input.aux_locks[slot] = '0';
  const leaves = input.aux_locks.map((x, i) => E.auxLeafHash(i, Number(x), input.aux_salts[i]));
  input.aux_root = [new E.PoseidonMerkleTree(6, leaves).root.toString()];
  let rejected = false, detail;
  try {
    const witness = { type: 'mem' };
    await M.snarkjs.wtns.calculate(input, M.artifacts(f.name).wasm, witness);
    rejected = !(await M.snarkjs.wtns.check(M.artifacts(f.name).r1cs, witness));
  } catch (error) { rejected = true; detail = error.message; }
  if (!rejected) throw new Error('Unchecked cited lock');
  M.writeJson(path.join(__dirname, 'm4_results', 'lookup_lock_negative.json'), {
    id: 'unlocked_citation_with_consistent_aux_root', recomputed_aux_root: true, rejected, detail });
  console.log('CONSISTENT_ROOT_UNLOCK_REJECTED');
}
main().then(() => process.exit(0)).catch(error => { console.error(error); process.exit(1); });
