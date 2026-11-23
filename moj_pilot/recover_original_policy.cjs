'use strict';
// Recreate a separate copy of the original preregistration. Never replace the
// current file or repair its sidecar silently.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../circom/m5b_supplements/initialize_m5b.cjs'), 'utf8');
const start = source.indexOf('const complement =');
const end = source.indexOf('fs.writeFileSync(policyFile, JSON.stringify(policy, null, 2));');
if (start < 0 || end < start) throw Error('Initialization policy definition unavailable');
const definition = source.slice(start, end)
  .replace('new Date().toISOString()', "'2026-11-22T07:36:38.548Z'");
const body = vm.runInNewContext(definition + '\nJSON.stringify(policy, null, 2)', Object.create(null));
const sha256 = crypto.createHash('sha256').update(body).digest('hex');
const expected = '8e05a36006f6581af3b9b1baf0a1595884db7424960c0c2de0394800f9799819';
if (sha256 !== expected) throw Error('Recovered original hash mismatch: ' + sha256);
const target = path.join(__dirname, 'preregistered_policy_original_recovered.json');
if (fs.existsSync(target) && fs.readFileSync(target, 'utf8') !== body) throw Error('Existing recovery differs');
fs.writeFileSync(target, body);
const record = {
  schema: 'policy_original_recovery/v1',
  generated_utc: new Date().toISOString(),
  source: 'circom/m5b_supplements/initialize_m5b.cjs',
  original_registered_utc: '2026-11-22T07:36:38.548Z',
  recovered_file: path.basename(target),
  recovered_sha256: sha256,
  matches_original_sidecar: true,
  current_preregistered_file_replaced: false,
  current_sidecar_replaced: false,
  explanation: 'Separate byte-exact recovery of the initial preregistration, checked against the independently retained original digest. Existing results used a later policy file and retain their original scope.'
};
fs.writeFileSync(path.join(__dirname, 'stageA_policy_original_recovery.json'), JSON.stringify(record, null, 2));
console.log(JSON.stringify(record));
