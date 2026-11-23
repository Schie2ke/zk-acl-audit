'use strict';
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const ROOT = path.resolve(__dirname, '../..');
const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = path.join(dir, e.name); return e.isDirectory() ? files(p) : e.isFile() ? [p] : [];
  });
}
const freezeFile = path.join(__dirname, 'frozen_inventory.json');
if (fs.existsSync(freezeFile)) throw Error('Existing freeze inventory must be preserved');
const protectedFiles = ['circom/m4_results', 'circom/m5_validation_20261122'].flatMap(d => files(path.join(ROOT, d)));
for (const name of ['fw_common.circom','fw_delta_light_tpl.circom','fw_delta_cert_tpl.circom','fw_full_lookup_tpl.circom','fw_full_risk_pool.circom']) protectedFiles.push(path.join(ROOT, 'circom/circuits', name));
const inventory = Object.fromEntries(protectedFiles.map(f => [path.relative(ROOT, f).replaceAll('\\','/'), { bytes: fs.statSync(f).size, sha256: hash(f) }]));
fs.writeFileSync(freezeFile, JSON.stringify({ created_utc: new Date().toISOString(), root: ROOT, files: inventory }, null, 2));
const pilot = path.join(ROOT, 'moj_pilot'); fs.mkdirSync(pilot, { recursive: true });
const policyFile = path.join(pilot, 'preregistered_policy.json');
if (fs.existsSync(policyFile)) throw Error('Existing policy must be inspected, never overwritten');
const complement = [[0,167772159],[184549376,2886729727],[2887778304,3232235519],[3232301056,4294967295]];
const make = ports => complement.flatMap(([lo,hi]) => ports.map(port => [lo,hi,0,4294967295,0,65535,port,port,1,0]));
const policy = { schema: 1, registered_utc: new Date().toISOString(), registered_before_repository_scan: true,
  repository: 'https://github.com/ministryofjustice/modernisation-platform',
  interpretation: 'Historical IaC Revision Replay; no claim of deployed/live configuration or drift detection of manual emergency rules',
  policy_scope: { direction: 'ingress', source_address: 'exact IPv4 complement of RFC1918, including special/reserved ranges; not a public-routability classifier',
    destination_address: 'all IPv4', source_port: 'all', protocol: 'TCP' },
  rfc1918_excluded_cidrs: ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'],
  non_rfc1918_integer_intervals: complement, explicit_business_exceptions: [],
  policies: { P_admin: { enabled: true, tcp_destination_ports: [22,3389], boxes10: make([22,3389]) },
    P_db: { enabled: true, role: 'secondary descriptive scan; Stage B primary selection uses P_admin', tcp_destination_ports: [3306,5432,1433], boxes10: make([3306,5432,1433]) } },
  egress_handling: 'Parse and ledger all egress rules and semantic revisions. These ingress policies do not authorize an invented egress prohibition; report policy_direction_not_applicable separately.',
  unresolved_handling: 'Never infer absent CIDRs/default values. Preserve raw expression, provenance, environment, direction, commit and unresolved reference names.',
  stageB_selection: 'Select the fully statically resolved ingress environment with the greatest semantic revision count before inspecting timing. Use its minimum fitting power-of-two rule capacity, never inflate N.',
  slot_mapping: 'Stable rule identity by direction, rule_number and expanded CIDR/protocol segment; lexicographic deterministic initial slots, stable retained slots across revisions; explicit compaction/remapping events require FULL.',
  model_limit: 'Current 5D circuits project protocol=-1 to TCP/UDP; other protocols remain in ledger, outside current proof model.' };
fs.writeFileSync(policyFile, JSON.stringify(policy, null, 2));
const digest = hash(policyFile);
fs.writeFileSync(path.join(pilot, 'preregistered_policy.sha256'), digest+'  preregistered_policy.json\n');
console.log(JSON.stringify({ frozen_files: protectedFiles.length, policy_sha256: digest, policy_admin_Q: policy.policies.P_admin.boxes10.length }));
