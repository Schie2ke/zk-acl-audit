'use strict';

/**
 * M5-2 Stage B (Tightened b=0 Control):
 * Replays the EXACT same 4 UK MoJ real ingress histories using b=0 for BOTH
 * Pure-Lookup FULL and Checkpoint-Lookup FULL (N=16, Q=4, b=0, K_cov=4),
 * since Stage A confirmed max_b_needed === 0 across every version of all 4 histories.
 * Also records exact scope_id, policy_hash, F_q definitions, risky_count=4 vs fleet
 * max_risky=8, PR-vs-main merge classification, and step-by-step cumulative break-even.
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');

const realCpus = os.cpus();
const workers = Number(process.env.ZKFW_WORKERS || 4);
assert(Number.isSafeInteger(workers) && workers > 0 && workers <= realCpus.length);
os.cpus = () => realCpus.slice(0, workers);

const E = require('./fw_zk_engine.cjs');
const M = require('./fw_m4_measure.cjs');

const HERE = __dirname;
const MOJ_DIR = path.join(HERE, '..', 'moj_pilot');
const PROOF_DIR = path.join(MOJ_DIR, 'proofs_stageB_b0');

const C_PURE = 'fw_full_pure_lookup_N16_Q4_b0_K4';
const C_CKPT = 'fw_full_ckpt_lookup_N16_Q4_b0_K4';
const C_LIGHT = 'fw_delta_light_strong_N16_Q4_k4';

// Explicit PR / main merge provenance from git ancestry audit
const COMMIT_PROVENANCE = {
  39: { pr: '#6919', merge_sha: '208dc7edb', on_main_as_merge_head: true },
  56: { pr: '#11988', merge_sha: '60dc82b89', on_main_as_merge_head: false, note: 'PR intermediate commit before #57/#58/#59 in PR #11988' },
  57: { pr: '#11988', merge_sha: '60dc82b89', on_main_as_merge_head: false, note: 'PR intermediate commit removing cica-prod before merge of PR #11988' },
  59: { pr: '#11988', merge_sha: '60dc82b89', on_main_as_merge_head: true },
  60: { pr: '#11990', merge_sha: 'ca411e250', on_main_as_merge_head: true },
  63: { pr: '#12037', merge_sha: '1dc642001', on_main_as_merge_head: true },
  66: { pr: '#12202', merge_sha: 'a90485ca0', on_main_as_merge_head: true },
  71: { pr: '#13522', merge_sha: 'c2d00c021', on_main_as_merge_head: true },
  74: { pr: '#14209', merge_sha: '37d9dbcb1', on_main_as_merge_head: true },
};

const cache = new Map();
function load(name) {
  if (!cache.has(name)) cache.set(name, M.loadCircuit(name));
  return cache.get(name);
}

let pCount = 0;
async function runCheckedProof(scopeSlug, arch, label, name, mode, input, auth) {
  const snapshot = M.signSnapshot(auth.privateKey, {
    scope: '200',
    ver: String(input.ver ?? input.new_ver),
    cfg: String(input.cfg_root ?? input.new_cfg_root),
    policy: String(input.policy_hash),
  });
  const t0 = performance.now();
  M.checkEnvelope({
    snapshot, publicKey: auth.publicKey, expectedScope: '200',
    expectedPolicy: String(input.policy_hash), name,
    whitelist: new Map([[name, mode]]), mode, input, anchor: auth.anchor,
  });
  const envelope_ms = performance.now() - t0;
  const res = await M.proveAndVerify(load(name), input, {
    retain: true,
    inspect: sig => M.checkSignals(mode, sig, input),
  });
  const proofEv = res.proof_evidence;
  delete res.proof_evidence;
  const evFile = `${scopeSlug}_${arch}_b0_${String(++pCount).padStart(3, '0')}_${label}.json`;
  M.writeJson(path.join(PROOF_DIR, evFile), {
    circuit: name, mode, scope: scopeSlug, architecture: arch, step_label: label,
    ...proofEv,
    snapshot: { ...snapshot, signature: snapshot.signature.toString('base64') },
    snapshot_public_key_pem: auth.publicKey.export({ type: 'spki', format: 'pem' }),
    anchor: auth.anchor,
  });
  return {
    ...res,
    envelope_ms,
    verified: true,
    proof_evidence_file: `moj_pilot/proofs_stageB_b0/${evFile}`,
    actual_workers: globalThis.curve_bn128?.tm?.concurrency ?? null,
  };
}

async function replayScope(traceObj, seedBase) {
  const d = Math.log2(traceObj.N_tier);
  const Q = traceObj.Q;
  const policyBoxes10 = traceObj.forbidden_boxes.map(E.box9to10);
  const policyHashStr = E.policyHash(policyBoxes10).toString();
  const scopeSlug = traceObj.scope_key.replace(/[^a-zA-Z0-9]+/g, '_');

  const cfgRng = E.makeRng(seedBase);
  const initRules = traceObj.init_snapshot.rules.map(E.parseRuleObj);
  const st0 = E.buildStateFromRules(d, initRules, cfgRng);
  const states = [{ meta: traceObj.init_snapshot, rules: initRules, ...st0 }];
  let prevR = initRules, prevT = st0.cfgTree, prevS = st0.cfgSalts;
  for (const stp of traceObj.steps) {
    const nr = stp.rules.map(E.parseRuleObj);
    const ns = E.buildStateFromRules(d, nr, cfgRng, prevT, prevS, prevR);
    states.push({ meta: stp, rules: nr, ...ns });
    prevR = nr; prevT = ns.cfgTree; prevS = ns.cfgSalts;
  }

  const archResults = {};
  for (const arch of ['pure_full', 'strong_light_full']) {
    const auxRng = E.makeRng(seedBase + (arch === 'pure_full' ? 10 : 20));
    const startMode = arch === 'pure_full' ? 'pure_lookup' : 'ckpt_lookup';
    const startCircuit = arch === 'pure_full' ? C_PURE : C_CKPT;

    const initBuilt = E.buildFullCircuitInput({
      d, Q, b: 0, K_cov: 4, scopeId: 200, ver: 0,
      policyBoxes10, rules: states[0].rules,
      cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
      rng: auxRng, backend: startMode,
    });
    assert(initBuilt.ok, `Init b=0 FULL failed for ${scopeSlug} ${arch}: ${initBuilt.reason}`);
    assert.equal(initBuilt.riskyCount, 4, 'Expected exact riskyCount=4');

    const auxState = {
      locks: arch === 'pure_full' ? null : initBuilt.locks,
      auxTree: arch === 'pure_full' ? null : initBuilt.auxTree,
      auxSalts: arch === 'pure_full' ? null : initBuilt.auxSalts,
    };
    const keys = crypto.generateKeyPairSync('ed25519');
    const auth = { privateKey: keys.privateKey, publicKey: keys.publicKey, anchor: null };

    const bootstrap = await runCheckedProof(scopeSlug, arch, 'c39_boot', startCircuit, startMode, initBuilt.input, auth);
    bootstrap.total_ms = bootstrap.envelope_ms + bootstrap.witness_ms + bootstrap.prove_ms + bootstrap.verify_ms;
    bootstrap.commit_index = states[0].meta.commit_index;
    bootstrap.commit_sha = states[0].meta.sha;
    bootstrap.risky_count = initBuilt.riskyCount;
    bootstrap.provenance = COMMIT_PROVENANCE[states[0].meta.commit_index] || null;

    auth.anchor = {
      ver: '0',
      cfg: states[0].cfgTree.root.toString(),
      aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
    };

    const rows = [];
    const counts = {};
    for (let i = 0; i < traceObj.steps.length; i++) {
      const prevSt = states[i];
      const nextSt = states[i + 1];
      const tPrep0 = performance.now();
      let mode, cname, reason, built;
      if (arch === 'pure_full') {
        mode = 'pure_lookup';
        cname = C_PURE;
        reason = 'ALWAYS_FULL';
        built = E.buildFullCircuitInput({
          d, Q, b: 0, K_cov: 4, scopeId: 200, ver: i + 1,
          policyBoxes10, rules: nextSt.rules,
          cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
          rng: auxRng, backend: 'pure_lookup',
        });
        assert(built.ok);
      } else {
        built = E.buildLightCircuitInput({
          d, Q, kMax: 4, scopeId: 200, prevVer: i, newVer: i + 1, policyBoxes10,
          prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
          prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
          newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
          rng: auxRng, allowInheritance: true,
        });
        assert(built.ok, `Expected Light hit at step ${i + 1}`);
        mode = 'strong';
        cname = C_LIGHT;
        reason = 'OK';
      }
      const prep_ms = performance.now() - tPrep0;
      const measured = await runCheckedProof(
        scopeSlug, arch, `c${nextSt.meta.commit_index}`, cname, mode, built.input, auth
      );
      const total_ms = prep_ms + measured.envelope_ms + measured.witness_ms + measured.prove_ms + measured.verify_ms;
      rows.push({
        step: i + 1,
        commit_index: nextSt.meta.commit_index,
        commit_sha: nextSt.meta.sha,
        date: nextSt.meta.date,
        message: nextSt.meta.message,
        provenance: COMMIT_PROVENANCE[nextSt.meta.commit_index] || null,
        changed_slots: E.changedSlots(prevSt.rules, nextSt.rules).length,
        risky_count: built.riskyCount ?? 4,
        mode, circuit: cname, reason, prep_ms, ...measured, total_ms,
      });
      counts[mode] = (counts[mode] || 0) + 1;
      auth.anchor = {
        ver: String(i + 1),
        cfg: nextSt.cfgTree.root.toString(),
        aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
      };
      console.log(`  [${scopeSlug}][${arch}][b=0] c#${nextSt.meta.commit_index} -> ${mode} (${Math.round(total_ms)} ms)`);
    }

    const updTotal = rows.reduce((a, r) => a + r.total_ms, 0);
    archResults[arch] = {
      counts,
      bootstrap,
      rows,
      update_total_ms: updTotal,
      update_total_with_bootstrap_ms: updTotal + bootstrap.total_ms,
    };
  }

  // Exact cumulative step-by-step cost & break-even analysis (incl. bootstrap)
  const cumulative = [];
  let cumPure = archResults.pure_full.bootstrap.total_ms;
  let cumInc = archResults.strong_light_full.bootstrap.total_ms;
  let firstBreakevenStep = null;
  cumulative.push({ step: 0, label: 'bootstrap', cum_pure_ms: cumPure, cum_inc_ms: cumInc, net_saving_ms: cumPure - cumInc });
  for (let i = 0; i < traceObj.steps.length; i++) {
    cumPure += archResults.pure_full.rows[i].total_ms;
    cumInc += archResults.strong_light_full.rows[i].total_ms;
    if (firstBreakevenStep === null && cumInc < cumPure) firstBreakevenStep = i + 1;
    cumulative.push({
      step: i + 1,
      commit_index: traceObj.steps[i].commit_index,
      cum_pure_ms: cumPure,
      cum_inc_ms: cumInc,
      net_saving_ms: cumPure - cumInc,
    });
  }

  return {
    scope_key: traceObj.scope_key,
    scope_id: '200',
    policy_hash: policyHashStr,
    N_tier: traceObj.N_tier,
    Q: traceObj.Q,
    b: 0,
    K_cov: 4,
    actual_risky_instances_per_version: 4,
    pure_full: archResults.pure_full,
    strong_light_full: archResults.strong_light_full,
    speedup_update_only: archResults.pure_full.update_total_ms / archResults.strong_light_full.update_total_ms,
    speedup_with_bootstrap: archResults.pure_full.update_total_with_bootstrap_ms / archResults.strong_light_full.update_total_with_bootstrap_ms,
    first_breakeven_step_with_bootstrap: firstBreakevenStep,
    cumulative_with_bootstrap: cumulative,
  };
}

async function main() {
  await E.initPoseidon();
  fs.rmSync(PROOF_DIR, { recursive: true, force: true });
  fs.mkdirSync(PROOF_DIR, { recursive: true });

  const stageBInput = JSON.parse(fs.readFileSync(path.join(MOJ_DIR, 'moj_stageB_traces.json'), 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(path.join(HERE, 'build_manifest.json'), 'utf8'));

  // Warmup all 3 circuits once before timing
  const firstTrace = Object.values(stageBInput.traces)[0];
  {
    const pol10 = firstTrace.forbidden_boxes.map(E.box9to10);
    const r0 = firstTrace.init_snapshot.rules.map(E.parseRuleObj);
    const s0 = E.buildStateFromRules(4, r0, E.makeRng(1));
    const bP = E.buildFullCircuitInput({ d: 4, Q: 4, b: 0, K_cov: 4, scopeId: 200, ver: 0, policyBoxes10: pol10, rules: r0, cfgTree: s0.cfgTree, cfgSalts: s0.cfgSalts, rng: E.makeRng(2), backend: 'pure_lookup' });
    const bC = E.buildFullCircuitInput({ d: 4, Q: 4, b: 0, K_cov: 4, scopeId: 200, ver: 0, policyBoxes10: pol10, rules: r0, cfgTree: s0.cfgTree, cfgSalts: s0.cfgSalts, rng: E.makeRng(3), backend: 'ckpt_lookup' });
    const r1 = firstTrace.steps[0].rules.map(E.parseRuleObj);
    const s1 = E.buildStateFromRules(4, r1, E.makeRng(4), s0.cfgTree, s0.cfgSalts, r0);
    const bL = E.buildLightCircuitInput({ d: 4, Q: 4, kMax: 4, scopeId: 200, prevVer: 0, newVer: 1, policyBoxes10: pol10, prevRules: r0, prevCfgTree: s0.cfgTree, prevCfgSalts: s0.cfgSalts, prevLocks: bC.locks, prevAuxTree: bC.auxTree, prevAuxSalts: bC.auxSalts, newRules: r1, newCfgTree: s1.cfgTree, newCfgSalts: s1.cfgSalts, rng: E.makeRng(5), allowInheritance: true });
    await M.proveAndVerify(load(C_PURE), bP.input);
    await M.proveAndVerify(load(C_CKPT), bC.input);
    await M.proveAndVerify(load(C_LIGHT), bL.input);
    console.log('Warmup complete for all 3 N=16, Q=4, b=0 MoJ Stage B circuits.');
  }

  const scopes = {};
  let seed = 62001;
  for (const [scopeKey, traceObj] of Object.entries(stageBInput.traces)) {
    console.log(`\n=== MoJ STAGE B (b=0 TIGHTENED CONTROL): ${scopeKey} ===`);
    scopes[scopeKey] = await replayScope(traceObj, seed);
    seed += 1000;
  }

  const circuitMeta = {};
  for (const cname of [C_PURE, C_CKPT, C_LIGHT]) {
    const l = load(cname);
    circuitMeta[cname] = {
      constraints: manifest.circuits[cname].constraints,
      wires: manifest.circuits[cname].wires,
      domain: l.domainSize,
      zkey_bytes: l.zkeyBytes,
      vk_bytes: l.vkBytes,
      asset_load_ms: l.loadMs,
    };
  }

  const out = {
    complete: true,
    created_utc: new Date().toISOString(),
    head_commit_sha: stageBInput.head_commit_sha,
    preregistered_policy_sha256: stageBInput.preregistered_policy_sha256,
    scope_id: '200',
    policy_explanation: {
      policy_name: 'P_admin_rdp',
      Q: 4,
      F_q_meaning: [
        'F_0: src 0.0.0.0-9.255.255.255 -> dst any, TCP dp=3389',
        'F_1: src 11.0.0.0-172.15.255.255 -> dst any, TCP dp=3389',
        'F_2: src 172.32.0.0-192.167.255.255 -> dst any, TCP dp=3389',
        'F_3: src 192.169.0.0-255.255.255.255 -> dst any, TCP dp=3389',
      ],
      risky_instance_alignment: 'In general-private and general-data ingress tables, one broad ALLOW (rule 5100: 0.0.0.0/0 TCP 1024-65535) intersects all 4 non-RFC1918 intervals -> exact risky_count=4 (matching K_cov=4). In general-public ingress tables (not replayed as dynamic traces because 0 post-#39 ingress edits occurred), two broad ALLOW rules (5100 and 7100) yield fleet-wide max_risky=8.',
    },
    environment: {
      ...M.environment(),
      actual_logical_cpus: realCpus.length,
      worker_limit: workers,
      affinity_mask: process.env.ZKFW_AFFINITY || null,
    },
    circuits: circuitMeta,
    scopes,
  };
  M.writeJson(path.join(MOJ_DIR, 'stageB_groth16_samples_b0.json'), out);

  console.log('\n=== MoJ STAGE B TIGHTENED b=0 SUMMARY (N=16, Q=4, b=0, K_cov=4) ===');
  for (const [sk, res] of Object.entries(scopes)) {
    console.log(
      `${sk.padEnd(42)} | pure=${(res.pure_full.update_total_ms/1000).toFixed(2)}s (+boot ${(res.pure_full.update_total_with_bootstrap_ms/1000).toFixed(2)}s) ` +
      `| light=${(res.strong_light_full.update_total_ms/1000).toFixed(2)}s (+boot ${(res.strong_light_full.update_total_with_bootstrap_ms/1000).toFixed(2)}s) ` +
      `| upd=${res.speedup_update_only.toFixed(2)}x | +boot=${res.speedup_with_bootstrap.toFixed(2)}x | breakeven_step=${res.first_breakeven_step_with_bootstrap}`
    );
  }
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
