'use strict';

// Batch V reuses Batch IV's read-only witness builders and routing semantics.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');
const C = require('./m7_adoption_validation/common.cjs');
const host = C.host();
const E = require('./fw_zk_engine.cjs');
const F = require('./fw_freeze_engine.cjs');
const M = require('./fw_m4_measure.cjs');
const { OUT, LAYOUTS:layouts } = C;
const PROOF_DIR = path.join(OUT,'proofs');

function checkEnvelope({ snapshot, publicKey, expectedScope, expectedPolicy, name, whitelist, mode, input, anchor }) {
  if (whitelist.get(name) !== mode) throw new Error('CIRCUIT_ID_NOT_ALLOWED');
  if (!crypto.verify(null, C.msg(snapshot), publicKey, snapshot.signature)) throw new Error('INVALID_CP_SIGNATURE');
  if (String(input.scope_id) !== expectedScope || snapshot.scope !== expectedScope ||
      String(input.policy_hash) !== expectedPolicy || snapshot.policy !== expectedPolicy ||
      String(input.ver ?? input.new_ver) !== snapshot.ver ||
      String(input.cfg_root ?? input.new_cfg_root) !== snapshot.cfg) throw new Error('SNAPSHOT_MISMATCH');
  if (mode === 'strong' || mode === 'cert') {
    if (!anchor || anchor.ver !== input.prev_ver || anchor.cfg !== input.prev_cfg_root || !anchor.aux || anchor.aux !== input.prev_aux_root) {
      throw new Error('LOCK_ANCHOR_MISMATCH');
    }
  }
  if (mode === 'light_freeze' || mode === 'cert_freeze') {
    if (!anchor || anchor.ver !== input.prev_ver || anchor.cfg !== input.prev_cfg_root) {
      throw new Error('FREEZE_ANCHOR_MISMATCH');
    }
  }
  if (anchor && BigInt(snapshot.ver) !== BigInt(anchor.ver) + 1n) throw new Error('VERSION_DISCONTINUITY');
}

function checkSignals(mode, signals, input) {
  const expected = layouts[mode].flatMap(f => input[f]).map(String);
  assert.equal(signals.length, expected.length, `Signal len mismatch for ${mode}`);
  for (let i = 0; i < expected.length; i++) {
    assert.equal(String(signals[i]), expected[i], `Signal[${i}] mismatch for ${mode}`);
  }
}

const cache = new Map();
function load(name) {
  if (!cache.has(name)) cache.set(name, M.loadCircuit(name));
  return cache.get(name);
}

async function runCheckedProof(tag, scopeIdStr, name, mode, input, auth, density = false) {
  const snapshot = {
    scope: scopeIdStr,
    ver: String(input.ver ?? input.new_ver),
    cfg: String(input.cfg_root ?? input.new_cfg_root),
    policy: String(input.policy_hash),
  };
  const signed = { ...snapshot, signature: crypto.sign(null, C.msg(snapshot), auth.privateKey) };
  const t0 = performance.now();
  checkEnvelope({
    snapshot: signed, publicKey: auth.publicKey, expectedScope: scopeIdStr,
    expectedPolicy: auth.expectedPolicy, name,
    whitelist: auth.whitelist, mode, input, anchor: auth.anchor,
  });
  const envelope_ms = performance.now() - t0;
  const res = await M.proveAndVerify(load(name), input, {
    density, retain: true, inspect: sig => checkSignals(mode, sig, input),
  });
  const proofEv = res.proof_evidence;
  delete res.proof_evidence;
  const evFile = tag + ".json";
  C.write(path.join(PROOF_DIR, evFile), {
    circuit: name, mode, tag, scope_id: scopeIdStr,
    ...proofEv,
    snapshot: { ...snapshot, signature: signed.signature.toString('base64') },
    snapshot_public_key_pem: auth.publicKey.export({ type: 'spki', format: 'pem' }),
    anchor: auth.anchor,
  });
  return {
    ...res, envelope_ms, verified: true,
    proof_evidence_file: `proofs/${evFile}`,
    actual_workers: globalThis.curve_bn128?.tm?.concurrency ?? null,
  };
}

async function replaySuite({ suiteId, d, Q, b, K_cov, scopeId, policyBoxes10, initRaw, stepsRaw, circuits, archs, dry, seedBase, onRun }) {
  // Build shared cfg chain across all architectures in this suite
  const cfgRng = E.makeRng(seedBase);
  const initRules = initRaw.map(E.parseRuleObj);
  const s0 = E.buildStateFromRules(d, initRules, cfgRng);
  const states = [{ rules: initRules, ...s0 }];
  let pr = initRules, pt = s0.cfgTree, ps = s0.cfgSalts;
  for (const stp of stepsRaw) {
    const nr = stp.rules.map(E.parseRuleObj);
    const ns = E.buildStateFromRules(d, nr, cfgRng, pt, ps, pr);
    states.push({ rules: nr, meta: stp, ...ns });
    pr = nr; pt = ns.cfgTree; ps = ns.cfgSalts;
  }

  const cfg_root_chain = states.map(s=>s.cfgTree.root.toString());
  const expectedPolicy = E.policyHash(policyBoxes10).toString();
  const whitelist = new Map(Object.keys(C.LAYOUTS).map(mode => [C.circuitFor(circuits, mode), mode]));
  const outArchs = {};
  for (const arch of archs) {
    const id = suiteId + '_' + arch;
    const runPath = path.join(OUT,'runs',id+'.json');
    if (!dry && fs.existsSync(runPath)) {
      const saved = C.read(runPath);
      assert(saved.complete && saved.id === id);
      assert.deepEqual(saved.cfg_root_chain,cfg_root_chain);
      outArchs[arch]=saved;
      console.log('  Resuming after saved run',id);
      continue;
    }
    const auxRng = E.makeRng(seedBase + 4000 + C.ARCHITECTURES.indexOf(arch)*100 + 17);
    const started_utc = new Date().toISOString();
    const isLock = arch === 'delta_lock';
    const isFreeze = arch === 'delta_freeze';
    const startMode = isLock ? 'ckpt_lookup' : 'pure_lookup';
    const startCircuit = isLock ? circuits.ckpt_full : circuits.pure_full;

    const prepStarted = performance.now();
    const initBuilt = E.buildFullCircuitInput({
      d, Q, b, K_cov, scopeId, ver: 0, policyBoxes10,
      rules: states[0].rules, cfgTree: states[0].cfgTree, cfgSalts: states[0].cfgSalts,
      rng: auxRng, backend: startMode,
    });
    const initialInputMs = performance.now() - prepStarted;
    assert(initBuilt.ok, `Bootstrap failed for ${suiteId}/${arch}: ${initBuilt.reason}`);

    const auxState = isLock
      ? { locks: initBuilt.locks, auxTree: initBuilt.auxTree, auxSalts: initBuilt.auxSalts }
      : { locks: null, auxTree: null, auxSalts: null };

    const keys = crypto.generateKeyPairSync('ed25519');
    const auth = { privateKey: keys.privateKey, publicKey: keys.publicKey, expectedPolicy, whitelist, anchor: null };

    let bootstrap = null;
    if (!dry) {
      bootstrap = await runCheckedProof(`${suiteId}_${arch}_boot`, String(scopeId), startCircuit, startMode, initBuilt.input, auth);
      bootstrap.input_construction_ms = initialInputMs;
      // Historical bootstrap totals start after input construction.
      bootstrap.prep_ms = 0;
      bootstrap.total_ms = C.sumParts(bootstrap);
      bootstrap.new_cfg_root = cfg_root_chain[0];
      bootstrap.mode = startMode;
      bootstrap.circuit = startCircuit;
    }
    auth.anchor = {
      ver: '0',
      cfg: states[0].cfgTree.root.toString(),
      aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
    };

    const rows = [];
    const counts = {};
    const fullReasons = {};

    for (let i = 0; i < stepsRaw.length; i++) {
      const prevSt = states[i];
      const nextSt = states[i + 1];
      const tPrep0 = performance.now();
      let mode, cname, reason, built;

      if (arch === 'pure_full') {
        mode = 'pure_lookup'; cname = circuits.pure_full; reason = 'ALWAYS_FULL';
        built = E.buildFullCircuitInput({
          d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
          rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
          rng: auxRng, backend: 'pure_lookup',
        });
      } else if (isFreeze) {
        built = F.buildLightFreezeCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
          prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
          newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
        });
        if (built.ok) {
          mode = 'light_freeze'; cname = circuits.light_freeze; reason = 'OK';
        } else {
          reason = `LIGHT_FREEZE_FALLBACK:${built.reason}`;
          if (circuits.cert_freeze && built.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            built = F.buildCertFreezeCircuitInput({
              d, Q, b, kMax: 2, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
              prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
              newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
            });
            if (built.ok) {
              mode = 'cert_freeze'; cname = circuits.cert_freeze; reason = 'OK';
            } else {
              reason = `CERT_FREEZE_FALLBACK:${built.reason}`;
            }
          }
          if (!mode) {
            mode = 'pure_lookup'; cname = circuits.pure_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
              rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
              rng: auxRng, backend: 'pure_lookup',
            });
          }
        }
      } else {
        // delta_lock
        built = E.buildLightCircuitInput({
          d, Q, kMax: 4, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
          prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
          prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
          newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
          rng: auxRng, allowInheritance: true,
        });
        if (built.ok) {
          mode = 'strong'; cname = circuits.strong_light; reason = 'OK';
        } else {
          reason = `LIGHT_LOCK_FALLBACK:${built.reason}`;
          if (circuits.cert_lock && built.reason === 'REQUIRES_CERT_RISKY_ALLOW') {
            built = E.buildCertCircuitInput({
              d, Q, b, kMax: 2, maxAuxUpds: 8, scopeId, prevVer: i, newVer: i + 1, policyBoxes10,
              prevRules: prevSt.rules, prevCfgTree: prevSt.cfgTree, prevCfgSalts: prevSt.cfgSalts,
              prevLocks: auxState.locks, prevAuxTree: auxState.auxTree, prevAuxSalts: auxState.auxSalts,
              newRules: nextSt.rules, newCfgTree: nextSt.cfgTree, newCfgSalts: nextSt.cfgSalts,
              rng: auxRng,
            });
            if (built.ok) {
              mode = 'cert'; cname = circuits.cert_lock; reason = 'OK';
            } else {
              reason = `CERT_LOCK_FALLBACK:${built.reason}`;
            }
          }
          if (!mode) {
            mode = 'ckpt_lookup'; cname = circuits.ckpt_full;
            built = E.buildFullCircuitInput({
              d, Q, b, K_cov, scopeId, ver: i + 1, policyBoxes10,
              rules: nextSt.rules, cfgTree: nextSt.cfgTree, cfgSalts: nextSt.cfgSalts,
              rng: auxRng, backend: 'ckpt_lookup',
            });
          }
        }
      }

      assert(built.ok, `Step ${i + 1} build failed in ${suiteId}/${arch}: ${built.reason}`);
      const prep_ms = performance.now() - tPrep0;

      let measured = {};
      if (!dry) {
        measured = await runCheckedProof(`${suiteId}_${arch}_s${String(i + 1).padStart(2, '0')}`, String(scopeId), cname, mode, built.input, auth);
      }
      const total_ms = dry ? 0 : (prep_ms + measured.envelope_ms + measured.witness_ms + measured.prove_ms + measured.verify_ms);
      rows.push({
        step: i + 1, new_cfg_root: cfg_root_chain[i+1],
        op_name: nextSt.meta.op_name || nextSt.meta.message || `c#${nextSt.meta.commit_index}`,
        mode, circuit: cname, reason,
        changed_slots: E.changedSlots(prevSt.rules, nextSt.rules).length,
        prep_ms, ...measured, ...(dry ? {} : { total_ms }),
      });
      counts[mode] = (counts[mode] || 0) + 1;
      if (mode.endsWith('lookup')) fullReasons[reason] = (fullReasons[reason] || 0) + 1;

      if (mode === 'cert') {
        auxState.locks = built.newLocks; auxState.auxTree = built.newAuxTree; auxState.auxSalts = built.newAuxSalts;
      } else if (mode === 'ckpt_lookup') {
        auxState.locks = built.locks; auxState.auxTree = built.auxTree; auxState.auxSalts = built.auxSalts;
      }
      auth.anchor = {
        ver: String(i + 1),
        cfg: nextSt.cfgTree.root.toString(),
        aux: auxState.auxTree ? auxState.auxTree.root.toString() : undefined,
      };
    }

    const updTotal = dry ? null : rows.reduce((a, r) => a + r.total_ms, 0);
    const totBoot = dry ? null : updTotal + bootstrap.total_ms;
    outArchs[arch] = {
      architecture: arch, counts, full_reasons: fullReasons, bootstrap, rows, cfg_root_chain,
      initial_cfg_root:cfg_root_chain[0], started_utc, finished_utc:new Date().toISOString(), probe_pid:process.pid,
      update_total_ms: updTotal, update_total_with_bootstrap_ms: totBoot,
    };
    onRun(outArchs[arch]);
    console.log(
      `  [${suiteId}][${arch.padEnd(12)}] counts=${JSON.stringify(counts)} reasons=${JSON.stringify(fullReasons)}` +
      (dry ? '' : ` | upd=${(updTotal/1000).toFixed(2)}s (+boot ${(totBoot/1000).toFixed(2)}s)`)
    );
  }

  return { suite_id: suiteId, N: 1 << d, Q, b, K_cov, steps: stepsRaw.length, archs: outArchs };
}


async function manifest(host) {
  const m5 = await C.hashLock();
  const inputs = ['BATCH5_PROTOCOL.md','circom/run_m7_paired_reversal.cjs','circom/m7_adoption_validation/common.cjs',
    'circom/fw_zk_engine.cjs','circom/fw_freeze_engine.cjs','circom/fw_m4_measure.cjs',
    'circom/run_m6_spectrum.cjs','circom/m6_spectrum/spectrum_replays.json',
    ...C.WORKLOADS.map(w=>w.trace)];
  const source_sha256 = {};
  for (const rel of inputs) source_sha256[rel] = await C.sha(path.join(C.ROOT,rel));
  const verification_keys = {};
  for (const name of new Set(C.WORKLOADS.flatMap(w=>Object.values(C.circuits(w))))) {
    const asset = M.artifacts(name);
    for (const file of Object.values(asset)) assert(fs.statSync(file).isFile(),file);
    verification_keys[name] = await C.sha(asset.vk);
  }
  const schedule = C.WORKLOADS.flatMap((w,wi)=>[1,2,3].flatMap(round=>
    C.order(round).map((architecture,position)=>({
      workload:w.id,round,position:position+1,architecture,
      seed:710000+wi*300+round*10,id:w.id+'_r'+round+'_'+architecture,
    }))));
  return {schema:1,batch:'V',host,source_sha256,verification_keys,m5,schedule,
    protocol:'BATCH5_PROTOCOL.md',
    timing:'update total=sum of five parts; bootstrap excludes input construction; proof output and signature creation excluded',
    expected_proofs:900};
}

async function main() {
  assert(process.argv.length===3 && ['--dry','--replays'].includes(process.argv[2]),
    'usage: node --max-old-space-size=8192 run_m7_paired_reversal.cjs --dry|--replays');
  const dry=process.argv[2]==='--dry';
  const current=await manifest(host);
  const manifestPath=path.join(OUT,'manifest.json');
  if (fs.existsSync(manifestPath)) {
    assert.deepEqual(C.read(manifestPath),current,'Registered E2 inputs, code, verification keys, host or plan changed');
  } else {
    assert(dry,'Run the --dry preflight before proving');
    C.write(manifestPath,current);
  }
  assert(C.read(path.join(OUT,'frozen_before.json')).complete);
  if (!dry) assert(C.read(path.join(OUT,'dry_run.json')).complete);
  const iv=C.read(path.join(C.CIRCOM,'m6_spectrum','spectrum_replays.json'));
  await E.initPoseidon();
  const rounds=[];
  for (const w of C.WORKLOADS) {
    const tr=C.read(path.join(C.ROOT,w.trace));
    assert.equal(tr.steps.length,w.steps);
    const policyBoxes10=tr.forbidden_boxes.map(E.box9to10);
    const policy_hash=E.policyHash(policyBoxes10).toString();
    for (const round of [1,2,3]) {
      const entries=current.schedule.filter(x=>x.workload===w.id && x.round===round);
      const suiteId=w.id+'_r'+round;
      const outArchs=await replaySuite({
        suiteId, d:w.d,Q:2,b:2,K_cov:w.K_cov,scopeId:100,policyBoxes10,
        initRaw:tr.init_rules,stepsRaw:tr.steps,circuits:C.circuits(w),
        archs:entries.map(x=>x.architecture),dry,seedBase:entries[0].seed,
        onRun(run) {
          const spec=entries.find(x=>x.architecture===run.architecture);
          Object.assign(run,spec,{complete:true,policy_hash,scope_id:'100',steps:w.steps, affinity_mask:21760});
          C.assertRoutes(run,iv.suites[w.batchIV].archs[run.architecture]);
          if (!dry) {
            for (const row of [run.bootstrap,...run.rows]) {
              assert.equal(row.actual_workers,4,'Groth16 worker count');
              assert(Math.abs(C.sumParts(row)-row.total_ms)<1e-6,'phase timing accounting');
            }
            C.write(path.join(OUT,'runs',run.id+'.json'),run);
          }
        },
      });
      const value=outArchs.archs;
      const roots=value.pure_full.cfg_root_chain;
      for (const r of Object.values(value)) assert.deepEqual(r.cfg_root_chain,roots);
      if (w.id==='synth_256_high_deny_churn') {
        assert.equal(value.delta_freeze.counts.pure_lookup,14);
        assert.equal(value.delta_lock.counts.ckpt_lookup,2);
      }
      rounds.push({workload:w.id,round,order:entries.map(x=>x.architecture),policy_hash,
        cfg_root_chain:roots,routes:Object.fromEntries(Object.entries(value).map(([k,v])=>[k,v.counts]))});
    }
  }
  assert.equal(rounds.length,9);
  C.write(path.join(OUT,dry?'dry_run.json':'replay_completion.json'),{complete:true, rounds, mode:dry?'routing only':'groth16'});
  process.exit(0);
}

main().catch(err=>{
  console.error(err);
  C.write(path.join(OUT,'runner_failure.json'),{complete:false,created_utc:new Date().toISOString(),
    error:String(err.stack??err)});
  process.exit(1);
});
