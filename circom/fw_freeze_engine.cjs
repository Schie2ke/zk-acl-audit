'use strict';

/**
 * Witness builder & router for Stateless Policy-Scoped DENY Preservation (DELTA-Freeze):
 *  - buildLightFreezeCircuitInput (DeltaLightFreeze)
 *  - buildCertFreezeCircuitInput  (DeltaCertFreeze)
 * Reuses canonical encoding, Poseidon trees, box geometry, and depth-b certificate solver
 * directly from fw_zk_engine.cjs without modifying any frozen M4/M5 file.
 */

const E = require('./fw_zk_engine.cjs');

function boxHitsPolicy(box10, policyBoxes10) {
  for (const fb of policyBoxes10) {
    if (!E.boxIsEmpty(E.boxIntersect(box10, fb))) return true;
  }
  return false;
}

function buildEditWitnessNoAux({ d, kMax, changed, prevRules, prevCfgTree, prevCfgSalts, newRules, newCfgTree, newCfgSalts }) {
  const edit_active = Array(kMax).fill('0');
  const edit_slot = Array(kMax).fill('0');
  const old_prio = Array(kMax).fill('0');
  const old_action = Array(kMax).fill('0');
  const old_box = Array.from({ length: kMax }, () => E.EMPTY_BOX10.map(String));
  const old_cfg_salt = Array(kMax).fill('0');
  const new_prio = Array(kMax).fill('0');
  const new_action = Array(kMax).fill('0');
  const new_box = Array.from({ length: kMax }, () => E.EMPTY_BOX10.map(String));
  const new_cfg_salt = Array(kMax).fill('0');
  const cfg_sibs = Array.from({ length: kMax }, () => Array(d).fill('0'));

  const simTree = prevCfgTree.clone();
  for (let u = 0; u < changed.length; u++) {
    const slot = changed[u];
    const oldR = prevRules[slot];
    const newR = newRules[slot];
    edit_active[u] = '1';
    edit_slot[u] = String(slot);
    old_prio[u] = String(oldR.prio);
    old_action[u] = String(oldR.actionCode);
    old_box[u] = oldR.box10.map(String);
    old_cfg_salt[u] = prevCfgSalts[slot].toString();
    new_prio[u] = String(newR.prio);
    new_action[u] = String(newR.actionCode);
    new_box[u] = newR.box10.map(String);
    new_cfg_salt[u] = newCfgSalts[slot].toString();
    cfg_sibs[u] = simTree.getProof(slot).map(String);
    simTree.updateLeaf(slot, E.cfgLeafHash(slot, newR, newCfgSalts[slot]));
  }
  if (simTree.root !== newCfgTree.root) {
    throw new Error('Sequential cfg root mismatch in buildEditWitnessNoAux');
  }
  return {
    edit_active, edit_slot, old_prio, old_action, old_box, old_cfg_salt,
    new_prio, new_action, new_box, new_cfg_salt, cfg_sibs,
  };
}

function checkFreezeDenyPreservation(changed, prevRules, newRules, policyBoxes10) {
  for (const slot of changed) {
    const oldR = prevRules[slot];
    const newR = newRules[slot];
    if (oldR.actionCode === 1 && boxHitsPolicy(oldR.box10, policyBoxes10)) {
      if (newR.actionCode !== 1) return { ok: false, reason: 'RISKY_DENY_ACTION' };
      if (newR.prio > oldR.prio) return { ok: false, reason: 'RISKY_DENY_DEMOTE' };
      if (!E.boxContains(newR.box10, oldR.box10)) return { ok: false, reason: 'RISKY_DENY_NARROW' };
    }
  }
  return { ok: true };
}

function buildLightFreezeCircuitInput({
  d, Q, kMax, scopeId, prevVer, newVer, policyBoxes10,
  prevRules, prevCfgTree, prevCfgSalts,
  newRules, newCfgTree, newCfgSalts,
}) {
  const changed = E.changedSlots(prevRules, newRules);
  if (changed.length > kMax) return { ok: false, reason: 'BATCH_EXCEEDS_K_MAX', changed };

  const denyOk = checkFreezeDenyPreservation(changed, prevRules, newRules, policyBoxes10);
  if (!denyOk.ok) return { ok: false, reason: denyOk.reason, changed };

  for (const slot of changed) {
    const oldR = prevRules[slot];
    const newR = newRules[slot];
    if (newR.actionCode === 2) {
      const risky = boxHitsPolicy(newR.box10, policyBoxes10);
      if (risky) {
        const inherited = oldR.actionCode === 2 && oldR.prio <= newR.prio && E.boxContains(oldR.box10, newR.box10);
        if (!inherited) return { ok: false, reason: 'REQUIRES_CERT_RISKY_ALLOW', changed };
      }
    }
  }

  const editWit = buildEditWitnessNoAux({
    d, kMax, changed, prevRules, prevCfgTree, prevCfgSalts, newRules, newCfgTree, newCfgSalts,
  });

  const input = {
    scope_id: String(scopeId),
    prev_ver: String(prevVer),
    new_ver: String(newVer),
    prev_cfg_root: prevCfgTree.root.toString(),
    new_cfg_root: newCfgTree.root.toString(),
    policy_hash: E.policyHash(policyBoxes10).toString(),
    policy_boxes: policyBoxes10.map(b => b.map(String)),
    ...editWit,
  };
  return { ok: true, input, changed };
}

function flattenCertNoAux(tree, b, d, rules, cfgSalts, cfgTree) {
  const numInternal = (1 << b) - 1;
  const numLeaves = 1 << b;
  const totalBoxes = (1 << (b + 1)) - 1;

  const tree_boxes = Array.from({ length: totalBoxes }, () => E.EMPTY_BOX10.map(String));
  const split_kind = Array(numInternal).fill('0');
  const split_axis = Array(numInternal).fill('0');
  const split_point = Array(numInternal).fill('0');
  const cite_slot = Array(numLeaves).fill('0');
  const deny_prio = Array(numLeaves).fill('0');
  const deny_action = Array(numLeaves).fill('0');
  const deny_box = Array.from({ length: numLeaves }, () => E.EMPTY_BOX10.map(String));
  const deny_cfg_salt = Array(numLeaves).fill('0');
  const deny_cfg_sibs = Array.from({ length: numLeaves }, () => Array(d).fill('0'));

  function padEmpty(depth) {
    if (depth === 0) return { leaf: true, box: [...E.EMPTY_BOX10], isEmpty: true, citeSlot: null };
    const ch = padEmpty(depth - 1);
    return { leaf: false, box: [...E.EMPTY_BOX10], splitKind: 0, axis: 0, splitPoint: 0, left: ch, right: ch };
  }

  const useTree = tree || padEmpty(b);
  function walk(node, heapIdx) {
    tree_boxes[heapIdx] = node.box.map(String);
    if (node.leaf) {
      const lIdx = heapIdx - numInternal;
      if (node.citeSlot !== null) {
        const j = node.citeSlot;
        cite_slot[lIdx] = String(j);
        deny_prio[lIdx] = String(rules[j].prio);
        deny_action[lIdx] = String(rules[j].actionCode);
        deny_box[lIdx] = rules[j].box10.map(String);
        deny_cfg_salt[lIdx] = cfgSalts[j].toString();
        deny_cfg_sibs[lIdx] = cfgTree.getProof(j).map(String);
      }
    } else {
      split_kind[heapIdx] = String(node.splitKind);
      split_axis[heapIdx] = String(node.axis);
      split_point[heapIdx] = String(node.splitPoint);
      walk(node.left, 2 * heapIdx + 1);
      walk(node.right, 2 * heapIdx + 2);
    }
  }
  walk(useTree, 0);

  return {
    tree_boxes, split_kind, split_axis, split_point,
    cite_slot, deny_prio, deny_action, deny_box, deny_cfg_salt, deny_cfg_sibs,
  };
}

function buildCertFreezeCircuitInput({
  d, Q, b, kMax, scopeId, prevVer, newVer, policyBoxes10,
  prevRules, prevCfgTree, prevCfgSalts,
  newRules, newCfgTree, newCfgSalts,
}) {
  const changed = E.changedSlots(prevRules, newRules);
  if (changed.length > kMax) return { ok: false, reason: 'BATCH_EXCEEDS_K_MAX', changed };

  const denyOk = checkFreezeDenyPreservation(changed, prevRules, newRules, policyBoxes10);
  if (!denyOk.ok) return { ok: false, reason: denyOk.reason, changed };

  const editWit = buildEditWitnessNoAux({
    d, kMax, changed, prevRules, prevCfgTree, prevCfgSalts, newRules, newCfgTree, newCfgSalts,
  });

  const zeroLocks = new Array(newRules.length).fill(0);
  const cert_tree_boxes = [];
  const cert_split_kind = [];
  const cert_split_axis = [];
  const cert_split_point = [];
  const cert_cite_slot = [];
  const cert_deny_prio = [];
  const cert_deny_action = [];
  const cert_deny_box = [];
  const cert_deny_cfg_salt = [];
  const cert_deny_cfg_sibs = [];

  for (let u = 0; u < kMax; u++) {
    const uTB = [], uSK = [], uSA = [], uSP = [], uCS = [], uDP = [], uDA = [], uDB = [], uDS = [], uDSib = [];
    const active = u < changed.length;
    const slot = active ? changed[u] : 0;
    const newR = active ? newRules[slot] : E.DUMMY_RULE;

    for (let q = 0; q < Q; q++) {
      let certTree = null;
      if (active && newR.actionCode === 2) {
        const inter = E.boxIntersect(policyBoxes10[q], newR.box10);
        if (!E.boxIsEmpty(inter)) {
          const solved = E.solveCoverCert(inter, slot, newR.prio, newRules, zeroLocks, b, 'greedy_first');
          if (!solved.ok) return { ok: false, reason: 'NO_COVER_AT_DEPTH_B', changed };
          certTree = solved.tree;
        }
      }
      const flat = flattenCertNoAux(certTree, b, d, newRules, newCfgSalts, newCfgTree);
      uTB.push(flat.tree_boxes);
      uSK.push(flat.split_kind);
      uSA.push(flat.split_axis);
      uSP.push(flat.split_point);
      uCS.push(flat.cite_slot);
      uDP.push(flat.deny_prio);
      uDA.push(flat.deny_action);
      uDB.push(flat.deny_box);
      uDS.push(flat.deny_cfg_salt);
      uDSib.push(flat.deny_cfg_sibs);
    }
    cert_tree_boxes.push(uTB);
    cert_split_kind.push(uSK);
    cert_split_axis.push(uSA);
    cert_split_point.push(uSP);
    cert_cite_slot.push(uCS);
    cert_deny_prio.push(uDP);
    cert_deny_action.push(uDA);
    cert_deny_box.push(uDB);
    cert_deny_cfg_salt.push(uDS);
    cert_deny_cfg_sibs.push(uDSib);
  }

  const input = {
    scope_id: String(scopeId),
    prev_ver: String(prevVer),
    new_ver: String(newVer),
    prev_cfg_root: prevCfgTree.root.toString(),
    new_cfg_root: newCfgTree.root.toString(),
    policy_hash: E.policyHash(policyBoxes10).toString(),
    policy_boxes: policyBoxes10.map(bx => bx.map(String)),
    ...editWit,
    cert_tree_boxes, cert_split_kind, cert_split_axis, cert_split_point,
    cert_cite_slot, cert_deny_prio, cert_deny_action, cert_deny_box,
    cert_deny_cfg_salt, cert_deny_cfg_sibs,
  };
  return { ok: true, input, changed };
}

module.exports = {
  boxHitsPolicy,
  buildLightFreezeCircuitInput,
  buildCertFreezeCircuitInput,
};
